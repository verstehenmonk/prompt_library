package keyfall

import (
	"bytes"
	"crypto/hpke"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"runtime"
	"sync"
	"time"
)

// Params describes a new identity.
type Params struct {
	// Suite selects the algorithms. The zero value selects SuiteHybrid.
	Suite Suite

	// Depth is the height of the epoch key tree; the identity has 2^Depth
	// epochs. It must be between MinDepth and MaxDepth.
	Depth int

	// EpochDuration is the length of one epoch. It is the granularity of
	// forward secrecy and of shredding. It must be a whole number of
	// seconds, at least one.
	EpochDuration time.Duration

	// Start is the start of epoch 0. It is truncated to whole seconds.
	Start time.Time
}

// A State is the private half of an identity: its signing key and the
// evolving cover of the epoch key tree.
//
// A State is the only place the decryption capability lives. Shredding
// removes epochs from it permanently; the caller is responsible for
// persisting the new state and destroying every copy of the old one.
//
// A State is not safe for concurrent use.
type State struct {
	identity *Identity
	sk       *signingKey
	tree     *keyTree
}

// Generate creates a new identity. It returns the private State and the
// public Bundle of all epoch keys.
//
// Generation derives and discards every epoch key once in order to commit to
// them, so it costs 2^Depth key generations.
func Generate(p Params) (*State, *Bundle, error) {
	if p.Suite == 0 {
		p.Suite = SuiteHybrid
	}
	si, err := lookupSuite(p.Suite)
	if err != nil {
		return nil, nil, err
	}
	if p.Depth < MinDepth || p.Depth > MaxDepth {
		return nil, nil, fmt.Errorf("%w: depth must be between %d and %d", ErrParams, MinDepth, MaxDepth)
	}
	secs := int64(p.EpochDuration / time.Second)
	if p.EpochDuration <= 0 || p.EpochDuration%time.Second != 0 || secs > int64(^uint32(0)) {
		return nil, nil, fmt.Errorf("%w: epoch duration must be a whole number of seconds between 1 and 2^32-1", ErrParams)
	}
	start := p.Start.Unix()
	if start < 0 || start > maxStart {
		return nil, nil, fmt.Errorf("%w: start time must be between 1970 and 2^40 seconds after it", ErrParams)
	}

	var treeID [treeIDLen]byte
	if _, err := rand.Read(treeID[:]); err != nil {
		return nil, nil, err
	}
	rootSeed := make([]byte, si.hashLen)
	if _, err := rand.Read(rootSeed); err != nil {
		return nil, nil, err
	}
	sk, err := si.generateSigningKey()
	if err != nil {
		return nil, nil, err
	}
	return generate(si, uint8(p.Depth), uint32(secs), start, treeID, rootSeed, sk)
}

// generate is the deterministic core of Generate, apart from the hedged
// randomness of the identity's self-signature. It takes ownership of rootSeed.
func generate(si *suiteInfo, depth uint8, epochSeconds uint32, start int64, treeID [treeIDLen]byte, rootSeed []byte, sk *signingKey) (*State, *Bundle, error) {
	tree := &keyTree{suite: si, treeID: treeID, depth: depth}
	root := treeNode{height: depth, index: 0, seed: rootSeed}

	// Expand the whole tree once, level by level, down to the leaf seeds.
	level := []treeNode{root}
	for h := depth; h > 0; h-- {
		next := make([]treeNode, 0, 2*len(level))
		for i := range level {
			l, err := tree.child(&level[i], 0)
			if err != nil {
				return nil, nil, err
			}
			r, err := tree.child(&level[i], 1)
			if err != nil {
				return nil, nil, err
			}
			next = append(next, l, r)
			if h != depth { // keep only the root seed
				clear(level[i].seed)
			}
		}
		level = next
	}

	// Derive every epoch key pair, keep the public keys, erase the seeds.
	n := len(level)
	keys := make([]byte, n*si.kemPKLen)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	workers := runtime.GOMAXPROCS(0)
	if workers > n {
		workers = n
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for e := w; e < n; e += workers {
				priv, err := si.epochPrivateKey(&treeID, uint32(e), level[e].seed)
				clear(level[e].seed)
				if err != nil {
					errOnce.Do(func() { firstErr = err })
					return
				}
				copy(keys[e*si.kemPKLen:], priv.PublicKey().Bytes())
			}
		}(w)
	}
	wg.Wait()
	if firstErr != nil {
		for e := range level {
			clear(level[e].seed)
		}
		clear(rootSeed)
		return nil, nil, firstErr
	}

	leaves := make([][]byte, n)
	for e := range leaves {
		leaves[e] = si.merkleLeaf(&treeID, uint32(e), keys[e*si.kemPKLen:(e+1)*si.kemPKLen])
	}
	mt := si.buildMerkle(&treeID, leaves)

	tbs := encodeIdentityTBS(si, depth, epochSeconds, start, &treeID, mt.root(), sk.publicBytes())
	sig, err := sk.sign(purposeIdentity, tbs)
	if err != nil {
		return nil, nil, err
	}
	id, err := ParseIdentity(append(tbs, sig...))
	if err != nil {
		return nil, nil, fmt.Errorf("keyfall: internal error: generated identity does not verify: %w", err)
	}

	tree.nodes = []treeNode{root}
	st := &State{identity: id, sk: sk, tree: tree}
	return st, &Bundle{identity: id, keys: keys, tree: mt}, nil
}

// Identity returns the public identity.
func (st *State) Identity() *Identity { return st.identity }

// Has reports whether the keys for an epoch are still held.
func (st *State) Has(epoch uint32) bool { return st.tree.has(epoch) }

// LiveRanges returns the maximal runs of epochs whose keys are still held, in
// increasing order.
func (st *State) LiveRanges() []EpochRange { return st.tree.liveRanges() }

// Shred permanently destroys the keys for the epochs in the half-open range
// [first, end) and returns how many live epochs were destroyed. Envelopes
// sealed to a shredded epoch can never be opened again by anyone.
//
// Shred changes only the in-memory State. The destruction is real only once
// the new state has been persisted and every copy of the old state is gone.
func (st *State) Shred(first uint32, end uint64) (uint64, error) {
	if end > st.identity.Epochs() {
		end = st.identity.Epochs()
	}
	return st.tree.puncture(uint64(first), end)
}

// ShredBefore destroys the keys for every epoch before epoch.
func (st *State) ShredBefore(epoch uint32) (uint64, error) {
	return st.Shred(0, uint64(epoch))
}

// Advance destroys the keys for every epoch that is older than a retention
// window at time now: it keeps the epoch now falls in and the retain epochs
// before it (see Identity.RetentionStart), and returns how many live epochs
// were destroyed. Like Shred it changes only the in-memory State.
//
// A retention job calls Advance on a schedule. It must keep running after the
// identity has expired, until no epoch is live.
func (st *State) Advance(now time.Time, retain uint64) (uint64, error) {
	return st.Shred(0, st.identity.RetentionStart(now, retain))
}

// Marshal serializes the state. The result contains private key material.
func (st *State) Marshal() []byte {
	si := st.identity.suite
	b := make([]byte, 0, 4+1+len(st.identity.raw)+mldsaSeedLen+ed25519Seed+4+len(st.tree.nodes)*(5+si.hashLen)+si.hashLen)
	b = append(b, magicState...)
	b = append(b, formatVersion)
	b = append(b, st.identity.raw...)
	pqSeed, edSeed := st.sk.seeds()
	b = append(b, pqSeed...)
	b = append(b, edSeed...)
	clear(pqSeed)
	clear(edSeed)
	b = binary.BigEndian.AppendUint32(b, uint32(len(st.tree.nodes)))
	for i := range st.tree.nodes {
		n := &st.tree.nodes[i]
		b = append(b, n.height)
		b = binary.BigEndian.AppendUint32(b, n.index)
		b = append(b, n.seed...)
	}
	return append(b, si.hash(labelChecksum, b)...)
}

// ParseState parses a serialized state and checks its integrity checksum, the
// identity's self-signature, that the signing seeds match the identity, and
// the structural invariants of the key tree.
func ParseState(b []byte) (*State, error) {
	if len(b) < 5 || string(b[:4]) != magicState {
		return nil, fmt.Errorf("%w: not a state file", ErrMalformed)
	}
	if b[4] != formatVersion {
		return nil, fmt.Errorf("%w: state version %d", ErrUnsupported, b[4])
	}
	id, rest, err := parseIdentityPrefix(b[5:])
	if err != nil {
		return nil, err
	}
	si := id.suite

	if len(rest) < si.hashLen {
		return nil, fmt.Errorf("%w: state is truncated", ErrMalformed)
	}
	body, sum := b[:len(b)-si.hashLen], b[len(b)-si.hashLen:]
	if !bytes.Equal(si.hash(labelChecksum, body), sum) {
		return nil, fmt.Errorf("%w: state checksum mismatch (file is corrupted)", ErrMalformed)
	}
	rest = rest[:len(rest)-si.hashLen]

	seedLen := mldsaSeedLen
	if si.hasEd25519() {
		seedLen += ed25519Seed
	}
	if len(rest) < seedLen+4 {
		return nil, fmt.Errorf("%w: state is truncated", ErrMalformed)
	}
	var edSeed []byte
	if si.hasEd25519() {
		edSeed = rest[mldsaSeedLen:seedLen]
	}
	sk, err := si.newSigningKey(rest[:mldsaSeedLen], edSeed)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(sk.publicBytes(), id.sigPK) {
		return nil, fmt.Errorf("%w: state signing key does not match its identity", ErrMalformed)
	}
	rest = rest[seedLen:]

	count := binary.BigEndian.Uint32(rest)
	rest = rest[4:]
	nodeLen := 5 + si.hashLen
	if uint64(len(rest)) != uint64(count)*uint64(nodeLen) {
		return nil, fmt.Errorf("%w: state node table length", ErrMalformed)
	}
	tree := &keyTree{suite: si, treeID: id.treeID, depth: id.depth, nodes: make([]treeNode, count)}
	for i := range tree.nodes {
		rec := rest[i*nodeLen : (i+1)*nodeLen]
		tree.nodes[i] = treeNode{
			height: rec[0],
			index:  binary.BigEndian.Uint32(rec[1:]),
			seed:   bytes.Clone(rec[5:]),
		}
	}
	if err := tree.validate(); err != nil {
		return nil, err
	}
	return &State{identity: id, sk: sk, tree: tree}, nil
}

// epochKeyPair derives the private key of an epoch and its serialized public
// key.
func (st *State) epochKeyPair(epoch uint32) (priv hpke.PrivateKey, pkBytes []byte, err error) {
	leaf, err := st.tree.leafSeed(epoch)
	if err != nil {
		return nil, nil, err
	}
	defer clear(leaf)
	k, err := st.identity.suite.epochPrivateKey(&st.identity.treeID, epoch, leaf)
	if err != nil {
		return nil, nil, err
	}
	return k, k.PublicKey().Bytes(), nil
}
