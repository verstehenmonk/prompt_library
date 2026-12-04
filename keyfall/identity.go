package keyfall

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"time"
)

const (
	magicIdentity = "KFID"
	magicCard     = "KFEC"
	magicBundle   = "KFBN"
	magicState    = "KFST"
	magicEnvelope = "KFEV"

	formatVersion = 1

	// MinDepth and MaxDepth bound the height of the epoch key tree. An
	// identity has 2^depth epochs.
	MinDepth = 1
	MaxDepth = 16

	// maxStart bounds an identity's start time so that all epoch arithmetic
	// fits comfortably in an int64.
	maxStart = int64(1) << 40

	// Offsets within the identity encoding.
	idOffVersion = 4
	idOffSuite   = 5
	idOffDepth   = 7
	idOffEpoch   = 8
	idOffStart   = 12
	idOffTreeID  = 20
	idOffRoot    = 36
)

// An Identity is the public, long-lived description of a recipient: its
// algorithm suite, its epoch schedule, the Merkle root that commits to every
// epoch public key it will ever use, and its signature public key.
//
// An Identity is immutable and safe for concurrent use.
type Identity struct {
	suite        *suiteInfo
	depth        uint8
	epochSeconds uint32
	start        int64
	treeID       [treeIDLen]byte
	root         []byte
	sigPK        []byte
	raw          []byte // complete encoding, including the self-signature
	fp           []byte
}

func (s *suiteInfo) identityTBSLen() int { return idOffRoot + s.hashLen + s.sigPKLen }
func (s *suiteInfo) identityLen() int    { return s.identityTBSLen() + s.sigLen }

// encodeIdentityTBS serializes the to-be-signed part of an identity.
func encodeIdentityTBS(s *suiteInfo, depth uint8, epochSeconds uint32, start int64, treeID *[treeIDLen]byte, root, sigPK []byte) []byte {
	b := make([]byte, 0, s.identityLen())
	b = append(b, magicIdentity...)
	b = append(b, formatVersion)
	b = binary.BigEndian.AppendUint16(b, uint16(s.id))
	b = append(b, depth)
	b = binary.BigEndian.AppendUint32(b, epochSeconds)
	b = binary.BigEndian.AppendUint64(b, uint64(start))
	b = append(b, treeID[:]...)
	b = append(b, root...)
	b = append(b, sigPK...)
	return b
}

// ParseIdentity parses and fully verifies an identity. The input must be
// exactly one identity encoding.
func ParseIdentity(b []byte) (*Identity, error) {
	id, rest, err := parseIdentityPrefix(b)
	if err != nil {
		return nil, err
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: trailing bytes after identity", ErrMalformed)
	}
	return id, nil
}

// parseIdentityPrefix parses and verifies the identity at the start of b and
// returns the remaining bytes.
func parseIdentityPrefix(b []byte) (*Identity, []byte, error) {
	if len(b) < idOffRoot || string(b[:4]) != magicIdentity {
		return nil, nil, fmt.Errorf("%w: not an identity", ErrMalformed)
	}
	if b[idOffVersion] != formatVersion {
		return nil, nil, fmt.Errorf("%w: identity version %d", ErrUnsupported, b[idOffVersion])
	}
	si, err := lookupSuite(Suite(binary.BigEndian.Uint16(b[idOffSuite:])))
	if err != nil {
		return nil, nil, err
	}
	if len(b) < si.identityLen() {
		return nil, nil, fmt.Errorf("%w: identity is truncated", ErrMalformed)
	}
	raw := bytes.Clone(b[:si.identityLen()])
	tbs, sig := raw[:si.identityTBSLen()], raw[si.identityTBSLen():]

	id := &Identity{
		suite:        si,
		depth:        raw[idOffDepth],
		epochSeconds: binary.BigEndian.Uint32(raw[idOffEpoch:]),
		raw:          raw,
	}
	start := binary.BigEndian.Uint64(raw[idOffStart:])
	if id.depth < MinDepth || id.depth > MaxDepth {
		return nil, nil, fmt.Errorf("%w: identity depth %d", ErrMalformed, id.depth)
	}
	if id.epochSeconds == 0 {
		return nil, nil, fmt.Errorf("%w: identity epoch length is zero", ErrMalformed)
	}
	if start > uint64(maxStart) {
		return nil, nil, fmt.Errorf("%w: identity start time", ErrMalformed)
	}
	id.start = int64(start)
	copy(id.treeID[:], raw[idOffTreeID:])
	id.root = raw[idOffRoot : idOffRoot+si.hashLen]
	id.sigPK = raw[idOffRoot+si.hashLen : si.identityTBSLen()]

	if err := si.verifySig(id.sigPK, purposeIdentity, tbs, sig); err != nil {
		return nil, nil, fmt.Errorf("%w: identity self-signature", ErrSignature)
	}
	id.fp = si.hash(labelFingerprint, tbs)
	return id, b[si.identityLen():], nil
}

// Bytes returns the identity's canonical encoding.
func (id *Identity) Bytes() []byte { return bytes.Clone(id.raw) }

// Fingerprint returns the identity's fingerprint: a hash of everything in the
// identity except its self-signature. Two parties that hold the same
// fingerprint agree on the suite, the schedule and every key of the identity.
func (id *Identity) Fingerprint() []byte { return bytes.Clone(id.fp) }

// FingerprintString returns the fingerprint in lowercase hex.
func (id *Identity) FingerprintString() string { return hex.EncodeToString(id.fp) }

// Equal reports whether two identities are the same identity.
func (id *Identity) Equal(other *Identity) bool {
	return other != nil && bytes.Equal(id.fp, other.fp) && id.suite == other.suite
}

// Suite returns the identity's algorithm suite.
func (id *Identity) Suite() Suite { return id.suite.id }

// Depth returns the height of the epoch key tree.
func (id *Identity) Depth() int { return int(id.depth) }

// Epochs returns the number of epochs in the identity's schedule.
func (id *Identity) Epochs() uint64 { return uint64(1) << id.depth }

// EpochDuration returns the length of one epoch.
func (id *Identity) EpochDuration() time.Duration {
	return time.Duration(id.epochSeconds) * time.Second
}

// Start returns the start of epoch 0.
func (id *Identity) Start() time.Time { return time.Unix(id.start, 0).UTC() }

// End returns the end of the last epoch.
func (id *Identity) End() time.Time {
	return time.Unix(id.start+int64(id.Epochs())*int64(id.epochSeconds), 0).UTC()
}

// EpochStart returns the start time of an epoch. For an epoch past the last
// one it returns End.
func (id *Identity) EpochStart(epoch uint32) time.Time {
	e := min(uint64(epoch), id.Epochs())
	return time.Unix(id.start+int64(e)*int64(id.epochSeconds), 0).UTC()
}

// RetentionStart returns the first epoch that lies inside a retention window
// at time t. The window holds the epoch t falls in and the retain epochs
// before it; every epoch before the result is older than the window.
//
// The window keeps moving after the identity's last epoch, so that once the
// identity has expired its final epochs leave the window too. The result is
// then at most Epochs(). At or before the identity's start it is 0.
func (id *Identity) RetentionStart(t time.Time, retain uint64) uint64 {
	sec := t.Unix()
	if sec <= id.start {
		return 0
	}
	cur := uint64(sec-id.start) / uint64(id.epochSeconds)
	if cur <= retain {
		return 0
	}
	return min(cur-retain, id.Epochs())
}

// EpochAt returns the epoch that contains time t.
func (id *Identity) EpochAt(t time.Time) (uint32, error) {
	sec := t.Unix()
	if sec < id.start {
		return 0, ErrNotYetValid
	}
	e := uint64(sec-id.start) / uint64(id.epochSeconds)
	if e >= id.Epochs() {
		return 0, ErrExpired
	}
	return uint32(e), nil
}

// epochKeyHash is the hash that binds an epoch public key into HPKE contexts
// and signatures.
func (s *suiteInfo) epochKeyHash(pk []byte) []byte { return s.hash(labelEpochKey, pk) }

// A Card is everything a sender needs to seal an envelope for one epoch of an
// identity: the identity, the epoch number, the epoch's public key and a
// Merkle proof that the identity commits to that key. Cards carry no secrets
// and can be obtained from an untrusted source: a card either verifies against
// the identity's fingerprint or is rejected.
type Card struct {
	identity *Identity
	epoch    uint32
	pkBytes  []byte
	pk       hpke.PublicKey
	proof    []byte
}

// Identity returns the identity the card belongs to.
func (c *Card) Identity() *Identity { return c.identity }

// Epoch returns the epoch the card is valid for.
func (c *Card) Epoch() uint32 { return c.epoch }

// Bytes returns the card's canonical encoding.
func (c *Card) Bytes() []byte {
	b := make([]byte, 0, len(magicCard)+len(c.identity.raw)+4+len(c.pkBytes)+len(c.proof))
	b = append(b, magicCard...)
	b = append(b, c.identity.raw...)
	b = binary.BigEndian.AppendUint32(b, c.epoch)
	b = append(b, c.pkBytes...)
	b = append(b, c.proof...)
	return b
}

// newCard verifies the Merkle proof and builds a card.
func newCard(id *Identity, epoch uint32, pkBytes, proof []byte) (*Card, error) {
	si := id.suite
	if uint64(epoch) >= id.Epochs() {
		return nil, ErrEpochRange
	}
	pk, err := si.parseEpochPublicKey(pkBytes)
	if err != nil {
		return nil, err
	}
	leaf := si.merkleLeaf(&id.treeID, epoch, pkBytes)
	if err := si.verifyMerkle(&id.treeID, id.depth, epoch, leaf, proof, id.root); err != nil {
		return nil, err
	}
	return &Card{identity: id, epoch: epoch, pkBytes: bytes.Clone(pkBytes), pk: pk, proof: bytes.Clone(proof)}, nil
}

// ParseCard parses and fully verifies a card: the identity's self-signature
// and the Merkle proof binding the epoch key to the identity. The caller must
// still decide whether to trust the identity, normally by comparing its
// fingerprint with one obtained out of band.
func ParseCard(b []byte) (*Card, error) {
	if len(b) < len(magicCard) || string(b[:4]) != magicCard {
		return nil, fmt.Errorf("%w: not an epoch card", ErrMalformed)
	}
	id, rest, err := parseIdentityPrefix(b[4:])
	if err != nil {
		return nil, err
	}
	si := id.suite
	want := 4 + si.kemPKLen + int(id.depth)*si.hashLen
	if len(rest) != want {
		return nil, fmt.Errorf("%w: epoch card length", ErrMalformed)
	}
	epoch := binary.BigEndian.Uint32(rest)
	return newCard(id, epoch, rest[4:4+si.kemPKLen], rest[4+si.kemPKLen:])
}

// A Bundle is an identity together with all of its epoch public keys. It is
// public. Whoever holds a bundle can produce the Card for any epoch, so a
// bundle is what a key directory stores.
type Bundle struct {
	identity *Identity
	keys     []byte // 2^depth epoch public keys, concatenated
	tree     *merkleTree
}

// Identity returns the identity the bundle belongs to.
func (b *Bundle) Identity() *Identity { return b.identity }

// Bytes returns the bundle's canonical encoding.
func (b *Bundle) Bytes() []byte {
	out := make([]byte, 0, len(magicBundle)+len(b.identity.raw)+len(b.keys))
	out = append(out, magicBundle...)
	out = append(out, b.identity.raw...)
	out = append(out, b.keys...)
	return out
}

// epochKey returns the serialized public key of an epoch.
func (b *Bundle) epochKey(epoch uint32) []byte {
	n := b.identity.suite.kemPKLen
	return b.keys[int(epoch)*n : (int(epoch)+1)*n]
}

// Card returns the card for an epoch.
func (b *Bundle) Card(epoch uint32) (*Card, error) {
	if uint64(epoch) >= b.identity.Epochs() {
		return nil, ErrEpochRange
	}
	return newCard(b.identity, epoch, b.epochKey(epoch), b.tree.proof(epoch))
}

// newBundle hashes all epoch keys into a Merkle tree and checks the root
// against the identity.
func newBundle(id *Identity, keys []byte) (*Bundle, error) {
	si := id.suite
	n := int(id.Epochs())
	if len(keys) != n*si.kemPKLen {
		return nil, fmt.Errorf("%w: bundle length", ErrMalformed)
	}
	leaves := make([][]byte, n)
	for e := range leaves {
		leaves[e] = si.merkleLeaf(&id.treeID, uint32(e), keys[e*si.kemPKLen:(e+1)*si.kemPKLen])
	}
	tree := si.buildMerkle(&id.treeID, leaves)
	if !bytes.Equal(tree.root(), id.root) {
		return nil, ErrProof
	}
	return &Bundle{identity: id, keys: keys, tree: tree}, nil
}

// ParseBundle parses a bundle and verifies the identity's self-signature and
// that the identity's Merkle root commits to exactly the bundle's keys.
func ParseBundle(b []byte) (*Bundle, error) {
	if len(b) < len(magicBundle) || string(b[:4]) != magicBundle {
		return nil, fmt.Errorf("%w: not a key bundle", ErrMalformed)
	}
	id, rest, err := parseIdentityPrefix(b[4:])
	if err != nil {
		return nil, err
	}
	return newBundle(id, bytes.Clone(rest))
}
