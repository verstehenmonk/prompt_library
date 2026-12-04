package keyfall

import (
	"bytes"
	"crypto/hmac"
	"crypto/hpke"
	"encoding/binary"
	"hash"
	"os"
	"sync"
	"testing"
	"time"
)

// allSuites lists the suites under test. Setting KEYFALL_TEST_SUITES to
// "hybrid" or "cnsa2" restricts the tests to that suite; this is what lets the
// CNSA 2.0 suite be tested in Go's FIPS 140-only mode, in which the hybrid
// suite's X25519 is refused.
var allSuites = testSuites()

// oneSuite is the suite used by tests that need only one.
var oneSuite = allSuites[0]

func testSuites() []Suite {
	switch v := os.Getenv("KEYFALL_TEST_SUITES"); v {
	case "", "all":
		return []Suite{SuiteHybrid, SuiteCNSA2}
	case "hybrid":
		return []Suite{SuiteHybrid}
	case "cnsa2":
		return []Suite{SuiteCNSA2}
	default:
		panic("KEYFALL_TEST_SUITES must be hybrid, cnsa2 or all, not " + v)
	}
}

// underTest reports whether suite s is among the suites under test.
func underTest(s Suite) bool {
	for _, x := range allSuites {
		if x == s {
			return true
		}
	}
	return false
}

// needBothSuites skips a test that needs both suites when only one is under
// test.
func needBothSuites(t *testing.T) {
	t.Helper()
	if len(allSuites) != 2 {
		t.Skip("needs both suites; KEYFALL_TEST_SUITES selects one")
	}
}

const (
	testStart        = int64(1_800_000_000) // 2027-01-15T08:00:00Z
	testEpochSeconds = 3600
)

type fixtureKey struct {
	suite Suite
	depth int
	tag   string
}

type fixtureVal struct {
	state  []byte
	bundle []byte
}

var (
	fixtureMu sync.Mutex
	fixtures  = map[fixtureKey]fixtureVal{}
)

// fixture returns a fresh copy of a cached identity. Identities with the same
// (suite, depth, tag) are the same identity; different tags give different
// identities.
func fixture(t testing.TB, suite Suite, depth int, tag string) (*State, *Bundle) {
	t.Helper()
	key := fixtureKey{suite, depth, tag}
	fixtureMu.Lock()
	v, ok := fixtures[key]
	if !ok {
		st, b, err := Generate(Params{Suite: suite, Depth: depth, EpochDuration: testEpochSeconds * time.Second, Start: time.Unix(testStart, 0)})
		if err != nil {
			fixtureMu.Unlock()
			t.Fatal(err)
		}
		v = fixtureVal{state: st.Marshal(), bundle: b.Bytes()}
		fixtures[key] = v
	}
	fixtureMu.Unlock()
	st, err := ParseState(v.state)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ParseBundle(v.bundle)
	if err != nil {
		t.Fatal(err)
	}
	return st, b
}

func mustSuite(t testing.TB, s Suite) *suiteInfo {
	t.Helper()
	si, err := lookupSuite(s)
	if err != nil {
		t.Fatal(err)
	}
	return si
}

func mustCard(t testing.TB, b *Bundle, epoch uint32) *Card {
	t.Helper()
	c, err := b.Card(epoch)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func mustSeal(t testing.TB, card *Card, signer *State, plaintext []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	var opts *SealOptions
	if signer != nil {
		opts = &SealOptions{Signer: signer}
	}
	if err := Seal(&buf, bytes.NewReader(plaintext), card, opts); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func openBytes(st *State, env []byte, opts *OpenOptions) ([]byte, *OpenResult, error) {
	var out bytes.Buffer
	res, err := st.Open(&out, bytes.NewReader(env), opts)
	return out.Bytes(), res, err
}

// pattern returns n deterministic, non-repeating-looking bytes.
func pattern(n int) []byte {
	b := make([]byte, n)
	x := uint32(0x9e3779b9)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = byte(x)
	}
	return b
}

// ---- Independent reference implementations used to check the library ----

// refExpand is HKDF-Expand (RFC 5869) written directly on HMAC.
func refExpand(newHash func() hash.Hash, prk, info []byte, n int) []byte {
	var out, prev []byte
	for ctr := byte(1); len(out) < n; ctr++ {
		m := hmac.New(newHash, prk)
		m.Write(prev)
		m.Write(info)
		m.Write([]byte{ctr})
		prev = m.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

func refInfo(label string, suite Suite, treeID []byte, height uint8, index uint32) []byte {
	b := append([]byte(label), 0)
	b = binary.BigEndian.AppendUint16(b, uint16(suite))
	b = append(b, treeID...)
	b = append(b, height)
	return binary.BigEndian.AppendUint32(b, index)
}

// refNodeSeed derives the seed of node (height, index) from the root seed by
// walking down from the root.
func refNodeSeed(si *suiteInfo, treeID, rootSeed []byte, depth, height uint8, index uint32) []byte {
	seed := rootSeed
	for h := depth; h > height; h-- {
		// index of the ancestor of (height, index) at height h-1
		idx := index >> (h - 1 - height)
		seed = refExpand(si.newHash, seed, refInfo("Keyfall-v1 tree node", si.id, treeID, h-1, idx), si.hashLen)
	}
	return seed
}

func refHash(si *suiteInfo, label string, parts ...[]byte) []byte {
	h := si.newHash()
	h.Write([]byte(label))
	h.Write([]byte{0})
	var s [2]byte
	binary.BigEndian.PutUint16(s[:], uint16(si.id))
	h.Write(s[:])
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// ---- Wire-level helpers for building and dissecting envelopes ----

type wireFrame struct {
	typ byte
	ct  []byte
}

// splitEnvelope splits a well-formed envelope into its header and frames.
func splitEnvelope(t testing.TB, env []byte) (si *suiteInfo, header []byte, frames []wireFrame) {
	t.Helper()
	si = mustSuite(t, Suite(binary.BigEndian.Uint16(env[5:])))
	header = env[:si.headerLen()]
	rest := env[si.headerLen():]
	for len(rest) > 0 {
		if len(rest) < frameHdrLen {
			t.Fatal("splitEnvelope: short frame header")
		}
		n := int(binary.BigEndian.Uint32(rest[1:]))
		if len(rest) < frameHdrLen+n {
			t.Fatal("splitEnvelope: short frame body")
		}
		frames = append(frames, wireFrame{typ: rest[0], ct: rest[frameHdrLen : frameHdrLen+n]})
		rest = rest[frameHdrLen+n:]
	}
	return si, header, frames
}

func joinEnvelope(header []byte, frames []wireFrame) []byte {
	out := bytes.Clone(header)
	for _, f := range frames {
		out = append(out, f.typ)
		out = binary.BigEndian.AppendUint32(out, uint32(len(f.ct)))
		out = append(out, f.ct...)
	}
	return out
}

func frameTypes(frames []wireFrame) string {
	var s []byte
	for _, f := range frames {
		switch f.typ {
		case frameData:
			s = append(s, 'D')
		case frameLast:
			s = append(s, 'L')
		case frameSig:
			s = append(s, 'S')
		default:
			s = append(s, '?')
		}
	}
	return string(s)
}

// rawSealer builds envelopes frame by frame with a real HPKE context, so that
// tests can produce envelopes that are correctly encrypted but violate the
// envelope grammar or carry bad signatures.
type rawSealer struct {
	t      testing.TB
	si     *suiteInfo
	header []byte
	ekHash []byte
	hs     *hpke.Sender
	frames []wireFrame
}

func newRawSealer(t testing.TB, card *Card, flags byte) *rawSealer {
	t.Helper()
	si := card.identity.suite
	header := append([]byte(magicEnvelope), formatVersion)
	header = binary.BigEndian.AppendUint16(header, uint16(si.id))
	header = append(header, flags)
	header = append(header, card.identity.fp...)
	header = binary.BigEndian.AppendUint32(header, card.epoch)
	ekHash := si.epochKeyHash(card.pkBytes)
	enc, hs, err := hpke.NewSender(card.pk, si.kdf, si.aead, si.hpkeInfo(header, ekHash))
	if err != nil {
		t.Fatal(err)
	}
	return &rawSealer{t: t, si: si, header: append(header, enc...), ekHash: ekHash, hs: hs}
}

// frame appends a frame whose wire type and authenticated type are both typ.
func (r *rawSealer) frame(typ byte, pt []byte) *rawSealer { return r.frameAs(typ, typ, pt) }

// frameAs appends a frame with distinct wire and authenticated types.
func (r *rawSealer) frameAs(wireTyp, aadTyp byte, pt []byte) *rawSealer {
	r.t.Helper()
	ct, err := r.hs.Seal([]byte{aadTyp}, pt)
	if err != nil {
		r.t.Fatal(err)
	}
	r.frames = append(r.frames, wireFrame{typ: wireTyp, ct: ct})
	return r
}

// sigFrame appends a signature frame in which signer signs for the given
// payload, claiming to be claimed (normally signer's own identity).
func (r *rawSealer) sigFrame(signer *State, claimed *Identity, payload []byte) *rawSealer {
	r.t.Helper()
	d := r.si.newLabeledHash(labelPayload)
	d.Write(payload)
	msg := r.si.envelopeSigMessage(r.header, r.ekHash, claimed.fp, uint64(len(payload)), d.Sum(nil))
	sig, err := signer.sk.sign(purposeEnvelope, msg)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.frame(frameSig, append(bytes.Clone(claimed.raw), sig...))
}

func (r *rawSealer) bytes() []byte { return joinEnvelope(r.header, r.frames) }
