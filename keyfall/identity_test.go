package keyfall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"testing"
	"time"
)

func TestIdentityRoundTrip(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		id := st.Identity()
		si := mustSuite(t, s)

		enc := id.Bytes()
		if len(enc) != si.identityLen() {
			t.Fatalf("identity length %d, want %d", len(enc), si.identityLen())
		}
		id2, err := ParseIdentity(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !id.Equal(id2) || !bytes.Equal(id2.Bytes(), enc) {
			t.Fatal("identity does not round-trip")
		}
		if !bundle.Identity().Equal(id) {
			t.Fatal("bundle and state disagree on the identity")
		}
		if id.Suite() != s || id.Depth() != 4 || id.Epochs() != 16 || id.EpochDuration() != time.Hour {
			t.Fatal("identity fields")
		}
		if got := id.Start().Unix(); got != testStart {
			t.Fatalf("start = %d", got)
		}
		if got := id.End().Unix(); got != testStart+16*testEpochSeconds {
			t.Fatalf("end = %d", got)
		}
		// The fingerprint is the labelled hash of everything but the
		// self-signature.
		want := refHash(si, "Keyfall-v1 identity fingerprint", enc[:si.identityTBSLen()])
		if !bytes.Equal(id.Fingerprint(), want) {
			t.Fatal("fingerprint differs from reference")
		}
		if len(id.FingerprintString()) != 2*si.hashLen {
			t.Fatal("fingerprint string length")
		}
		// Accessors return copies.
		id.Fingerprint()[0] ^= 0xff
		id.Bytes()[0] ^= 0xff
		if !bytes.Equal(id.Fingerprint(), want) || !bytes.Equal(id.Bytes(), enc) {
			t.Fatal("accessor exposed internal state")
		}
	}
}

func TestEpochAt(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	id := st.Identity()
	at := func(sec int64) (uint32, error) { return id.EpochAt(time.Unix(sec, 999_999_999)) }
	cases := []struct {
		sec   int64
		epoch uint32
		err   error
	}{
		{testStart - 1, 0, ErrNotYetValid},
		{0, 0, ErrNotYetValid},
		{testStart, 0, nil},
		{testStart + testEpochSeconds - 1, 0, nil},
		{testStart + testEpochSeconds, 1, nil},
		{testStart + 15*testEpochSeconds, 15, nil},
		{testStart + 16*testEpochSeconds - 1, 15, nil},
		{testStart + 16*testEpochSeconds, 0, ErrExpired},
		{testStart + 1_000_000*testEpochSeconds, 0, ErrExpired},
	}
	for _, c := range cases {
		e, err := at(c.sec)
		if !errors.Is(err, c.err) || (err == nil && e != c.epoch) {
			t.Errorf("EpochAt(%d) = %d, %v; want %d, %v", c.sec, e, err, c.epoch, c.err)
		}
	}
	for e := uint32(0); e < 16; e++ {
		if got, err := id.EpochAt(id.EpochStart(e)); err != nil || got != e {
			t.Errorf("EpochAt(EpochStart(%d)) = %d, %v", e, got, err)
		}
	}
}

// TestIdentityTamper flips every byte of an identity and requires parsing to
// fail: every byte is either signed or part of the signature.
func TestIdentityTamper(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a")
		enc := st.Identity().Bytes()
		for i := range enc {
			bad := bytes.Clone(enc)
			bad[i] ^= 0x01
			if _, err := ParseIdentity(bad); err == nil {
				t.Fatalf("%v: identity with byte %d flipped was accepted", s, i)
			}
		}
		for _, n := range []int{0, 3, 4, 7, idOffRoot, len(enc) - 1} {
			if _, err := ParseIdentity(enc[:n]); err == nil {
				t.Fatalf("identity truncated to %d bytes was accepted", n)
			}
		}
		if _, err := ParseIdentity(append(bytes.Clone(enc), 0)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("identity with trailing byte: %v", err)
		}
	}
}

// TestIdentityFieldValidation re-signs identities with out-of-range fields
// and checks that the parser rejects them even though the signature is valid.
func TestIdentityFieldValidation(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		id := st.Identity()
		resign := func(depth uint8, epochSeconds uint32, start int64) []byte {
			tbs := encodeIdentityTBS(si, depth, epochSeconds, start, &id.treeID, id.root, id.sigPK)
			sig, err := st.sk.sign(purposeIdentity, tbs)
			if err != nil {
				t.Fatal(err)
			}
			return append(tbs, sig...)
		}
		if _, err := ParseIdentity(resign(4, testEpochSeconds, testStart)); err != nil {
			t.Fatalf("re-signed valid identity rejected: %v", err)
		}
		for name, enc := range map[string][]byte{
			"depth 0":      resign(0, testEpochSeconds, testStart),
			"depth 17":     resign(17, testEpochSeconds, testStart),
			"depth 255":    resign(255, testEpochSeconds, testStart),
			"zero epoch":   resign(4, 0, testStart),
			"late start":   resign(4, testEpochSeconds, maxStart+1),
			"negative t0":  resign(4, testEpochSeconds, -1),
			"huge start":   resign(4, testEpochSeconds, 1<<62),
			"most-neg t0":  resign(4, testEpochSeconds, -1<<63),
			"start 2^63-1": resign(4, testEpochSeconds, 1<<63-1),
		} {
			if _, err := ParseIdentity(enc); !errors.Is(err, ErrMalformed) {
				t.Errorf("%v %s: err = %v, want ErrMalformed", s, name, err)
			}
		}
		// Unknown version and suite.
		enc := id.Bytes()
		bad := bytes.Clone(enc)
		bad[idOffVersion] = 2
		if _, err := ParseIdentity(bad); !errors.Is(err, ErrUnsupported) {
			t.Errorf("version 2: %v", err)
		}
		bad = bytes.Clone(enc)
		binary.BigEndian.PutUint16(bad[idOffSuite:], 0x7777)
		if _, err := ParseIdentity(bad); !errors.Is(err, ErrUnsupported) {
			t.Errorf("unknown suite: %v", err)
		}
	}
}

// TestIdentitySignaturePurpose checks that an envelope-purpose signature is
// not accepted as an identity self-signature.
func TestIdentitySignaturePurpose(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		tbs := st.Identity().raw[:si.identityTBSLen()]
		sig, err := st.sk.sign(purposeEnvelope, tbs)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseIdentity(append(bytes.Clone(tbs), sig...)); !errors.Is(err, ErrSignature) {
			t.Fatalf("cross-purpose signature: %v", err)
		}
	}
}

func TestCard(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		for e := uint32(0); e < 16; e++ {
			card := mustCard(t, bundle, e)
			enc := card.Bytes()
			if want := 4 + si.identityLen() + 4 + si.kemPKLen + 4*si.hashLen; len(enc) != want {
				t.Fatalf("card length %d, want %d", len(enc), want)
			}
			c2, err := ParseCard(enc)
			if err != nil {
				t.Fatalf("%v epoch %d: %v", s, e, err)
			}
			if c2.Epoch() != e || !c2.Identity().Equal(st.Identity()) || !bytes.Equal(c2.Bytes(), enc) {
				t.Fatal("card does not round-trip")
			}
			// The card's key is the key the state derives for that epoch.
			_, pk, err := st.epochKeyPair(e)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pk, c2.pkBytes) {
				t.Fatalf("epoch %d: card key differs from the state's key", e)
			}
		}
		if _, err := bundle.Card(16); !errors.Is(err, ErrEpochRange) {
			t.Fatalf("Card(16): %v", err)
		}
	}
}

// TestCardTamper flips every byte of a card and requires parsing to fail.
func TestCardTamper(t *testing.T) {
	for _, s := range allSuites {
		_, bundle := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		enc := mustCard(t, bundle, 5).Bytes()
		for i := range enc {
			bad := bytes.Clone(enc)
			bad[i] ^= 0x01
			if _, err := ParseCard(bad); err == nil {
				t.Fatalf("%v: card with byte %d flipped was accepted", s, i)
			}
		}
		for n := 0; n < len(enc); n += 97 {
			if _, err := ParseCard(enc[:n]); err == nil {
				t.Fatalf("card truncated to %d bytes was accepted", n)
			}
		}
		if _, err := ParseCard(append(bytes.Clone(enc), 0)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("card with trailing byte: %v", err)
		}

		// A valid (key, proof) pair presented under a different epoch number
		// must be rejected: the epoch is bound into the leaf.
		epochOff := 4 + si.identityLen()
		for _, wrong := range []uint32{4, 6, 0, 15} {
			bad := bytes.Clone(enc)
			binary.BigEndian.PutUint32(bad[epochOff:], wrong)
			if _, err := ParseCard(bad); !errors.Is(err, ErrProof) {
				t.Fatalf("card relabelled to epoch %d: %v", wrong, err)
			}
		}
		bad := bytes.Clone(enc)
		binary.BigEndian.PutUint32(bad[epochOff:], 16)
		if _, err := ParseCard(bad); !errors.Is(err, ErrEpochRange) {
			t.Fatalf("card with out-of-range epoch: %v", err)
		}

		// A card built from another identity's key and proof must not verify
		// under this identity.
		_, other := fixture(t, s, 4, "b")
		oc := mustCard(t, other, 5)
		mixed := append([]byte(magicCard), mustCard(t, bundle, 5).identity.raw...)
		mixed = binary.BigEndian.AppendUint32(mixed, 5)
		mixed = append(mixed, oc.pkBytes...)
		mixed = append(mixed, oc.proof...)
		if _, err := ParseCard(mixed); !errors.Is(err, ErrProof) {
			t.Fatalf("card with a foreign key: %v", err)
		}
	}
}

func TestBundle(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		enc := bundle.Bytes()
		if want := 4 + si.identityLen() + 16*si.kemPKLen; len(enc) != want {
			t.Fatalf("bundle length %d, want %d", len(enc), want)
		}
		b2, err := ParseBundle(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(b2.Bytes(), enc) || !b2.Identity().Equal(st.Identity()) {
			t.Fatal("bundle does not round-trip")
		}
		// Flipping a byte in any epoch key breaks the commitment.
		keysOff := 4 + si.identityLen()
		for i := keysOff; i < len(enc); i += 251 {
			bad := bytes.Clone(enc)
			bad[i] ^= 0x40
			if _, err := ParseBundle(bad); !errors.Is(err, ErrProof) {
				t.Fatalf("bundle with key byte %d flipped: %v", i, err)
			}
		}
		// Swapping two epoch keys breaks the commitment (keys are bound to
		// their epoch).
		bad := bytes.Clone(enc)
		k0 := bytes.Clone(bad[keysOff : keysOff+si.kemPKLen])
		copy(bad[keysOff:], bad[keysOff+si.kemPKLen:keysOff+2*si.kemPKLen])
		copy(bad[keysOff+si.kemPKLen:], k0)
		if _, err := ParseBundle(bad); !errors.Is(err, ErrProof) {
			t.Fatalf("bundle with swapped keys: %v", err)
		}
		for _, n := range []int{0, 4, keysOff, len(enc) - 1} {
			if _, err := ParseBundle(enc[:n]); err == nil {
				t.Fatalf("bundle truncated to %d bytes was accepted", n)
			}
		}
		if _, err := ParseBundle(append(bytes.Clone(enc), 0)); !errors.Is(err, ErrMalformed) {
			t.Fatalf("bundle with trailing byte: %v", err)
		}
		// Another identity's keys under this identity.
		_, other := fixture(t, s, 4, "b")
		mixed := append(bytes.Clone(enc[:keysOff]), other.keys...)
		if _, err := ParseBundle(mixed); !errors.Is(err, ErrProof) {
			t.Fatalf("bundle with foreign keys: %v", err)
		}
	}
}

// TestMagicConfusion checks that no object parses as another kind of object.
func TestMagicConfusion(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	objs := map[string][]byte{
		"identity": st.Identity().Bytes(),
		"card":     mustCard(t, bundle, 1).Bytes(),
		"bundle":   bundle.Bytes(),
		"state":    st.Marshal(),
		"envelope": mustSeal(t, mustCard(t, bundle, 1), nil, []byte("x")),
	}
	parsers := map[string]func([]byte) error{
		"identity": func(b []byte) error { _, err := ParseIdentity(b); return err },
		"card":     func(b []byte) error { _, err := ParseCard(b); return err },
		"bundle":   func(b []byte) error { _, err := ParseBundle(b); return err },
		"state":    func(b []byte) error { _, err := ParseState(b); return err },
		"envelope": func(b []byte) error { _, _, err := openBytes(st, b, nil); return err },
	}
	for on, o := range objs {
		for pn, p := range parsers {
			err := p(o)
			if on == pn && err != nil {
				t.Errorf("%s does not parse as itself: %v", on, err)
			}
			if on != pn && err == nil {
				t.Errorf("%s parsed as %s", on, pn)
			}
		}
	}
}

func TestGenerateParams(t *testing.T) {
	ok := Params{Suite: oneSuite, Depth: 2, EpochDuration: time.Second, Start: time.Unix(testStart, 0)}
	if st, _, err := Generate(ok); err != nil || st.Identity().Suite() != oneSuite {
		t.Fatalf("minimal params: %v", err)
	}
	// The zero Suite selects the hybrid suite.
	if underTest(SuiteHybrid) {
		def := ok
		def.Suite = 0
		if st, _, err := Generate(def); err != nil || st.Identity().Suite() != SuiteHybrid {
			t.Fatalf("default suite: %v", err)
		}
	}
	start := time.Unix(testStart, 0)
	bad := map[string]Params{
		"depth 0":            {Suite: oneSuite, Depth: 0, EpochDuration: time.Hour, Start: start},
		"depth 17":           {Suite: oneSuite, Depth: 17, EpochDuration: time.Hour, Start: start},
		"negative depth":     {Suite: oneSuite, Depth: -1, EpochDuration: time.Hour, Start: start},
		"zero epoch":         {Suite: oneSuite, Depth: 2, EpochDuration: 0, Start: start},
		"negative epoch":     {Suite: oneSuite, Depth: 2, EpochDuration: -time.Hour, Start: start},
		"fractional seconds": {Suite: oneSuite, Depth: 2, EpochDuration: 1500 * time.Millisecond, Start: start},
		"epoch over 32 bits": {Suite: oneSuite, Depth: 2, EpochDuration: (1 << 32) * time.Second, Start: start},
		"start before 1970":  {Suite: oneSuite, Depth: 2, EpochDuration: time.Hour, Start: time.Unix(-5, 0)},
		"start past the cap": {Suite: oneSuite, Depth: 2, EpochDuration: time.Hour, Start: time.Unix(maxStart+1, 0)},
		"unknown suite":      {Suite: 0x7777, Depth: 2, EpochDuration: time.Hour, Start: start},
	}
	for name, p := range bad {
		// The parameters must be refused as such, not fail for another reason.
		if _, _, err := Generate(p); !errors.Is(err, ErrParams) && !errors.Is(err, ErrUnsupported) {
			t.Errorf("bad params (%s): err = %v", name, err)
		}
	}
}

// TestIdentitiesAreIndependent checks that two generated identities share no
// keys.
func TestIdentitiesAreIndependent(t *testing.T) {
	a, ab := fixture(t, oneSuite, 4, "a")
	b, bb := fixture(t, oneSuite, 4, "b")
	if a.Identity().Equal(b.Identity()) || bytes.Equal(a.Identity().treeID[:], b.Identity().treeID[:]) {
		t.Fatal("two identities are the same")
	}
	seen := map[string]bool{}
	for e := uint32(0); e < 16; e++ {
		for _, k := range [][]byte{ab.epochKey(e), bb.epochKey(e)} {
			if seen[string(k)] {
				t.Fatal("an epoch public key repeats")
			}
			seen[string(k)] = true
		}
	}
}

// TestRetentionStart checks the retention window arithmetic, in particular
// that the window keeps moving after the identity has expired.
func TestRetentionStart(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a") // 16 epochs of one hour
	id := st.Identity()
	at := func(d time.Duration) time.Time { return time.Unix(testStart, 0).Add(d) }
	const h = time.Hour
	cases := []struct {
		name   string
		t      time.Time
		retain uint64
		want   uint64
	}{
		{"long before the start", time.Unix(math.MinInt64, 0), 0, 0},
		{"one second before the start", at(-time.Second), 0, 0},
		{"at the start", at(0), 0, 0},
		{"inside epoch 0", at(time.Second), 0, 0},
		{"start of epoch 5, nothing retained", at(5 * h), 0, 5},
		{"end of epoch 4", at(5*h - time.Second), 0, 4},
		{"inside epoch 5, two retained", at(5*h + time.Second), 2, 3},
		{"window reaches back to epoch 0", at(5 * h), 5, 0},
		{"window larger than the past", at(5 * h), 6, 0},
		{"huge window", at(5 * h), math.MaxUint64, 0},
		{"last epoch", at(15 * h), 3, 12},
		{"exactly at the end", at(16 * h), 3, 13},
		{"two epochs after the end", at(18 * h), 3, 15},
		{"three epochs after the end", at(19 * h), 3, 16},
		{"years after the end", at(100000 * h), 3, 16},
		{"at the end, nothing retained", at(16 * h), 0, 16},
		{"end of time", time.Unix(math.MaxInt64, 0), 3, 16},
	}
	for _, c := range cases {
		if got := id.RetentionStart(c.t, c.retain); got != c.want {
			t.Errorf("%s: RetentionStart = %d, want %d", c.name, got, c.want)
		}
	}
	// While the identity is valid, the window is the current epoch and the
	// retain epochs before it.
	for e := uint32(0); e < 16; e++ {
		for retain := uint64(0); retain < 18; retain++ {
			now := id.EpochStart(e).Add(17 * time.Minute)
			want := uint64(0)
			if uint64(e) > retain {
				want = uint64(e) - retain
			}
			if got := id.RetentionStart(now, retain); got != want {
				t.Fatalf("epoch %d, retain %d: RetentionStart = %d, want %d", e, retain, got, want)
			}
		}
	}
}

// TestEpochStartSaturates checks that EpochStart cannot overflow: past the
// last epoch it is the end of the identity, also for the longest epochs.
func TestEpochStartSaturates(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	id := st.Identity()
	if got := id.EpochStart(5); !got.Equal(time.Unix(testStart+5*testEpochSeconds, 0)) {
		t.Errorf("EpochStart(5) = %v", got)
	}
	for _, e := range []uint32{16, 17, 4_000_000_000, math.MaxUint32} {
		if got := id.EpochStart(e); !got.Equal(id.End()) {
			t.Errorf("EpochStart(%d) = %v, want the end %v", e, got, id.End())
		}
	}
	long, _, err := Generate(Params{Suite: oneSuite, Depth: 1, EpochDuration: math.MaxUint32 * time.Second, Start: time.Unix(maxStart, 0)})
	if err != nil {
		t.Fatal(err)
	}
	id = long.Identity()
	wantEnd := time.Unix(maxStart+2*math.MaxUint32, 0)
	if !id.End().Equal(wantEnd) || !id.EpochStart(math.MaxUint32).Equal(wantEnd) || !id.EpochStart(1).Equal(time.Unix(maxStart+math.MaxUint32, 0)) {
		t.Errorf("longest schedule: End = %v, EpochStart(max) = %v, EpochStart(1) = %v", id.End(), id.EpochStart(math.MaxUint32), id.EpochStart(1))
	}
	if got := id.RetentionStart(time.Unix(math.MaxInt64, 0), 0); got != 2 {
		t.Errorf("longest schedule: RetentionStart at the end of time = %d, want 2", got)
	}
}
