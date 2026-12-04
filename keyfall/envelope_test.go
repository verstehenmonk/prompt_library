package keyfall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

var roundTripSizes = []int{0, 1, 17, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2 * ChunkSize, 2*ChunkSize + 7, 5*ChunkSize + 12345}

// expectedFrames returns the frame sequence an envelope of the given payload
// size must have.
func expectedFrames(size int, signed bool) string {
	n := 0
	if size > 0 {
		n = (size - 1) / ChunkSize // full chunks before the last one
	}
	s := ""
	for i := 0; i < n; i++ {
		s += "D"
	}
	s += "L"
	if signed {
		s += "S"
	}
	return s
}

func TestRoundTrip(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		si := mustSuite(t, s)
		for _, size := range roundTripSizes {
			for _, signed := range []bool{false, true} {
				name := fmt.Sprintf("%v/%d/signed=%v", s, size, signed)
				msg := pattern(size)
				var signer *State
				if signed {
					signer = sender
				}
				env := mustSeal(t, mustCard(t, bundle, 9), signer, msg)

				// Wire format: exact length and frame sequence.
				_, header, frames := splitEnvelope(t, env)
				if got, want := frameTypes(frames), expectedFrames(size, signed); got != want {
					t.Fatalf("%s: frames %q, want %q", name, got, want)
				}
				wantLen := si.headerLen() + len(frames)*(frameHdrLen+tagLen) + size
				if signed {
					wantLen += si.identityLen() + si.sigLen
				}
				if len(env) != wantLen {
					t.Fatalf("%s: envelope is %d bytes, want %d", name, len(env), wantLen)
				}
				for i, f := range frames {
					if f.typ == frameData && len(f.ct) != ChunkSize+tagLen {
						t.Fatalf("%s: data frame %d has %d bytes", name, i, len(f.ct))
					}
				}
				if len(header) != si.headerLen() {
					t.Fatal("header length")
				}

				got, res, err := openBytes(st, env, nil)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !bytes.Equal(got, msg) {
					t.Fatalf("%s: plaintext mismatch", name)
				}
				if res.Epoch != 9 || res.Size != uint64(size) {
					t.Fatalf("%s: result %+v", name, res)
				}
				if signed != (res.Sender != nil) || (signed && !res.Sender.Equal(sender.Identity())) {
					t.Fatalf("%s: sender %v", name, res.Sender)
				}

				info, err := ReadEnvelopeInfo(bytes.NewReader(env))
				if err != nil || info.Suite != s || info.Signed != signed || info.Epoch != 9 || !bytes.Equal(info.Recipient, st.Identity().Fingerprint()) {
					t.Fatalf("%s: envelope info %+v, %v", name, info, err)
				}
			}
		}
	}
}

// TestSealIsRandomized checks that sealing the same message twice gives
// unrelated envelopes.
func TestSealIsRandomized(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	si := mustSuite(t, oneSuite)
	card := mustCard(t, bundle, 3)
	a := mustSeal(t, card, nil, []byte("same message"))
	b := mustSeal(t, card, nil, []byte("same message"))
	if !bytes.Equal(a[:si.headerPrefixLen()], b[:si.headerPrefixLen()]) {
		t.Fatal("header prefixes differ")
	}
	if bytes.Equal(a[si.headerPrefixLen():si.headerLen()], b[si.headerPrefixLen():si.headerLen()]) {
		t.Fatal("KEM ciphertext repeated")
	}
	if bytes.Equal(a[si.headerLen():], b[si.headerLen():]) {
		t.Fatal("payload ciphertext repeated")
	}
	for _, env := range [][]byte{a, b} {
		if got, _, err := openBytes(st, env, nil); err != nil || string(got) != "same message" {
			t.Fatal(err)
		}
	}
}

// TestStreamingReaders checks that Seal and Open do not depend on how the
// underlying reader fragments its data.
func TestStreamingReaders(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	msg := pattern(3*ChunkSize + 99)
	card := mustCard(t, bundle, 2)
	for name, wrap := range map[string]func(io.Reader) io.Reader{
		"one byte":   iotest.OneByteReader,
		"half":       iotest.HalfReader,
		"data + EOF": iotest.DataErrReader,
	} {
		var env bytes.Buffer
		if err := Seal(&env, wrap(bytes.NewReader(msg)), card, nil); err != nil {
			t.Fatalf("%s: seal: %v", name, err)
		}
		var out bytes.Buffer
		if _, err := st.Open(&out, wrap(bytes.NewReader(env.Bytes())), nil); err != nil {
			t.Fatalf("%s: open: %v", name, err)
		}
		if !bytes.Equal(out.Bytes(), msg) {
			t.Fatalf("%s: plaintext mismatch", name)
		}
	}
}

type failWriter struct{ after int }

func (w *failWriter) Write(p []byte) (int, error) {
	if w.after -= len(p); w.after < 0 {
		return 0, errors.New("write failed")
	}
	return len(p), nil
}

func TestIOErrorsPropagate(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	card := mustCard(t, bundle, 2)
	msg := pattern(2*ChunkSize + 5)
	boom := errors.New("boom")

	// Reader failure during Seal, at several positions.
	for _, at := range []int64{0, 10, ChunkSize, ChunkSize + 1, 2 * ChunkSize} {
		r := io.MultiReader(io.LimitReader(bytes.NewReader(msg), at), iotest.ErrReader(boom))
		if err := Seal(io.Discard, r, card, nil); !errors.Is(err, boom) {
			t.Fatalf("seal with reader failing at %d: %v", at, err)
		}
	}
	// Writer failure during Seal.
	env := mustSeal(t, card, nil, msg)
	for _, after := range []int{0, 100, 2000, ChunkSize, len(env) - 1} {
		if err := Seal(&failWriter{after: after}, bytes.NewReader(msg), card, nil); err == nil {
			t.Fatalf("seal with writer failing after %d bytes succeeded", after)
		}
	}
	// Reader failure during Open is reported as that failure, not as
	// truncation.
	for _, at := range []int64{0, 5, 1500, ChunkSize, int64(len(env) - 1)} {
		r := io.MultiReader(io.LimitReader(bytes.NewReader(env), at), iotest.ErrReader(boom))
		if _, err := st.Open(io.Discard, r, nil); !errors.Is(err, boom) {
			t.Fatalf("open with reader failing at %d: %v", at, err)
		}
	}
	// Writer failure during Open.
	if _, err := st.Open(&failWriter{after: 10}, bytes.NewReader(env), nil); err == nil {
		t.Fatal("open with failing writer succeeded")
	}
}

// TestTamperEveryByte flips bits in every byte of small envelopes and
// requires Open to fail every time.
func TestTamperEveryByte(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, mustCard(t, bundle, 7), signer, []byte("attack at dawn"))
			if _, _, err := openBytes(st, env, nil); err != nil {
				t.Fatal(err)
			}
			for i := range env {
				for _, mask := range []byte{0x01, 0x80} {
					bad := bytes.Clone(env)
					bad[i] ^= mask
					if _, _, err := openBytes(st, bad, nil); err == nil {
						t.Fatalf("%v signed=%v: byte %d ^ %#x was accepted", s, signer != nil, i, mask)
					}
				}
			}
		}
	}
}

// TestTruncationEveryLength cuts envelopes at every length and requires
// ErrTruncated every time.
func TestTruncationEveryLength(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, mustCard(t, bundle, 7), signer, []byte("attack at dawn"))
			for n := 0; n < len(env); n++ {
				if _, _, err := openBytes(st, env[:n], nil); !errors.Is(err, ErrTruncated) {
					t.Fatalf("%v signed=%v: prefix of %d/%d bytes: %v", s, signer != nil, n, len(env), err)
				}
			}
		}
	}
}

// TestTruncationAtFrameBoundaries cuts a multi-frame envelope after each
// whole frame.
func TestTruncationAtFrameBoundaries(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		msg := pattern(3*ChunkSize + 10)
		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, mustCard(t, bundle, 7), signer, msg)
			_, header, frames := splitEnvelope(t, env)
			for keep := 0; keep < len(frames); keep++ {
				cut := joinEnvelope(header, frames[:keep])
				got, _, err := openBytes(st, cut, nil)
				if !errors.Is(err, ErrTruncated) {
					t.Fatalf("%v signed=%v: %d/%d frames: %v", s, signer != nil, keep, len(frames), err)
				}
				// Whatever was released before the error is a prefix of the
				// real plaintext, never anything else.
				if !bytes.HasPrefix(msg, got) {
					t.Fatal("released bytes are not a prefix of the plaintext")
				}
			}
		}
	}
}

func TestTrailingData(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, mustCard(t, bundle, 7), signer, []byte("payload"))
			_, _, frames := splitEnvelope(t, env)
			for name, extra := range map[string][]byte{
				"one byte":       {0},
				"garbage":        []byte("trailing garbage"),
				"repeated frame": joinEnvelope(nil, frames[len(frames)-1:]),
			} {
				if _, _, err := openBytes(st, append(bytes.Clone(env), extra...), nil); !errors.Is(err, ErrMalformed) {
					t.Fatalf("%v signed=%v trailing %s: %v", s, signer != nil, name, err)
				}
			}
		}
	}
}

// TestFrameManipulation reorders, drops, duplicates and relabels frames.
func TestFrameManipulation(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		msg := pattern(3*ChunkSize + 10) // frames: D D D L [S]
		card := mustCard(t, bundle, 7)

		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, card, signer, msg)
			_, header, f := splitEnvelope(t, env)
			relabel := func(i int, typ byte) []wireFrame {
				out := append([]wireFrame(nil), f...)
				out[i].typ = typ
				return out
			}
			cases := map[string][]wireFrame{
				"swap data frames":    append([]wireFrame{f[1], f[0]}, f[2:]...),
				"drop first frame":    f[1:],
				"drop middle frame":   append([]wireFrame{f[0]}, f[2:]...),
				"duplicate frame":     append([]wireFrame{f[0], f[0]}, f[1:]...),
				"data relabelled":     relabel(1, frameLast),
				"last relabelled":     relabel(3, frameData),
				"unknown frame type":  relabel(0, 0x04),
				"zero frame type":     relabel(0, 0x00),
				"last first":          append([]wireFrame{f[3]}, f[:3]...),
				"only the last frame": f[3:],
			}
			// Truncation disguised by relabelling: keep a prefix of the data
			// frames and present the last kept one as the final frame. Only
			// the authenticated frame type stops this.
			for keep := 1; keep <= 3; keep++ {
				cut := append([]wireFrame(nil), f[:keep]...)
				cut[keep-1].typ = frameLast
				cases[fmt.Sprintf("truncated to %d frame(s) and relabelled", keep)] = cut
			}
			if signer != nil {
				cases["signature first"] = append([]wireFrame{f[4]}, f[:4]...)
				cases["signature before last"] = []wireFrame{f[0], f[1], f[2], f[4], f[3]}
				cases["signature relabelled"] = relabel(4, frameLast)
				cases["two signatures"] = append(append([]wireFrame(nil), f...), f[4])
			}
			for name, frames := range cases {
				h := header
				if strings.HasPrefix(name, "truncated") && signer != nil {
					// For the signed envelope also try it with the signed
					// flag cleared, which is the attacker's best attempt.
					h = bytes.Clone(header)
					h[7] &^= flagSigned
					if _, _, err := openBytes(st, joinEnvelope(h, frames), nil); err == nil {
						t.Fatalf("%v %s with the signed flag cleared: accepted", s, name)
					}
					h = header
				}
				if _, _, err := openBytes(st, joinEnvelope(h, frames), nil); err == nil {
					t.Fatalf("%v signed=%v %s: accepted", s, signer != nil, name)
				}
			}
			// The intact envelope still opens after all that slicing.
			if got, _, err := openBytes(st, joinEnvelope(header, f), nil); err != nil || !bytes.Equal(got, msg) {
				t.Fatalf("re-joined envelope: %v", err)
			}
		}
	}
}

// TestFrameLengthLimits checks that declared frame lengths are validated
// before any allocation or decryption.
func TestFrameLengthLimits(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	env := mustSeal(t, mustCard(t, bundle, 7), nil, []byte("x"))
	si, header, _ := splitEnvelope(t, env)
	for _, c := range []struct {
		typ byte
		n   uint32
	}{
		{frameLast, 0}, {frameLast, tagLen - 1}, {frameLast, ChunkSize + tagLen + 1}, {frameLast, 1 << 31}, {frameLast, 0xffffffff},
		{frameData, 0}, {frameData, ChunkSize + tagLen - 1}, {frameData, ChunkSize + tagLen + 1}, {frameData, 0xffffffff},
		{frameSig, uint32(si.identityLen() + si.sigLen + tagLen)}, // signature in an unsigned envelope
	} {
		bad := append(bytes.Clone(header), c.typ)
		bad = binary.BigEndian.AppendUint32(bad, c.n)
		// Deliberately provide no body: a length that passes validation
		// would surface as ErrTruncated instead of ErrMalformed.
		if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrMalformed) {
			t.Fatalf("frame type %#x length %d: %v", c.typ, c.n, err)
		}
	}
}

// TestGrammarViolations uses correctly encrypted envelopes that break the
// frame grammar, which only the legitimate sender could produce.
func TestGrammarViolations(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		sender, _ := fixture(t, s, 4, "b")
		card := mustCard(t, bundle, 7)
		full := pattern(ChunkSize)
		short := []byte("short")

		// Sanity: the raw sealer produces envelopes Open accepts.
		ok := newRawSealer(t, card, 0).frame(frameData, full).frame(frameLast, short).bytes()
		if got, _, err := openBytes(st, ok, nil); err != nil || !bytes.Equal(got, append(bytes.Clone(full), short...)) {
			t.Fatalf("raw sealer baseline: %v", err)
		}
		okSigned := newRawSealer(t, card, flagSigned).frame(frameLast, short).sigFrame(sender, sender.Identity(), short).bytes()
		if _, res, err := openBytes(st, okSigned, nil); err != nil || !res.Sender.Equal(sender.Identity()) {
			t.Fatalf("raw sealer signed baseline: %v", err)
		}

		cases := map[string]struct {
			env  []byte
			want error
		}{
			"empty last after data": {newRawSealer(t, card, 0).frame(frameData, full).frame(frameLast, nil).bytes(), ErrMalformed},
			"two last frames":       {newRawSealer(t, card, 0).frame(frameLast, short).frame(frameLast, short).bytes(), ErrMalformed},
			"data after last":       {newRawSealer(t, card, 0).frame(frameLast, short).frame(frameData, full).bytes(), ErrMalformed},
			"short data frame":      {newRawSealer(t, card, 0).frame(frameData, short).frame(frameLast, short).bytes(), ErrMalformed},
			"oversize last frame":   {newRawSealer(t, card, 0).frame(frameLast, pattern(ChunkSize+1)).bytes(), ErrMalformed},
			"no last frame":         {newRawSealer(t, card, 0).frame(frameData, full).bytes(), ErrTruncated},
			"no frames":             {newRawSealer(t, card, 0).bytes(), ErrTruncated},
			"sig in unsigned":       {newRawSealer(t, card, 0).frame(frameLast, short).sigFrame(sender, sender.Identity(), short).bytes(), ErrMalformed},
			"signed without sig":    {newRawSealer(t, card, flagSigned).frame(frameLast, short).bytes(), ErrTruncated},
			"sig before last":       {newRawSealer(t, card, flagSigned).sigFrame(sender, sender.Identity(), nil).frame(frameLast, short).bytes(), ErrMalformed},
			// The same violations in signed envelopes whose signature covers
			// exactly the bytes the recipient would have accepted, so only
			// the grammar check can reject them.
			"signed, two last frames": {newRawSealer(t, card, flagSigned).frame(frameLast, short).frame(frameLast, short).
				sigFrame(sender, sender.Identity(), append(bytes.Clone(short), short...)).bytes(), ErrMalformed},
			"signed, data after last": {newRawSealer(t, card, flagSigned).frame(frameLast, short).frame(frameData, full).
				sigFrame(sender, sender.Identity(), append(bytes.Clone(short), full...)).bytes(), ErrMalformed},
			"signed, empty last after data": {newRawSealer(t, card, flagSigned).frame(frameData, full).frame(frameLast, nil).
				sigFrame(sender, sender.Identity(), full).bytes(), ErrMalformed},
			"signed, two signatures": {newRawSealer(t, card, flagSigned).frame(frameLast, short).
				sigFrame(sender, sender.Identity(), short).sigFrame(sender, sender.Identity(), short).bytes(), ErrMalformed},
			// A signature frame that takes the place of the final frame. The
			// signature is valid for the bytes received, so only the grammar
			// check stands between these and a second encoding of a payload.
			"signed, sig instead of last": {newRawSealer(t, card, flagSigned).
				sigFrame(sender, sender.Identity(), nil).bytes(), ErrMalformed},
			"signed, sig after data without last": {newRawSealer(t, card, flagSigned).frame(frameData, full).
				sigFrame(sender, sender.Identity(), full).bytes(), ErrMalformed},
			"wire/aad type differ": {newRawSealer(t, card, 0).frameAs(frameLast, frameData, short).bytes(), ErrDecrypt},
			"aad type not on wire": {newRawSealer(t, card, 0).frameAs(frameLast, 0x7f, short).bytes(), ErrDecrypt},
			"unknown flag":         {newRawSealer(t, card, 0x02).frame(frameLast, short).bytes(), ErrUnsupported},
			"unknown flags + sign": {newRawSealer(t, card, 0x81).frame(frameLast, short).bytes(), ErrUnsupported},
		}
		for name, c := range cases {
			if _, _, err := openBytes(st, c.env, nil); !errors.Is(err, c.want) {
				t.Errorf("%v %s: err = %v, want %v", s, name, err, c.want)
			}
		}
	}
}

// TestHeaderBinding changes each header field and checks the envelope no
// longer opens: the header is bound into the key schedule.
func TestHeaderBinding(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		other, _ := fixture(t, s, 4, "b")
		sender, _ := fixture(t, s, 4, "c")
		si := mustSuite(t, s)
		epochOff := envFixedLen + si.hashLen

		for _, signer := range []*State{nil, sender} {
			env := mustSeal(t, mustCard(t, bundle, 7), signer, []byte("bound"))

			// Flip the signed flag.
			bad := bytes.Clone(env)
			bad[7] ^= flagSigned
			if _, _, err := openBytes(st, bad, nil); err == nil {
				t.Fatalf("%v: signed flag flipped: accepted", s)
			}

			// Readdress to another identity: that identity cannot open it.
			bad = bytes.Clone(env)
			copy(bad[envFixedLen:], other.Identity().fp)
			if _, _, err := openBytes(other, bad, nil); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("%v: readdressed envelope: %v", s, err)
			}
			// And the original recipient no longer recognises it.
			if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrWrongRecipient) {
				t.Fatalf("%v: readdressed envelope at original recipient: %v", s, err)
			}
			// Unmodified envelope at the wrong recipient.
			if _, _, err := openBytes(other, env, nil); !errors.Is(err, ErrWrongRecipient) {
				t.Fatalf("%v: wrong recipient: %v", s, err)
			}

			// Change the epoch to every other value.
			for e := uint32(0); e < 16; e++ {
				if e == 7 {
					continue
				}
				bad = bytes.Clone(env)
				binary.BigEndian.PutUint32(bad[epochOff:], e)
				if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrDecrypt) {
					t.Fatalf("%v: epoch changed to %d: %v", s, e, err)
				}
			}
			bad = bytes.Clone(env)
			binary.BigEndian.PutUint32(bad[epochOff:], 16)
			if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrEpochRange) {
				t.Fatalf("%v: epoch out of range: %v", s, err)
			}

			// Version, suite and magic.
			bad = bytes.Clone(env)
			bad[4] = 2
			if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("version: %v", err)
			}
			bad = bytes.Clone(env)
			binary.BigEndian.PutUint16(bad[5:], 0x4242)
			if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrUnsupported) {
				t.Fatalf("suite: %v", err)
			}
			bad = bytes.Clone(env)
			bad[0] = 'X'
			if _, _, err := openBytes(st, bad, nil); !errors.Is(err, ErrMalformed) {
				t.Fatalf("magic: %v", err)
			}
		}
	}
}

// TestCrossSuite checks that an envelope for one suite is never opened by an
// identity of the other suite.
func TestCrossSuite(t *testing.T) {
	needBothSuites(t)
	a, ab := fixture(t, SuiteHybrid, 4, "a")
	b, bb := fixture(t, SuiteCNSA2, 4, "a")
	envA := mustSeal(t, mustCard(t, ab, 1), nil, []byte("x"))
	envB := mustSeal(t, mustCard(t, bb, 1), nil, []byte("x"))
	if _, _, err := openBytes(b, envA, nil); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("hybrid envelope at CNSA identity: %v", err)
	}
	if _, _, err := openBytes(a, envB, nil); !errors.Is(err, ErrWrongRecipient) {
		t.Fatalf("CNSA envelope at hybrid identity: %v", err)
	}
	// A signer from another suite is refused at seal time.
	if err := Seal(io.Discard, bytes.NewReader(nil), mustCard(t, ab, 1), &SealOptions{Signer: b}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("cross-suite signer: %v", err)
	}
	if err := Seal(io.Discard, bytes.NewReader(nil), nil, nil); err == nil {
		t.Fatal("nil card accepted")
	}
}

func TestSenderPolicy(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		alice, _ := fixture(t, s, 4, "b")
		mallory, _ := fixture(t, s, 4, "c")
		card := mustCard(t, bundle, 7)
		unsigned := mustSeal(t, card, nil, []byte("hello"))
		fromAlice := mustSeal(t, card, alice, []byte("hello"))
		fromMallory := mustSeal(t, card, mallory, []byte("hello"))
		trustAlice := &OpenOptions{TrustedSenders: []*Identity{alice.Identity()}}
		trustBoth := &OpenOptions{TrustedSenders: []*Identity{mallory.Identity(), alice.Identity()}}

		cases := []struct {
			name string
			env  []byte
			opts *OpenOptions
			want error
		}{
			{"unsigned, no policy", unsigned, nil, nil},
			{"unsigned, require signed", unsigned, &OpenOptions{RequireSigned: true}, ErrNotSigned},
			{"unsigned, trusted set", unsigned, trustAlice, ErrNotSigned},
			{"alice, no policy", fromAlice, nil, nil},
			{"alice, require signed", fromAlice, &OpenOptions{RequireSigned: true}, nil},
			{"alice, trusts alice", fromAlice, trustAlice, nil},
			{"alice, trusts both", fromAlice, trustBoth, nil},
			{"mallory, trusts alice", fromMallory, trustAlice, ErrUntrustedSender},
			{"mallory, trusts both", fromMallory, trustBoth, nil},
			{"mallory, require signed", fromMallory, &OpenOptions{RequireSigned: true}, nil},
		}
		for _, c := range cases {
			_, res, err := openBytes(st, c.env, c.opts)
			if !errors.Is(err, c.want) {
				t.Errorf("%v %s: err = %v, want %v", s, c.name, err, c.want)
			}
			if err != nil && res != nil {
				t.Errorf("%v %s: result returned with an error", s, c.name)
			}
		}
		// A sender can also be the recipient.
		self := mustSeal(t, card, st, []byte("note to self"))
		if _, res, err := openBytes(st, self, &OpenOptions{TrustedSenders: []*Identity{st.Identity()}}); err != nil || !res.Sender.Equal(st.Identity()) {
			t.Fatalf("self-signed: %v", err)
		}
	}
}

// TestSignatureForgery tries the ways an attacker who can seal envelopes (but
// does not hold the victim's signing key) might make an envelope appear to
// come from the victim.
func TestSignatureForgery(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		victim, _ := fixture(t, s, 4, "b")
		mallory, _ := fixture(t, s, 4, "c")
		si := mustSuite(t, s)
		card := mustCard(t, bundle, 7)
		trustVictim := &OpenOptions{TrustedSenders: []*Identity{victim.Identity()}}
		payload := []byte("pay mallory")

		// A genuine envelope from the victim, which the attacker (here also
		// the recipient, the strongest case) can fully decrypt.
		genuine := newRawSealer(t, card, flagSigned).frame(frameLast, []byte("pay bob"))
		genuine.sigFrame(victim, victim.Identity(), []byte("pay bob"))
		if _, _, err := openBytes(st, genuine.bytes(), trustVictim); err != nil {
			t.Fatal(err)
		}
		// Recover the victim's signature frame plaintext (identity || sig)
		// the way the recipient could.
		d := si.newLabeledHash(labelPayload)
		d.Write([]byte("pay bob"))
		genuineMsg := si.envelopeSigMessage(genuine.header, genuine.ekHash, victim.Identity().fp, 7, d.Sum(nil))
		victimSig, err := victim.sk.sign(purposeEnvelope, genuineMsg)
		if err != nil {
			t.Fatal(err)
		}
		victimFrame := append(bytes.Clone(victim.Identity().raw), victimSig...)

		// 1. Claim to be the victim but sign with Mallory's key.
		env := newRawSealer(t, card, flagSigned).frame(frameLast, payload).sigFrame(mallory, victim.Identity(), payload).bytes()
		if _, _, err := openBytes(st, env, trustVictim); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: wrong-key signature: %v", s, err)
		}

		// 2. Replay the victim's genuine signature on a new envelope with a
		//    different payload.
		env = newRawSealer(t, card, flagSigned).frame(frameLast, payload).frame(frameSig, victimFrame).bytes()
		if _, _, err := openBytes(st, env, trustVictim); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: replayed signature, new payload: %v", s, err)
		}

		// 3. Replay it on a new envelope with the SAME payload: still
		//    rejected, because the signature covers the KEM ciphertext.
		env = newRawSealer(t, card, flagSigned).frame(frameLast, []byte("pay bob")).frame(frameSig, victimFrame).bytes()
		if _, _, err := openBytes(st, env, trustVictim); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: replayed signature, same payload, new envelope: %v", s, err)
		}

		// 4. Forward the victim's envelope contents to another recipient.
		_, otherBundle := fixture(t, s, 4, "d")
		other, _ := fixture(t, s, 4, "d")
		env = newRawSealer(t, mustCard(t, otherBundle, 7), flagSigned).frame(frameLast, []byte("pay bob")).frame(frameSig, victimFrame).bytes()
		if _, _, err := openBytes(other, env, trustVictim); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: forwarded signature: %v", s, err)
		}

		// 5. Sign honestly as Mallory, then present the victim's identity
		//    with Mallory's signature bytes.
		r := newRawSealer(t, card, flagSigned).frame(frameLast, payload)
		d = si.newLabeledHash(labelPayload)
		d.Write(payload)
		msg := si.envelopeSigMessage(r.header, r.ekHash, mallory.Identity().fp, uint64(len(payload)), d.Sum(nil))
		mSig, _ := mallory.sk.sign(purposeEnvelope, msg)
		env = r.frame(frameSig, append(bytes.Clone(victim.Identity().raw), mSig...)).bytes()
		if _, _, err := openBytes(st, env, trustVictim); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: identity swap: %v", s, err)
		}

		// 6. A signature over the right digest but the wrong length, and the
		//    right length but the wrong digest.
		for name, signed := range map[string][]byte{"wrong payload": []byte("pay mallorY"), "wrong length": []byte("pay mallory!")} {
			env = newRawSealer(t, card, flagSigned).frame(frameLast, payload).sigFrame(mallory, mallory.Identity(), signed).bytes()
			if _, _, err := openBytes(st, env, nil); !errors.Is(err, ErrSignature) {
				t.Errorf("%v: %s: %v", s, name, err)
			}
		}

		// 7. A signature made for the identity purpose is not an envelope
		//    signature.
		r = newRawSealer(t, card, flagSigned).frame(frameLast, payload)
		d = si.newLabeledHash(labelPayload)
		d.Write(payload)
		msg = si.envelopeSigMessage(r.header, r.ekHash, mallory.Identity().fp, uint64(len(payload)), d.Sum(nil))
		wrongPurpose, _ := mallory.sk.sign(purposeIdentity, msg)
		env = r.frame(frameSig, append(bytes.Clone(mallory.Identity().raw), wrongPurpose...)).bytes()
		if _, _, err := openBytes(st, env, nil); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: cross-purpose signature: %v", s, err)
		}

		// 8. A signature frame whose embedded identity is corrupt.
		badID := bytes.Clone(victimFrame)
		badID[idOffTreeID] ^= 1
		env = newRawSealer(t, card, flagSigned).frame(frameLast, payload).frame(frameSig, badID).bytes()
		if _, _, err := openBytes(st, env, nil); !errors.Is(err, ErrSignature) {
			t.Errorf("%v: corrupt sender identity: %v", s, err)
		}

		// 9. Strip the signature and present the envelope as unsigned: the
		//    signed flag is bound into the keys.
		g := genuine.bytes()
		_, header, frames := splitEnvelope(t, g)
		stripped := bytes.Clone(header)
		stripped[7] &^= flagSigned
		if _, _, err := openBytes(st, joinEnvelope(stripped, frames[:1]), nil); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%v: stripped signature: %v", s, err)
		}

		// 10. Graft the genuine signature frame ciphertext onto another
		//     envelope.
		mine := mustSeal(t, card, mallory, payload)
		_, mHeader, mFrames := splitEnvelope(t, mine)
		grafted := joinEnvelope(mHeader, []wireFrame{mFrames[0], frames[1]})
		if _, _, err := openBytes(st, grafted, nil); !errors.Is(err, ErrDecrypt) {
			t.Errorf("%v: grafted signature frame: %v", s, err)
		}
	}
}

// TestSenderOfOtherSuite checks that a signature frame carrying an identity
// of a different suite is rejected as such, before its signature is looked at.
func TestSenderOfOtherSuite(t *testing.T) {
	needBothSuites(t)
	for _, pair := range [][2]Suite{{SuiteHybrid, SuiteCNSA2}, {SuiteCNSA2, SuiteHybrid}} {
		st, bundle := fixture(t, pair[0], 4, "a")
		foreign, _ := fixture(t, pair[1], 4, "a")
		si := mustSuite(t, pair[0])
		// Pad or cut the foreign identity to the frame size this suite
		// expects, so that the length check passes and parsing is reached.
		body := append(bytes.Clone(foreign.Identity().raw), make([]byte, si.identityLen()+si.sigLen)...)
		body = body[:si.identityLen()+si.sigLen]
		env := newRawSealer(t, mustCard(t, bundle, 1), flagSigned).frame(frameLast, nil).frame(frameSig, body).bytes()
		if _, _, err := openBytes(st, env, nil); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%v recipient, %v sender: err = %v, want %v", pair[0], pair[1], err, ErrUnsupported)
		}
	}
}

func TestEpochPolicy(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	env := mustSeal(t, mustCard(t, bundle, 12), nil, []byte("from the future"))
	refuse := errors.New("too far in the future")
	var seen []uint32
	policy := func(max uint32) *OpenOptions {
		return &OpenOptions{EpochPolicy: func(e uint32) error {
			seen = append(seen, e)
			if e > max {
				return refuse
			}
			return nil
		}}
	}
	if _, _, err := openBytes(st, env, policy(11)); !errors.Is(err, refuse) {
		t.Fatalf("policy not enforced: %v", err)
	}
	if _, _, err := openBytes(st, env, policy(12)); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != 12 || seen[1] != 12 {
		t.Fatalf("policy saw %v", seen)
	}
}

// TestOpenReleasesNothingOnEarlyFailure checks that for a tampered envelope
// no plaintext at all is written when the very first frame fails.
func TestOpenReleasesNothingOnEarlyFailure(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	env := mustSeal(t, mustCard(t, bundle, 7), nil, pattern(2*ChunkSize))
	bad := bytes.Clone(env)
	bad[len(bad)/4] ^= 1 // inside the first data frame
	got, _, err := openBytes(st, bad, nil)
	if !errors.Is(err, ErrDecrypt) || len(got) != 0 {
		t.Fatalf("err = %v, released %d bytes", err, len(got))
	}
}

// TestPayloadFrameLimit lowers the frame limit so that it can be reached and
// checks that both sides enforce it, and that the signature frame does not
// count towards it.
func TestPayloadFrameLimit(t *testing.T) {
	if maxPayloadFrames != 1<<32 {
		t.Fatalf("maxPayloadFrames = %d, want 2^32", maxPayloadFrames)
	}
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		card := mustCard(t, bundle, 2)
		atLimit := pattern(3 * ChunkSize)     // DATA DATA LAST
		overLimit := pattern(3*ChunkSize + 1) // DATA DATA DATA LAST
		wasFine := mustSeal(t, card, nil, overLimit)
		wasFineSigned := mustSeal(t, card, st, overLimit)

		func() {
			defer func(old uint64) { maxPayloadFrames = old }(maxPayloadFrames)
			maxPayloadFrames = 3

			for _, signer := range []*State{nil, st} {
				env := mustSeal(t, card, signer, atLimit)
				if got, _, err := openBytes(st, env, nil); err != nil || !bytes.Equal(got, atLimit) {
					t.Errorf("%v: payload at the limit (signed=%v): %v", s, signer != nil, err)
				}
				var opts *SealOptions
				if signer != nil {
					opts = &SealOptions{Signer: signer}
				}
				if err := Seal(io.Discard, bytes.NewReader(overLimit), card, opts); !errors.Is(err, ErrTooLarge) {
					t.Errorf("%v: Seal over the limit (signed=%v): err = %v, want %v", s, signer != nil, err, ErrTooLarge)
				}
			}
			for name, env := range map[string][]byte{"unsigned": wasFine, "signed": wasFineSigned} {
				if _, _, err := openBytes(st, env, nil); !errors.Is(err, ErrMalformed) {
					t.Errorf("%v: Open over the limit (%s): err = %v, want %v", s, name, err, ErrMalformed)
				}
			}
		}()

		// With the real limit the same envelopes open.
		if got, _, err := openBytes(st, wasFineSigned, nil); err != nil || !bytes.Equal(got, overLimit) {
			t.Errorf("%v: limit was not restored: %v", s, err)
		}
	}
}

// TestEnvelopeID checks that the envelope ID is the labelled hash of the
// whole header, is the same before and after opening, and differs between
// two envelopes with identical inputs.
func TestEnvelopeID(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		si := mustSuite(t, s)
		card := mustCard(t, bundle, 5)
		seen := map[string]bool{}
		for i := 0; i < 4; i++ {
			env := mustSeal(t, card, nil, []byte("same payload"))
			_, header, _ := splitEnvelope(t, env)
			want := refHash(si, "Keyfall-v1 envelope header", header)

			info, err := ReadEnvelopeInfo(bytes.NewReader(env))
			if err != nil {
				t.Fatal(err)
			}
			_, res, err := openBytes(st, env, nil)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(info.ID, want) || !bytes.Equal(res.ID, want) {
				t.Errorf("%v: ID = %x (info) / %x (open), want %x", s, info.ID, res.ID, want)
			}
			if len(want) != si.hashLen {
				t.Errorf("%v: ID is %d bytes", s, len(want))
			}
			if seen[string(res.ID)] {
				t.Errorf("%v: two envelopes share an ID", s)
			}
			seen[string(res.ID)] = true

			// Any change to the header changes the ID.
			for _, off := range []int{7, envFixedLen, envFixedLen + si.hashLen + 3, len(header) - 1} {
				bad := bytes.Clone(env)
				bad[off] ^= 0x01
				if other, err := ReadEnvelopeInfo(bytes.NewReader(bad)); err == nil && bytes.Equal(other.ID, want) {
					t.Errorf("%v: ID unchanged after changing header byte %d", s, off)
				}
			}
		}
	}
}
