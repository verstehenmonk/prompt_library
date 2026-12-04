package keyfall

import (
	"bytes"
	"testing"
)

// The fuzz targets check two things: that no input makes a parser panic, hang
// or allocate without bound, and that the parsers are sound: anything they
// accept re-encodes to exactly the bytes that were parsed, and Open never
// returns success for plaintext that was not sealed.

func fuzzSeeds(f *testing.F) (states map[Suite]*State, bundles map[Suite]*Bundle) {
	states, bundles = map[Suite]*State{}, map[Suite]*Bundle{}
	for _, s := range allSuites {
		states[s], bundles[s] = fixture(f, s, 3, "fuzz")
	}
	return states, bundles
}

func FuzzParseIdentity(f *testing.F) {
	states, _ := fuzzSeeds(f)
	for _, st := range states {
		f.Add(st.Identity().Bytes())
	}
	f.Add([]byte("KFID"))
	f.Fuzz(func(t *testing.T, b []byte) {
		id, err := ParseIdentity(b)
		if err != nil {
			return
		}
		if !bytes.Equal(id.Bytes(), b) {
			t.Fatal("accepted identity does not re-encode to its input")
		}
	})
}

func FuzzParseCard(f *testing.F) {
	_, bundles := fuzzSeeds(f)
	for _, b := range bundles {
		c, err := b.Card(3)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(c.Bytes())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseCard(b)
		if err != nil {
			return
		}
		if !bytes.Equal(c.Bytes(), b) {
			t.Fatal("accepted card does not re-encode to its input")
		}
	})
}

func FuzzParseBundle(f *testing.F) {
	_, bundles := fuzzSeeds(f)
	for _, b := range bundles {
		f.Add(b.Bytes())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		bundle, err := ParseBundle(b)
		if err != nil {
			return
		}
		if !bytes.Equal(bundle.Bytes(), b) {
			t.Fatal("accepted bundle does not re-encode to its input")
		}
	})
}

func FuzzParseState(f *testing.F) {
	states, _ := fuzzSeeds(f)
	for _, st := range states {
		f.Add(st.Marshal())
		st.Shred(1, 6)
		f.Add(st.Marshal())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		st, err := ParseState(b)
		if err != nil {
			return
		}
		if !bytes.Equal(st.Marshal(), b) {
			t.Fatal("accepted state does not re-encode to its input")
		}
	})
}

func FuzzOpen(f *testing.F) {
	states, bundles := fuzzSeeds(f)
	// Every plaintext that was ever sealed in this fuzz run.
	sealed := map[string]bool{}
	for _, s := range allSuites {
		for _, pt := range [][]byte{nil, []byte("fuzz"), pattern(ChunkSize + 3)} {
			for _, signer := range []*State{nil, states[s]} {
				f.Add(mustSeal(f, mustCard(f, bundles[s], 2), signer, pt))
				sealed[string(pt)] = true
			}
		}
	}
	f.Fuzz(func(t *testing.T, env []byte) {
		for _, s := range allSuites {
			var out bytes.Buffer
			res, err := states[s].Open(&out, bytes.NewReader(env), nil)
			if err != nil {
				if res != nil {
					t.Fatal("result returned together with an error")
				}
				continue
			}
			if !sealed[out.String()] {
				t.Fatalf("Open accepted an envelope with plaintext that was never sealed (%d bytes)", out.Len())
			}
			if res.Size != uint64(out.Len()) {
				t.Fatal("result size disagrees with the plaintext")
			}
		}
	})
}

func FuzzReadEnvelopeInfo(f *testing.F) {
	_, bundles := fuzzSeeds(f)
	for _, s := range allSuites {
		f.Add(mustSeal(f, mustCard(f, bundles[s], 2), nil, []byte("x")))
	}
	f.Fuzz(func(t *testing.T, env []byte) {
		info, err := ReadEnvelopeInfo(bytes.NewReader(env))
		if err == nil && info == nil {
			t.Fatal("nil info without an error")
		}
	})
}
