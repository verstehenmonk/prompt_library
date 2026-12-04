package keyfall

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"testing/cryptotest"
)

// The known-answer vectors in testdata/vectors.json pin the wire format and
// every derivation. They are regenerated with
//
//	go test -run TestVectors -update-vectors
//
// which must only ever be done deliberately: a change in these values is a
// change of the format, and makes existing identities and envelopes
// unreadable.
var updateVectors = flag.Bool("update-vectors", false, "regenerate testdata/vectors.json")

const vectorsPath = "testdata/vectors.json"

type hexBytes []byte

func (h hexBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString(h)) }
func (h *hexBytes) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := hex.DecodeString(s)
	*h = v
	return err
}

type vectorEnvelope struct {
	Name      string   `json:"name"`
	Epoch     uint32   `json:"epoch"`
	Signed    bool     `json:"signed"`
	Plaintext hexBytes `json:"plaintext"`
	Envelope  hexBytes `json:"envelope"`
}

type vectorShred struct {
	First uint32   `json:"first"`
	End   uint64   `json:"end"`
	State hexBytes `json:"state"`
}

type vector struct {
	Suite        uint16 `json:"suite"`
	SuiteName    string `json:"suite_name"`
	Depth        uint8  `json:"depth"`
	EpochSeconds uint32 `json:"epoch_seconds"`
	Start        int64  `json:"start"`

	// Inputs.
	TreeID      hexBytes `json:"tree_id"`
	RootSeed    hexBytes `json:"root_seed"`
	MLDSASeed   hexBytes `json:"mldsa_seed"`
	Ed25519Seed hexBytes `json:"ed25519_seed,omitempty"`

	// Per-epoch derivations, indexed by epoch.
	LeafSeeds       []hexBytes `json:"leaf_seeds"`
	MLKEMSeeds      []hexBytes `json:"mlkem_seeds"`
	X25519Keys      []hexBytes `json:"x25519_keys,omitempty"`
	EpochPublicKeys []hexBytes `json:"epoch_public_keys"`
	MerkleLeaves    []hexBytes `json:"merkle_leaves"`

	// Identity.
	MerkleRoot   hexBytes `json:"merkle_root"`
	SigPublicKey hexBytes `json:"sig_public_key"`
	IdentityTBS  hexBytes `json:"identity_tbs"`
	Fingerprint  hexBytes `json:"fingerprint"`
	Identity     hexBytes `json:"identity"`

	// Public and private objects.
	CardEpoch  uint32      `json:"card_epoch"`
	Card       hexBytes    `json:"card"`
	State      hexBytes    `json:"state"`
	AfterShred vectorShred `json:"state_after_shred"`

	Envelopes []vectorEnvelope `json:"envelopes"`
}

type vectorFile struct {
	Description string   `json:"description"`
	Vectors     []vector `json:"vectors"`
}

func seq(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

// vectorInputs returns the fixed inputs of the vector for a suite.
func vectorInputs(si *suiteInfo) vector {
	v := vector{
		Suite:        uint16(si.id),
		SuiteName:    si.name,
		Depth:        3,
		EpochSeconds: 3600,
		Start:        1_800_000_000,
		TreeID:       seq(0x00, treeIDLen),
		RootSeed:     seq(0x80, si.hashLen),
		MLDSASeed:    seq(0x20, mldsaSeedLen),
	}
	if si.hasEd25519() {
		v.Ed25519Seed = seq(0x40, ed25519Seed)
	}
	return v
}

// vectorDeterministic fills in everything that is a deterministic function of
// the inputs, and returns the generated state and bundle.
func vectorDeterministic(t *testing.T, si *suiteInfo, v *vector) (*State, *Bundle) {
	t.Helper()
	var treeID [treeIDLen]byte
	copy(treeID[:], v.TreeID)
	sk, err := si.newSigningKey(v.MLDSASeed, v.Ed25519Seed)
	if err != nil {
		t.Fatal(err)
	}
	st, bundle, err := generate(si, v.Depth, v.EpochSeconds, v.Start, treeID, bytes.Clone(v.RootSeed), sk)
	if err != nil {
		t.Fatal(err)
	}
	n := uint32(1) << v.Depth
	v.LeafSeeds, v.MLKEMSeeds, v.X25519Keys, v.EpochPublicKeys, v.MerkleLeaves = nil, nil, nil, nil, nil
	for e := uint32(0); e < n; e++ {
		leaf, err := st.tree.leafSeed(e)
		if err != nil {
			t.Fatal(err)
		}
		v.LeafSeeds = append(v.LeafSeeds, leaf)
		ms, _ := si.expand(leaf, si.kdfInfo(labelLeafMLKEM, &treeID, 0, e), 64)
		v.MLKEMSeeds = append(v.MLKEMSeeds, ms)
		if si.hasEd25519() {
			xs, _ := si.expand(leaf, si.kdfInfo(labelLeafX25519, &treeID, 0, e), x25519KeyLen)
			v.X25519Keys = append(v.X25519Keys, xs)
		}
		pk := bundle.epochKey(e)
		v.EpochPublicKeys = append(v.EpochPublicKeys, bytes.Clone(pk))
		v.MerkleLeaves = append(v.MerkleLeaves, si.merkleLeaf(&treeID, e, pk))
	}
	id := st.Identity()
	v.MerkleRoot = bytes.Clone(id.root)
	v.SigPublicKey = bytes.Clone(id.sigPK)
	v.IdentityTBS = bytes.Clone(id.raw[:si.identityTBSLen()])
	v.Fingerprint = id.Fingerprint()
	return st, bundle
}

func TestVectors(t *testing.T) {
	if *updateVectors {
		writeVectors(t)
	}
	data, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("%v (generate with -update-vectors)", err)
	}
	var file vectorFile
	if err := json.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != len(suites) {
		t.Fatalf("%d vectors for %d suites", len(file.Vectors), len(suites))
	}
	for _, want := range file.Vectors {
		si := mustSuite(t, Suite(want.Suite))
		t.Run(si.alias, func(t *testing.T) {
			if !underTest(si.id) {
				t.Skip("suite not under test (KEYFALL_TEST_SUITES)")
			}
			// 1. Everything deterministic is recomputed from the inputs and
			//    must match the stored values exactly.
			got := vectorInputs(si)
			if !bytes.Equal(got.RootSeed, want.RootSeed) || !bytes.Equal(got.TreeID, want.TreeID) ||
				!bytes.Equal(got.MLDSASeed, want.MLDSASeed) || !bytes.Equal(got.Ed25519Seed, want.Ed25519Seed) ||
				got.Depth != want.Depth || got.EpochSeconds != want.EpochSeconds || got.Start != want.Start || got.SuiteName != want.SuiteName {
				t.Fatal("vector inputs changed")
			}
			vectorDeterministic(t, si, &got)
			eq := func(name string, a, b []byte) {
				t.Helper()
				if !bytes.Equal(a, b) {
					t.Errorf("%s differs from the stored vector", name)
				}
			}
			eqAll := func(name string, a, b []hexBytes) {
				t.Helper()
				if len(a) != len(b) {
					t.Errorf("%s: %d values, stored %d", name, len(a), len(b))
					return
				}
				for i := range a {
					if !bytes.Equal(a[i], b[i]) {
						t.Errorf("%s[%d] differs from the stored vector", name, i)
					}
				}
			}
			eqAll("leaf_seeds", got.LeafSeeds, want.LeafSeeds)
			eqAll("mlkem_seeds", got.MLKEMSeeds, want.MLKEMSeeds)
			eqAll("x25519_keys", got.X25519Keys, want.X25519Keys)
			eqAll("epoch_public_keys", got.EpochPublicKeys, want.EpochPublicKeys)
			eqAll("merkle_leaves", got.MerkleLeaves, want.MerkleLeaves)
			eq("merkle_root", got.MerkleRoot, want.MerkleRoot)
			eq("sig_public_key", got.SigPublicKey, want.SigPublicKey)
			eq("identity_tbs", got.IdentityTBS, want.IdentityTBS)
			eq("fingerprint", got.Fingerprint, want.Fingerprint)

			// 2. The stored objects parse, verify and agree with each other.
			id, err := ParseIdentity(want.Identity)
			if err != nil {
				t.Fatal(err)
			}
			eq("identity fingerprint", id.Fingerprint(), want.Fingerprint)
			eq("identity TBS", want.Identity[:si.identityTBSLen()], want.IdentityTBS)
			card, err := ParseCard(want.Card)
			if err != nil {
				t.Fatal(err)
			}
			if card.Epoch() != want.CardEpoch || !card.Identity().Equal(id) {
				t.Error("stored card")
			}
			eq("card key", card.pkBytes, want.EpochPublicKeys[want.CardEpoch])
			st, err := ParseState(want.State)
			if err != nil {
				t.Fatal(err)
			}
			if !st.Identity().Equal(id) {
				t.Error("stored state identity")
			}
			eq("state re-encoding", st.Marshal(), want.State)

			// 3. The stored envelopes open to the stored plaintexts.
			for _, ev := range want.Envelopes {
				pt, res, err := openBytes(st, ev.Envelope, nil)
				if err != nil {
					t.Errorf("envelope %q: %v", ev.Name, err)
					continue
				}
				if !bytes.Equal(pt, ev.Plaintext) || res.Epoch != ev.Epoch || ev.Signed != (res.Sender != nil) {
					t.Errorf("envelope %q opened to the wrong result", ev.Name)
				}
				if ev.Signed && !res.Sender.Equal(id) {
					t.Errorf("envelope %q: wrong sender", ev.Name)
				}
			}

			// 4. Shredding is deterministic: the same range gives the same
			//    state bytes, and that state no longer opens the shredded
			//    epochs.
			if _, err := st.Shred(want.AfterShred.First, want.AfterShred.End); err != nil {
				t.Fatal(err)
			}
			eq("state after shred", st.Marshal(), want.AfterShred.State)
			shredded, err := ParseState(want.AfterShred.State)
			if err != nil {
				t.Fatal(err)
			}
			for _, ev := range want.Envelopes {
				_, _, err := openBytes(shredded, ev.Envelope, nil)
				dead := uint64(ev.Epoch) >= uint64(want.AfterShred.First) && uint64(ev.Epoch) < want.AfterShred.End
				if dead != errors.Is(err, ErrEpochShredded) || (!dead && err != nil) {
					t.Errorf("envelope %q after shred: %v", ev.Name, err)
				}
			}
		})
	}
}

// writeVectors regenerates the vector file. Randomized values (signatures and
// encapsulations) are drawn from a seeded source so that regeneration with the
// same toolchain is reproducible.
func writeVectors(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 0x4b657966616c6c) // "Keyfall"
	file := vectorFile{
		Description: "Keyfall v1 known-answer vectors. All byte strings are hex. " +
			"Values up to and including 'fingerprint' are deterministic functions of the inputs " +
			"(tree_id, root_seed, mldsa_seed, ed25519_seed). 'identity', 'card', 'state' and the " +
			"envelopes additionally contain randomized signatures and encapsulations, so an " +
			"implementation checks them by verifying and decrypting, not by regenerating them.",
	}
	for _, si := range suites {
		v := vectorInputs(si)
		st, bundle := vectorDeterministic(t, si, &v)
		v.Identity = st.Identity().Bytes()
		v.CardEpoch = 5
		v.Card = mustCard(t, bundle, 5).Bytes()
		v.State = st.Marshal()
		for _, e := range []struct {
			name   string
			epoch  uint32
			signed bool
			pt     []byte
		}{
			{"unsigned-empty", 2, false, nil},
			{"unsigned-short", 5, false, []byte("Keyfall test vector")},
			{"signed-short", 6, true, []byte("Keyfall signed test vector")},
		} {
			var signer *State
			if e.signed {
				signer = st
			}
			v.Envelopes = append(v.Envelopes, vectorEnvelope{
				Name: e.name, Epoch: e.epoch, Signed: e.signed, Plaintext: e.pt,
				Envelope: mustSeal(t, mustCard(t, bundle, e.epoch), signer, e.pt),
			})
		}
		v.AfterShred = vectorShred{First: 0, End: 6}
		if _, err := st.Shred(v.AfterShred.First, v.AfterShred.End); err != nil {
			t.Fatal(err)
		}
		v.AfterShred.State = st.Marshal()
		file.Vectors = append(file.Vectors, v)
	}
	out, err := json.MarshalIndent(file, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vectorsPath, append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d bytes)", vectorsPath, len(out))
}
