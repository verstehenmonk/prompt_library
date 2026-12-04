package keyfall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStateRoundTrip(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		enc := st.Marshal()
		st2, err := ParseState(enc)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(st2.Marshal(), enc) {
			t.Fatal("state does not round-trip")
		}
		// A shredded state round-trips too and keeps exactly its live set.
		if _, err := st.Shred(3, 9); err != nil {
			t.Fatal(err)
		}
		st3, err := ParseState(st.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		for e := uint32(0); e < 16; e++ {
			wantLive := e < 3 || e >= 9
			if st3.Has(e) != wantLive {
				t.Fatalf("epoch %d live = %v", e, st3.Has(e))
			}
			env := mustSeal(t, mustCard(t, bundle, e), nil, []byte("m"))
			_, _, err := openBytes(st3, env, nil)
			if wantLive && err != nil {
				t.Fatalf("live epoch %d: %v", e, err)
			}
			if !wantLive && !errors.Is(err, ErrEpochShredded) {
				t.Fatalf("shredded epoch %d: %v", e, err)
			}
		}
		// The restored signing key still signs as the same identity.
		env := mustSeal(t, mustCard(t, bundle, 12), st3, []byte("signed"))
		if _, res, err := openBytes(st3, env, &OpenOptions{TrustedSenders: []*Identity{st.Identity()}}); err != nil || res.Sender == nil {
			t.Fatalf("restored signing key: %v", err)
		}
	}
}

// TestStateTamper flips every byte of a state file and requires parsing to
// fail (the checksum covers the whole file).
func TestStateTamper(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a")
		st.Shred(2, 5)
		enc := st.Marshal()
		for i := range enc {
			bad := bytes.Clone(enc)
			bad[i] ^= 0x01
			if _, err := ParseState(bad); err == nil {
				t.Fatalf("%v: state with byte %d flipped was accepted", s, i)
			}
		}
		for n := 0; n < len(enc); n += 53 {
			if _, err := ParseState(enc[:n]); err == nil {
				t.Fatalf("state truncated to %d bytes was accepted", n)
			}
		}
		if _, err := ParseState(append(bytes.Clone(enc), 0)); err == nil {
			t.Fatal("state with trailing byte was accepted")
		}
	}
}

// rechecksum recomputes the trailing checksum of a modified state encoding.
func rechecksum(si *suiteInfo, enc []byte) []byte {
	body := enc[:len(enc)-si.hashLen]
	return append(bytes.Clone(body), si.hash(labelChecksum, body)...)
}

// TestStateSemanticValidation modifies a state and fixes up its checksum, so
// that only the semantic checks can catch the problem.
func TestStateSemanticValidation(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a")
		other, _ := fixture(t, s, 4, "b")
		si := mustSuite(t, s)
		st.Shred(0, 3) // cover: several nodes
		enc := st.Marshal()
		seedsOff := 5 + si.identityLen()
		seedLen := mldsaSeedLen
		if si.hasEd25519() {
			seedLen += ed25519Seed
		}
		countOff := seedsOff + seedLen
		nodesOff := countOff + 4
		nodeLen := 5 + si.hashLen

		if _, err := ParseState(rechecksum(si, enc)); err != nil {
			t.Fatalf("rechecksum of an unmodified state: %v", err)
		}

		mut := func(f func(b []byte) []byte) []byte { return rechecksum(si, f(bytes.Clone(enc))) }
		cases := map[string][]byte{
			// Signing seed that does not belong to the identity.
			"foreign ML-DSA seed": mut(func(b []byte) []byte { b[seedsOff] ^= 1; return b }),
			// Another identity's public half with this state's secrets.
			"foreign identity": mut(func(b []byte) []byte { copy(b[5:], other.Identity().raw); return b }),
			// Node count that disagrees with the table.
			"node count too big":   mut(func(b []byte) []byte { binary.BigEndian.PutUint32(b[countOff:], 99); return b }),
			"node count too small": mut(func(b []byte) []byte { binary.BigEndian.PutUint32(b[countOff:], 1); return b }),
			"huge node count":      mut(func(b []byte) []byte { binary.BigEndian.PutUint32(b[countOff:], 0xffffffff); return b }),
			// Structurally invalid nodes.
			"node too high":      mut(func(b []byte) []byte { b[nodesOff] = 5; return b }),
			"node index too big": mut(func(b []byte) []byte { binary.BigEndian.PutUint32(b[nodesOff+1:], 1<<20); return b }),
			"nodes out of order": mut(func(b []byte) []byte { swapNodes(b[nodesOff:], nodeLen); return b }),
			"duplicate first node": mut(func(b []byte) []byte {
				copy(b[nodesOff+nodeLen:nodesOff+2*nodeLen], b[nodesOff:nodesOff+nodeLen])
				return b
			}),
			// Missing pieces.
			"no node table": rechecksum(si, append(bytes.Clone(enc[:countOff]), make([]byte, si.hashLen)...)),
			"no seeds":      rechecksum(si, append(bytes.Clone(enc[:seedsOff]), make([]byte, si.hashLen)...)),
		}
		if si.hasEd25519() {
			cases["foreign Ed25519 seed"] = mut(func(b []byte) []byte { b[seedsOff+mldsaSeedLen] ^= 1; return b })
		}
		for name, bad := range cases {
			if _, err := ParseState(bad); !errors.Is(err, ErrMalformed) {
				t.Errorf("%v %s: err = %v, want ErrMalformed", s, name, err)
			}
		}

		bad := bytes.Clone(enc)
		bad[4] = 2
		if _, err := ParseState(bad); !errors.Is(err, ErrUnsupported) {
			t.Errorf("state version 2: %v", err)
		}
	}
}

func swapNodes(table []byte, nodeLen int) {
	a := bytes.Clone(table[:nodeLen])
	copy(table[:nodeLen], table[nodeLen:2*nodeLen])
	copy(table[nodeLen:2*nodeLen], a)
}

// TestShredSemantics checks the public shredding API.
func TestShredSemantics(t *testing.T) {
	for _, s := range allSuites {
		st, bundle := fixture(t, s, 4, "a")
		envs := make([][]byte, 16)
		for e := range envs {
			envs[e] = mustSeal(t, mustCard(t, bundle, uint32(e)), nil, []byte{byte(e)})
		}
		check := func(live func(e int) bool) {
			t.Helper()
			for e := range envs {
				got, _, err := openBytes(st, envs[e], nil)
				if live(e) {
					if err != nil || len(got) != 1 || got[0] != byte(e) {
						t.Fatalf("%v: live epoch %d: %v", s, e, err)
					}
				} else if !errors.Is(err, ErrEpochShredded) {
					t.Fatalf("%v: shredded epoch %d: %v", s, e, err)
				}
				if st.Has(uint32(e)) != live(e) {
					t.Fatalf("Has(%d)", e)
				}
			}
		}
		check(func(int) bool { return true })
		if r := st.LiveRanges(); len(r) != 1 || r[0].First != 0 || r[0].End != 16 || r[0].Count() != 16 {
			t.Fatalf("LiveRanges = %v", r)
		}

		if n, err := st.ShredBefore(5); err != nil || n != 5 {
			t.Fatalf("ShredBefore(5) = %d, %v", n, err)
		}
		check(func(e int) bool { return e >= 5 })

		// Shredding is idempotent and never brings anything back.
		if n, _ := st.ShredBefore(3); n != 0 {
			t.Fatal("ShredBefore(3) after ShredBefore(5) removed epochs")
		}
		if n, _ := st.ShredBefore(5); n != 0 {
			t.Fatal("repeated ShredBefore removed epochs")
		}
		check(func(e int) bool { return e >= 5 })

		// A hole in the middle (retention with a hold on either side).
		if n, _ := st.Shred(8, 11); n != 3 {
			t.Fatal("Shred(8,11)")
		}
		check(func(e int) bool { return (e >= 5 && e < 8) || e >= 11 })
		if r := st.LiveRanges(); len(r) != 2 || r[0] != (EpochRange{5, 8}) || r[1] != (EpochRange{11, 16}) {
			t.Fatalf("LiveRanges = %v", r)
		}

		// End beyond the schedule is clamped.
		if n, _ := st.Shred(14, 1<<40); n != 2 {
			t.Fatal("Shred(14, huge)")
		}
		check(func(e int) bool { return (e >= 5 && e < 8) || (e >= 11 && e < 14) })

		// Everything.
		if n, _ := st.Shred(0, 16); n != 6 {
			t.Fatalf("final Shred removed %d", n)
		}
		check(func(int) bool { return false })
		if len(st.LiveRanges()) != 0 {
			t.Fatal("LiveRanges not empty")
		}
		// The identity and the signing key survive shredding.
		if _, err := ParseState(st.Marshal()); err != nil {
			t.Fatalf("fully shredded state does not parse: %v", err)
		}
	}
}

// TestForwardSecrecy is the central security test. It generates an identity
// from a known root seed, shreds some epochs, and then checks that the
// serialized state contains none of the secrets from which a shredded epoch's
// key could be recomputed: neither the seed of any ancestor of a shredded
// leaf, nor the leaf seed, nor the derived ML-KEM seed or X25519 key.
func TestForwardSecrecy(t *testing.T) {
	for _, s := range allSuites {
		si := mustSuite(t, s)
		const depth = 6
		const n = 1 << depth
		root := pattern(si.hashLen)
		var treeID [treeIDLen]byte
		copy(treeID[:], "forward-secrecy!")
		sk, err := si.generateSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		st, bundle, err := generate(si, depth, testEpochSeconds, testStart, treeID, bytes.Clone(root), sk)
		if err != nil {
			t.Fatal(err)
		}

		// Before shredding, the state does hold the root seed (so the test
		// below is meaningful).
		if !bytes.Contains(st.Marshal(), root) {
			t.Fatal("fresh state does not contain the root seed")
		}

		// secrets returns every byte string that would let an attacker
		// recompute the key of epoch e.
		secrets := func(e uint32) map[string][]byte {
			out := map[string][]byte{}
			for h := uint8(0); h <= depth; h++ {
				out[string(rune('0'+h))+" ancestor seed"] = refNodeSeed(si, treeID[:], root, depth, h, e>>h)
			}
			leaf := refNodeSeed(si, treeID[:], root, depth, 0, e)
			out["ML-KEM seed"] = refExpand(si.newHash, leaf, refInfo("Keyfall-v1 leaf ML-KEM seed", s, treeID[:], 0, e), 64)
			if si.hasEd25519() {
				out["X25519 key"] = refExpand(si.newHash, leaf, refInfo("Keyfall-v1 leaf X25519 key", s, treeID[:], 0, e), 32)
			}
			return out
		}

		// The reference derivation really is the key derivation: check it
		// reproduces the committed public key of an epoch.
		leaf := refNodeSeed(si, treeID[:], root, depth, 0, 37)
		priv, err := si.epochPrivateKey(&treeID, 37, leaf)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(priv.PublicKey().Bytes(), bundle.epochKey(37)) {
			t.Fatal("reference leaf seed does not reproduce the committed epoch key")
		}

		shredded := func(e int) bool { return e < 20 || (e >= 33 && e < 41) || e == 63 }
		envs := make([][]byte, n)
		for e := range envs {
			envs[e] = mustSeal(t, mustCard(t, bundle, uint32(e)), nil, []byte("secret"))
		}
		st.ShredBefore(20)
		st.Shred(33, 41)
		st.Shred(63, 64)

		for _, enc := range [][]byte{st.Marshal(), mustReparse(t, st).Marshal()} {
			for e := 0; e < n; e++ {
				if !shredded(e) {
					continue
				}
				for name, secret := range secrets(uint32(e)) {
					if bytes.Contains(enc, secret) {
						t.Fatalf("%v: state still contains the %s of shredded epoch %d", s, name, e)
					}
				}
			}
		}
		// And the live epochs still work, the shredded ones do not.
		for e := 0; e < n; e++ {
			_, _, err := openBytes(st, envs[e], nil)
			if shredded(e) != errors.Is(err, ErrEpochShredded) || (!shredded(e) && err != nil) {
				t.Fatalf("%v: epoch %d: %v", s, e, err)
			}
		}
		// The in-memory cover holds no ancestor of a shredded leaf either.
		for _, node := range st.tree.nodes {
			for e := node.first(); e < node.end(); e++ {
				if shredded(int(e)) {
					t.Fatalf("cover node (%d,%d) can derive shredded epoch %d", node.height, node.index, e)
				}
			}
		}
	}
}

func mustReparse(t *testing.T, st *State) *State {
	t.Helper()
	st2, err := ParseState(st.Marshal())
	if err != nil {
		t.Fatal(err)
	}
	return st2
}

// TestGenerateLeavesOnlyTheRoot checks that a freshly generated state holds a
// single root node, i.e. that key generation does not leave leaf seeds behind.
func TestGenerateLeavesOnlyTheRoot(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	if len(st.tree.nodes) != 1 || st.tree.nodes[0].height != 4 || st.tree.nodes[0].index != 0 {
		t.Fatalf("fresh cover: %d nodes", len(st.tree.nodes))
	}
}

func TestStateFile(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	dir := t.TempDir()
	path := filepath.Join(dir, "id.state")
	env := mustSeal(t, mustCard(t, bundle, 2), nil, []byte("m"))

	if err := CreateStateFile(path, st); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode: %v %v", fi.Mode(), err)
	}
	if err := CreateStateFile(path, st); err == nil {
		t.Fatal("CreateStateFile overwrote an existing file")
	}
	loaded, err := LoadStateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.Marshal(), st.Marshal()) {
		t.Fatal("loaded state differs")
	}
	before, _ := os.ReadFile(path)

	// A failing update leaves the file untouched and unlocked.
	boom := errors.New("boom")
	if err := UpdateStateFile(path, func(s *State) error { s.ShredBefore(8); return boom }); !errors.Is(err, boom) {
		t.Fatalf("failing update: %v", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("failed update modified the state file")
	}
	assertOnlyFile(t, dir, "id.state")

	// A successful update persists the shredding.
	if err := UpdateStateFile(path, func(s *State) error { _, err := s.ShredBefore(8); return err }); err != nil {
		t.Fatal(err)
	}
	assertOnlyFile(t, dir, "id.state")
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode after update: %v", fi.Mode())
	}
	loaded, err = LoadStateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Has(7) || !loaded.Has(8) {
		t.Fatal("update was not persisted")
	}
	if _, _, err := openBytes(loaded, env, nil); !errors.Is(err, ErrEpochShredded) {
		t.Fatalf("epoch 2 after persisted shred: %v", err)
	}
	// The new file does not contain the old root seed.
	now, _ := os.ReadFile(path)
	oldRoot := before[len(before)-32-32 : len(before)-32] // last node seed, before the checksum
	if bytes.Contains(now, oldRoot) {
		t.Fatal("updated state file still contains the old root seed")
	}

	// A held lock blocks updates and is left in place.
	lock := path + lockSuffix
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateStateFile(path, func(*State) error { return nil }); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("locked update: %v", err)
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("a foreign lock was removed")
	}
	os.Remove(lock)

	// Leftovers from a crashed update (old contents, stale temp file) are
	// destroyed by the next update.
	os.WriteFile(path+oldSuffix, before, 0o600)
	os.WriteFile(path+tmpSuffix, []byte("partial"), 0o600)
	leftover := filepath.Join(dir, "leftover-witness")
	witnessed := os.Link(path+oldSuffix, leftover) == nil
	if err := UpdateStateFile(path, func(*State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if witnessed {
		// The leftover previous state was overwritten, not just unlinked.
		if left, err := os.ReadFile(leftover); err != nil || len(left) != len(before) || bytes.Equal(left, before) {
			t.Fatalf("leftover previous state was not overwritten (err = %v)", err)
		}
		os.Remove(leftover)
	}
	assertOnlyFile(t, dir, "id.state")

	// Missing and corrupt files.
	if _, err := LoadStateFile(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing state: %v", err)
	}
	if err := UpdateStateFile(filepath.Join(dir, "missing"), func(*State) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("update of missing state: %v", err)
	}
	assertOnlyFile(t, dir, "id.state")
	os.WriteFile(path, now[:len(now)-1], 0o600)
	if _, err := LoadStateFile(path); !errors.Is(err, ErrMalformed) {
		t.Fatalf("corrupt state: %v", err)
	}
}

// TestStateFileCrashBeforeSwitch simulates an update that crashed after giving
// the current state its second name but before switching to the new state.
// The state file and its ".old" name are then the same file, and the next
// update must not overwrite it.
func TestStateFileCrashBeforeSwitch(t *testing.T) {
	st, bundle := fixture(t, oneSuite, 4, "a")
	dir := t.TempDir()
	path := filepath.Join(dir, "id.state")
	if err := CreateStateFile(path, st); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+oldSuffix); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	// The interrupted update had also written, but not installed, its state.
	if err := os.WriteFile(path+tmpSuffix, []byte("never installed"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := UpdateStateFile(path, func(s *State) error { _, err := s.ShredBefore(3); return err }); err != nil {
		t.Fatalf("update after a crash before the switch: %v", err)
	}
	assertOnlyFile(t, dir, "id.state")
	got, err := LoadStateFile(path)
	if err != nil {
		t.Fatalf("the state was destroyed by crash recovery: %v", err)
	}
	if got.Has(2) || !got.Has(3) {
		t.Fatal("the update was not applied")
	}
	env := mustSeal(t, mustCard(t, bundle, 9), nil, []byte("still here"))
	if pt, _, err := openBytes(got, env, nil); err != nil || string(pt) != "still here" {
		t.Fatalf("the recovered state cannot open envelopes: %v", err)
	}
}

// TestStateFileOldContentsOverwritten checks that the bytes of the previous
// state are overwritten on disk, by holding a hard link to them across an
// update.
func TestStateFileOldContentsOverwritten(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	dir := t.TempDir()
	path := filepath.Join(dir, "id.state")
	if err := CreateStateFile(path, st); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	witness := filepath.Join(dir, "witness")
	if err := os.Link(path, witness); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if err := UpdateStateFile(path, func(s *State) error { _, err := s.ShredBefore(8); return err }); err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(witness)
	if err != nil {
		t.Fatal(err)
	}
	if len(old) != len(before) {
		t.Fatalf("old inode length changed: %d -> %d", len(before), len(old))
	}
	if bytes.Equal(old, before) {
		t.Fatal("old state contents were not overwritten")
	}
	// No 16-byte window of the old secrets survives.
	seedsOff := 5 + mustSuite(t, oneSuite).identityLen()
	for i := seedsOff; i+16 <= len(before); i += 16 {
		if bytes.Contains(old, before[i:i+16]) {
			t.Fatalf("old secret bytes at offset %d survived the overwrite", i)
		}
	}
}

func assertOnlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("directory contains %v, want only %s", names, name)
	}
}

// TestAdvance checks the retention job: it shreds exactly the epochs older
// than the window, is idempotent, and finishes the job after the identity has
// expired.
func TestAdvance(t *testing.T) {
	for _, s := range allSuites {
		st, _ := fixture(t, s, 4, "a") // 16 epochs of one hour
		at := func(hours int) time.Time {
			return time.Unix(testStart, 0).Add(time.Duration(hours)*time.Hour + 20*time.Minute)
		}
		steps := []struct {
			hours    int
			retain   uint64
			shredded uint64
			live     []EpochRange
		}{
			{-3, 0, 0, []EpochRange{{0, 16}}},   // before the start
			{0, 0, 0, []EpochRange{{0, 16}}},    // epoch 0 is current
			{5, 2, 3, []EpochRange{{3, 16}}},    // keeps 3, 4 and the current 5
			{5, 2, 0, []EpochRange{{3, 16}}},    // idempotent
			{5, 9, 0, []EpochRange{{3, 16}}},    // a wider window brings nothing back
			{15, 2, 10, []EpochRange{{13, 16}}}, // last epoch is current
			{16, 2, 1, []EpochRange{{14, 16}}},  // expired: the window moves on
			{17, 2, 1, []EpochRange{{15, 16}}},
			{18, 2, 1, nil},
			{500, 2, 0, nil},
		}
		for i, step := range steps {
			n, err := st.Advance(at(step.hours), step.retain)
			if err != nil || n != step.shredded {
				t.Fatalf("%v step %d: Advance = %d, %v; want %d", s, i, n, err, step.shredded)
			}
			live := st.LiveRanges()
			if len(live) != len(step.live) || (len(live) == 1 && live[0] != step.live[0]) {
				t.Fatalf("%v step %d: live = %v, want %v", s, i, live, step.live)
			}
		}
	}
}

// TestStateFileSymlink checks that updating a state through a symbolic link
// updates the real file and leaves the link a link.
func TestStateFileSymlink(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	realDir, linkDir := t.TempDir(), t.TempDir()
	realPath := filepath.Join(realDir, "id.state")
	link := filepath.Join(linkDir, "link.state")
	if err := CreateStateFile(realPath, st); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(realPath, link); err != nil {
		t.Skipf("symbolic links unavailable: %v", err)
	}

	if err := UpdateStateFile(link, func(s *State) error { _, err := s.ShredBefore(4); return err }); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced by a file (mode %v, err %v)", info.Mode(), err)
	}
	assertOnlyFile(t, realDir, "id.state")
	assertOnlyFile(t, linkDir, "link.state")
	for _, p := range []string{realPath, link} {
		got, err := LoadStateFile(p)
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if got.Has(3) || !got.Has(4) {
			t.Fatalf("%s: the update is not visible", p)
		}
	}

	// The lock belongs to the real file, whichever name is used.
	lock := realPath + lockSuffix
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UpdateStateFile(link, func(*State) error { return nil }); !errors.Is(err, ErrStateLocked) {
		t.Fatalf("update through the link while the real file is locked: %v", err)
	}
	os.Remove(lock)

	// A dangling link is a missing file.
	dangling := filepath.Join(linkDir, "dangling.state")
	os.Symlink(filepath.Join(realDir, "nothing"), dangling)
	if err := UpdateStateFile(dangling, func(*State) error { return nil }); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("update through a dangling link: %v", err)
	}
}

// TestStateFileReaderDuringUpdate checks that a reader that opened the state
// file just before an update replaced and overwrote it does not report
// corruption, but reads the new state.
func TestStateFileReaderDuringUpdate(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	path := filepath.Join(t.TempDir(), "id.state")
	if err := CreateStateFile(path, st); err != nil {
		t.Fatal(err)
	}
	defer func() { testHookStateOpened = nil }()

	updates := 0
	testHookStateOpened = func() {
		// Runs while the reader holds the old file open, once.
		testHookStateOpened = nil
		updates++
		if err := UpdateStateFile(path, func(s *State) error { _, err := s.ShredBefore(6); return err }); err != nil {
			t.Errorf("interleaved update: %v", err)
		}
	}
	got, err := LoadStateFile(path)
	if err != nil {
		t.Fatalf("reader during an update: %v", err)
	}
	if updates != 1 || got.Has(5) || !got.Has(6) {
		t.Fatalf("reader did not see the updated state (updates = %d)", updates)
	}

	// Real corruption is still reported, and without retrying for ever.
	raw, _ := os.ReadFile(path)
	raw[len(raw)-40] ^= 0x40 // inside the last seed or the checksum
	os.WriteFile(path, raw, 0o600)
	opens := 0
	testHookStateOpened = func() { opens++ }
	if _, err := LoadStateFile(path); !errors.Is(err, ErrMalformed) {
		t.Fatalf("corrupt state: %v", err)
	}
	if opens != 1 {
		t.Fatalf("a corrupt file that was not replaced was read %d times", opens)
	}
}

// TestStateFileConcurrentReaders runs readers against a stream of updates.
func TestStateFileConcurrentReaders(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	path := filepath.Join(t.TempDir(), "id.state")
	if err := CreateStateFile(path, st); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	failed := make(chan error, 1)
	go func() {
		defer close(failed)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := LoadStateFile(path); err != nil {
				failed <- err
				return
			}
		}
	}()
	for i := 0; i < 150; i++ {
		if err := UpdateStateFile(path, func(*State) error { return nil }); err != nil {
			t.Fatal(err)
		}
	}
	close(stop)
	if err := <-failed; err != nil {
		t.Fatalf("a reader failed during updates: %v", err)
	}
}

// TestStateFileLeftoverLinks checks that the reserved names next to a state
// file are never followed when they are symbolic links: the link is removed
// and its target left alone.
func TestStateFileLeftoverLinks(t *testing.T) {
	st, _ := fixture(t, oneSuite, 4, "a")
	for _, suffix := range []string{oldSuffix, tmpSuffix} {
		dir := t.TempDir()
		path := filepath.Join(dir, "id.state")
		if err := CreateStateFile(path, st); err != nil {
			t.Fatal(err)
		}
		victim := filepath.Join(t.TempDir(), "victim")
		content := []byte("someone else's file")
		if err := os.WriteFile(victim, content, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victim, path+suffix); err != nil {
			t.Skipf("symbolic links unavailable: %v", err)
		}
		if err := UpdateStateFile(path, func(s *State) error { _, err := s.ShredBefore(2); return err }); err != nil {
			t.Fatalf("%s: %v", suffix, err)
		}
		if got, err := os.ReadFile(victim); err != nil || !bytes.Equal(got, content) {
			t.Fatalf("%s: the target of a planted link was modified (err = %v)", suffix, err)
		}
		assertOnlyFile(t, dir, "id.state")
		if got, err := LoadStateFile(path); err != nil || got.Has(1) || !got.Has(2) {
			t.Fatalf("%s: update not applied: %v", suffix, err)
		}
	}
}
