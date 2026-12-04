package keyfall

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
)

// newTestTree returns a key tree with a known root seed, plus a private copy
// of that seed for the reference implementation.
func newTestTree(si *suiteInfo, depth uint8, fill byte) (*keyTree, []byte) {
	root := bytes.Repeat([]byte{fill}, si.hashLen)
	t := &keyTree{suite: si, depth: depth}
	for i := range t.treeID {
		t.treeID[i] = byte(i) + fill
	}
	t.nodes = []treeNode{{height: depth, index: 0, seed: bytes.Clone(root)}}
	return t, root
}

// TestTreeMatchesReference checks every leaf seed against an independent
// derivation written directly on HMAC.
func TestTreeMatchesReference(t *testing.T) {
	for _, s := range allSuites {
		si := mustSuite(t, s)
		const depth = 6
		tree, root := newTestTree(si, depth, 0x11)
		for e := uint32(0); e < 1<<depth; e++ {
			got, err := tree.leafSeed(e)
			if err != nil {
				t.Fatal(err)
			}
			want := refNodeSeed(si, tree.treeID[:], root, depth, 0, e)
			if !bytes.Equal(got, want) {
				t.Fatalf("%v: leaf %d differs from reference", s, e)
			}
		}
		// All leaf seeds are distinct.
		seen := map[string]bool{}
		for e := uint32(0); e < 1<<depth; e++ {
			seed, _ := tree.leafSeed(e)
			if seen[string(seed)] {
				t.Fatalf("%v: duplicate leaf seed", s)
			}
			seen[string(seed)] = true
		}
		if _, err := tree.leafSeed(1 << depth); !errors.Is(err, ErrEpochRange) {
			t.Fatalf("out-of-range leaf: %v", err)
		}
	}
}

// TestLeafSeedDoesNotDisturbState checks that deriving leaves leaves the cover
// untouched (derivation works on copies).
func TestLeafSeedDoesNotDisturbState(t *testing.T) {
	si := mustSuite(t, SuiteHybrid)
	tree, root := newTestTree(si, 5, 0x22)
	for e := uint32(0); e < 32; e++ {
		if _, err := tree.leafSeed(e); err != nil {
			t.Fatal(err)
		}
	}
	if len(tree.nodes) != 1 || !bytes.Equal(tree.nodes[0].seed, root) {
		t.Fatal("cover changed by leaf derivation")
	}
}

// checkTreeAgainstModel verifies the tree against a naive model of which
// leaves are live.
func checkTreeAgainstModel(t *testing.T, tree *keyTree, root []byte, live []bool) {
	t.Helper()
	si := tree.suite
	if err := tree.validate(); err != nil {
		t.Fatal(err)
	}
	for e := range live {
		if tree.has(uint32(e)) != live[e] {
			t.Fatalf("has(%d) = %v, model says %v", e, tree.has(uint32(e)), live[e])
		}
		seed, err := tree.leafSeed(uint32(e))
		if live[e] {
			if err != nil {
				t.Fatalf("live leaf %d: %v", e, err)
			}
			if !bytes.Equal(seed, refNodeSeed(si, tree.treeID[:], root, tree.depth, 0, uint32(e))) {
				t.Fatalf("live leaf %d has the wrong seed", e)
			}
		} else if !errors.Is(err, ErrEpochShredded) {
			t.Fatalf("dead leaf %d: err = %v", e, err)
		}
	}
	// Every node in the cover holds exactly the reference seed for its
	// position, and covers only live leaves.
	for _, n := range tree.nodes {
		if !bytes.Equal(n.seed, refNodeSeed(si, tree.treeID[:], root, tree.depth, n.height, n.index)) {
			t.Fatalf("cover node (%d,%d) has the wrong seed", n.height, n.index)
		}
		for e := n.first(); e < n.end(); e++ {
			if !live[e] {
				t.Fatalf("cover node (%d,%d) covers dead leaf %d", n.height, n.index, e)
			}
		}
	}
	// liveRanges agrees with the model.
	var want []EpochRange
	for e := 0; e < len(live); e++ {
		if !live[e] {
			continue
		}
		start := e
		for e < len(live) && live[e] {
			e++
		}
		want = append(want, EpochRange{First: uint32(start), End: uint64(e)})
	}
	got := tree.liveRanges()
	if len(got) != len(want) {
		t.Fatalf("liveRanges = %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("liveRanges = %v, want %v", got, want)
		}
	}
}

// TestPunctureAgainstModel applies random punctures and compares the tree with
// a naive model after each one.
func TestPunctureAgainstModel(t *testing.T) {
	for _, s := range allSuites {
		si := mustSuite(t, s)
		const depth = 7
		const n = 1 << depth
		rng := rand.New(rand.NewPCG(uint64(s), 42))
		for trial := 0; trial < 40; trial++ {
			tree, root := newTestTree(si, depth, byte(trial))
			live := make([]bool, n)
			for i := range live {
				live[i] = true
			}
			checkTreeAgainstModel(t, tree, root, live)
			for step := 0; step < 12; step++ {
				lo := rng.IntN(n + 1)
				hi := lo + rng.IntN(n+1-lo)
				if rng.IntN(4) == 0 { // often puncture a single leaf
					hi = min(lo+1, n)
				}
				var want uint64
				for e := lo; e < hi; e++ {
					if live[e] {
						want++
						live[e] = false
					}
				}
				got, err := tree.puncture(uint64(lo), uint64(hi))
				if err != nil {
					t.Fatal(err)
				}
				if got != want {
					t.Fatalf("puncture(%d,%d) removed %d, want %d", lo, hi, got, want)
				}
				checkTreeAgainstModel(t, tree, root, live)
			}
		}
	}
}

// TestPunctureEdgeCases covers empty, full, repeated and out-of-range ranges.
func TestPunctureEdgeCases(t *testing.T) {
	si := mustSuite(t, SuiteHybrid)
	const depth = 4
	const n = 1 << depth
	all := func(v bool) []bool {
		l := make([]bool, n)
		for i := range l {
			l[i] = v
		}
		return l
	}

	tree, root := newTestTree(si, depth, 1)
	for _, r := range [][2]uint64{{0, 0}, {5, 5}, {7, 3}, {n, n}, {n, n + 10}} {
		if got, err := tree.puncture(r[0], r[1]); err != nil || got != 0 {
			t.Fatalf("puncture%v = %d, %v", r, got, err)
		}
	}
	checkTreeAgainstModel(t, tree, root, all(true))
	if len(tree.nodes) != 1 {
		t.Fatal("no-op punctures changed the cover")
	}

	// Whole range, including a bound past the end.
	if got, _ := tree.puncture(0, n+100); got != n {
		t.Fatalf("full puncture removed %d", got)
	}
	if len(tree.nodes) != 0 {
		t.Fatal("cover not empty after full puncture")
	}
	checkTreeAgainstModel(t, tree, root, all(false))
	if got, _ := tree.puncture(0, n); got != 0 {
		t.Fatal("second full puncture removed leaves")
	}

	// Single leaf: the cover becomes the depth siblings on the path.
	tree, root = newTestTree(si, depth, 2)
	if got, _ := tree.puncture(5, 6); got != 1 {
		t.Fatal("single-leaf puncture")
	}
	if len(tree.nodes) != depth {
		t.Fatalf("cover has %d nodes, want %d", len(tree.nodes), depth)
	}
	live := all(true)
	live[5] = false
	checkTreeAgainstModel(t, tree, root, live)
	if got, _ := tree.puncture(5, 6); got != 0 {
		t.Fatal("repeated puncture removed a leaf")
	}

	// A prefix [0, k) leaves at most depth nodes for every k.
	for k := 0; k <= n; k++ {
		tree, root = newTestTree(si, depth, 3)
		if got, _ := tree.puncture(0, uint64(k)); got != uint64(k) {
			t.Fatalf("prefix puncture %d", k)
		}
		if len(tree.nodes) > depth {
			t.Fatalf("prefix %d: cover has %d nodes", k, len(tree.nodes))
		}
		live = all(true)
		for e := 0; e < k; e++ {
			live[e] = false
		}
		checkTreeAgainstModel(t, tree, root, live)
	}
}

// TestPunctureErasesSeeds checks that puncturing zeroes the seeds it removes
// from the cover rather than merely dropping references to them.
func TestPunctureErasesSeeds(t *testing.T) {
	si := mustSuite(t, SuiteHybrid)
	tree, _ := newTestTree(si, 4, 9)
	rootSeed := tree.nodes[0].seed // the very slice held by the cover
	if _, err := tree.puncture(3, 4); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rootSeed, make([]byte, len(rootSeed))) {
		t.Fatal("root seed was not erased when the root was split")
	}
	// Capture the seeds of the remaining cover, shred everything, and check
	// they were all erased in place.
	var held [][]byte
	for _, n := range tree.nodes {
		held = append(held, n.seed)
	}
	if _, err := tree.puncture(0, 16); err != nil {
		t.Fatal(err)
	}
	for _, s := range held {
		if !bytes.Equal(s, make([]byte, len(s))) {
			t.Fatal("a dropped seed was not erased")
		}
	}
}

func TestTreeValidate(t *testing.T) {
	si := mustSuite(t, SuiteHybrid)
	seed := make([]byte, si.hashLen)
	bad := [][]treeNode{
		{{height: 5, index: 0, seed: seed}},                                    // height > depth
		{{height: 2, index: 4, seed: seed}},                                    // index out of range
		{{height: 0, index: 16, seed: seed}},                                   // leaf index out of range
		{{height: 1, index: 0, seed: seed[:5]}},                                // short seed
		{{height: 1, index: 1, seed: seed}, {height: 1, index: 0, seed: seed}}, // out of order
		{{height: 2, index: 0, seed: seed}, {height: 0, index: 3, seed: seed}}, // overlap
		{{height: 0, index: 3, seed: seed}, {height: 0, index: 3, seed: seed}}, // duplicate
	}
	for i, nodes := range bad {
		tree := &keyTree{suite: si, depth: 4, nodes: nodes}
		if err := tree.validate(); !errors.Is(err, ErrMalformed) {
			t.Errorf("case %d: validate = %v, want ErrMalformed", i, err)
		}
	}
	good := &keyTree{suite: si, depth: 4, nodes: []treeNode{
		{height: 0, index: 3, seed: seed}, {height: 2, index: 1, seed: seed}, {height: 3, index: 1, seed: seed},
	}}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
}
