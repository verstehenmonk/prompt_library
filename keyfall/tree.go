package keyfall

import (
	"fmt"
	"sort"
)

// A treeNode is one node of the GGM key tree. A node at height h and index i
// covers the 2^h epochs [i<<h, (i+1)<<h). Leaves have height 0 and their
// index is the epoch number; the root has height == depth and index 0.
type treeNode struct {
	height uint8
	index  uint32
	seed   []byte
}

func (n *treeNode) first() uint64 { return uint64(n.index) << n.height }
func (n *treeNode) end() uint64   { return (uint64(n.index) + 1) << n.height }

// keyTree is a puncturable PRF in the GGM style. Its state is a "cover": a
// sorted list of disjoint subtree roots from which exactly the live (not yet
// shredded) leaf seeds can be derived. Shredding a range of epochs replaces
// every node that is an ancestor of a shredded leaf by the roots of its
// surviving subtrees and erases the ancestor, after which the shredded leaf
// seeds can no longer be computed from the state.
type keyTree struct {
	suite  *suiteInfo
	treeID [treeIDLen]byte
	depth  uint8
	nodes  []treeNode
}

// child derives one child of n. bit selects the left (0) or right (1) child.
func (t *keyTree) child(n *treeNode, bit uint32) (treeNode, error) {
	if n.height == 0 {
		return treeNode{}, fmt.Errorf("keyfall: internal error: leaf has no children")
	}
	h := n.height - 1
	idx := n.index<<1 | bit
	seed, err := t.suite.expand(n.seed, t.suite.kdfInfo(labelTreeNode, &t.treeID, h, idx), t.suite.hashLen)
	if err != nil {
		return treeNode{}, err
	}
	return treeNode{height: h, index: idx, seed: seed}, nil
}

// leafSeed returns a fresh copy of the leaf seed for epoch, or
// ErrEpochShredded if the epoch is no longer covered by the state.
func (t *keyTree) leafSeed(epoch uint32) ([]byte, error) {
	if uint64(epoch) >= uint64(1)<<t.depth {
		return nil, ErrEpochRange
	}
	e := uint64(epoch)
	// First node whose range ends after e; it covers e iff it starts at or
	// before e, because the cover is sorted and disjoint.
	i := sort.Search(len(t.nodes), func(i int) bool { return t.nodes[i].end() > e })
	if i == len(t.nodes) || t.nodes[i].first() > e {
		return nil, ErrEpochShredded
	}
	cur := treeNode{height: t.nodes[i].height, index: t.nodes[i].index, seed: append([]byte(nil), t.nodes[i].seed...)}
	for cur.height > 0 {
		bit := uint32(e>>(cur.height-1)) & 1
		next, err := t.child(&cur, bit)
		clear(cur.seed)
		if err != nil {
			return nil, err
		}
		cur = next
	}
	return cur.seed, nil
}

// has reports whether epoch is still covered.
func (t *keyTree) has(epoch uint32) bool {
	e := uint64(epoch)
	i := sort.Search(len(t.nodes), func(i int) bool { return t.nodes[i].end() > e })
	return i < len(t.nodes) && t.nodes[i].first() <= e
}

// puncture removes the leaves in the half-open range [lo, hi) from the cover
// and returns how many previously live leaves were removed. On error the tree
// is left unchanged.
func (t *keyTree) puncture(lo, hi uint64) (uint64, error) {
	if lo >= hi {
		return 0, nil
	}
	var (
		out     = make([]treeNode, 0, len(t.nodes)+2*int(t.depth))
		removed uint64
		doomed  [][]byte // seeds to erase once the new cover is complete
		fresh   [][]byte // seeds derived by this call
	)
	var walk func(n treeNode) error
	walk = func(n treeNode) error {
		a, b := n.first(), n.end()
		if b <= lo || a >= hi { // disjoint from the range: keep
			out = append(out, n)
			return nil
		}
		if lo <= a && b <= hi { // inside the range: drop
			removed += b - a
			doomed = append(doomed, n.seed)
			return nil
		}
		// Partial overlap, so n is an internal node: replace it by its
		// children and recurse.
		l, err := t.child(&n, 0)
		if err != nil {
			return err
		}
		fresh = append(fresh, l.seed)
		r, err := t.child(&n, 1)
		if err != nil {
			return err
		}
		fresh = append(fresh, r.seed)
		doomed = append(doomed, n.seed)
		if err := walk(l); err != nil {
			return err
		}
		return walk(r)
	}
	for _, n := range t.nodes {
		if err := walk(n); err != nil {
			// The old cover is untouched; erase only what this call derived.
			for _, s := range fresh {
				clear(s)
			}
			return 0, err
		}
	}
	for _, s := range doomed {
		clear(s)
	}
	t.nodes = out
	return removed, nil
}

// EpochRange is a half-open range of epochs [First, End).
type EpochRange struct {
	First uint32
	End   uint64 // exclusive; uint64 so that 2^32 is representable
}

// Count returns the number of epochs in the range.
func (r EpochRange) Count() uint64 { return r.End - uint64(r.First) }

// liveRanges returns the maximal runs of live epochs, in increasing order.
func (t *keyTree) liveRanges() []EpochRange {
	var out []EpochRange
	for i := range t.nodes {
		a, b := t.nodes[i].first(), t.nodes[i].end()
		if n := len(out); n > 0 && out[n-1].End == a {
			out[n-1].End = b
			continue
		}
		out = append(out, EpochRange{First: uint32(a), End: b})
	}
	return out
}

// validate checks the structural invariants of the cover.
func (t *keyTree) validate() error {
	var prevEnd uint64
	for i := range t.nodes {
		n := &t.nodes[i]
		if n.height > t.depth {
			return fmt.Errorf("%w: tree node height", ErrMalformed)
		}
		if uint64(n.index) >= uint64(1)<<(t.depth-n.height) {
			return fmt.Errorf("%w: tree node index", ErrMalformed)
		}
		if len(n.seed) != t.suite.hashLen {
			return fmt.Errorf("%w: tree node seed length", ErrMalformed)
		}
		if i > 0 && n.first() < prevEnd {
			return fmt.Errorf("%w: tree nodes overlap or are out of order", ErrMalformed)
		}
		prevEnd = n.end()
	}
	return nil
}
