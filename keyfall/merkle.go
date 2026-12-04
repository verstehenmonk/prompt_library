package keyfall

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// merkleTree is a complete binary hash tree over the 2^depth epoch public
// keys of an identity. levels[0] holds the leaf hashes and levels[depth] holds
// the single root.
type merkleTree struct {
	levels [][][]byte
}

// merkleLeaf hashes one epoch public key into its leaf:
// H(label || 0x00 || u16(suite) || tree_id || u32(epoch) || epoch_pk).
func (s *suiteInfo) merkleLeaf(treeID *[treeIDLen]byte, epoch uint32, pk []byte) []byte {
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], epoch)
	return s.hash(labelMerkleLeaf, treeID[:], idx[:], pk)
}

// merkleNode hashes two children into the node at (height, index):
// H(label || 0x00 || u16(suite) || tree_id || u8(height) || u32(index) || left || right).
func (s *suiteInfo) merkleNode(treeID *[treeIDLen]byte, height uint8, index uint32, left, right []byte) []byte {
	var pos [5]byte
	pos[0] = height
	binary.BigEndian.PutUint32(pos[1:], index)
	return s.hash(labelMerkleNode, treeID[:], pos[:], left, right)
}

// buildMerkle builds the tree over leaf hashes; len(leaves) must be a power
// of two.
func (s *suiteInfo) buildMerkle(treeID *[treeIDLen]byte, leaves [][]byte) *merkleTree {
	m := &merkleTree{levels: [][][]byte{leaves}}
	cur := leaves
	for height := uint8(1); len(cur) > 1; height++ {
		next := make([][]byte, len(cur)/2)
		for i := range next {
			next[i] = s.merkleNode(treeID, height, uint32(i), cur[2*i], cur[2*i+1])
		}
		m.levels = append(m.levels, next)
		cur = next
	}
	return m
}

func (m *merkleTree) root() []byte { return m.levels[len(m.levels)-1][0] }

// proof returns the concatenated sibling hashes for leaf index, from the
// leaf level upwards.
func (m *merkleTree) proof(index uint32) []byte {
	var out []byte
	idx := index
	for h := 0; h < len(m.levels)-1; h++ {
		out = append(out, m.levels[h][idx^1]...)
		idx >>= 1
	}
	return out
}

// verifyMerkle checks that leaf is the leaf at index of the tree with the
// given root.
func (s *suiteInfo) verifyMerkle(treeID *[treeIDLen]byte, depth uint8, index uint32, leaf, proof, root []byte) error {
	if len(proof) != int(depth)*s.hashLen {
		return fmt.Errorf("%w: proof length", ErrMalformed)
	}
	if uint64(index) >= uint64(1)<<depth {
		return ErrEpochRange
	}
	cur := leaf
	idx := index
	for h := uint8(1); h <= depth; h++ {
		sib := proof[int(h-1)*s.hashLen : int(h)*s.hashLen]
		left, right := cur, sib
		if idx&1 == 1 {
			left, right = sib, cur
		}
		idx >>= 1
		cur = s.merkleNode(treeID, h, idx, left, right)
	}
	if !bytes.Equal(cur, root) {
		return ErrProof
	}
	return nil
}
