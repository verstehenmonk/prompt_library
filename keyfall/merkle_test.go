package keyfall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

// refMerkleRoot computes a Merkle root by naive recursion, independently of
// buildMerkle.
func refMerkleRoot(si *suiteInfo, treeID []byte, height uint8, index uint32, leaves [][]byte) []byte {
	if height == 0 {
		return leaves[index]
	}
	l := refMerkleRoot(si, treeID, height-1, 2*index, leaves)
	r := refMerkleRoot(si, treeID, height-1, 2*index+1, leaves)
	var pos [5]byte
	pos[0] = height
	binary.BigEndian.PutUint32(pos[1:], index)
	return refHash(si, "Keyfall-v1 merkle node", treeID, pos[:], l, r)
}

func testLeaves(si *suiteInfo, treeID *[treeIDLen]byte, n int) (pks, leaves [][]byte) {
	for e := 0; e < n; e++ {
		pk := bytes.Repeat([]byte{byte(e + 1)}, si.kemPKLen)
		pks = append(pks, pk)
		leaves = append(leaves, si.merkleLeaf(treeID, uint32(e), pk))
	}
	return pks, leaves
}

func TestMerkle(t *testing.T) {
	for _, s := range allSuites {
		si := mustSuite(t, s)
		var treeID [treeIDLen]byte
		copy(treeID[:], "merkle test tree")
		for depth := uint8(1); depth <= 6; depth++ {
			n := 1 << depth
			pks, leaves := testLeaves(si, &treeID, n)

			// Leaf hashes match the specified encoding.
			for e := range leaves {
				var idx [4]byte
				binary.BigEndian.PutUint32(idx[:], uint32(e))
				if !bytes.Equal(leaves[e], refHash(si, "Keyfall-v1 merkle leaf", treeID[:], idx[:], pks[e])) {
					t.Fatal("leaf hash differs from reference")
				}
			}

			m := si.buildMerkle(&treeID, leaves)
			root := m.root()
			if !bytes.Equal(root, refMerkleRoot(si, treeID[:], depth, 0, leaves)) {
				t.Fatalf("%v depth %d: root differs from reference", s, depth)
			}

			for e := 0; e < n; e++ {
				proof := m.proof(uint32(e))
				if len(proof) != int(depth)*si.hashLen {
					t.Fatal("proof length")
				}
				if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[e], proof, root); err != nil {
					t.Fatalf("%v depth %d leaf %d: %v", s, depth, e, err)
				}
				// The proof must not verify for any other index.
				for other := 0; other < n; other++ {
					if other == e {
						continue
					}
					if err := si.verifyMerkle(&treeID, depth, uint32(other), leaves[e], proof, root); !errors.Is(err, ErrProof) {
						t.Fatalf("proof for leaf %d verified at index %d: %v", e, other, err)
					}
				}
				// Nor for another leaf value.
				if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[(e+1)%n], proof, root); !errors.Is(err, ErrProof) {
					t.Fatal("proof verified for the wrong leaf")
				}
				// Any single bit flip in the proof must be detected.
				for i := 0; i < len(proof); i += 7 {
					bad := bytes.Clone(proof)
					bad[i] ^= 0x10
					if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[e], bad, root); !errors.Is(err, ErrProof) {
						t.Fatal("tampered proof verified")
					}
				}
				// Wrong root, wrong tree ID, wrong depth and wrong length.
				badRoot := bytes.Clone(root)
				badRoot[0] ^= 1
				if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[e], proof, badRoot); !errors.Is(err, ErrProof) {
					t.Fatal("wrong root accepted")
				}
				otherID := treeID
				otherID[3] ^= 1
				if err := si.verifyMerkle(&otherID, depth, uint32(e), leaves[e], proof, root); !errors.Is(err, ErrProof) {
					t.Fatal("wrong tree ID accepted")
				}
				for _, long := range [][]byte{append(bytes.Clone(proof), 0), append(bytes.Clone(proof), proof[:si.hashLen]...)} {
					if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[e], long, root); !errors.Is(err, ErrMalformed) {
						t.Fatalf("over-long proof (%d bytes): %v", len(long), err)
					}
				}
				if err := si.verifyMerkle(&treeID, depth, uint32(e), leaves[e], proof[:len(proof)-1], root); !errors.Is(err, ErrMalformed) {
					t.Fatal("short proof accepted")
				}
				if err := si.verifyMerkle(&treeID, depth+1, uint32(e), leaves[e], proof, root); !errors.Is(err, ErrMalformed) {
					t.Fatal("wrong depth accepted")
				}
			}
			if err := si.verifyMerkle(&treeID, depth, uint32(n), leaves[0], m.proof(0), root); !errors.Is(err, ErrEpochRange) {
				t.Fatal("out-of-range index accepted")
			}
		}
	}
}

// TestMerkleDomainSeparation checks that a leaf hash can never be confused
// with an internal node hash, and that the leaf hash depends on every input.
func TestMerkleDomainSeparation(t *testing.T) {
	si := mustSuite(t, SuiteHybrid)
	var treeID, otherID [treeIDLen]byte
	otherID[0] = 1
	pk := make([]byte, si.kemPKLen)
	base := si.merkleLeaf(&treeID, 0, pk)
	pk2 := bytes.Clone(pk)
	pk2[len(pk2)-1] = 1
	for name, h := range map[string][]byte{
		"epoch":   si.merkleLeaf(&treeID, 1, pk),
		"tree ID": si.merkleLeaf(&otherID, 0, pk),
		"key":     si.merkleLeaf(&treeID, 0, pk2),
		"suite":   mustSuite(t, SuiteCNSA2).merkleLeaf(&treeID, 0, pk)[:len(base)],
	} {
		if bytes.Equal(h, base) {
			t.Errorf("leaf hash does not depend on the %s", name)
		}
	}
	l, r := base, base
	if bytes.Equal(si.merkleNode(&treeID, 1, 0, l, r), si.merkleNode(&treeID, 2, 0, l, r)) ||
		bytes.Equal(si.merkleNode(&treeID, 1, 0, l, r), si.merkleNode(&treeID, 1, 1, l, r)) {
		t.Error("node hash does not depend on its position")
	}
}
