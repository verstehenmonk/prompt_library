package keyfall

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
)

// Suite identifies a fixed, versioned set of algorithms. A suite is chosen
// once, at identity creation, and is bound into every hash, KDF input,
// signature and HPKE context that Keyfall computes.
type Suite uint16

const (
	// SuiteHybrid is the default hybrid post-quantum/traditional suite:
	//
	//   KEM        MLKEM768-X25519 (X-Wing), HPKE KEM 0x647a
	//   Signature  ML-DSA-65 AND Ed25519 (both must verify)
	//   Hash/KDF   SHA-256, HKDF-SHA256
	//   AEAD       AES-256-GCM
	SuiteHybrid Suite = 0x0001

	// SuiteCNSA2 uses only CNSA 2.0 algorithms at their required strengths:
	//
	//   KEM        ML-KEM-1024, HPKE KEM 0x0042
	//   Signature  ML-DSA-87
	//   Hash/KDF   SHA-384, HKDF-SHA384
	//   AEAD       AES-256-GCM
	SuiteCNSA2 Suite = 0x0002
)

// String returns the suite's registered name.
func (s Suite) String() string {
	if si, err := lookupSuite(s); err == nil {
		return si.name
	}
	return fmt.Sprintf("unknown-suite-0x%04x", uint16(s))
}

// ParseSuite maps a suite name (as printed by Suite.String) to a Suite.
func ParseSuite(name string) (Suite, error) {
	for _, si := range suites {
		if si.name == name || si.alias == name {
			return si.id, nil
		}
	}
	return 0, fmt.Errorf("%w: suite %q", ErrUnsupported, name)
}

const (
	treeIDLen = 16
	tagLen    = 16 // AES-256-GCM authentication tag

	x25519KeyLen  = 32
	ed25519PKLen  = 32
	ed25519SigLen = 64
	mldsaSeedLen  = 32
	ed25519Seed   = 32
)

// Domain-separation labels. Every label is NUL-free and is always followed by
// a 0x00 byte, so no labelled input is a prefix of another.
const (
	labelTreeNode    = "Keyfall-v1 tree node"
	labelLeafMLKEM   = "Keyfall-v1 leaf ML-KEM seed"
	labelLeafX25519  = "Keyfall-v1 leaf X25519 key"
	labelMerkleLeaf  = "Keyfall-v1 merkle leaf"
	labelMerkleNode  = "Keyfall-v1 merkle node"
	labelFingerprint = "Keyfall-v1 identity fingerprint"
	labelEpochKey    = "Keyfall-v1 epoch key"
	labelHeader      = "Keyfall-v1 envelope header"
	labelPayload     = "Keyfall-v1 payload"
	labelHPKEInfo    = "Keyfall-v1 HPKE info"
	labelSignature   = "Keyfall-v1 signature"
	labelChecksum    = "Keyfall-v1 state checksum"
)

type suiteInfo struct {
	id    Suite
	name  string
	alias string

	newHash func() hash.Hash
	hashLen int // hash output length; also the length of every tree seed

	kemPKLen  int // serialized epoch public key
	kemEncLen int // serialized KEM ciphertext ("enc")

	sigPKLen int // serialized (composite) signature public key
	sigLen   int // serialized (composite) signature

	kdf  hpke.KDF
	aead hpke.AEAD
}

var suites = []*suiteInfo{
	{
		id:        SuiteHybrid,
		name:      "KF1-XWING-MLDSA65-ED25519-SHA256-AES256GCM",
		alias:     "hybrid",
		newHash:   sha256.New,
		hashLen:   sha256.Size,
		kemPKLen:  mlkem.EncapsulationKeySize768 + x25519KeyLen,
		kemEncLen: mlkem.CiphertextSize768 + x25519KeyLen,
		sigPKLen:  mldsa65PKLen + ed25519PKLen,
		sigLen:    mldsa65SigLen + ed25519SigLen,
		kdf:       hpke.HKDFSHA256(),
		aead:      hpke.AES256GCM(),
	},
	{
		id:        SuiteCNSA2,
		name:      "KF1-MLKEM1024-MLDSA87-SHA384-AES256GCM",
		alias:     "cnsa2",
		newHash:   sha512.New384,
		hashLen:   sha512.Size384,
		kemPKLen:  mlkem.EncapsulationKeySize1024,
		kemEncLen: mlkem.CiphertextSize1024,
		sigPKLen:  mldsa87PKLen,
		sigLen:    mldsa87SigLen,
		kdf:       hpke.HKDFSHA384(),
		aead:      hpke.AES256GCM(),
	},
}

func lookupSuite(id Suite) (*suiteInfo, error) {
	for _, si := range suites {
		if si.id == id {
			return si, nil
		}
	}
	return nil, fmt.Errorf("%w: suite 0x%04x", ErrUnsupported, uint16(id))
}

// hash computes H(label || 0x00 || u16(suite) || parts...). Callers pass
// only fixed-length parts, optionally followed by one variable-length part,
// so the encoding is injective.
func (s *suiteInfo) hash(label string, parts ...[]byte) []byte {
	h := s.newLabeledHash(label)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// newLabeledHash returns a hash primed with label || 0x00 || u16(suite).
func (s *suiteInfo) newLabeledHash(label string) hash.Hash {
	h := s.newHash()
	h.Write([]byte(label))
	h.Write([]byte{0, byte(s.id >> 8), byte(s.id)})
	return h
}

// kdfInfo builds the HKDF-Expand info string
// label || 0x00 || u16(suite) || tree_id || u8(height) || u32(index).
func (s *suiteInfo) kdfInfo(label string, treeID *[treeIDLen]byte, height uint8, index uint32) string {
	b := make([]byte, 0, len(label)+1+2+treeIDLen+1+4)
	b = append(b, label...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(s.id))
	b = append(b, treeID[:]...)
	b = append(b, height)
	b = binary.BigEndian.AppendUint32(b, index)
	return string(b)
}

// expand is HKDF-Expand under the suite hash with a tree seed as the PRK.
func (s *suiteInfo) expand(seed []byte, info string, n int) ([]byte, error) {
	if len(seed) != s.hashLen {
		return nil, fmt.Errorf("keyfall: internal error: seed length %d", len(seed))
	}
	return hkdf.Expand(s.newHash, seed, info, n)
}

// epochPrivateKey deterministically derives the KEM private key of an epoch
// from that epoch's leaf seed.
//
// The derivation depends only on the FIPS 203 seed format (d || z) and, for
// the hybrid suite, on the raw X25519 scalar format, so that an identity's
// committed public keys do not depend on any draft-specific key expansion.
func (s *suiteInfo) epochPrivateKey(treeID *[treeIDLen]byte, epoch uint32, leaf []byte) (hpke.PrivateKey, error) {
	mlkemSeed, err := s.expand(leaf, s.kdfInfo(labelLeafMLKEM, treeID, 0, epoch), mlkem.SeedSize)
	if err != nil {
		return nil, err
	}
	defer clear(mlkemSeed)

	switch s.id {
	case SuiteHybrid:
		dk, err := mlkem.NewDecapsulationKey768(mlkemSeed)
		if err != nil {
			return nil, err
		}
		xSeed, err := s.expand(leaf, s.kdfInfo(labelLeafX25519, treeID, 0, epoch), x25519KeyLen)
		if err != nil {
			return nil, err
		}
		defer clear(xSeed)
		xk, err := ecdh.X25519().NewPrivateKey(xSeed)
		if err != nil {
			return nil, err
		}
		return hpke.NewHybridPrivateKey(dk, xk)
	case SuiteCNSA2:
		dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
		if err != nil {
			return nil, err
		}
		return hpke.NewMLKEMPrivateKey(dk)
	}
	return nil, fmt.Errorf("%w: suite 0x%04x", ErrUnsupported, uint16(s.id))
}

// parseEpochPublicKey validates and parses a serialized epoch public key.
func (s *suiteInfo) parseEpochPublicKey(b []byte) (hpke.PublicKey, error) {
	if len(b) != s.kemPKLen {
		return nil, fmt.Errorf("%w: epoch public key length", ErrMalformed)
	}
	var (
		pk  hpke.PublicKey
		err error
	)
	switch s.id {
	case SuiteHybrid:
		pk, err = hpke.MLKEM768X25519().NewPublicKey(b)
	case SuiteCNSA2:
		pk, err = hpke.MLKEM1024().NewPublicKey(b)
	default:
		return nil, fmt.Errorf("%w: suite 0x%04x", ErrUnsupported, uint16(s.id))
	}
	if err != nil {
		return nil, fmt.Errorf("%w: epoch public key: %v", ErrMalformed, err)
	}
	return pk, nil
}
