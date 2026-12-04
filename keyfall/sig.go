package keyfall

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/binary"
	"fmt"
)

const (
	mldsa65PKLen  = mldsa.MLDSA65PublicKeySize
	mldsa65SigLen = mldsa.MLDSA65SignatureSize
	mldsa87PKLen  = mldsa.MLDSA87PublicKeySize
	mldsa87SigLen = mldsa.MLDSA87SignatureSize
)

// Signature purposes. The purpose byte is part of every signed message, so a
// signature made for one purpose never verifies for another.
const (
	purposeIdentity byte = 0x01 // an identity's self-signature
	purposeEnvelope byte = 0x02 // a sender's signature over an envelope
)

func (s *suiteInfo) mldsaParams() mldsa.Parameters {
	if s.id == SuiteCNSA2 {
		return mldsa.MLDSA87()
	}
	return mldsa.MLDSA65()
}

// hasEd25519 reports whether the suite's signature is the ML-DSA + Ed25519
// composite.
func (s *suiteInfo) hasEd25519() bool { return s.id == SuiteHybrid }

// sigInput builds the exact byte string that is signed:
// label || 0x00 || u16(suite) || u8(purpose) || msg.
func (s *suiteInfo) sigInput(purpose byte, msg []byte) []byte {
	b := make([]byte, 0, len(labelSignature)+4+len(msg))
	b = append(b, labelSignature...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(s.id))
	b = append(b, purpose)
	return append(b, msg...)
}

// signingKey is an identity's long-term signing key. In the hybrid suite it is
// an ML-DSA-65 key and an Ed25519 key that always sign together.
type signingKey struct {
	suite *suiteInfo
	pq    *mldsa.PrivateKey
	ed    ed25519.PrivateKey // nil unless suite.hasEd25519()
}

func (s *suiteInfo) generateSigningKey() (*signingKey, error) {
	pqSeed := make([]byte, mldsaSeedLen)
	if _, err := rand.Read(pqSeed); err != nil {
		return nil, err
	}
	defer clear(pqSeed)
	var edSeed []byte
	if s.hasEd25519() {
		edSeed = make([]byte, ed25519Seed)
		if _, err := rand.Read(edSeed); err != nil {
			return nil, err
		}
		defer clear(edSeed)
	}
	return s.newSigningKey(pqSeed, edSeed)
}

// newSigningKey rebuilds a signing key from its seeds. edSeed must be nil
// exactly when the suite has no Ed25519 component.
func (s *suiteInfo) newSigningKey(pqSeed, edSeed []byte) (*signingKey, error) {
	if len(pqSeed) != mldsaSeedLen {
		return nil, fmt.Errorf("%w: ML-DSA seed length", ErrMalformed)
	}
	pq, err := mldsa.NewPrivateKey(s.mldsaParams(), pqSeed)
	if err != nil {
		return nil, err
	}
	k := &signingKey{suite: s, pq: pq}
	if s.hasEd25519() {
		if len(edSeed) != ed25519Seed {
			return nil, fmt.Errorf("%w: Ed25519 seed length", ErrMalformed)
		}
		k.ed = ed25519.NewKeyFromSeed(edSeed)
	} else if edSeed != nil {
		return nil, fmt.Errorf("%w: unexpected Ed25519 seed", ErrMalformed)
	}
	return k, nil
}

// publicBytes returns the serialized public key: the ML-DSA public key,
// followed in the hybrid suite by the Ed25519 public key.
func (k *signingKey) publicBytes() []byte {
	out := k.pq.PublicKey().Bytes()
	if k.ed != nil {
		out = append(out, k.ed.Public().(ed25519.PublicKey)...)
	}
	return out
}

// seeds returns the private seeds (ML-DSA, then Ed25519 or nil).
func (k *signingKey) seeds() (pqSeed, edSeed []byte) {
	pqSeed = k.pq.Bytes()
	if k.ed != nil {
		edSeed = k.ed.Seed()
	}
	return pqSeed, edSeed
}

// sign signs msg for the given purpose. ML-DSA signing is hedged (randomized)
// as recommended by FIPS 204.
func (k *signingKey) sign(purpose byte, msg []byte) ([]byte, error) {
	in := k.suite.sigInput(purpose, msg)
	sig, err := k.pq.Sign(nil, in, nil)
	if err != nil {
		return nil, err
	}
	if k.ed != nil {
		sig = append(sig, ed25519.Sign(k.ed, in)...)
	}
	if len(sig) != k.suite.sigLen {
		return nil, fmt.Errorf("keyfall: internal error: signature length %d", len(sig))
	}
	return sig, nil
}

// verifySig verifies a signature for the given purpose. In the hybrid suite
// both component signatures must verify.
func (s *suiteInfo) verifySig(pk []byte, purpose byte, msg, sig []byte) error {
	if len(pk) != s.sigPKLen || len(sig) != s.sigLen {
		return ErrSignature
	}
	params := s.mldsaParams()
	pqPK, err := mldsa.NewPublicKey(params, pk[:params.PublicKeySize()])
	if err != nil {
		return ErrSignature
	}
	in := s.sigInput(purpose, msg)
	if err := mldsa.Verify(pqPK, in, sig[:params.SignatureSize()], nil); err != nil {
		return ErrSignature
	}
	if s.hasEd25519() {
		edPK := ed25519.PublicKey(pk[params.PublicKeySize():])
		if !ed25519.Verify(edPK, in, sig[params.SignatureSize():]) {
			return ErrSignature
		}
	}
	return nil
}
