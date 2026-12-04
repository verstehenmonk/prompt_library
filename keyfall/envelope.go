package keyfall

import (
	"bytes"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	// ChunkSize is the plaintext size of every data frame except the last.
	ChunkSize = 64 * 1024

	flagSigned byte = 0x01

	frameData byte = 0x01 // a full chunk of payload; more payload follows
	frameLast byte = 0x02 // the final chunk of payload (possibly short)
	frameSig  byte = 0x03 // sender identity and signature; only if signed

	envFixedLen = 4 + 1 + 2 + 1 // magic, version, suite, flags
	frameHdrLen = 1 + 4         // type, ciphertext length
)

// maxPayloadFrames is the largest number of data and final frames in one
// envelope, which limits a payload to 2^48 bytes (256 TiB) and keeps the use
// of one AEAD key far inside its security bounds. It is a variable only so
// that tests can reach the limit.
var maxPayloadFrames uint64 = 1 << 32

// headerPrefixLen is the length of the envelope header up to, but not
// including, the KEM ciphertext.
func (s *suiteInfo) headerPrefixLen() int { return envFixedLen + s.hashLen + 4 }

// headerLen is the length of the complete envelope header.
func (s *suiteInfo) headerLen() int { return s.headerPrefixLen() + s.kemEncLen }

// hpkeInfo is the HPKE "info" input. It binds the whole envelope header
// (other than the KEM ciphertext, which HPKE binds itself) and the epoch
// public key into the key schedule.
func (s *suiteInfo) hpkeInfo(headerPrefix, epochKeyHash []byte) []byte {
	b := make([]byte, 0, len(labelHPKEInfo)+1+len(headerPrefix)+len(epochKeyHash))
	b = append(b, labelHPKEInfo...)
	b = append(b, 0)
	b = append(b, headerPrefix...)
	b = append(b, epochKeyHash...)
	return b
}

// envelopeSigMessage is the message a sender signs:
//
//	header_hash || epoch_key_hash || sender_fingerprint || u64(len) || payload_digest
//
// Every field has a fixed length. header_hash covers the complete header
// including the recipient fingerprint, the epoch and the KEM ciphertext.
func (s *suiteInfo) envelopeSigMessage(header, epochKeyHash, senderFP []byte, size uint64, payloadDigest []byte) []byte {
	b := make([]byte, 0, 4*s.hashLen+8)
	b = append(b, s.hash(labelHeader, header)...)
	b = append(b, epochKeyHash...)
	b = append(b, senderFP...)
	b = binary.BigEndian.AppendUint64(b, size)
	b = append(b, payloadDigest...)
	return b
}

// SealOptions configures Seal.
type SealOptions struct {
	// Signer, if not nil, signs the envelope so that the recipient can
	// authenticate the sender. It must use the same suite as the recipient.
	Signer *State
}

// Seal encrypts everything read from src to the identity and epoch of the
// card and writes the envelope to dst.
//
// Seal trusts the card: the caller must have checked the card's identity
// fingerprint and that the card's epoch is the one it means to use (normally
// the current epoch, see Identity.EpochAt).
func Seal(dst io.Writer, src io.Reader, to *Card, opts *SealOptions) error {
	if to == nil {
		return errors.New("keyfall: nil card")
	}
	var signer *State
	if opts != nil {
		signer = opts.Signer
	}
	id := to.identity
	si := id.suite
	if signer != nil && signer.identity.suite != si {
		return fmt.Errorf("%w: signer and recipient use different suites", ErrUnsupported)
	}

	header := make([]byte, 0, si.headerLen())
	header = append(header, magicEnvelope...)
	header = append(header, formatVersion)
	header = binary.BigEndian.AppendUint16(header, uint16(si.id))
	var flags byte
	if signer != nil {
		flags |= flagSigned
	}
	header = append(header, flags)
	header = append(header, id.fp...)
	header = binary.BigEndian.AppendUint32(header, to.epoch)

	ekHash := si.epochKeyHash(to.pkBytes)
	enc, hs, err := hpke.NewSender(to.pk, si.kdf, si.aead, si.hpkeInfo(header, ekHash))
	if err != nil {
		return err
	}
	if len(enc) != si.kemEncLen {
		return fmt.Errorf("keyfall: internal error: KEM ciphertext length %d", len(enc))
	}
	header = append(header, enc...)
	if _, err := dst.Write(header); err != nil {
		return err
	}

	writeFrame := func(typ byte, plaintext []byte) error {
		ct, err := hs.Seal([]byte{typ}, plaintext)
		if err != nil {
			return err
		}
		var fh [frameHdrLen]byte
		fh[0] = typ
		binary.BigEndian.PutUint32(fh[1:], uint32(len(ct)))
		if _, err := dst.Write(fh[:]); err != nil {
			return err
		}
		_, err = dst.Write(ct)
		return err
	}

	digest := si.newLabeledHash(labelPayload)
	var size, frames uint64

	// Read one chunk ahead so that the final chunk can be marked as such.
	cur := make([]byte, ChunkSize)
	next := make([]byte, ChunkSize)
	defer clear(cur)
	defer clear(next)
	n, err := readChunk(src, cur)
	if err != nil {
		return err
	}
	for {
		var m int
		if n == ChunkSize {
			if m, err = readChunk(src, next); err != nil {
				return err
			}
		}
		if frames == maxPayloadFrames {
			return ErrTooLarge
		}
		frames++
		digest.Write(cur[:n])
		size += uint64(n)
		if m == 0 {
			if err := writeFrame(frameLast, cur[:n]); err != nil {
				return err
			}
			break
		}
		if err := writeFrame(frameData, cur[:n]); err != nil {
			return err
		}
		cur, next = next, cur
		n = m
	}

	if signer != nil {
		msg := si.envelopeSigMessage(header, ekHash, signer.identity.fp, size, digest.Sum(nil))
		sig, err := signer.sk.sign(purposeEnvelope, msg)
		if err != nil {
			return err
		}
		body := make([]byte, 0, si.identityLen()+si.sigLen)
		body = append(body, signer.identity.raw...)
		body = append(body, sig...)
		if err := writeFrame(frameSig, body); err != nil {
			return err
		}
	}
	return nil
}

// readChunk fills buf from r and returns the number of bytes read. It returns
// fewer than len(buf) bytes only at the end of the input.
func readChunk(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return n, nil
	}
	return n, err
}

// EnvelopeInfo is the cleartext header of an envelope.
type EnvelopeInfo struct {
	Suite     Suite
	Signed    bool
	Recipient []byte // fingerprint of the recipient identity
	Epoch     uint32

	// ID identifies the envelope: it is a hash of the complete header, which
	// is different for every envelope an honest sender seals.
	ID []byte
}

// ReadEnvelopeInfo parses the cleartext header of an envelope without
// decrypting anything. Nothing it returns is authenticated.
func ReadEnvelopeInfo(src io.Reader) (*EnvelopeInfo, error) {
	_, info, _, err := readHeader(src)
	return info, err
}

// readHeader reads and syntactically validates an envelope header.
func readHeader(src io.Reader) (si *suiteInfo, info *EnvelopeInfo, header []byte, err error) {
	fixed := make([]byte, envFixedLen)
	if _, err := io.ReadFull(src, fixed); err != nil {
		return nil, nil, nil, truncated(err)
	}
	if string(fixed[:4]) != magicEnvelope {
		return nil, nil, nil, fmt.Errorf("%w: not an envelope", ErrMalformed)
	}
	if fixed[4] != formatVersion {
		return nil, nil, nil, fmt.Errorf("%w: envelope version %d", ErrUnsupported, fixed[4])
	}
	si, err = lookupSuite(Suite(binary.BigEndian.Uint16(fixed[5:])))
	if err != nil {
		return nil, nil, nil, err
	}
	flags := fixed[7]
	if flags&^flagSigned != 0 {
		return nil, nil, nil, fmt.Errorf("%w: envelope flags 0x%02x", ErrUnsupported, flags)
	}
	header = make([]byte, si.headerLen())
	copy(header, fixed)
	if _, err := io.ReadFull(src, header[envFixedLen:]); err != nil {
		return nil, nil, nil, truncated(err)
	}
	info = &EnvelopeInfo{
		Suite:     si.id,
		Signed:    flags&flagSigned != 0,
		Recipient: bytes.Clone(header[envFixedLen : envFixedLen+si.hashLen]),
		Epoch:     binary.BigEndian.Uint32(header[envFixedLen+si.hashLen:]),
		ID:        si.hash(labelHeader, header),
	}
	return si, info, header, nil
}

// truncated maps end-of-input errors to ErrTruncated.
func truncated(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return ErrTruncated
	}
	return err
}

// OpenOptions configures State.Open.
type OpenOptions struct {
	// RequireSigned rejects envelopes that are not signed.
	RequireSigned bool

	// TrustedSenders, if not empty, rejects envelopes that are not signed by
	// one of these identities. It implies RequireSigned.
	TrustedSenders []*Identity

	// EpochPolicy, if not nil, is called with the envelope's epoch before any
	// key is derived. A non-nil error aborts the open. Use it to refuse
	// envelopes sealed to epochs that are implausibly far in the future.
	EpochPolicy func(epoch uint32) error
}

// OpenResult describes a successfully opened envelope.
type OpenResult struct {
	// Epoch is the epoch the envelope was sealed to.
	Epoch uint32

	// Size is the length of the plaintext.
	Size uint64

	// ID identifies the envelope (see EnvelopeInfo.ID). Remember the IDs of
	// opened envelopes to detect one being delivered twice.
	ID []byte

	// Sender is the verified signer of the envelope, or nil if the envelope
	// was not signed. Verified means that the signature is valid for this
	// identity; whether that identity is trusted is for the caller to decide
	// (see OpenOptions.TrustedSenders).
	Sender *Identity
}

// Open decrypts the envelope read from src and writes the plaintext to dst.
//
// Plaintext is written to dst as it is decrypted, before the envelope has
// been verified as a whole. If Open returns an error, whatever was written to
// dst MUST be discarded: it may be truncated, and for a signed envelope it
// has not been authenticated as coming from the sender. Only a nil error
// means the plaintext is complete and, if OpenResult.Sender is set, signed by
// that sender.
func (st *State) Open(dst io.Writer, src io.Reader, opts *OpenOptions) (*OpenResult, error) {
	if opts == nil {
		opts = &OpenOptions{}
	}
	requireSigned := opts.RequireSigned || len(opts.TrustedSenders) > 0

	si, info, header, err := readHeader(src)
	if err != nil {
		return nil, err
	}
	id := st.identity
	if si != id.suite || !bytes.Equal(info.Recipient, id.fp) {
		return nil, ErrWrongRecipient
	}
	if uint64(info.Epoch) >= id.Epochs() {
		return nil, ErrEpochRange
	}
	if requireSigned && !info.Signed {
		return nil, ErrNotSigned
	}
	if opts.EpochPolicy != nil {
		if err := opts.EpochPolicy(info.Epoch); err != nil {
			return nil, err
		}
	}

	priv, pkBytes, err := st.epochKeyPair(info.Epoch)
	if err != nil {
		return nil, err
	}
	ekHash := si.epochKeyHash(pkBytes)
	hr, err := hpke.NewRecipient(header[si.headerPrefixLen():], priv, si.kdf, si.aead, si.hpkeInfo(header[:si.headerPrefixLen()], ekHash))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrDecrypt, err)
	}

	var (
		res      = &OpenResult{Epoch: info.Epoch, ID: info.ID}
		digest   = si.newLabeledHash(labelPayload)
		buf      = make([]byte, ChunkSize+tagLen)
		frames   uint64
		seenData bool
		seenLast bool
		sigLen   = si.identityLen() + si.sigLen + tagLen
	)
	defer clear(buf)

	for {
		var fh [frameHdrLen]byte
		if _, err := io.ReadFull(src, fh[:]); err != nil {
			return nil, truncated(err)
		}
		typ := fh[0]
		n := int(binary.BigEndian.Uint32(fh[1:]))

		// Check the frame against the grammar before touching its body:
		//   unsigned:  DATA* LAST
		//   signed:    DATA* LAST SIG
		var ok bool
		switch typ {
		case frameData:
			ok = !seenLast && n == ChunkSize+tagLen
		case frameLast:
			ok = !seenLast && n >= tagLen && n <= ChunkSize+tagLen
		case frameSig:
			ok = seenLast && info.Signed && n == sigLen
		}
		if !ok {
			return nil, fmt.Errorf("%w: unexpected frame (type 0x%02x, length %d)", ErrMalformed, typ, n)
		}
		if typ != frameSig {
			if frames == maxPayloadFrames {
				return nil, fmt.Errorf("%w: too many frames", ErrMalformed)
			}
			frames++
		}
		if n > len(buf) {
			buf = make([]byte, n)
		}
		if _, err := io.ReadFull(src, buf[:n]); err != nil {
			return nil, truncated(err)
		}
		pt, err := hr.Open([]byte{typ}, buf[:n])
		if err != nil {
			return nil, ErrDecrypt
		}

		switch typ {
		case frameData:
			seenData = true
		case frameLast:
			if len(pt) == 0 && seenData {
				return nil, fmt.Errorf("%w: empty final frame after data", ErrMalformed)
			}
			seenLast = true
		case frameSig:
			sender, sig, err := parseIdentityPrefix(pt)
			if err != nil {
				return nil, fmt.Errorf("sender identity: %w", err)
			}
			if sender.suite != si || len(sig) != si.sigLen {
				return nil, fmt.Errorf("%w: sender suite", ErrUnsupported)
			}
			msg := si.envelopeSigMessage(header, ekHash, sender.fp, res.Size, digest.Sum(nil))
			if err := si.verifySig(sender.sigPK, purposeEnvelope, msg, sig); err != nil {
				return nil, fmt.Errorf("%w: envelope signature", ErrSignature)
			}
			if len(opts.TrustedSenders) > 0 {
				trusted := false
				for _, t := range opts.TrustedSenders {
					if sender.Equal(t) {
						trusted = true
						break
					}
				}
				if !trusted {
					return nil, fmt.Errorf("%w: %s", ErrUntrustedSender, sender.FingerprintString())
				}
			}
			res.Sender = sender
		}

		if typ != frameSig {
			digest.Write(pt)
			res.Size += uint64(len(pt))
			if _, err := dst.Write(pt); err != nil {
				clear(pt)
				return nil, err
			}
			clear(pt)
		}

		if (typ == frameLast && !info.Signed) || typ == frameSig {
			break
		}
	}

	// Nothing may follow the final frame.
	var one [1]byte
	switch n, err := io.ReadFull(src, one[:]); {
	case n != 0:
		return nil, fmt.Errorf("%w: data after the final frame", ErrMalformed)
	case err != io.EOF:
		return nil, err
	}
	return res, nil
}
