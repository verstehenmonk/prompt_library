package keyfall

import "errors"

// Sentinel errors. Functions wrap these with detail; test with errors.Is.
var (
	// ErrMalformed reports input that is not a well-formed Keyfall object.
	ErrMalformed = errors.New("keyfall: malformed input")

	// ErrUnsupported reports an unknown version, suite or flag.
	ErrUnsupported = errors.New("keyfall: unsupported version or suite")

	// ErrSignature reports a signature that does not verify.
	ErrSignature = errors.New("keyfall: signature verification failed")

	// ErrParams reports invalid parameters passed to Generate.
	ErrParams = errors.New("keyfall: invalid parameters")

	// ErrProof reports an epoch public key that is not committed to by the
	// identity it is presented with.
	ErrProof = errors.New("keyfall: epoch key is not committed to by the identity")

	// ErrWrongRecipient reports an envelope addressed to another identity.
	ErrWrongRecipient = errors.New("keyfall: envelope is addressed to a different identity")

	// ErrEpochShredded reports that the keys for an epoch have been
	// destroyed. This is permanent.
	ErrEpochShredded = errors.New("keyfall: the keys for this epoch have been shredded")

	// ErrEpochRange reports an epoch outside the identity's schedule.
	ErrEpochRange = errors.New("keyfall: epoch is outside the identity's key schedule")

	// ErrNotYetValid reports a time before the identity's first epoch.
	ErrNotYetValid = errors.New("keyfall: identity is not yet valid at this time")

	// ErrExpired reports a time after the identity's last epoch.
	ErrExpired = errors.New("keyfall: identity has no epochs left at this time")

	// ErrDecrypt reports that an envelope failed authenticated decryption:
	// it was corrupted, tampered with, or sealed to different keys.
	ErrDecrypt = errors.New("keyfall: envelope authentication failed")

	// ErrTruncated reports an envelope that ends before its final frame.
	ErrTruncated = errors.New("keyfall: envelope is truncated")

	// ErrTooLarge reports a payload that exceeds the size limit of one
	// envelope (2^48 bytes).
	ErrTooLarge = errors.New("keyfall: payload is too large for one envelope")

	// ErrNotSigned reports an unsigned envelope where a signature was
	// required.
	ErrNotSigned = errors.New("keyfall: envelope is not signed")

	// ErrUntrustedSender reports a validly signed envelope whose sender is
	// not in the caller's trusted set.
	ErrUntrustedSender = errors.New("keyfall: envelope sender is not trusted")

	// ErrStateLocked reports that another process holds the state lock.
	ErrStateLocked = errors.New("keyfall: state file is locked")
)
