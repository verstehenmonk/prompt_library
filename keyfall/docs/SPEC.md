# Keyfall v1 — Format and Protocol Specification

Status: draft specification of the reference implementation in this repository. It has not been independently reviewed.

Keyfall seals data to a recipient's public key so that it stays confidential against an attacker who records it today and later obtains a quantum computer, the recipient's private state, or both. A recipient's keys are divided into time **epochs**. The public key of every epoch is committed to in advance by one short **identity**. The private keys of past epochs are **shredded** on a schedule, after which envelopes sealed to those epochs cannot be opened by anyone.

This document is sufficient to implement Keyfall. `spec/keyfall_ref.py` is a second implementation written from it.

## 1. Conventions

- `a || b` is concatenation. `u8`, `u16`, `u32`, `u64` are unsigned big-endian integers of that many bits.
- All lengths are in bytes. All encodings are fixed-layout; there is no optional or reorderable field.
- "MUST reject" means the operation fails with an error and produces no other output.
- `Nh` is the hash output length of the suite in use.

## 2. Suites

A suite fixes every algorithm. It is chosen when an identity is created and never negotiated.

| | Suite `0x0001` (hybrid) | Suite `0x0002` (CNSA 2.0) |
|---|---|---|
| Name | `KF1-XWING-MLDSA65-ED25519-SHA256-AES256GCM` | `KF1-MLKEM1024-MLDSA87-SHA384-AES256GCM` |
| KEM | MLKEM768-X25519 ("X-Wing"), HPKE KEM `0x647a` | ML-KEM-1024, HPKE KEM `0x0042` |
| Signature | ML-DSA-65 and Ed25519, both required | ML-DSA-87 |
| Hash `H`, `Nh` | SHA-256, 32 | SHA-384, 48 |
| KDF | HKDF-SHA256, HPKE KDF `0x0001` | HKDF-SHA384, HPKE KDF `0x0002` |
| AEAD | AES-256-GCM, HPKE AEAD `0x0002` | AES-256-GCM, HPKE AEAD `0x0002` |
| Epoch public key `Npk` | 1216 (ML-KEM-768 key 1184, X25519 key 32) | 1568 |
| KEM ciphertext `Nenc` | 1120 (ML-KEM-768 ciphertext 1088, X25519 key 32) | 1568 |
| Signature public key `Nspk` | 1984 (ML-DSA-65 key 1952, Ed25519 key 32) | 2592 |
| Signature `Nsig` | 3373 (ML-DSA-65 signature 3309, Ed25519 signature 64) | 4627 |

Algorithm references: ML-KEM is FIPS 203, ML-DSA is FIPS 204, Ed25519 is RFC 8032, X25519 is RFC 7748, HKDF is RFC 5869, HPKE is RFC 9180, AES-GCM is NIST SP 800-38D. The HPKE KEMs are those of `draft-ietf-hpke-pq`; MLKEM768-X25519 is X-Wing (`draft-connolly-cfrg-xwing-kem`). Both are Internet-Drafts, see section 13.

## 3. Hashing and key derivation

**Labelled hash.** Every hash Keyfall computes is

```
LH(label, parts...) = H( label || 0x00 || u16(suite) || parts... )
```

Labels are ASCII strings without a zero byte. Every use passes only fixed-length parts, optionally followed by one variable-length part, so the input encoding is unambiguous.

**Tree KDF.** With a seed of `Nh` bytes as the pseudorandom key:

```
info(label, height, index) = label || 0x00 || u16(suite) || tree_id || u8(height) || u32(index)
KDF(seed, label, height, index, n) = HKDF-Expand(PRK = seed, info(label, height, index), L = n)
```

`tree_id` is the identity's 16-byte tree identifier (section 7).

## 4. The epoch key tree

An identity with depth `d` (1 ≤ d ≤ 16) has `N = 2^d` epochs, numbered `0 … N-1`.

The private keys of all epochs derive from one root seed through a binary tree. A node is identified by `(height, index)`. The root is `(d, 0)`. The node `(h, i)` has children `(h-1, 2i)` and `(h-1, 2i+1)` and covers the epochs `i·2^h … (i+1)·2^h − 1`. The leaf `(0, e)` belongs to epoch `e`.

```
seed(d, 0)        = Nh uniformly random bytes
seed(h-1, 2i+b)   = KDF(seed(h, i), "Keyfall-v1 tree node", h-1, 2i+b, Nh)      for b in {0, 1}
```

### 4.1 Epoch key pairs

From the leaf seed `L = seed(0, e)`:

```
mlkem_seed = KDF(L, "Keyfall-v1 leaf ML-KEM seed", 0, e, 64)
```

- Suite `0x0002`: the epoch key pair is the ML-KEM-1024 key pair with FIPS 203 seed `d || z = mlkem_seed`. The epoch public key is the encapsulation key.
- Suite `0x0001`: the ML-KEM-768 key pair has seed `d || z = mlkem_seed`. The X25519 private key is `KDF(L, "Keyfall-v1 leaf X25519 key", 0, e, 32)`. The epoch public key is the ML-KEM-768 encapsulation key followed by the X25519 public key.

Note that suite `0x0001` derives the two component keys separately. It does not use the X-Wing 32-byte seed expansion.

### 4.2 The cover and shredding

The private state never stores the tree. It stores a **cover**: a list of nodes `(height, index, seed)`, sorted by first epoch and pairwise disjoint. An epoch is **live** if a cover node covers it; its leaf seed is derived by walking down from that node. Initially the cover is the root alone.

To **shred** the epochs in `[lo, hi)`, process each cover node `n` covering `[a, b)`:

1. If `b ≤ lo` or `a ≥ hi`: keep `n`.
2. Else if `lo ≤ a` and `b ≤ hi`: remove `n` and erase its seed.
3. Else: derive both children of `n`, erase the seed of `n`, and process each child by these rules.

Afterwards no cover node is an ancestor of, or equal to, a shredded leaf. A cover never needs more than `2·d` nodes per contiguous shredded range; shredding a prefix `[0, k)` leaves at most `d` nodes.

Shredding is effective only when every copy of the previous state has been destroyed. See `docs/SECURITY.md`.

### 4.3 Retention window

A retention job with a window of `R` epochs, run at Unix time `t`, shreds `[0, k)` where

```
c = floor((t − start) / epoch_seconds)      if t > start, else 0
k = min(max(c − R, 0), 2^depth)
```

`c` is not capped at the last epoch: the window keeps moving after the identity has expired, so that the final epochs are shredded as well. A job that stops at expiry would keep the last `R` epochs for ever.

## 5. Merkle commitment to the epoch keys

```
leaf(e)     = LH("Keyfall-v1 merkle leaf", tree_id, u32(e), epoch_public_key(e))
node(h, i)  = LH("Keyfall-v1 merkle node", tree_id, u8(h), u32(i), node(h-1, 2i), node(h-1, 2i+1))     for 1 ≤ h ≤ d
node(0, e)  = leaf(e)
root        = node(d, 0)
```

The **proof** for epoch `e` is the `d` sibling hashes on the path from `leaf(e)` to the root, lowest first: `node(0, e xor 1)`, then `node(1, (e>>1) xor 1)`, and so on. It is `d·Nh` bytes.

To verify, set `cur = leaf(e)`, `idx = e`. For `h = 1 … d`: let `sib` be the next proof element; if `idx` is even, `(left, right) = (cur, sib)`, else `(sib, cur)`; then `idx = idx >> 1` and `cur = LH("Keyfall-v1 merkle node", tree_id, u8(h), u32(idx), left, right)`. The proof is valid if `cur = root`.

## 6. Signatures

A signature over `msg` for a purpose is computed over

```
sig_input = "Keyfall-v1 signature" || 0x00 || u16(suite) || u8(purpose) || msg
```

| Purpose | Value |
|---|---|
| Identity self-signature | `0x01` |
| Envelope signature | `0x02` |

- ML-DSA signs `sig_input` directly ("pure" ML-DSA, not HashML-DSA) with an empty context string. Signing SHOULD be hedged.
- Suite `0x0001`: the signature is the ML-DSA-65 signature followed by the Ed25519 (pure, RFC 8032) signature, both over `sig_input`. The public key is the ML-DSA-65 public key followed by the Ed25519 public key. Verification MUST check both and accept only if both are valid.

## 7. Identity

```
identity = tbs || signature

tbs = "KFID"            4
   || u8(1)             version
   || u16(suite)
   || u8(depth)         1 … 16
   || u32(epoch_seconds) ≥ 1
   || u64(start)        Unix seconds of the start of epoch 0, ≤ 2^40
   || tree_id           16 uniformly random bytes
   || root              Nh
   || sig_public_key    Nspk

signature = Sign(purpose 0x01, tbs)     Nsig
```

`tbs` is `36 + Nh + Nspk` bytes: 2052 (suite 1) or 2676 (suite 2). An identity is 5425 or 7303 bytes.

A parser MUST reject an identity with an unknown version or suite, a field out of range, a wrong length, or an invalid signature.

**Fingerprint.** `fingerprint = LH("Keyfall-v1 identity fingerprint", tbs)`, `Nh` bytes, shown in lowercase hexadecimal. It does not cover the signature, so it is the same for every valid encoding of an identity. Two parties holding the same fingerprint agree on the suite, the schedule, the signature key and every epoch key.

**Epoch of a time.** For Unix time `t`: if `t < start` the identity is not yet valid; otherwise `e = floor((t − start) / epoch_seconds)`; if `e ≥ 2^depth` the identity has expired.

## 8. Cards and bundles

A **card** lets a sender seal to one epoch:

```
card = "KFEC" || identity || u32(epoch) || epoch_public_key (Npk) || proof (depth·Nh)
```

To accept a card a sender MUST:

1. Parse and verify the identity (section 7).
2. Check `epoch < 2^depth` and that the length is exact.
3. Check that the epoch public key is a valid key for the suite's KEM (FIPS 203 encapsulation key check).
4. Verify the Merkle proof (section 5).
5. Decide to trust the identity, normally by comparing its fingerprint to one obtained out of band.
6. Check that `epoch` is the epoch it intends to use, normally the epoch of the current time.

Steps 1 to 4 make the source of a card irrelevant: a card from an untrusted directory either verifies against the fingerprint or is rejected.

A **bundle** is the whole public key schedule, from which any card can be produced:

```
bundle = "KFBN" || identity || epoch_public_key(0) || … || epoch_public_key(2^depth − 1)
```

A parser MUST verify the identity and recompute the Merkle root from the keys and compare it with the identity's `root`.

## 9. Private state

```
state = body || LH("Keyfall-v1 state checksum", body)

body = "KFST" || u8(1) || identity
    || mldsa_seed (32)
    || ed25519_seed (32)          suite 0x0001 only
    || u32(node_count)
    || node_count × ( u8(height) || u32(index) || seed (Nh) )
```

The checksum detects accidental corruption only. A parser MUST verify the checksum, the identity, that the signing seeds reproduce the identity's signature public key, and that the nodes are in range, sorted and disjoint.

The state format is private to an implementation; it is specified so that test vectors and audits can cover it.

## 10. Envelope

```
envelope = header || frame || frame || …

header = "KFEV"              4
      || u8(1)               version
      || u16(suite)
      || u8(flags)           bit 0 (0x01): signed; all other bits MUST be zero
      || recipient_fp        Nh, fingerprint of the recipient identity
      || u32(epoch)
      || enc                 Nenc, the KEM ciphertext
```

The header is 1164 bytes (suite 1) or 1628 bytes (suite 2). `header_prefix` is the header without `enc`.

### 10.1 Key schedule

```
ek_hash = LH("Keyfall-v1 epoch key", epoch_public_key)
info    = "Keyfall-v1 HPKE info" || 0x00 || header_prefix || ek_hash
```

The sender runs HPKE `SetupBaseS(epoch_public_key, info)` with the suite's KEM, KDF and AEAD, obtaining `enc` and a context. The recipient runs `SetupBaseR(enc, epoch_private_key, info)`. The whole header is thus bound into the keys: `header_prefix` through `info`, `enc` through the KEM.

### 10.2 Frames

```
frame = u8(type) || u32(n) || ciphertext (n bytes)
ciphertext = ContextSeal(aad = u8(type), plaintext)
```

Frames are sealed in order with the one HPKE context, which numbers them: the nonce of the k-th frame is `base_nonce xor k` as in RFC 9180. `n` is the plaintext length plus the 16-byte tag.

| Type | Value | Plaintext | `n` |
|---|---|---|---|
| DATA | `0x01` | exactly 65536 bytes of payload | 65552 |
| LAST | `0x02` | the final 0 to 65536 bytes of payload | 16 … 65552 |
| SIG | `0x03` | sender identity `||` envelope signature | identity length + `Nsig` + 16 |

Grammar:

```
unsigned envelope (flags = 0x00):   DATA*  LAST
signed envelope   (flags = 0x01):   DATA*  LAST  SIG
```

Nothing may follow the last frame. The LAST frame may be empty only if there is no DATA frame, so every payload has exactly one encoding: `ceil(len / 65536)` frames, or one empty LAST frame for an empty payload.

An envelope MUST NOT contain more than 2^32 DATA and LAST frames in total, which limits a payload to 2^48 bytes. A sender MUST refuse to seal a larger payload. A recipient MUST reject a DATA or LAST frame beyond that count. The SIG frame is not counted.

### 10.3 Envelope signature

```
header_hash    = LH("Keyfall-v1 envelope header", header)
payload_digest = LH("Keyfall-v1 payload", payload)
msg            = header_hash || ek_hash || sender_fp || u64(len(payload)) || payload_digest
signature      = Sign(purpose 0x02, msg)          with the sender's signing key
```

`sender_fp` is the fingerprint of the sender identity carried in the SIG frame. The sender identity MUST use the same suite as the envelope.

The signature is inside the encryption. It covers the recipient, the epoch and the KEM ciphertext through `header_hash`, so it is valid for this envelope only.

`header_hash` also serves as the **envelope identifier**. It is defined for unsigned envelopes too. Every envelope an honest sender seals has a different identifier, because `enc` is fresh. A recipient that must not process an envelope twice remembers the identifiers of the envelopes it has opened; identifiers of epochs that have been shredded can be forgotten.

### 10.4 Sealing

1. Verify the card (section 8). Build `header_prefix`; set the signed flag if signing.
2. Set up the HPKE sender context; append `enc`; write the header.
3. Split the payload into 65536-byte chunks. Seal every chunk but the last as DATA and the last as LAST.
4. If signing: compute the signature of section 10.3 and seal the SIG frame.

### 10.5 Opening

The recipient MUST perform these checks, in this order, and reject on any failure:

1. Magic, version, suite, flags. The suite MUST equal the recipient identity's suite and `recipient_fp` MUST equal its fingerprint.
2. `epoch < 2^depth`. If the caller requires a signature, the signed flag MUST be set. Apply the caller's epoch policy, if any.
3. Derive the epoch key pair. If the epoch is shredded, fail with a distinct, permanent error.
4. Set up the HPKE recipient context.
5. For each frame: check the type and `n` against the grammar and the table above, and the frame count against the limit, **before** reading or decrypting the body; then decrypt with `aad = u8(type)`. A LAST frame with empty plaintext after a DATA frame MUST be rejected.
6. For a SIG frame: parse and verify the sender identity, check its suite, verify the envelope signature, and apply the caller's trusted-sender policy.
7. After the final frame there MUST be no more input.

**Release of plaintext.** An implementation may decrypt in a streaming fashion, but plaintext MUST NOT be treated as authentic or complete, or be released to its final destination, until every step above has succeeded. Until then it may be truncated, and for a signed envelope it is not yet attributed to the sender. The reference command-line tool writes to a temporary file and renames it only on success.

## 11. Sizes

| | Suite 1 | Suite 2 |
|---|---|---|
| Identity | 5425 | 7303 |
| Fingerprint | 32 | 48 |
| Card, depth 12 | 7033 | 9455 |
| Bundle, depth 12 (4096 epochs) | 4.99 MB | 6.43 MB |
| Bundle, depth 16 (65536 epochs) | 79.7 MB | 102.8 MB |
| State, nothing shredded | 5567 | 7445 |
| State, per cover node | 37 | 53 |
| Envelope header | 1164 | 1628 |
| Per frame | 21 | 21 |
| Signature frame | 8819 | 11951 |

An unsigned envelope is `header + 21·frames + len(payload)` bytes.

## 12. Test vectors

`testdata/vectors.json` holds, for each suite, fixed inputs and every value derived from them: all leaf seeds, ML-KEM seeds, X25519 keys, epoch public keys, Merkle leaves, the root, the signature public key, the identity `tbs` and the fingerprint, followed by an identity, a card, a state, a state after shredding, and three envelopes with their plaintexts. Signatures and KEM ciphertexts are randomized, so those objects are checked by verifying and opening them, not by regenerating them.

## 13. Versioning and algorithm agility

- The version byte of every object is `1`. Any change to an encoding or a derivation requires a new version or a new suite.
- New algorithms are added as new suites. Suites are never negotiated and an identity never changes suite, so there is no downgrade path.
- Both suites depend on the IETF Internet-Draft `draft-ietf-hpke-pq`, which defines HPKE KEM `0x647a` (suite `0x0001`) and `0x0042` (suite `0x0002`). Suite `0x0001` also depends on `draft-connolly-cfrg-xwing-kem`. This specification pins their behaviour as implemented by Go 1.27: the X-Wing combiner `SHA3-256(ss_M || ss_X || ct_X || pk_X || 5c2e2f2f5e5c)`, and for KEM `0x0042` the unmodified ML-KEM-1024 shared secret. If the final RFCs differ, new suite identifiers are required. The test vectors detect any drift.
