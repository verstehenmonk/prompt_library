# Keyfall — Security Analysis

Scope: what Keyfall v1 claims, the assumptions each claim rests on, what it does not claim, and what an operator must do for the claims to hold. Byte-level details are in [SPEC.md](SPEC.md); the evidence that the code does what the spec says is in [VERIFICATION.md](VERIFICATION.md).

## 1. Status — read this first

- **Not independently audited.** The design, the code and this analysis come from one author: an AI coding agent working at the repository owner's request. No human cryptographer has reviewed them. One automated review pass by a separate reviewer (also an AI agent) was done and its findings fixed ([VERIFICATION.md](VERIFICATION.md) §8); that is not a substitute for an audit by cryptographers. The arguments below are sketches that point at published results; they are not machine-checked or peer-reviewed proofs.
- **No new cryptographic primitive.** Every primitive is a published standard or Internet-Draft, used through the Go standard library. Keyfall's contribution is the composition and the formats.
- **Two building blocks are still Internet-Drafts:** HPKE with post-quantum KEMs (both suites) and X-Wing (suite 1). The suites pin their current behaviour; see SPEC §13.
- **Not a validated cryptographic module.** Using FIPS-validated primitives does not make a product FIPS-validated (§8).
- Do not protect data of real value with it until an independent review has been done (§11 lists what that review should cover).

## 2. The problem

- **Harvest now, decrypt later (HNDL):** an adversary records ciphertext today and waits. A recorded ciphertext can be opened later in exactly two ways:
  1. **The mathematics breaks** — a cryptographically relevant quantum computer (CRQC), or a classical advance, against the public-key algorithm.
  2. **The key leaks** — theft, a breach, insider access, seizure, a court order or coercion, at any time while the key still exists.
- Migrating to post-quantum algorithms addresses (1) only. A long-lived ML-KEM private key still opens every ciphertext ever sent to it, for as long as it exists.
- Keyfall addresses both: hybrid post-quantum encryption for (1), and private keys that **cease to exist on a schedule** for (2).

## 3. Model

### 3.1 Parties

- **Recipient:** holds a private *state*; publishes an *identity* (short), a *bundle* (all epoch public keys) and/or per-epoch *cards*.
- **Sender:** holds only public data and, optionally, its own state for signing.
- **Directory:** any channel that carries cards and bundles. It is untrusted.

### 3.2 Adversary

The adversary may:

- Record, modify, drop, replay and inject every envelope, card and bundle in transit and in storage.
- Run a CRQC at any time. Suite 1 additionally tolerates a break of its post-quantum components alone (ML-KEM, ML-DSA) or of its classical components alone (X25519, Ed25519).
- Obtain the recipient's **complete private state** at some time `T` — every byte of the state file as it exists at `T`.
- Obtain public keys, cards and bundles of all parties, and operate the directory.
- Choose plaintexts and have chosen envelopes opened (chosen-ciphertext setting) outside of the compromise.

The adversary may not:

- Recover state that was destroyed before `T` (this is an operational requirement, §7 — it is the assumption the whole product stands on).
- Read the memory of the recipient or sender during the epochs it attacks.
- Break all components of a suite at once.

### 3.3 Trust anchor

- A sender trusts one value per recipient: the identity **fingerprint** (32 or 48 bytes), obtained out of band.
- A recipient that authenticates senders trusts the senders' fingerprints likewise.
- Nothing else is trusted: not the directory, not the transport, not file names.

## 4. Claims

Each claim lists the assumption it rests on. "Epoch `e` is shredded at time `T`" means: no copy of any state that could derive epoch `e` exists at `T`.

### C1 — Confidentiality against a later quantum adversary

- **Claim:** an envelope reveals nothing about its payload except its length, to an adversary without the epoch private key — including one with a CRQC.
- **Why:**
  - An envelope is HPKE base mode (RFC 9180) under the epoch public key: KEM, then HKDF key schedule, then AES-256-GCM. HPKE base mode is an IND-CCA2 public-key encryption scheme when the KEM is IND-CCA2, the KDF is a PRF and the AEAD is IND-CPA and INT-CTXT (RFC 9180 §9.1; Lipp, "An Analysis of Hybrid Public Key Encryption", ePrint 2020/243, analysed with DHKEM; the underlying KEM-DEM composition argument is generic in the KEM).
  - Suite 2: ML-KEM-1024 is designed for IND-CCA2 at NIST category 5 (FIPS 203).
  - Suite 1: X-Wing is IND-CCA2 if ML-KEM-768 is IND-CCA2 **or** X25519 strong Diffie-Hellman is hard, with SHA3-256 as a random oracle (Barbosa et al., "X-Wing", 2024). A failure of one component does not expose the payload.
- **Residual exposure:** payload length (to the byte), recipient fingerprint, epoch number, suite, and whether the envelope is signed are visible.

### C2 — Forward secrecy against later theft of the recipient's state

- **Claim:** if epoch `e` is shredded at time `T`, an adversary who obtains the complete state at any time `≥ T` — and every public value, and every envelope — learns nothing about payloads sealed to epoch `e`. This holds for any set of shredded epochs, not only prefixes.
- **Why:**
  - Every epoch private key is derived from its leaf seed, and leaf seeds from a binary tree by HKDF-Expand under domain-separated `info` (SPEC §4). HKDF-Expand keyed with a uniform seed of the hash length is HMAC used as a PRF.
  - This is the Goldreich-Goldwasser-Micali construction of a **puncturable PRF** (Boneh-Waters 2013; Boyle-Goldwasser-Ivan 2014; Kiayias et al. 2013): given the seeds of all nodes that are not ancestors of the punctured leaves, the punctured leaf seeds are indistinguishable from random.
  - Shredding (SPEC §4.2) leaves exactly such a set: no remaining node is an ancestor of, or equal to, a shredded leaf. Ancestor seeds are erased as they are split.
  - So in the adversary's view the shredded epochs' key pairs are independent, honestly generated key pairs, and C1 applies to them.
  - Reduction loss: at most a factor polynomial in the number of epochs (≤ 65536), which is absorbed by 256-bit and 384-bit seeds.
- **What the stolen state does open:** every epoch that is still live at `T` — the current epoch, the retention window, and **all future epochs** (§5).

### C3 — Verifiable retention ("crypto-shredding")

- **Claim:** after `advance -retain R` has run at epoch `c`, envelopes sealed to epochs `< c − R` cannot be opened by anyone, including the recipient, its administrators, or a party who compels them.
- **Why:** C2, plus the fact that the sender keeps no key (the KEM encapsulation randomness is discarded after sealing).
- **Consequences:**
  - A retention policy becomes a property of the ciphertext, independent of how many copies of it exist in backups, logs, caches and third-party systems.
  - There is no key escrow and no recovery. This is the feature, and also the risk: see §7.
- **Arbitrary ranges:** `shred -first A -end B` destroys any range `[A, B)` while keeping later and earlier epochs, e.g. to keep one period under legal hold while everything around it expires.

### C4 — Envelope integrity

- **Claim:** `Open` succeeds only on an envelope exactly as some holder of the epoch public key sealed it: no frame can be modified, removed, duplicated, reordered, truncated, appended or moved between envelopes.
- **Why:**
  - Each frame is AEAD-sealed under one HPKE context whose nonce is the frame counter; the frame type is the AAD.
  - Truncation: the final payload frame has its own authenticated type (`LAST`), and the grammar `DATA* LAST [SIG]` is enforced before any frame body is read. An envelope cut at a frame boundary has no `LAST` frame and an attacker cannot make one.
  - Header: the whole header is bound into the key schedule (`info` and the KEM ciphertext), so changing the recipient, epoch, suite or flags — for example clearing the "signed" flag to strip a signature — yields different keys and fails authentication.
  - Canonical encoding: every payload has exactly one frame sequence; `DATA` frames are exactly 64 KiB; an empty `LAST` after `DATA` is rejected.
- **Not claimed:** who sealed it. Anyone who has the public key can seal an unsigned envelope.

### C5 — Sender authentication (signed envelopes)

- **Claim:** if `Open` reports sender `S`, then the holder of `S`'s signing key signed exactly this payload, for exactly this envelope — this recipient, this epoch, this KEM ciphertext.
- **Why:**
  - The signature covers `H(header) || H(epoch key) || sender fingerprint || payload length || H(payload)` under a purpose-separated, suite-separated prefix (SPEC §6, §10.3).
  - ML-DSA (FIPS 204) is designed for strong unforgeability. Suite 1 requires an ML-DSA-65 **and** an Ed25519 signature; forging needs both to fail.
- **Attacks this rules out:**
  - *Surreptitious forwarding* (the classic sign-then-encrypt flaw): a recipient cannot re-encrypt a signed payload to a third party, because the signature names the original header.
  - *Signature stripping or substitution:* the signature frame is inside the encryption and the signed flag is bound into the keys, so a party without the epoch key can neither remove the signature nor replace it with its own to claim authorship.
  - *Cross-protocol reuse:* identity and envelope signatures use different purpose bytes; a signature of one kind is never valid as the other.
  - *Key-compromise impersonation:* stealing a recipient's state does not let the thief forge envelopes from other senders to that recipient.
- **Properties to be aware of:**
  - **Non-repudiation, not deniability.** The recipient can show header, payload and signature to a third party, who can verify them. Do not use signed envelopes where deniability is wanted.
  - **Sender privacy from observers.** The sender identity and signature are encrypted; an observer sees only that the envelope is signed.
  - **Trust is the caller's decision.** A valid signature proves which key signed. `TrustedSenders` / `-from` decides whether that key is acceptable. Without it, `Open` reports the sender and the application must check it.
  - Signing keys are long-lived and are **not** forward-secure: a stolen sender state can sign new envelopes for any epoch.

### C6 — Untrusted key distribution and non-equivocation

- **Claim:** a sender who knows the right fingerprint can obtain cards and bundles from any source; a wrong epoch key is always rejected. A recipient cannot show different key schedules to different senders under one fingerprint.
- **Why:**
  - The fingerprint is a hash of the identity's to-be-signed bytes, which contain the Merkle root over all `2^depth` epoch public keys, the schedule (`start`, `epoch_seconds`, `depth`), the suite and the signature key.
  - A card proves membership of one epoch key by a Merkle path. Leaves and nodes are domain-separated and bind the tree identifier, the height and the position, which excludes leaf/node confusion and reuse of a proof at another position or in another tree.
  - Substituting a key requires a second preimage on the hash; equivocating requires a collision.
- **Consequence:** no online signing key is needed to publish epoch keys. The schedule is fixed at creation. The self-signature on the identity is a proof of possession of the signature key; the trust comes from the fingerprint.

### C7 — No downgrade, no cross-suite confusion

- The suite is fixed in the identity and covered by the fingerprint. It is never negotiated.
- Every hash and KDF input, and every signature input, starts with a label and the suite identifier. An envelope's suite must equal the recipient's; a sender identity's suite must equal the envelope's.

## 5. Non-goals — what Keyfall does not protect

- **Live epochs at the time of compromise.** A stolen state opens the current epoch and everything inside the retention window. Exposure window = epoch length + retention + how late the retention job ran.
- **The future (no post-compromise security).** A stolen state contains the seeds of all future epochs. After a suspected compromise the identity must be replaced; nothing in the protocol heals it. The identity's lifetime (`2^depth` epochs) bounds the damage.
- **A copy of the state made before shredding.** Backups, snapshots, replicas, swap and core dumps of the state file are copies (§7).
- **The endpoints.** Plaintext at the sender, plaintext after opening, and malware on either machine are out of scope.
- **Metadata.** Recipient fingerprint, epoch, suite, signed flag and exact payload length are public. There is no padding and no recipient anonymity.
- **Replay.** A recorded envelope can be delivered again and will open again while its epoch is live. `OpenResult.ID` (a hash of the header, unique per sealing) lets an application remember what it has processed.
- **Availability.** Shredding is irreversible. Loss or corruption of the state file loses every live epoch. An attacker who can make the retention job run early, or who can make a sender use a wrong epoch, can cause data loss but not disclosure.
- **Sender misbehaviour.** A sender chooses the epoch. Sealing to a far-future epoch keeps the envelope openable for longer; a recipient can refuse such envelopes (`EpochPolicy`, `-max-future`) but cannot un-send them.
- **Revocation and rotation.** There is no revocation statement and no automated successor identity in v1.
- **Deniability** (see C5).
- **Side channels and faults.** Constant-time behaviour is inherited from the Go standard library and has not been evaluated here. Memory zeroization is best effort in a garbage-collected runtime.
- **Key commitment.** AES-GCM is not key-committing. With one recipient per envelope this has no known consequence; in signed envelopes the signature commits to the payload. It would matter for a future multi-recipient mode.

## 6. Parameters and bounds

| | Suite 1 (hybrid) | Suite 2 (CNSA 2.0 algorithms) |
|---|---|---|
| KEM | ML-KEM-768 (category 3) + X25519 | ML-KEM-1024 (category 5) |
| Signature | ML-DSA-65 (category 3) + Ed25519 | ML-DSA-87 (category 5) |
| Hash / tree seed | SHA-256 / 256 bits | SHA-384 / 384 bits |
| AEAD | AES-256-GCM | AES-256-GCM |

- **Tree seeds:** 256 or 384 bits; exhaustive search with Grover's algorithm costs at least 2^128 quantum evaluations.
- **Fingerprints and Merkle hashes:** substitution needs a second preimage (2^256 / 2^384 classical work, 2^128 / 2^192 with Grover). Equivocation by the identity's own creator needs a collision (2^128 / 2^192 classical; the known quantum collision algorithms do not beat this once their memory cost is counted).
- **AES-GCM usage:**
  - One fresh key per envelope; nonces are a counter XORed with a secret base nonce and cannot repeat inside an envelope.
  - A frame is at most 4097 AES blocks. An envelope is limited to 2^32 payload frames (2^48 bytes).
  - With the usual birthday bound, an adversary's distinguishing advantage against one envelope of `B` blocks is about `B² / 2^129`: 2^-77 for 1 GiB, 2^-57 for 1 TiB, 2^-41 at the hard limit. Split payloads above 1 TiB.
  - Forgery probability per attempted frame is about 2^-116.
- **Identity lifetime:** `2^depth × epoch` — for example depth 12 with daily epochs is 11.2 years; depth 16 with hourly epochs is 7.5 years.
- **Hedged signing:** ML-DSA signatures use fresh randomness in addition to the key, which limits fault and nonce-related attacks.

## 7. Operator requirements

The claims hold only if these are met. They are the price of keys that really disappear.

1. **Pin fingerprints out of band.** `seal` warns when no `-pin` is given. An unpinned identity is trust-on-first-use.
2. **Run the retention job, and monitor it.** Nothing is shredded until `keyfall advance -retain N` runs. Run it from a scheduler at least once per epoch; alert if it fails or if a state lock is left behind. **Keep it running after the identity has expired**, until `keyfall status` shows no live epochs: the last `N` epochs leave the window only after the end.
3. **Treat every copy of the state file as the key.** The effective retention is
   `key retention + lifetime of the oldest surviving copy of the state`.
   - Exclude the state file from backups, or give its backups a lifetime shorter than one epoch.
   - Keep it off filesystems with snapshots or copy-on-write (ZFS, Btrfs, APFS, LVM snapshots, VM snapshots) and off replicated or versioned object storage.
   - Disable swap and core dumps for processes that load it, or encrypt swap with an ephemeral key.
4. **Know your storage.** The reference implementation overwrites the old state with random bytes before unlinking it. On SSDs, flash translation layers and log-structured or journaling filesystems an overwrite does not guarantee the old blocks are gone. Where that matters, keep the state on a device with a trustworthy secure-erase, or under a key held in an HSM, TPM or KMS that can itself be destroyed (planned, see roadmap in [COMMERCIAL.md](COMMERCIAL.md)).
5. **Never restore an old state.** Restoring from backup resurrects shredded epochs (and is the same hazard as with stateful hash-based signatures). If a restore is unavoidable, treat the identity as compromised with respect to retention.
6. **Keep clocks right.** Senders choose the epoch from their clock; the retention job uses the recipient's clock. Keep at least one epoch of retention to absorb skew, and set `-max-future` on receipt.
7. **Release plaintext only on success.** The library streams plaintext as it decrypts and authenticates the envelope as a whole only at the end. On any error the output must be discarded. The CLI does this (temporary file, renamed on success).
8. **Replace identities** before they expire and immediately after any suspected compromise.
9. **Protect the state file** like any private key: mode `0600` (set by the tool), dedicated account, full-disk encryption. The state file is not passphrase-encrypted in v1.
10. **Do not reuse Keyfall keys** in other protocols.

## 8. Standards and compliance posture

- **FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 197 / SP 800-38D (AES-GCM), FIPS 180-4 (SHA-2), SP 800-56C-style HKDF (RFC 5869):** used unmodified through the Go standard library.
- **Suite 2 uses only algorithms and parameter sets named by CNSA 2.0** (ML-KEM-1024, ML-DSA-87, SHA-384, AES-256) and uses pure ML-DSA, not HashML-DSA. This is an algorithm-selection statement only; it is not a claim of CNSA 2.0 compliance or approval for national security systems.
- **Suite 1** adds X25519 and Ed25519 as a hedge. It matches guidance that favours hybrids during the transition and is not CNSA 2.0 material.
- **HPKE (RFC 9180)** is used in base mode with the KEM identifiers of `draft-ietf-hpke-pq`; **X-Wing** is `draft-connolly-cfrg-xwing-kem`. Both were Internet-Drafts when this was written.
- **FIPS 140-3:** **Keyfall is not validated, and no FIPS claim is made.** What was established here ([VERIFICATION.md](VERIFICATION.md) §6):
  - Suite 2 runs with Go's FIPS 140-only mode switched on (`GODEBUG=fips140=only`), in which the runtime refuses non-approved algorithms. Suite 1 does not: its X25519 is refused, as expected.
  - That mode was exercised with the cryptographic module built into the toolchain, which is not a validated module. Go can be built against a frozen, validated module snapshot (`GOFIPS140=<version>`); the only snapshot shipped with the toolchain used here is v1.0.0, which has no ML-DSA, so Keyfall cannot run on it.
  - A FIPS claim therefore needs a validated module version that includes ML-DSA, on a tested operating environment. A web search during this work indicated that such a version (v1.26.0) has been validated; that was not confirmed from primary sources here.
- **Deterministic key generation from seeds:** FIPS 203 defines ML-KEM key generation from a seed `(d, z)` and expects that seed to come from an approved random bit generator. Keyfall takes only the root seed from the system generator and derives every epoch's `(d, z)` from it with HKDF. Whether that derivation is acceptable inside a validated boundary is a question for a validation laboratory, and is the first thing to settle before any FIPS claim.

## 9. Prior art, and what is new

Keyfall stands on well-known ideas. Stating them plainly:

- **Forward-secure public-key encryption:** Canetti, Halevi, Katz (EUROCRYPT 2003). The trivial scheme — a key pair per period, all public keys published, private keys deleted as time passes — has long been known and is the baseline such work improves on, because its keys grow linearly with the number of periods. **Keyfall is that trivial scheme made practical**, not a new FS-PKE construction.
- **Puncturable encryption / puncturable PRFs:** Green, Miers (S&P 2015); GGM (1986); Boneh-Waters, Boyle-Goldwasser-Ivan, Kiayias et al. (2013-14); forward-secure 0-RTT (Günther, Hale, Jager, Lauer 2017); Bloom-filter encryption (Derler et al. 2018); Boyd, Gellert, "A Modern View on Forward Security".
- **Seed tree plus Merkle root as the public key:** the structure of XMSS and LMS stateful hash-based signatures (RFC 8391, RFC 8554). Keyfall is, structurally, the encryption analogue with time-indexed leaves — and shares their state-management hazard (§7.5).
- **Assured deletion with time-based keys:** Perlman's Ephemerizer (2005), which relies on a trusted third party; crypto-shredding as practised with per-tenant keys in a KMS.
- **Asynchronous forward secrecy with prekeys:** Signal (X3DH, PQXDH), which needs an online server handing out one-time keys.
- **File and message encryption:** OpenPGP, age, HPKE itself — post-quantum variants exist or are in progress; none removes long-term decryption keys on a schedule.
- A brief search during this work also surfaced recent related preprints (an "AFS-KEM" forward-secure KEM, ePrint 2026/2787; cryptographic erasure for agent memory, arXiv 2611.18133). They were not studied in depth.

What we believe is new, **to our knowledge and after a limited literature and product search — not a patent search:**

1. The combination: CHK's trivial FS-PKE with **O(log N) private state** (GGM cover), an **O(1) public commitment** with **O(log N) per-epoch cards** (Merkle), built **only from standardized post-quantum primitives** — no pairings, no lattice HIBE, no new assumptions.
2. **Arbitrary-range shredding** as a retention and legal-hold mechanism on the recipient's key state, usable offline with no third party.
3. A complete, small envelope format around it (streaming, truncation-proof, sign-then-encrypt with envelope binding), specified byte-exactly with a second implementation and test vectors.

It is entirely possible that equivalent constructions exist in the literature or in patents. A prior-art and freedom-to-operate search is a precondition of commercial release.

## 10. Known limitations of the reference implementation

- State file: overwrite-then-unlink is best effort (§7.4); not passphrase-protected.
- State file names: `<state>.lock`, `<state>.new` and `<state>.old` are reserved. A lock file left by a killed process must be removed by hand; until then no update, and therefore no shredding, happens. After a crash in the middle of an update, the previous state can remain under `<state>.old` until the next update, which destroys it.
- The retention job is not hold-aware: `advance` shreds everything older than the window. To keep a range under legal hold, use `shred` with explicit ranges instead.
- Memory: secrets are cleared where the code controls them; the Go runtime may have copied them.
- One recipient per envelope; sender and recipient must use the same suite.
- A bundle for depth 16 is 80 to 103 MB and is verified in full when parsed; use cards for distribution.
- Key generation computes all `2^depth` key pairs (about 0.1 ms each on the test machine) and holds them in memory.
- Unix-like systems only (file permission and rename semantics).
- `Open` in the library releases plaintext before final authentication (§7.7).

## 11. What an independent review should cover

- The forward-secrecy argument (C2), including the tree KDF domain separation and the puncture algorithm.
- The envelope grammar and the signature binding (C4, C5).
- The use of HPKE with deterministic, seed-derived recipient keys.
- State-file handling: crash safety versus assured deletion.
- Side-channel behaviour of the underlying primitives on the target platforms.
- Standards drift: X-Wing and HPKE-PQ as finally published.
- FIPS 140-3 boundary questions (§8).

## 12. Reporting a vulnerability

Report suspected vulnerabilities privately to the repository owner. Do not open a public issue for an unfixed vulnerability.
