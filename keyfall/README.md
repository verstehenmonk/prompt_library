# Keyfall

**Forward-secure, hybrid post-quantum sealed envelopes with built-in crypto-shredding.**

Keyfall encrypts files and messages to a recipient's public key such that a ciphertext recorded today stays closed even if, later,

- a quantum computer breaks today's public-key cryptography, **or**
- the recipient's private key is stolen, subpoenaed or leaked.

Post-quantum migration fixes the first. Keyfall also fixes the second: the recipient's decryption keys are split into time **epochs**, and old epochs are **shredded** on a schedule. After that, nobody — not the recipient, not an administrator, not an attacker holding the complete key file — can open what was sealed to them.

> **Status: working reference implementation, written by an AI coding agent and not audited by anyone independent.** Read [docs/SECURITY.md](docs/SECURITY.md) §1 before relying on it.

## What you get

- **One short fingerprint per recipient** commits to every epoch key for the identity's whole life (years). Key directories need not be trusted.
- **Offline, one-shot sealing.** Senders need only public data — no handshake, no server, no prekey service.
- **Forward secrecy for data at rest and in transit.** Stolen key state cannot open anything sealed to an epoch that was already shredded.
- **Retention you can prove.** `keyfall advance -retain 30` makes everything older than 30 epochs permanently unreadable, wherever copies of the ciphertext live. Arbitrary ranges can be shredded or kept (legal hold).
- **Hybrid post-quantum by default:** ML-KEM-768 + X25519 (X-Wing) and ML-DSA-65 + Ed25519. A second suite uses only CNSA 2.0 algorithms: ML-KEM-1024, ML-DSA-87, SHA-384, AES-256.
- **Signed envelopes** with the sender's identity hidden from observers and bound to the one envelope.
- **Streaming** authenticated encryption for files of any size up to 256 TiB; truncation, reordering and splicing are detected.
- **Small private state:** 5.6 kB, growing by tens of bytes as epochs are shredded — fits an HSM, a TPM or a secret manager.
- **No third-party dependencies:** Go standard library only (ML-KEM, ML-DSA, HPKE, X-Wing as shipped in Go 1.27).

## How it works

```
                 root seed (random)                      private state = "cover":
                /                 \                      the few subtree seeds that
           seed                    seed                  still derive live epochs
          /    \                  /    \
       seed    seed            seed    seed              shredding an epoch erases
       /  \    /  \            /  \    /  \              every seed above it
      k0  k1  k2  k3          k4  k5  k6  k7   <- one KEM key pair per epoch
      |   |   |   |           |   |   |   |
      pk0 pk1 pk2 pk3         pk4 pk5 pk6 pk7  <- public keys
        \ /     \ /             \ /     \ /
         h       h               h       h
           \   /                   \   /
             h                       h
                \                 /
                   Merkle root  ----> identity (self-signed) ----> fingerprint
```

- **Private side:** all epoch keys derive from one seed through a binary tree of one-way derivations (HKDF). To shred epoch 2, the state replaces the root by the seeds of the subtrees that do not contain it. What is erased cannot be recomputed.
- **Public side:** a Merkle tree over all epoch public keys. Its root, the schedule and a signature key form the **identity**. An **epoch card** is one public key plus its Merkle path; anyone can check it against the fingerprint.
- **Envelope:** HPKE to the current epoch's key, the header bound into the key schedule, payload in 64 KiB authenticated frames, optional signature inside the encryption.

Details: [docs/SPEC.md](docs/SPEC.md).

## Quick start

Requires Go 1.27 or newer on a Unix-like system.

```sh
go build -o keyfall ./cmd/keyfall
scripts/demo.sh            # the whole story in 30 lines, with a fixed clock
```

### Recipient

```sh
# 4096 daily epochs = 11 years. Keep recipient.state secret; publish the rest.
keyfall keygen -state recipient.state -bundle recipient.bundle
keyfall fingerprint recipient.bundle      # give this to senders out of band

# Daily, from cron or a systemd timer: keep 30 days, shred everything older.
# Keep the job running after the identity has expired, until status shows no live epochs.
keyfall advance -state recipient.state -retain 30

# Open an envelope; the output file appears only if everything verifies.
keyfall open -state recipient.state -in report.kf -out report.pdf
# Require a particular sender: -from takes the sender's bundle, card or identity file.
keyfall open -state recipient.state -in report.kf -out report.pdf -from sender.bundle

keyfall status -state recipient.state     # which epochs can still be opened
```

### Sender

```sh
# The bundle (or a single card) may come from anywhere; -pin makes that safe.
keyfall seal -to recipient.bundle -pin <fingerprint> -in report.pdf -out report.kf

# Signed, so that the recipient knows who sent it. The sender's own identity
# comes from "keyfall keygen" as well; the recipient checks the fingerprint of
# the sender's bundle out of band before passing it to "open -from".
keyfall seal -to recipient.bundle -pin <fingerprint> -sign sender.state -in report.pdf -out report.kf
```

### Commands

| Command | Needs | Purpose |
|---|---|---|
| `keygen` | — | Create an identity: private state file and public bundle. `-suite hybrid\|cnsa2`, `-depth`, `-epoch`. |
| `card` | bundle | Extract the card for one epoch (a few kB) for distribution. |
| `seal` | card or bundle | Encrypt to the recipient's current epoch. `-pin`, `-sign`. |
| `open` | state | Decrypt. `-from`, `-require-signed`, `-max-future`. |
| `advance` | state | Shred epochs older than a retention window. `-dry-run`. |
| `shred` | state | Shred an explicit range of epochs. `-dry-run`. |
| `status` | state | Show live and shredded epochs. |
| `inspect`, `fingerprint` | any file | Describe a Keyfall file; print its identity fingerprint. |

Exit status: `0` success, `1` failure, `2` usage error.

## Library

```go
import "github.com/verstehenmonk/prompt_library/keyfall"

// Recipient, once.
state, bundle, err := keyfall.Generate(keyfall.Params{
	Suite:         keyfall.SuiteHybrid,
	Depth:         12,             // 2^12 epochs
	EpochDuration: 24 * time.Hour, // granularity of forward secrecy
	Start:         time.Now().Truncate(24 * time.Hour),
})
err = keyfall.CreateStateFile("recipient.state", state)
// Publish bundle.Bytes(); hand out state.Identity().FingerprintString() out of band.

// Sender.
bundle, err := keyfall.ParseBundle(raw) // verifies signature and every key
if bundle.Identity().FingerprintString() != pinned { /* refuse */ }
epoch, err := bundle.Identity().EpochAt(time.Now())
card, err := bundle.Card(epoch)
err = keyfall.Seal(dst, src, card, &keyfall.SealOptions{Signer: senderState})

// Recipient.
st, err := keyfall.LoadStateFile("recipient.state")
res, err := st.Open(dst, src, &keyfall.OpenOptions{TrustedSenders: senders})
// On error, discard everything written to dst. res.ID detects replays.

// Retention job: keep the current epoch and the 30 before it. Keep running it
// after the identity has expired, until nothing is live.
err = keyfall.UpdateStateFile("recipient.state", func(st *keyfall.State) error {
	_, err := st.Advance(time.Now(), 30)
	return err
})
```

A complete, tested version of this is `Example` in [example_test.go](example_test.go).

## Sizes

| | Hybrid suite | CNSA 2.0 suite |
|---|---|---|
| Fingerprint | 32 B | 48 B |
| Identity | 5.4 kB | 7.3 kB |
| Epoch card (4096 epochs) | 7.0 kB | 9.5 kB |
| Private state | 5.6 kB + 37 B per cover node | 7.4 kB + 53 B per cover node |
| Envelope overhead, unsigned | 1164 B + 21 B per 64 KiB | 1628 B + 21 B per 64 KiB |
| Envelope overhead, signature | + 8.8 kB | + 12.0 kB |

Performance figures are in [docs/VERIFICATION.md](docs/VERIFICATION.md).

## Repository layout

| Path | Contents |
|---|---|
| `*.go` | The library: suites, key tree, Merkle tree, identity, state, envelope, state file. |
| `cmd/keyfall/` | The command-line tool. |
| `docs/SPEC.md` | Byte-exact format and protocol specification. |
| `docs/SECURITY.md` | Threat model, claims and their assumptions, non-goals, operator requirements, prior art. |
| `docs/VERIFICATION.md` | What was tested, how, and the results. |
| `docs/COMMERCIAL.md` | Product positioning, use cases, packaging, roadmap, pre-sale checklist. |
| `spec/keyfall_ref.py` | Independent Python implementation written from the spec. |
| `spec/crosscheck.py` | Checks the test vectors and Go-Python interoperability. |
| `testdata/vectors.json` | Known-answer test vectors for both suites. |
| `scripts/demo.sh` | End-to-end demonstration. |
| `scripts/fips_check.sh` | Runs the CNSA 2.0 suite in Go's FIPS 140-only mode. |
| `scripts/mutation_test.py` | Mutation testing of the security checks. |

## Verify it yourself

```sh
go vet ./... && go test ./...                      # unit, negative, property, vector and CLI tests
go test -fuzz FuzzOpen -fuzztime 60s -fuzzminimizetime 20x .
python3 scripts/mutation_test.py -j 4              # every weakened check must fail a test
scripts/fips_check.sh                              # CNSA 2.0 suite with only FIPS-approved algorithms
python3 -m venv venv && venv/bin/pip install cryptography kyber-py dilithium-py
venv/bin/python spec/crosscheck.py ./keyfall       # second implementation agrees
```

## Limits you must know

- **No post-compromise security:** a stolen state opens live *and future* epochs. Replace the identity after a suspected compromise.
- **Every copy of the state file is the key.** Backups, snapshots and replicas of it defeat shredding. See [docs/SECURITY.md](docs/SECURITY.md) §7.
- **Overwriting a file is best effort** on SSDs and copy-on-write filesystems.
- **`<state>.lock`, `<state>.new` and `<state>.old` are reserved names.** Anything found under the last two is destroyed by the next update. A `.lock` left by a killed process must be removed by hand.
- **Shredding is irreversible and there is no recovery.** Lose the state, lose the data.
- **X-Wing and HPKE with post-quantum KEMs are still Internet-Drafts.**
- **Not FIPS-validated, not audited.**

## Licence

No licence has been chosen yet; all rights reserved by the repository owner until one is.
