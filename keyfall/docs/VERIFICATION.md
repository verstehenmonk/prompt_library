# Keyfall — Verification Report

What was checked, how, and what came out — including what was found and fixed along the way, and what was **not** checked. Every command below can be re-run from the `keyfall/` directory.

- **Date of the final run:** 2026-12-04
- **Toolchain:** Go 1.27.4, linux/amd64
- **Machine:** 4 virtual cores (Intel Xeon, 2.3 GHz), 15 GB RAM
- **Code under test:** 2,144 lines of library, 900 lines of CLI, 4,217 lines of tests, 544 lines of independent Python reference
- **Sources under test:** the Go sources as of commit `3b96ceb`; later commits change only the mutation script and this report

## 1. Summary

| # | Check | Command | Result |
|---|---|---|---|
| 1 | Formatting, static analysis | `gofmt -l .`, `go vet ./...` | clean |
| 2 | Test suite | `go test -count=1 ./...` | **pass**: 69 tests, 6 fuzz targets on their 25 seed inputs, 1 example; 0 failures, 0 skips |
| 3 | Race detector | `go test -race -count=1 ./...` | **pass**, no race reported |
| 4 | Known-answer vectors | `TestVectors` (part of 2) | pass, both suites |
| 5 | Second implementation | `spec/crosscheck.py` | **pass**: 664 checks |
| 6 | Fuzzing | 6 targets × 60 s | **no failure** in 18 million executions |
| 7 | Mutation testing | `scripts/mutation_test.py` | **98 of 98** mutants killed |
| 8 | FIPS 140-only mode | `scripts/fips_check.sh` | **pass** for suite 2: library tests and CLI life cycle (§6); suite 1 is refused in this mode, as expected |
| 9 | Independent review | two automated reviewers | no cryptographic findings; 11 implementation findings, all fixed (§8) |
| 10 | End-to-end demo | `scripts/demo.sh` | pass |
| 11 | Cross-compilation | `go build ./... && go vet ./...` with `GOOS`/`GOARCH` set for darwin, freebsd and windows on amd64, and linux and darwin on arm64 | builds and vets; **not run** on those platforms |

## 2. Test suite

`go test ./...` covers, for both suites unless a test needs only one:

- **Key tree** (`tree_test.go`)
  - Every leaf seed against an independent derivation written directly on HMAC.
  - Random puncture sequences on a depth-7 tree, compared with a naive model after every step: live set, order, disjointness.
  - Empty, full, repeated and out-of-range ranges; seeds removed from the cover are zeroed, not just dropped; deriving a leaf does not disturb the cover; structural validation of a cover.
- **Merkle tree** (`merkle_test.go`)
  - Leaf hashes and root against an independent re-implementation; every proof of every leaf verifies.
  - A proof does not verify at any other index or for another leaf; any single bit flip in a proof is detected; wrong root, tree ID, depth, and short or over-long proofs are rejected.
  - Leaf hashes cannot be confused with node hashes and depend on every input, including the suite.
- **Identity, card, bundle** (`identity_test.go`)
  - Round trips and exact sizes; **every byte** of an identity and of a card flipped in turn — all rejected.
  - Identities re-signed with out-of-range fields are rejected although their signature is valid; an envelope-purpose signature is not accepted as an identity signature.
  - Bundles: a flipped byte in any epoch key, two swapped keys, another identity's keys, truncation and trailing bytes are all rejected. No object parses as another kind of object.
  - Epoch arithmetic at every boundary; the retention window, including after expiry and at the limits of `time.Time`; `EpochStart` cannot overflow.
- **Envelope** (`envelope_test.go`)
  - Round trips at 9 payload sizes around the frame boundaries (0 bytes to 5 frames), signed and unsigned; exact wire length and frame sequence; sealing is randomized.
  - **Every byte** of signed and unsigned envelopes flipped in turn (two bit positions each) — all rejected. **Every truncation length** — all rejected as truncated. Truncation at each frame boundary of a multi-frame envelope: whatever was released before the error is a prefix of the plaintext.
  - Frame manipulation with valid ciphertext: reorder, drop, duplicate, relabel a data frame as final to disguise truncation, with and without clearing the signed flag.
  - 20 grammar violations built with a real HPKE context, which only the legitimate sender could produce and only the grammar check can reject — including signed variants whose signature is valid for the bytes received.
  - Header binding: each header field changed in turn; declared frame lengths are validated before anything is allocated or decrypted.
  - Ten signature-forgery attempts by an attacker who can seal but lacks the victim's key: wrong key under the victim's name; the victim's genuine signature replayed on a new payload, on the same payload in a new envelope, and to another recipient (surreptitious forwarding); identity swapped after honest signing; wrong payload and wrong length; a signature of the other purpose; a corrupt sender identity; signature stripped; signature frame grafted from another envelope.
  - Sender policy, epoch policy, cross-suite rejection, sender identity of another suite, the frame-count limit on both sides, the envelope ID.
  - Readers that fragment their data arbitrarily; I/O errors propagate; nothing is released when the first frame fails.
- **State** (`state_test.go`)
  - Round trip; **every byte** of a state flipped in turn — all rejected; states modified and given a correct checksum, so that only the semantic checks can reject them.
  - **Forward secrecy, the central test:** an identity is generated from a known root seed and some epochs are shredded. The serialized state must then contain none of the secrets from which a shredded epoch's key could be recomputed — no ancestor seed, leaf seed, ML-KEM seed or X25519 key — and must still open envelopes of the live epochs and no others.
  - The retention job: shreds exactly what is older than the window, is idempotent, and finishes after expiry.
  - State file: exclusive lock; a failed update leaves the file untouched; the old contents are overwritten on disk (observed through a hard link); leftovers of a crashed update are destroyed; a crash before the switch does not destroy the state; updates through a symbolic link; reserved names that are links are not followed; readers concurrent with updates.
- **CLI** (`cmd/keyfall/*_test.go`)
  - Full life cycle for both suites; pinning, stale cards, unsigned and untrusted senders, `-max-future`, refusal to overwrite, dry runs, locked state, expiry, usage errors.
  - Output appears only after full verification; an interrupted `open` (SIGINT and SIGTERM, run as a separate process) leaves no plaintext behind.
  - A failed update reports no shred; a failed `keygen` leaves no files; `keygen` syncs the public files and their directory entry before it creates the private state; file modes under three umasks; schedules longer than 292 years print correct dates.

## 3. Known-answer vectors

- `testdata/vectors.json`: for each suite, fixed seeds and every value derived from them — all leaf seeds, ML-KEM seeds, X25519 keys, epoch public keys, Merkle leaves, root, signature public key, identity bytes and fingerprint — plus an identity, a card, a state before and after shredding, and three envelopes.
- `TestVectors` recomputes every deterministic value and verifies and opens every stored object.
- Purpose: any change in the Go standard library's ML-KEM, ML-DSA, HPKE or X-Wing behaviour, or in Keyfall's derivations, fails this test.

## 4. Second implementation

- `spec/keyfall_ref.py` was written from `docs/SPEC.md`, not from the Go code. It uses different primitive implementations: `kyber-py` (ML-KEM), `dilithium-py` (ML-DSA), `cryptography` (X25519, Ed25519, AES-GCM), and its own HKDF, HPKE key schedule and X-Wing combiner.
- `spec/crosscheck.py`:
  - **Part 1** recomputes the test vectors in Python and opens the stored envelopes.
  - **Part 2** runs the Go CLI and the Python reference against each other in both directions: keys, cards, signed and unsigned envelopes at several sizes, envelope IDs, rejection of forged and corrupted envelopes, shredded epochs.
- **Result:** part 1, 164 checks; part 2, 500 checks; all pass.
- **Sensitivity** (one-off experiment, not scripted): nine deliberate deviations from the spec were introduced into the Python reference one at a time (a label, a byte order, an `info` field, the combiner constant, and so on). The cross-check failed for each of the nine.
- **Limit:** both implementations have the same author (an AI coding agent). Agreement shows that the Go code implements the written spec; it does not show that the spec is right.

## 5. Fuzzing

Native Go fuzzing, 60 s per target on 4 cores, seeded with valid objects of both suites (25 seed inputs in all):

| Target | Property | Executions | Result |
|---|---|---|---|
| `FuzzParseIdentity` | an accepted identity re-encodes to its input | 1.8 million | no failure |
| `FuzzParseCard` | an accepted card re-encodes to its input | 1.4 million | no failure |
| `FuzzParseBundle` | an accepted bundle re-encodes to its input | 1.8 million | no failure |
| `FuzzParseState` | an accepted state re-encodes to its input | 1.7 million | no failure |
| `FuzzOpen` | no success with a plaintext that was not sealed | 5.4 million | no failure |
| `FuzzReadEnvelopeInfo` | no crash; either a result or an error | 6.0 million | no failure |

- Parser targets require that anything accepted re-encodes to exactly its input.
- `FuzzOpen` requires that `Open` never reports success with a plaintext that was not sealed, and never returns a result together with an error.
- These are short runs. A release process should fuzz continuously.

## 6. FIPS 140-only mode

`scripts/fips_check.sh` sets `GODEBUG=fips140=only`, in which the Go runtime refuses every algorithm and parameter set that is not FIPS-approved, and then:

- Runs the library tests restricted to suite 2 (`KEYFALL_TEST_SUITES=cnsa2 go test -run '^(Test|Fuzz)' .`) — **pass**: all 54 library tests that apply to suite 2, and the 6 fuzz targets on their seed inputs.
  - Skipped, because they need the hybrid suite: `TestCrossSuite`, `TestSenderOfOtherSuite`, and the hybrid half of `TestVectors`.
  - The `-run` filter leaves out the package example, which uses the default hybrid suite.
- Runs a CLI life cycle with `-suite cnsa2` — key generation, signed seal, open with a required sender, shred, refusal to open — **pass**.
- Checks that the hybrid suite is refused — **refused**: `crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode`.

Also tried:

- `GODEBUG=fips140=only go test .` with both suites: **fails as expected**, with the same X25519 message. Suite 1 cannot run in that mode.
- `GOFIPS140=v1.0.0` (the only frozen module snapshot shipped with this toolchain): **does not work** — `mldsa: unavailable in FIPS 140-3 Go Cryptographic Module v1.0.0`.

What this does and does not show:

- It shows that suite 2 uses only algorithms the Go runtime treats as approved, with approved parameters.
- It was run on the module built into the toolchain, which is not a validated module. It is not evidence of FIPS 140-3 compliance. See [SECURITY.md](SECURITY.md) §8.

## 7. Mutation testing

- `scripts/mutation_test.py` applies 98 single changes ("mutants"), each of which disables or weakens one security check or derivation — for example "envelope signature is not verified", "frame type is not authenticated", "removed seeds are not erased", "crash recovery overwrites the live state" — and runs the whole test suite against each.
- A mutant that still passes marks a check no test exercises.
- **Final result:** **98 of 98 mutants killed** — every weakened check makes at least one test fail.
- **What it found on the way** (all fixed by adding tests; none was a defect in the product code):
  - A signature frame taking the place of the final frame was not tested.
  - A sender identity of another suite was tested only for "some error", not for the right one.
  - Over-long Merkle proofs were not tested directly.
  - Truncation disguised by relabelling a data frame as final was not tested (found while writing the mutants).
- **A slip in the suite itself:** one mutant kept the text of a comparison that a later fix had rewritten, so it matched nothing and was reported as invalid in the first full run on the final tree. Its pattern was corrected and the whole suite was run again; the result above is from that run.

## 8. Independent review

A separate reviewer — an AI agent given the specification and code but none of the author's reasoning, with instructions to find real defects and reproduce them — read every source file and the relevant Go standard-library sources. It is not a human audit, and no human has reviewed the design or the code.

- **Cryptographic and protocol design, parsers, spec-versus-code:** no defect found. The reviewer re-derived every size in the spec and checked envelope grammar, header and signature binding, domain separation, Merkle proofs, puncturing and its error paths, and aliasing of secret buffers.
- **Implementation findings, all fixed, each with a regression test and a mutant:**

| # | Severity | Finding | Fix |
|---|---|---|---|
| 1 | high | `advance` froze the retention window at the identity's end: the last `retain` epochs were never shredded after expiry | Window keeps moving after expiry (`Identity.RetentionStart`, `State.Advance`); SPEC §4.3 |
| 2 | high impact, low likelihood | A crash between two steps of a state update made the next update overwrite the live state file through its second name | Crash recovery distinguishes "before the switch" from "after" |
| 3 | medium | Updating through a symbolic link replaced the link and stranded the real file | Updates resolve the link first; lock belongs to the real file |
| 4 | low-medium | A reader racing an update could read a half-overwritten file and report corruption | Reader retries when the file was replaced under it |
| 5 | low | "shredded N epochs" was printed before the new state was on disk | Reported after the update has succeeded |
| 6 | low | An interrupted `open` left its temporary plaintext file; an interrupted update left its lock | Temporary file removed on SIGINT/SIGTERM; updates run to completion before a signal is honoured |
| 7 | low | Dates overflowed for schedules longer than 292 years | Seconds arithmetic; `EpochStart` saturates |
| 8 | low | Reserved names next to the state file were followed if they were symbolic links | Only regular files are overwritten; links are removed |
| 9 | low | A failed directory sync was ignored before the old state was overwritten | Only "not supported" is tolerated |
| 10 | minor | `-max-future` overflow; output modes ignored the umask; failed `keygen` left files; a spec sentence about drafts | Fixed |

- Findings 1 and 2 were also found independently by the author while the review was running.
- **A second automated reviewer** — a code-review bot from another vendor, run on the pull request — reported one further finding (low): `keygen` wrote the public bundle without syncing it before it created the private state, so a crash just after key generation could leave a durable state whose bundle never reached the disk. Fixed: the public files and their directory entry are synced first; regression test and three mutants.

## 9. Performance

`go test -run '^$' -bench . -benchtime 2s` on the machine above. Indicative only.

| Operation | Hybrid suite | CNSA 2.0 suite |
|---|---|---|
| Key generation, 4096 epochs | 125 ms (31 µs per epoch) | 139 ms (34 µs per epoch) |
| Verify an epoch card (4096 epochs) | 0.23 ms | 0.32 ms |
| Seal 1 KiB | 0.14 ms | 0.09 ms |
| Seal 1 KiB, signed | 0.69 ms | 0.74 ms |
| Open 1 KiB | 0.21 ms | 0.20 ms |
| Open 1 KiB, signed | 0.60 ms | 0.72 ms |
| Seal 16 MiB | 1030 MB/s | 534 MB/s |
| Open 16 MiB | 1007 MB/s | 522 MB/s |
| Retention step (parse state, shred, serialize) | 0.47 ms | 0.63 ms |

- Bulk throughput is one core; the difference between the suites is SHA-256 versus SHA-384 for the payload digest.
- Opening is dominated by deriving the epoch key from the tree (at most `depth` HKDF calls plus one KEM key generation).

## 10. What was not verified

- **No human cryptographic audit** and no formal or machine-checked proof.
- **No side-channel or fault analysis.** Constant-time behaviour is inherited from the Go standard library.
- **The primitives themselves** (ML-KEM, ML-DSA, HPKE, X-Wing, AES-GCM, SHA-2/3 in the Go standard library) are assumed correct; they are cross-checked only as far as the Python reference uses different implementations.
- **No interoperability test with a third-party X-Wing or HPKE-PQ implementation** other than the Python reference.
- **Crash safety** was tested by constructing the on-disk layouts a crash would leave, not by cutting power.
- **Assured deletion** was tested at the file level (the old inode's bytes are overwritten). What the storage device keeps is outside what software can test.
- **Other platforms:** the code cross-compiles for macOS, FreeBSD, Windows and arm64 but was run only on linux/amd64. Windows is not supported.
- **Long fuzzing campaigns, load tests, and large payloads** (beyond 16 MiB) were not run.
- **Standards and regulatory statements** in the other documents rest partly on web searches made during this work and should be re-checked against primary sources.
