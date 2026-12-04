# Keyfall — Commercial Brief

Purpose: how the technology in this repository becomes a product that can be sold. Statements about third parties, regulations and markets are the author's understanding at the time of writing and are marked where they need checking. Prices are proposals to test, not market data. Nothing here is legal advice.

## 1. Positioning

- **One line:** *Encryption whose keys expire — post-quantum sealed envelopes with enforced retention.*
- **The gap:** post-quantum migration replaces the algorithm and keeps the long-lived private key. One stolen, leaked or compelled key still opens the whole archive. Retention policies, meanwhile, are enforced by trying to delete every copy of the data, which no organisation can prove it has done.
- **The product:** seal to a public key that is valid for one epoch; destroy the epoch's private key on schedule. A recorded ciphertext survives neither a quantum computer nor a later key compromise, and "retained for 30 days" becomes a cryptographic fact.
- **Why it sells:** it turns two budget lines that already exist — *post-quantum migration* and *data retention / breach impact reduction* — into one deployable control with a simple story for auditors and boards.

## 2. Problems buyers already have

| Problem | Who owns it | Today's workaround | What Keyfall changes |
|---|---|---|---|
| Harvest-now-decrypt-later exposure of long-lived data | CISO, security architecture | Wait for vendors; PQ TLS only | PQ-hybrid encryption of the data itself, deployable per pipeline |
| A decryption key compromise exposes all history | CISO, incident response | Key rotation (old keys kept "just in case") | Old epochs are gone; blast radius = retention window |
| Proving deletion across backups, logs, replicas, vendors | DPO, compliance, legal | Deletion tickets, best-effort scripts | Shred the key; every copy of the ciphertext dies at once |
| PGP-based file exchange is unmaintainable and not PQ | Integration / platform teams | Keep GPG scripts alive | One binary, fingerprint pinning, signed, PQ, forward-secure |
| Edge devices cannot do handshakes or hold secrets | IoT / OT engineering | Static public key on device | Device holds a fingerprint; seals offline to the current epoch |

## 3. Target customers and first use cases

Ranked by fit with what exists today (CLI + Go library).

1. **Retention-enforced log, telemetry and audit pipelines**
   - Agents seal to the collector's current epoch; the collector keeps `N` days of keys.
   - Buyers: SaaS and fintech/healthtech platforms with contractual or regulatory retention limits; security teams shipping sensitive logs to third-party stores.
   - Why first: senders are many and dumb, the recipient is one service, retention is already a written requirement.
2. **B2B file exchange (PGP replacement)**
   - Batch files between banks, processors, insurers, suppliers and agencies; signed, pinned, forward-secure.
   - Buyers: financial services operations, government suppliers facing PQ mandates.
3. **Backups and exports with a sunset**
   - Monthly epochs; an export sealed in March 2027 is unreadable after its retention date without any deletion job touching the storage.
4. **Secure intake**
   - Vulnerability reports, whistleblowing, KYC and medical document upload: a public key on a web page, forward secrecy for the mailbox. Needs the browser SDK (roadmap).
5. **Edge / IoT / OT store-and-forward**
   - Intermittent links, no handshake, device compromise reveals nothing about past uploads (devices hold no decryption key at all).
6. **Event streams and AI data**
   - Payload encryption for queues where key retention equals topic retention; expiring prompt, transcript and agent-memory stores.

Poor fit: interactive messaging (use MLS/Signal), data that must be searchable in place, anything needing indefinite retention with no expiry.

## 4. Why now

- NIST's FIPS 203 and FIPS 204 (ML-KEM, ML-DSA) were published in August 2024; mainstream language runtimes now ship them (Go's standard library provides everything Keyfall uses).
- NIST IR 8547 sets the transition timeline: quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035 *(check the current final text)*.
- NSA's CNSA 2.0 names ML-KEM-1024 and ML-DSA-87 for national security systems, with acquisition milestones starting in 2027 *(check the current FAQ)*.
- Regulators and insurers increasingly ask for a cryptographic inventory and a migration plan; "what about data already captured?" is the question a plan cannot answer without forward secrecy.

## 5. Product and packaging

### 5.1 What exists (this repository)

- Library and CLI, two suites, specification, second implementation, test vectors, verification report.
- Enough for a design-partner pilot in a pipeline or a file-exchange flow.

### 5.2 What a paying customer needs on top

| Tier | Contents | Buyer |
|---|---|---|
| **Core** (source-available or open source — owner's decision) | Library, CLI, spec, test vectors | Developers; builds trust — cryptography buyers expect to read the source |
| **Enterprise** | Hardware-backed state (PKCS#11 HSM, TPM, cloud KMS) so shredding is real on any storage; key directory with transparency log; retention policy engine; **signed shred receipts** for auditors; legal-hold workflow; fleet monitoring and alerting; SSO/RBAC; SDKs (Java, Python, Rust, JS/WASM); connectors (S3, Kafka, OpenTelemetry/Fluent Bit, SFTP gateways) | Platform and security teams |
| **Assurance** | Audit reports, formal model, FIPS-validated-module builds, long-term support branches, standards-drift guarantees | Regulated and public-sector buyers |
| **Services** | Migration from PGP, retention design, pilot support | All |

### 5.3 Pricing — proposals to test in discovery

- **Metric:** recipient identities under management (the unit that carries risk and value), with volume tiers; senders free. Alternatives to test: per protected pipeline, or per node for agents.
- **Shape:** free Core → annual Enterprise subscription with a platform fee plus identity tiers → Assurance as an add-on.
- **Anchors:** customers will compare with their KMS/HSM line items and with secrets-management subscriptions, not with free PGP.
- **Not yet known:** willingness to pay, the right metric, deal size. Ten to fifteen discovery conversations per beachhead should come before any price list.

## 6. Alternatives and how Keyfall differs

Descriptions of other products are general and should be re-checked before use in sales material.

| Alternative | Strength | Gap Keyfall fills |
|---|---|---|
| OpenPGP / GnuPG, age, HPKE libraries | Ubiquitous, simple, offline | Long-lived decryption keys: no forward secrecy at rest, no retention enforcement; PQ support is recent or pending |
| Cloud KMS / Vault envelope encryption + key deletion | Mature, audited, hardware-backed crypto-shredding | Symmetric and online: every sender must reach the KMS or hold a secret; per-period keys must be managed by hand; deletion is an administrative action with waiting periods |
| Signal protocol, MLS | Strong forward secrecy and post-compromise security | Interactive, session-based; built for messaging, not for files, pipelines and one-way senders |
| PQC migration platforms (inventory, crypto-agility, PQ TLS/VPN) | Address transport and discovery | Do not make captured ciphertext unreadable after a later key compromise |
| Data-deletion tooling | Finds and deletes copies | Cannot prove completeness; Keyfall makes completeness unnecessary |

**Honest view of defensibility**

- The cryptography is public and the construction is simple; a capable vendor could reproduce it.
- Durable advantages would have to come from: assurance (audits, formal analysis, validated builds), hardware and platform integrations, operational tooling (receipts, legal hold, monitoring), an open specification others adopt, and being first with a credible implementation.
- Patent protection is uncertain, for three reasons:
  - The building blocks are published prior art ([SECURITY.md](SECURITY.md) §9).
  - **This repository is public.** Committing the design to it is a public disclosure. Many patent systems require that an invention was not public before filing; some allow the inventor a limited grace period after their own disclosure. Which applies, and for how long, is a question for a patent attorney — **if patents matter, ask one promptly; the clock started with the first push.**
  - The design and code were produced by an AI system at the owner's direction. Inventorship and copyright in AI-assisted work are treated differently between jurisdictions and are unsettled in several; this affects both patenting and how strongly a source-available licence can be enforced.

## 7. Compliance mapping

| Requirement | How Keyfall helps | Caveat |
|---|---|---|
| NIST IR 8547 transition | Both suites use ML-KEM and ML-DSA; suite 1 is a hybrid | Protocol-level standards used by suite 1 are still drafts |
| CNSA 2.0 algorithm set | Suite 2: ML-KEM-1024, ML-DSA-87 (pure), SHA-384, AES-256 | Algorithm selection only; national security use requires approved, validated products |
| FIPS 140-3 | Built entirely on the Go Cryptographic Module; suite 2 passes its tests in Go's FIPS 140-only mode | Keyfall is not validated; a validated module version that includes ML-DSA is required (the v1.0.0 snapshot has none); suite 1 includes non-approved components; seed-derived key generation needs a laboratory's opinion |
| GDPR Art. 5(1)(e) storage limitation, Art. 17 erasure, Art. 25, Art. 32 | Retention enforced by key destruction across all copies; reduced breach impact | Whether cryptographic erasure satisfies erasure in a given case is a legal assessment |
| NIST SP 800-88 cryptographic erase | Same principle: sanitise by destroying the key | Requires the key itself to be reliably destroyed — hence hardware-backed state |
| Sector retention rules (finance, health, payments) | Retention windows per identity; ranges can be held | Minimum-retention duties also exist: shredding too early is a violation |

## 8. Risks

| Risk | Mitigation |
|---|---|
| **"Custom crypto" scepticism** | No new primitives; published spec; two implementations; commission an independent audit and a formal model before general availability |
| **Irreversible data loss at a customer** | Dry-run by default in tooling, staged shredding with alerts, clear contractual terms, hardware-backed state with access control |
| **Unlawful destruction (legal hold, minimum retention)** | Arbitrary epoch ranges can already be kept or shredded; a hold-aware policy engine that refuses to shred held ranges is planned; customers need counsel sign-off on retention schedules |
| **Shredding is only as good as the storage** | Enterprise tier anchors erasure in HSM/TPM/KMS; documentation is explicit about software-only limits |
| **Prior art or third-party patents** | Freedom-to-operate search before launch |
| **Ownership of AI-assisted work** (patent inventorship, copyright in generated code and text) | Legal advice before choosing a licence or filing; compete on assurance, integrations and service rather than on exclusivity of the code |
| **Standards drift (X-Wing, HPKE-PQ)** | Suites are versioned and never negotiated; test vectors catch drift; suite 2 avoids X-Wing |
| **Fast followers** | Assurance, integrations and an adopted open format |
| **Export controls** | Encryption software is controlled in many jurisdictions; obtain classification before distribution |
| **Stateful recipients are operationally unusual** | Same class of problem as HSM-held stateful signature keys; managed service and hardware backing remove it from the customer |

## 9. Roadmap

| Stage | Items |
|---|---|
| **v1.1 — make the claim hardware-true** | State wrapped by HSM / TPM / cloud KMS keys that are rotated and destroyed on each advance; passphrase-protected state; signed shred receipts; successor-identity and revocation statements; Windows support |
| **v1.2 — reach** | Multi-recipient envelopes (with a key-committing AEAD); optional length padding; SDKs for Java, Python, Rust, JS/WASM; connectors for S3, Kafka, OpenTelemetry, Fluent Bit |
| **v2 — scale and assurance** | Threshold custody of the state (k-of-n); identity transparency log; a third suite on a different hardness assumption (for example HQC once standardised); formal verification; Internet-Draft of the format |
| **Continuous** | Independent audits, fuzzing in CI, tracking of the X-Wing and HPKE-PQ RFCs |

## 10. Before the first sale

1. **Independent security audit** of design and code; publish the report.
2. **Prior-art and freedom-to-operate search**; take advice on patents now, because this repository is public and the design is therefore already disclosed (§6).
3. **Trademark clearance** for the name "Keyfall" (working name; not checked).
4. **Licence decision** for the core (none is set in this repository).
5. **Hardware-backed state** (roadmap v1.1) — without it the erasure claim depends on the customer's storage.
6. **FIPS strategy:** build against a validated Go Cryptographic Module version that includes ML-DSA; obtain a laboratory's view on seed-derived key generation; decide whether suite 1 is offered to FIPS-bound customers.
7. **Export classification** and customer terms covering irreversible deletion.
8. **Release engineering:** signed, reproducible builds, SBOM, vulnerability disclosure policy, supported-version policy.
9. **Two design partners** per beachhead (pipeline retention; file exchange) with written success criteria.

## 11. Go-to-market sketch

- **Beachheads:** (1) retention-enforced log and telemetry pipelines in regulated SaaS; (2) PGP replacement in financial-services file exchange.
- **Pilot:** two weeks, CLI in one pipeline, success = sealed volume, retention job running, an auditor-readable shred report.
- **Credibility:** open specification and test vectors, the audit report, conference and standards-body presence.
- **Expansion:** from one pipeline to a key directory for the organisation; from software state to hardware-backed state; from Core to Assurance for regulated units.
