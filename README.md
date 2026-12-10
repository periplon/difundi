# Difundi — Post-Quantum Encrypted Digital Asset Sharing

**Difundi** is a security-first Rust web application for sharing digital assets and asset groups with multi-mode expiration, fine-grained recipient access control, post-quantum encryption at rest, tamper-proof post-quantum-signed audit trails, Google OAuth2 authentication, configurable Local/S3 blob storage, configurable multi-provider email notifications, and **zero database dependencies**.

---

## Core Capabilities

- **Post-Quantum Cryptography at Rest & in Audit Proofs (`crates/difundi-crypto`)**
  - Hybrid envelope encryption (`PqEnvelopeV1`, `DFND` header): **ML-KEM-1024 (FIPS 203)** + **X25519** + **HKDF-SHA256** key encapsulation wrapping an ephemeral 256-bit **AES-256-GCM** DEK with entity-bound AAD.
  - Tamper-proof audit entries and downloadable proof bundles signed with **ML-DSA-65 (FIPS 204)** and hash-chained with **SHA-256**.
  - Optional share passphrases hashed with **Argon2id** and verified in constant time (never passed in URLs).
  - Secret memory zeroization (`zeroize::ZeroizeOnDrop`), `0700` data directories, and `0600` master key bootstrap (`keys/master.key.json`).
- **Zero Database — Plain Encrypted Files Only (`crates/difundi-storage`)**
  - Zero SQLite, PostgreSQL, Redis, or embedded DB crates anywhere in the workspace.
  - All entities (users, assets, groups, shares, hashed-filename sessions, OAuth PKCE states, quota overrides, audit entries, captured emails) are stored as plain `.enc` files written via atomic temp-write + `fsync` + `rename` with advisory `fs2` locks.
- **Configurable Blob Storage (`local_fs` or `s3`)**
  - Local encrypted filesystem (`LocalFsBlobStorage`) or AWS S3 / S3-compatible buckets (`S3BlobStorage` with standard `AWS4-HMAC-SHA256` SigV4 signing). Blobs are post-quantum encrypted client-side before upload.
- **Multi-Mode Expiration & Revocation**
  - Explicit expiration time (`expires_at`), scheduled start (`available_from`), total download cap (`max_downloads`, including `1` = Burn-After-Read), per-recipient download cap (`max_downloads_per_recipient`), inactivity timeout (`inactivity_duration_secs`), and instant owner revocation — evaluated with strict logical AND semantics.
- **Recipient Access Control ("Who Can Download")**
  - `PublicLink`, `AuthenticatedAny`, `SpecificEmails`, or `AllowedDomains`, combinable with optional Argon2id passphrase protection.
- **Configurable Quotas & Limits**
  - Configurable maximum single-asset size, maximum asset-group bundle size, default per-user storage quota, and encrypted per-user admin quota overrides.
- **Multi-Provider Email Feedback (`crates/difundi-email`)**
  - Configurable adapters: `smtp` (`lettre`), `resend`, `sendgrid`, `mailgun`, `file_capture` (encrypted on disk for local dev/E2E), and `noop` (safe default).
  - Notifications for share invites (never containing passphrases), download receipts, expiry alerts, and unauthorized access alerts.
- **Google OAuth2 Authentication (`crates/difundi-auth`)**
  - Authorization Code flow with PKCE (`S256`), single-use CSRF `state`, `email_verified` enforcement, and `HttpOnly` / `SameSite=Lax` (+ `Secure` on HTTPS) session cookies.
- **Tamper-Proof Downloadable Audit Log**
  - Sequential append-only hash-chained + ML-DSA-65 signed ledger with live cryptographic chain verification and downloadable Signed JSON Proof Bundles & CSV exports (with formula-injection neutralization).
- **Hexagonal Architecture (Ports & Adapters), SOLID & Clean Architecture**
  - 8-crate Cargo workspace (`difundi-domain`, `difundi-application`, `difundi-crypto`, `difundi-storage`, `difundi-email`, `difundi-auth`, `difundi-web`, `difundi-server`) with `unsafe_code = "forbid"`.
  - See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architecture and API reference.
- **Formal Verification with Verus (`formal/`)**
  - **84 verified proof obligations, 0 errors** under `verus --no-cheating` covering expiration & access control, per-recipient caps, overflow-safe quota enforcement, and 1-based tamper-proof audit chains.

---

## Quick Start

### 1. Configure

Copy the sample configuration and fill in your Google OAuth2 credentials (or override via `DIFUNDI_*` environment variables):

```bash
cp difundi.toml.example difundi.toml
```

### 2. Build & Run

```bash
cargo run --bin difundi-server
```

Open `http://127.0.0.1:8080`.

---

## Verification & Testing

### Rust Unit, Crypto, Storage, Web & Composition Tests

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Verus Formal Verification (`--no-cheating`)

```bash
./formal/verify_all.sh
```

### Playwright End-to-End, S3 SigV4 & WCAG 2.1 AA / Visual Proof Suite

```bash
cargo build --bin difundi-server
cd e2e && npm install && npx playwright test
```

Recorded walkthrough videos, screenshots, and UX/accessibility proofs are generated under `proofs/` and documented in [docs/VISUAL_UX_PROOF.md](docs/VISUAL_UX_PROOF.md).
