# Distribuk — Post-Quantum Encrypted Digital Asset Sharing

[![Deploy to Fly.io](docs/assets/deploy-to-fly.svg)](https://github.com/periplon/distribuk/actions/workflows/fly-deploy.yml)

**Distribuk** is a security-first Rust web application for sharing digital assets and asset groups with multi-mode expiration, fine-grained recipient access control, post-quantum encryption at rest, tamper-proof post-quantum-signed audit trails, Google OAuth2 authentication, configurable Local/S3 blob storage, configurable multi-provider email notifications, and **zero database dependencies**.

---

## Core Capabilities

- **Post-Quantum Cryptography at Rest & in Audit Proofs (`crates/distribuk-crypto`)**
  - Hybrid envelope encryption (`PqEnvelopeV1`, `DSTB` header): **ML-KEM-1024 (FIPS 203)** + **X25519** + **HKDF-SHA256** key encapsulation wrapping an ephemeral 256-bit **AES-256-GCM** DEK with entity-bound AAD.
  - Tamper-proof audit entries and downloadable proof bundles signed with **ML-DSA-65 (FIPS 204)** and hash-chained with **SHA-256**.
  - Optional share passphrases hashed with **Argon2id** and verified in constant time (never passed in URLs).
  - Secret memory zeroization (`zeroize::ZeroizeOnDrop`), `0700` data directories, and `0600` master key bootstrap (`keys/master.key.json`).
- **Zero Database — Plain Encrypted Files Only (`crates/distribuk-storage`)**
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
- **Multi-Provider Email Feedback (`crates/distribuk-email`)**
  - Configurable adapters: `smtp` (`lettre`), `resend`, `sendgrid`, `mailgun`, `file_capture` (encrypted on disk for local dev/E2E), and `noop` (safe default).
  - Notifications for share invites (never containing passphrases), download receipts, expiry alerts, and unauthorized access alerts.
- **Google OAuth2 Authentication (`crates/distribuk-auth`)**
  - Authorization Code flow with PKCE (`S256`), single-use CSRF `state`, `email_verified` enforcement, and `HttpOnly` / `SameSite=Lax` (+ `Secure` on HTTPS) session cookies.
- **Tamper-Proof Downloadable Audit Log with Optional S3/Tigris Hot/Cold Archival**
  - Sequential append-only hash-chained + ML-DSA-65 signed ledger with live fast (`GET /api/audit/verify`) and deep end-to-end S3 (`?deep=true`) cryptographic chain verification, optional bounded local retention (`DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS=7|30`) sealing older segments into immutable PQ-encrypted S3/Tigris objects (with `If-None-Match: *`, `X-Tigris-Consistent: true`, and optional S3 Object Lock), and downloadable Signed JSON Proof Bundles & CSV exports (with formula-injection neutralization).
- **Hexagonal Architecture (Ports & Adapters), SOLID & Clean Architecture**
  - 8-crate Cargo workspace (`distribuk-domain`, `distribuk-application`, `distribuk-crypto`, `distribuk-storage`, `distribuk-email`, `distribuk-auth`, `distribuk-web`, `distribuk-server`) with `unsafe_code = "forbid"`.
  - See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full architecture and API reference.
- **Internationalization (`i18n`) & Multi-Country Regulatory Compliance**
  - **6 Locales** (`en`, `es`, `fr`, `de`, `ja`, `ar` with full CSS logical-property **Arabic RTL `dir="rtl"`** mirroring, BiDi-isolated numeric/byte readouts, localized 7×6 email templates, and localized 6×6 legal documents).
  - **8 Regulatory Jurisdiction Profiles** (`eu_eea`, `uk`, `us_ca`, `br`, `jp`, `ch`, `ca`, `global_strict`) covering EU GDPR + ePrivacy/TDDDG §25 + DDG §5 Impressum + EU DSA Art. 16 + EAA/EN 301 549, UK GDPR + PECR, US CCPA/CPRA + **`Sec-GPC: 1` Global Privacy Control**, Brazil LGPD, Japan APPI, Swiss FADP, and Canada PIPEDA/Law 25.
  - **Zero-Dark-Pattern CMP** (equal-prominence Reject All / Accept All, PQ-encrypted consent receipts, 1-click withdrawal), **Self-Service DSAR** (ML-DSA-65 signed personal data export, profile rectification, GDPR Art. 17 right to erasure preserving ML-DSA-65 audit chain integrity), **EU DSA Abuse Reporting**, and **Configurable Retention Ceilings**.
  - **WCAG 2.2 AA/AAA Accessibility Preferences Drawer** (`Alt+A`: High-Contrast AAA, 100%–150% Text Scale, Dyslexia-Friendly Reading, Reduced Motion, Enhanced Focus Rings, ARIA `tablist` keyboard nav, modal focus traps).
  - See [docs/COMPLIANCE_AND_I18N.md](docs/COMPLIANCE_AND_I18N.md) for the complete compliance specification.
- **Formal Verification with Verus (`formal/`)**
  - **151 verified proof obligations across 4 proof modules with 0 errors** under `verus --no-cheating` (`expiration_and_access.rs`, `quota_enforcement.rs`, `audit_chain.rs`, and `compliance_and_consent.rs`) covering expiration & access control, per-recipient caps, overflow-safe quota enforcement, 1-based tamper-proof audit chains, segmented hot/cold checkpointed archival & pruning soundness, opt-in prior consent soundness, `Sec-GPC: 1` dominance, retention upper bounds, and DSAR erasure soundness.

---

## Quick Start

### 1. Configure

Copy the sample configuration and fill in your Google OAuth2 credentials (or override via `DISTRIBUK_*` environment variables):

```bash
cp distribuk.toml.example distribuk.toml
```

### 2. Build & Run

```bash
cargo run --bin distribuk-server
```

Open `http://127.0.0.1:8080`.

---

## Deploy to Fly.io

[![Deploy to Fly.io](docs/assets/deploy-to-fly.svg)](https://github.com/periplon/distribuk/actions/workflows/fly-deploy.yml)

Deploy Distribuk to **Fly.io** on a single hardened Machine (`--ha=false`) with an encrypted persistent `/data` Fly Volume and optional **S3 blob storage** (**Fly.io Tigris** native S3, **AWS S3**, **Cloudflare R2**, or **MinIO** — all blobs are post-quantum encrypted client-side before upload):

- **1-Click GitHub Actions**: Click **Deploy to Fly.io** above (or open `.github/workflows/fly-deploy.yml` → **Run workflow**). Supports `dry_run: true` to validate before deploying.
- **CLI Deploy Script**:
  ```bash
  # Validate fly.toml and inspect sanitized plan (zero Fly changes)
  ./scripts/fly-deploy.sh --dry-run --app my-distribuk-app --region ams

  # Deploy with Fly.io Tigris S3 blob storage (auto-provisioned)
  ./scripts/fly-deploy.sh --app my-distribuk-app --region ams --blob-backend s3 --s3-provider tigris
  ```
- **Full Guide & Secrets Reference**: See [docs/DEPLOY_FLY.md](docs/DEPLOY_FLY.md) for all required/conditional secrets, Google OAuth callback setup, AWS IAM policy snippet, and encrypted master key backup/restore.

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
cargo build --bin distribuk-server
cd e2e && npm install && npx playwright test
```

Recorded walkthrough videos, screenshots, and UX/accessibility proofs are generated under `proofs/` and documented in [docs/VISUAL_UX_PROOF.md](docs/VISUAL_UX_PROOF.md).
