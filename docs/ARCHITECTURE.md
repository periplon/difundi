# Distribuk — Architecture & Technical Specification

> **Distribuk** is a security-first Rust web application for sharing digital assets and asset groups with fine-grained access control, multi-mode expiration, post-quantum encryption at rest, tamper-evident post-quantum-signed audit trails, and zero database dependencies.

---

## 1. Architectural Principles & Non-Negotiable Invariants

1. **Strict Hexagonal Architecture (Ports & Adapters)**
   - **Domain (`distribuk-domain`)**: Pure business entities, value objects, state machines, policy evaluators, and domain errors. **Zero** IO, HTTP, async runtime, filesystem, S3, email, or cryptographic-implementation dependencies.
   - **Application (`distribuk-application`)**: Defines all **inbound use-case traits** (driving ports) and **outbound port traits** (driven ports), plus pure application services that orchestrate domain logic through ports. Depends **only** on `distribuk-domain`.
   - **Adapters (`distribuk-crypto`, `distribuk-storage`, `distribuk-email`, `distribuk-auth`, `distribuk-web`)**: Implement outbound or inbound ports. Every adapter depends inward on `distribuk-application` and `distribuk-domain` only — adapters never depend on each other.
   - **Composition Root (`distribuk-server`)**: The sole crate that knows all concrete adapter implementations, loads configuration, wires dependency injection, and runs the HTTP server and background reaper.
2. **SOLID & Clean Architecture**
   - Single-responsibility crates and segregated port traits (`BlobStoragePort`, `MetadataStorePort`, `AuditLogPort`, `CryptoPort`, `EmailPort`, `OAuthProviderPort`, `ClockPort`, `IdGeneratorPort`).
   - Open for new storage/email/auth providers via port implementations without touching domain or application code.
   - Deterministic time (`ClockPort`) and ID/token generation (`IdGeneratorPort`) injected everywhere so all business logic is 100% deterministically unit-testable.
3. **Zero Database Guarantee**
   - **No** SQLite, PostgreSQL, MySQL, Redis, sled, redb, RocksDB, or any embedded/external database engine.
   - All persistent state (users, assets, groups, shares, sessions, OAuth PKCE states, quota overrides, audit log entries, captured emails) is stored in **plain files on disk**, **always post-quantum encrypted at rest**, written using **atomic temp-file + `fsync` + rename**, and synchronized via **advisory POSIX/OS file locks (`fs2`)**.
4. **Post-Quantum Cryptography at Rest & in Audit Proofs**
   - Every persisted byte (blob or metadata) is encrypted with a **Hybrid Post-Quantum Envelope**: **ML-KEM-1024 (FIPS 203)** + **X25519** + **HKDF-SHA256** key encapsulation wrapping an ephemeral 256-bit **AES-256-GCM** Data Encryption Key (DEK), bound with entity-specific Associated Authenticated Data (AAD) to prevent ciphertext substitution.
   - Every audit log entry and downloadable audit proof bundle is hash-chained (**SHA-256**) and signed with **ML-DSA-65 (FIPS 204)**.
5. **Defense in Depth**
   - Passphrases hashed with **Argon2id** and verified in constant time; never accepted in URL query strings.
   - High-entropy 256-bit CSPRNG share tokens and session IDs.
   - Strict CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `HttpOnly` + `SameSite=Lax` (+ `Secure` on HTTPS) session cookies, CSRF header validation, and per-IP/per-user rate limiting.

---

## 2. Cargo Workspace & Dependency Graph

### 2.1 Workspace Layout

```text
distribuk/
├── Cargo.toml                      # Workspace manifest (edition = "2024", rust-version = "1.88")
├── distribuk.toml.example            # Fully documented sample configuration
├── docs/
│   └── ARCHITECTURE.md             # This specification
├── crates/
│   ├── distribuk-domain/             # Pure domain layer (zero IO/infra deps)
│   ├── distribuk-application/        # Inbound use cases + outbound port traits
│   ├── distribuk-crypto/             # PQ CryptoPort adapter (FIPS 203/204 + X25519 + AES-GCM + Argon2id)
│   ├── distribuk-storage/            # Plain-file encrypted MetadataStore, AuditLog, LocalFs & S3 BlobStorage
│   ├── distribuk-email/              # EmailPort adapters (SMTP, Resend, SendGrid, Mailgun, FileCapture, Noop)
│   ├── distribuk-auth/               # Google OAuth2 PKCE OAuthProviderPort + session cookie utilities
│   ├── distribuk-web/                # Axum HTTP inbound adapter, middleware, REST API, static UI
│   └── distribuk-server/             # Composition root binary (config, key init, wiring, reaper)
├── frontend/                       # Static web UI (HTML/CSS/JS SPA + share download portal)
├── formal/                         # Verus formal verification specs mirroring pure domain invariants
└── e2e/                            # Playwright E2E test suite + local OAuth2/S3 mocks
```

### 2.2 Dependency Direction Matrix

```mermaid
flowchart TD
    Server["distribuk-server (Composition Root)"]
    Web["distribuk-web (Inbound HTTP Adapter)"]
    Auth["distribuk-auth (Outbound OAuth2 Adapter)"]
    Email["distribuk-email (Outbound Email Adapter)"]
    Storage["distribuk-storage (Outbound Storage & Audit Adapter)"]
    Crypto["distribuk-crypto (Outbound PQ Crypto Adapter)"]
    App["distribuk-application (Use Cases & Ports)"]
    Domain["distribuk-domain (Pure Domain)"]

    Server --> Web
    Server --> Auth
    Server --> Email
    Server --> Storage
    Server --> Crypto
    Server --> App
    Server --> Domain

    Web --> App
    Web --> Domain
    Auth --> App
    Auth --> Domain
    Email --> App
    Email --> Domain
    Storage --> App
    Storage --> Domain
    Crypto --> App
    Crypto --> Domain
    App --> Domain
```

> **Strict rule:** `distribuk-web` NEVER imports `distribuk-storage`, `distribuk-crypto`, `distribuk-email`, or `distribuk-auth`. Even the dev/E2E email-capture inspection endpoint in `distribuk-web` depends solely on an optional `Arc<dyn EmailCaptureReadPort>` defined in `distribuk-application`.

### 2.3 Verified Crate Versions (Targeted for `rustc 1.100.1`)

| Layer / Crate | Dependency | Version | Features / Notes |
|---|---|---|---|
| **Domain** | `serde` | `1.0` | `["derive"]` |
| | `thiserror` | `2.0` | Typed domain errors |
| | `chrono` | `0.4` | `["serde"]` (UTC timestamps only; no `now()` calls inside domain) |
| | `uuid` | `1.16` | `["serde"]` (parsing/formatting only; generation via `IdGeneratorPort`) |
| **Application** | `async-trait` | `0.1` | Object-safe async port & use-case traits |
| | `serde_json` | `1.0` | Canonical JSON serialization for audit/proof bundles |
| | `zip` | `9.9` | Pure-Rust in-memory/stream ZIP assembly for asset-group downloads (`default-features = false, features = ["deflate"]`) |
| **Crypto** | `fips203` | `0.5` | `["default-rng", "ml-kem-1024"]` — NIST FIPS 203 ML-KEM-1024 |
| | `fips204` | `0.5` | `["default-rng", "ml-dsa-65"]` — NIST FIPS 204 ML-DSA-65 |
| | `x25519-dalek` | `3.0` | `["static_secrets", "getrandom", "zeroize"]` — X25519 hybrid KEM |
| | `aes-gcm` | `0.11` | `["getrandom", "zeroize"]` — AES-256-GCM AEAD |
| | `hkdf` | `0.13` | HKDF-SHA256 key derivation |
| | `sha2` | `0.11` | SHA-256 checksums, hash chains, SigV4 |
| | `hmac` | `0.13` | HMAC-SHA256 |
| | `argon2` | `0.6` | `["zeroize"]` — Argon2id passphrase hashing + constant-time verify |
| | `zeroize` | `1.9` | `["derive"]` — Secret memory zeroization |
| | `subtle` | `2.6` | Constant-time equality comparisons |
| | `base64` | `0.22` | Base64 / Base64URL encoding |
| | `hex` | `0.4` | Lowercase hex encoding for SHA-256 digests |
| **Storage** | `fs2` | `0.4` | Advisory OS file locks (`lock_shared`, `lock_exclusive`, `unlock`) |
| | `reqwest` | `0.13` | `["rustls"]` — Lightweight AWS SigV4 S3 HTTP client (fast compile, zero OpenSSL) |
| | `tokio` | `1.45` | `["fs", "rt-multi-thread", "sync"]` (blocking FS ops via `spawn_blocking`) |
| **Email** | `lettre` | `0.11` | `["tokio1-rustls-tls", "smtp-transport", "builder"]` |
| | `reqwest` | `0.13` | `["json", "rustls"]` — Resend, SendGrid, Mailgun HTTP APIs |
| **Auth** | `reqwest` | `0.13` | `["json", "rustls"]` — OAuth2 token & userinfo exchange |
| **Web** | `axum` | `0.8` | `["multipart", "macros"]` |
| | `axum-extra` | `0.10` | `["cookie"]` |
| | `tower` | `0.5` | Middleware traits |
| | `tower-http` | `0.7` | `["fs", "trace", "limit", "set-header", "cors"]` |
| **Server** | `toml` | `0.8` | `distribuk.toml` parsing |
| | `tracing`, `tracing-subscriber` | `0.1`, `0.3` | Structured JSON/pretty observability |

> **Why lightweight AWS SigV4 over `reqwest` instead of `aws-sdk-s3`?**
> `S3BlobStorage` requires five S3 operations (`PUT` with optional `If-None-Match: *` / Object Lock / `Content-MD5`, `GET`, `DELETE`, `HEAD`, and `ListObjectsV2`). Implementing standard `AWS4-HMAC-SHA256` request signing directly over `reqwest` + `hmac` + `sha2` compiles in <3 seconds, eliminates >120 transitive Smithy crates, works identically with AWS S3, Fly.io Tigris (`X-Tigris-Consistent: true`), MinIO, Cloudflare R2, DigitalOcean Spaces, and local mock S3 servers in E2E tests, and keeps binary size small.

---

## 3. Domain Layer (`distribuk-domain`)

All types in `distribuk-domain` are pure Rust structs/enums with validated constructors and deterministic pure methods. No `Utc::now()`, no `Uuid::new_v4()`, no IO.

### 3.1 Value Objects

| Type | Representation | Validation / Invariants |
|---|---|---|
| `UserId` | `Uuid` | Strongly typed wrapper |
| `AssetId` | `Uuid` | Strongly typed wrapper |
| `GroupId` | `Uuid` | Strongly typed wrapper |
| `ShareId` | `Uuid` | Strongly typed wrapper |
| `SessionId` | `String` | 43-char base64url (256-bit CSPRNG); never logged in plaintext |
| `ShareToken` | `String` | 43-char base64url (256-bit CSPRNG); unguessable capability token |
| `AuditEntryId` | `Uuid` | Strongly typed wrapper |
| `Email` | `String` | Trimmed, lowercased, contains single `@`, non-empty local & valid domain with `.`, max 254 chars |
| `Domain` | `String` | Trimmed, lowercased, stripped optional leading `@`, valid DNS label chars `[a-z0-9.-]`, contains `.`, max 253 chars |
| `SafeFilename` | `String` | Strips path separators (`/`, `\`, `\0`, `..`), control chars; 1..=255 UTF-8 chars; fallback `"unnamed.bin"` rejected at API validation |
| `Sha256Hex` | `String` | Exactly 64 lowercase hex characters |
| `ByteSize` | `u64` | Checked arithmetic (`checked_add`, `checked_sub`) to prevent overflow |

### 3.2 Core Entities

#### `User`
```rust
pub struct User {
    pub id: UserId,
    pub google_sub: String,          // Immutable OIDC subject from Google
    pub email: Email,                // Lowercased verified email
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_admin: bool,              // Derived from config `admin_emails` on login
    pub created_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
}
```

#### `Asset`
```rust
pub struct Asset {
    pub id: AssetId,
    pub owner_id: UserId,
    pub group_id: Option<GroupId>,   // Optional membership in an AssetGroup
    pub filename: SafeFilename,
    pub content_type: String,        // Validated MIME type (default "application/octet-stream")
    pub size_bytes: u64,             // Plaintext byte length
    pub encrypted_size_bytes: u64,   // Stored ciphertext byte length
    pub sha256: Sha256Hex,           // Plaintext SHA-256 digest (verified on download)
    pub blob_key: String,            // Opaque key in BlobStoragePort, e.g. "blobs/{owner_id}/{asset_id}.blob.enc"
    pub created_at: DateTime<Utc>,
    pub deleted_at: Option<DateTime<Utc>>,
}
```

#### `AssetGroup`
```rust
pub struct AssetGroup {
    pub id: GroupId,
    pub owner_id: UserId,
    pub name: String,                // 1..=120 chars
    pub description: Option<String>, // 0..=1000 chars
    pub asset_ids: Vec<AssetId>,     // Ordered list; sum of member asset sizes <= max_group_bytes
    pub total_size_bytes: u64,       // Cached invariant: sum(asset.size_bytes)
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}
```

#### `ShareTarget`
```rust
pub enum ShareTarget {
    SingleAsset(AssetId),
    AssetGroup(GroupId),
}
```

#### `Share`
```rust
pub struct Share {
    pub id: ShareId,
    pub token: ShareToken,                          // Public URL capability token (/s/{token})
    pub owner_id: UserId,
    pub owner_email: Email,
    pub target: ShareTarget,
    pub title: Option<String>,                      // Optional human-readable label
    pub access_policy: AccessPolicy,
    pub passphrase_hash: Option<String>,            // Argon2id PHC string (combinable with any AccessPolicy)
    pub expiration_policy: ExpirationPolicy,
    pub notify_owner_on_download: bool,
    pub send_invite_emails: bool,
    pub created_at: DateTime<Utc>,
    pub total_downloads: u64,
    pub downloads_by_recipient: BTreeMap<String, u64>, // Key: normalized recipient identity
    pub last_download_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: Option<String>,
    pub expiry_notified_at: Option<DateTime<Utc>>,  // Prevents duplicate expiry alert emails
}
```

#### `Session` & `OAuthPendingState`
```rust
pub struct Session {
    pub id: SessionId,
    pub user_id: UserId,
    pub user_email: Email,
    pub is_admin: bool,
    pub csrf_token: String,          // 256-bit random token bound to session
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    pub user_agent_hash: Option<Sha256Hex>,
}

pub struct OAuthPendingState {
    pub state: String,               // 256-bit CSRF state parameter
    pub pkce_verifier: String,       // 43-128 char RFC 7636 verifier
    pub nonce: String,               // OIDC nonce
    pub return_to: Option<String>,   // Sanitized relative path (must start with "/", not "//")
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,   // Short TTL: 10 minutes
}
```

### 3.3 Expiration Policy & Deterministic State Machine

```rust
pub struct ExpirationPolicy {
    /// Cannot download strictly before this timestamp.
    pub available_from: Option<DateTime<Utc>>,
    /// Cannot download at or after this timestamp.
    pub expires_at: Option<DateTime<Utc>>,
    /// Maximum total successful downloads across all recipients (1 = Burn-After-Read).
    pub max_downloads: Option<u64>,
    /// Maximum successful downloads per distinct recipient identity.
    pub max_downloads_per_recipient: Option<u64>,
    /// Expires if no download occurs within N seconds since activation or last download.
    pub inactivity_duration_secs: Option<u64>,
}
```

**Validation Invariants on `ExpirationPolicy::validate()`:**
- If both `available_from` and `expires_at` are set: `available_from < expires_at`.
- If `max_downloads` is `Some(n)`: `n >= 1`.
- If `max_downloads_per_recipient` is `Some(m)`: `m >= 1`.
- If both `max_downloads` and `max_downloads_per_recipient` are set: `max_downloads_per_recipient <= max_downloads`.
- If `inactivity_duration_secs` is `Some(s)`: `s >= 1`.

**Lifecycle States & Deterministic Evaluation Order (`Share::lifecycle_state(now)`):**

A share is accessible **if and only if ALL configured rules pass** (strict logical AND). Evaluation occurs in the following deterministic priority order:

```mermaid
stateDiagram-v2
    [*] --> Scheduled: available_from > now
    [*] --> Active: available_from <= now (or None)
    Scheduled --> Active: now >= available_from
    Scheduled --> Revoked: owner revokes
    Scheduled --> ExpiredByTime: now >= expires_at
    Active --> Exhausted: total_downloads >= max_downloads
    Active --> ExpiredByTime: now >= expires_at
    Active --> ExpiredByInactivity: now - anchor >= inactivity_duration_secs
    Active --> Revoked: owner revokes
```

1. **Manual Revocation**: If `revoked_at.is_some()` → `ShareLifecycleState::Revoked` (permanent; HTTP `410 Gone`).
2. **Scheduled Start Window**: If `available_from == Some(start)` and `now < start` → `ShareLifecycleState::Scheduled { available_from: start }` (not yet accessible; HTTP `425 Too Early` or `403` with `SHARE_NOT_YET_AVAILABLE`).
3. **Explicit Expiration Time**: If `expires_at == Some(exp)` and `now >= exp` → `ShareLifecycleState::ExpiredByTime` (permanent; HTTP `410 Gone`).
4. **Total Download Limit**: If `max_downloads == Some(limit)` and `total_downloads >= limit` → `ShareLifecycleState::Exhausted` (permanent; HTTP `410 Gone`).
5. **Inactivity Timeout**: Let `anchor = match last_download_at { Some(last) => last, None => available_from.map_or(created_at, |af| af.max(created_at)) }`. If `inactivity_duration_secs == Some(secs)` and `(now - anchor).num_seconds() >= secs as i64` → `ShareLifecycleState::ExpiredByInactivity` (permanent; HTTP `410 Gone`).
6. **Otherwise**: `ShareLifecycleState::Active`.

**Per-Recipient Limit Check (checked during download authorization when `Active`):**
- Let `recipient_key` be:
  - Email OTP verified recipient: `format!("email:{}", otp_verified_email.as_str())`
  - Authenticated user: `format!("email:{}", user.email.as_str())`
  - Anonymous (`PublicLink`): `format!("anon:{}", sha256(client_ip + "|" + share.id))` (keyed by salted IP hash so raw IPs are not stored as map keys)
- If `max_downloads_per_recipient == Some(cap)` and `downloads_by_recipient.get(&recipient_key).copied().unwrap_or(0) >= cap` → `DomainError::RecipientDownloadLimitReached` (HTTP `429` or `410` with code `RECIPIENT_DOWNLOAD_LIMIT_REACHED`).
- Note: A share-level ZIP download counts as **1** download against `total_downloads` and `downloads_by_recipient`. Downloading an individual asset from a shared group also counts as **1** download.

### 3.4 Access Control Policy (`AccessPolicy`)

```rust
pub enum AccessPolicy {
    /// Anyone possessing the 256-bit ShareToken.
    PublicLink,
    /// Any authenticated Google OAuth2 user.
    AuthenticatedAny,
    /// Only the listed authenticated email addresses (plus the share owner).
    SpecificEmails(Vec<Email>),
    /// Only authenticated users whose email domain matches one of the listed domains (plus the share owner).
    AllowedDomains(Vec<Domain>),
    /// Passwordless 6-digit email one-time code with optional allowed email / domain allowlists.
    /// Empty `allowed_emails` AND empty `allowed_domains` = open to any verified email address;
    /// non-empty = restricted to matching emails OR domains (plus owner bypass).
    EmailOtp {
        allowed_emails: Vec<Email>,
        allowed_domains: Vec<Domain>,
    },
}
```

**Access Evaluation Function (`Share::check_access(caller: Option<&AuthenticatedPrincipal>, otp_verified_email: Option<&Email>) -> Result<(), DomainError>`):**
1. If `caller.map(|c| c.user_id) == Some(self.owner_id)` → `Ok(())` (owner always has access for preview/verification unless share is revoked/expired when downloading via public share endpoint — owner can always inspect metadata via owner API).
2. Match `self.access_policy`:
   - `PublicLink` → `Ok(())`
   - `AuthenticatedAny` → `caller.is_some()` else `Err(DomainError::AuthenticationRequired)` (`401`)
   - `SpecificEmails(emails)` → requires `Some(c)` (`401` if None) AND `emails.contains(&c.email)` else `Err(DomainError::AccessDenied)` (`403`)
   - `AllowedDomains(domains)` → requires `Some(c)` (`401` if None) AND `domains.iter().any(|d| c.email.domain() == d.as_str())` else `Err(DomainError::AccessDenied)` (`403`)
   - `EmailOtp { allowed_emails, allowed_domains }` → requires `Some(verified_email)` from a valid share-scoped `distribuk_otp_grant` cookie (`401 OTP_REQUIRED` if None) AND `is_email_permitted_for_otp(verified_email)` (`403 ACCESS_DENIED` otherwise). Does NOT require Google OAuth sign-in (`requires_authentication() == false`). Verified formally in `formal/otp_access.rs` and `formal/expiration_and_access.rs` (200 Verus proofs, 0 errors, `--no-cheating`).
3. **Passphrase Layer (Orthogonal / Combinable with ALL policies — including `EmailOtp` for true 2FA)**:
   - If `self.passphrase_hash.is_some()`:
     - On `GET /api/shares/{token}/info`: returns `requires_passphrase: true` and basic non-sensitive share status (never leaks filenames until access + passphrase succeed, or only exposes share title/policy/lock status).
     - On download / unlock endpoints: caller MUST supply `X-Share-Passphrase` header (or JSON body `{ "passphrase": "..." }` on `POST /api/shares/{token}/verify-passphrase`). Missing → `DomainError::PassphraseRequired` (`401`); wrong → `DomainError::InvalidPassphrase` (`403`) + audit event `UnauthorizedAccessAttempt` + optional owner alert.

### 3.5 Quotas & Limits

```rust
pub struct QuotaConfig {
    pub max_single_asset_bytes: u64,   // Default: 52_428_800 (50 MiB)
    pub max_group_bytes: u64,          // Default: 209_715_200 (200 MiB)
    pub default_user_quota_bytes: u64, // Default: 1_073_741_824 (1 GiB)
}

pub struct UserQuotaStatus {
    pub user_id: UserId,
    pub email: Email,
    pub used_bytes: u64,
    pub limit_bytes: u64,              // Override if present, else default_user_quota_bytes
    pub remaining_bytes: u64,          // limit_bytes.saturating_sub(used_bytes)
    pub max_single_asset_bytes: u64,
    pub max_group_bytes: u64,
    pub is_custom_override: bool,
}
```

**Quota Enforcement Invariants (`QuotaPolicy::check_upload`):**
1. `asset_size <= max_single_asset_bytes`, else `DomainError::SingleAssetTooLarge`.
2. If uploading into or adding to a group: `group.total_size_bytes.checked_add(asset_size) <= Some(max_group_bytes)`, else `DomainError::GroupQuotaExceeded`.
3. `user.used_bytes.checked_add(asset_size) <= Some(effective_user_limit)`, else `DomainError::UserQuotaExceeded`.
4. All checks are pure domain functions (also formally verified in `formal/`) and executed under an exclusive per-user quota lock in the application/storage layer to eliminate TOCTOU races.

### 3.6 Tamper-Evident Audit Domain Model

```rust
pub enum AuditEventType {
    UserLoggedIn,
    UserLoggedOut,
    AssetUploaded,
    AssetDeleted,
    GroupCreated,
    GroupUpdated,
    GroupDeleted,
    ShareCreated,
    ShareRevoked,
    ShareExpired,
    AssetDownloaded,
    GroupZipDownloaded,
    PassphraseFailed,
    UnauthorizedAccessAttempt,
    OtpRequested,
    OtpVerified,
    OtpFailed,
    QuotaOverrideUpdated,
    AuditVerified,
    AuditExported,
}

pub struct AuditEntry {
    pub sequence: u64,                   // Strictly monotonic: 1, 2, 3, ...
    pub id: AuditEntryId,
    pub timestamp: DateTime<Utc>,
    pub event_type: AuditEventType,
    pub actor_user_id: Option<UserId>,
    pub actor_email: Option<Email>,
    pub actor_ip_hash: Option<Sha256Hex>,// SHA-256(ip_salt || client_ip) for privacy + correlation
    pub target_type: Option<String>,     // "asset" | "group" | "share" | "user" | "audit"
    pub target_id: Option<String>,
    pub outcome: AuditOutcome,           // Success | Denied | Failed
    pub metadata: BTreeMap<String, String>, // Deterministic key-sorted extra details
    pub prev_hash: Sha256Hex,            // "0000...0000" (64 zeros) for sequence == 1
    pub entry_hash: Sha256Hex,           // SHA-256 of canonical JSON payload including prev_hash
    pub signature_alg: String,           // "ML-DSA-65"
    pub signature_b64: String,           // Base64-encoded FIPS 204 ML-DSA-65 signature over entry_hash bytes
    pub signer_key_id: String,           // SHA-256 fingerprint of ML-DSA-65 public verification key
}
```

---

## 4. Application Layer (`distribuk-application`)

### 4.1 Outbound Port Traits (Driven Ports)

Every outbound trait is `Send + Sync + 'static` and returns `Result<T, ApplicationError>`:

1. **`CryptoPort`**
   - `encrypt_envelope(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>>`
   - `decrypt_envelope(&self, envelope_bytes: &[u8], aad: &[u8]) -> Result<Vec<u8>>`
   - `sign_pq(&self, message: &[u8]) -> Result<PqSignature>` (ML-DSA-65)
   - `verify_pq(&self, message: &[u8], signature: &PqSignature, public_key_bytes: &[u8]) -> Result<bool>`
   - `signing_public_key_bytes(&self) -> Vec<u8>` & `signing_key_id(&self) -> String`
   - `hash_passphrase(&self, passphrase: &str) -> Result<String>` (Argon2id PHC)
   - `verify_passphrase(&self, passphrase: &str, phc_hash: &str) -> Result<bool>`
   - `sha256_hex(&self, data: &[u8]) -> Sha256Hex`
   - `hash_ip(&self, ip: &str) -> Sha256Hex` (keyed with server salt)
   - `generate_random_bytes(&self, len: usize) -> Result<Vec<u8>>`
   - `generate_otp_code(&self) -> Result<String>` (rejection-sampled 6-digit CSPRNG code, zero modulo bias)
   - `hash_otp(&self, challenge_id: OtpChallengeId, code: &str) -> Sha256Hex` (HKDF-derived HMAC-SHA256 bound to `challenge_id`)
   - `verify_otp(&self, challenge_id: OtpChallengeId, code: &str, expected: &Sha256Hex) -> bool` (constant-time `subtle::ConstantTimeEq`)

2. **`BlobStoragePort`**
   - `put_blob(&self, key: &str, encrypted_bytes: Vec<u8>) -> Result<()>`
   - `get_blob(&self, key: &str) -> Result<Vec<u8>>`
   - `delete_blob(&self, key: &str) -> Result<()>`
   - `exists_blob(&self, key: &str) -> Result<bool>`
   - `backend_name(&self) -> &'static str` (`"local_fs"` or `"s3"`)

3. **`MetadataStorePort`**
   - Users: `upsert_user`, `get_user_by_id`, `get_user_by_google_sub`, `get_user_by_email`
   - Assets: `put_asset`, `get_asset`, `list_assets_by_owner`, `delete_asset`
   - Groups: `put_group`, `get_group`, `list_groups_by_owner`, `delete_group`
   - Shares: `put_share`, `get_share_by_id`, `get_share_by_token`, `list_shares_by_owner`, `list_all_shares`, `delete_share`, `update_share_atomic<F>(share_id, f)` (acquires exclusive file lock around read-modify-write!)
   - Sessions: `put_session`, `get_session`, `delete_session`, `purge_expired_sessions(now)`
   - OAuth States: `put_oauth_state`, `take_oauth_state(state)` (atomic consume-once), `purge_expired_oauth_states(now)`
   - Quotas: `get_quota_override(email)`, `set_quota_override(email, bytes)`, `remove_quota_override(email)`, `list_quota_overrides()`, `with_user_quota_lock<F, T>(user_id, f)`
   - Email OTP: `mutate_otp_challenge(share_id, email, mutator)` (acquires exclusive `otp_{share_id}.lock`), `put_otp_grant(grant)`, `get_otp_grant(token)`, `delete_otp_grant(token)`, `delete_otp_artifacts_for_share(share_id)`, `purge_expired_otp_challenges(now)`, `purge_expired_otp_grants(now)`

4. **`AuditLogPort`**
   - `append(&self, draft: AuditEntryDraft) -> Result<AuditEntry>` (acquires exclusive audit lock, computes `sequence`, `prev_hash`, `entry_hash`, signs via `CryptoPort::sign_pq`, encrypts via `CryptoPort::encrypt_envelope`, atomically persists)
   - `query(&self, filter: AuditQueryFilter) -> Result<AuditPage>`
   - `verify_chain(&self) -> Result<AuditVerificationReport>` (decrypts all entries, verifies strict sequence monotonicity, `prev_hash` linkage, recomputed `entry_hash`, and ML-DSA-65 signature on every single entry)
   - `export_proof_bundle(&self, filter: AuditQueryFilter) -> Result<SignedAuditProofBundle>` (JSON proof bundle containing entries, verification key, and bundle-level ML-DSA-65 signature)
   - `export_csv(&self, filter: AuditQueryFilter) -> Result<String>`

5. **`EmailPort`**
   - `send(&self, message: EmailMessage) -> Result<()>`
   - `provider_name(&self) -> &'static str`

6. **`EmailCaptureReadPort`** *(optional dev/E2E port implemented only by `FileCaptureEmailAdapter`)*
   - `list_captured_emails(&self) -> Result<Vec<CapturedEmailRecord>>`
   - `clear_captured_emails(&self) -> Result<()>`

7. **`OAuthProviderPort`**
   - `build_authorization_url(&self, state: &str, code_challenge: &str, nonce: &str) -> Result<String>`
   - `exchange_code_for_userinfo(&self, code: &str, code_verifier: &str) -> Result<OAuthUserInfo>`

8. **`ClockPort`**
   - `now(&self) -> DateTime<Utc>`

9. **`IdGeneratorPort`**
   - `new_uuid(&self) -> Uuid`
   - `new_secure_token(&self) -> String` (256-bit CSPRNG, base64url no-pad)

### 4.2 Inbound Use-Case Traits (Driving Ports)

| Use-Case Trait | Responsibilities |
|---|---|
| **`AuthUseCases`** | `start_google_login(return_to)`, `complete_google_callback(code, state, user_agent)`, `get_session(session_id)`, `logout(session_id)` |
| **`AssetUseCases`** | `upload_asset(cmd)` (checks quota under lock, computes SHA-256, PQ-encrypts with AAD `"blob:{asset_id}"`, writes blob, saves metadata, audits), `list_assets(owner)`, `get_asset(owner, asset_id)`, `delete_asset(owner, asset_id)` (removes from any groups, revokes/cleans single-asset shares, deletes blob + metadata, audits), `create_group`, `update_group`, `list_groups`, `get_group`, `delete_group` |
| **`ShareUseCases`** | `create_share(cmd)` (validates ownership, `ExpirationPolicy`, `AccessPolicy`, hashes optional passphrase with Argon2id, generates 256-bit `ShareToken`, persists encrypted share, dispatches invite emails if `send_invite_emails == true`, audits), `list_shares(owner)`, `get_share(owner, share_id)`, `revoke_share(owner, share_id, reason)`, `reap_expired_shares()` (background task marking expired shares notified and sending `ShareExpiredAlert`) |
| **`DownloadUseCases`** | `inspect_share(cmd)` (returns sanitized metadata + lock/access status; never evaluates passphrases before primary access succeeds), `request_share_otp(cmd)` (enforces 4-layer anti-bombing limits + anti-enumeration uniform 200 OK & synthetic state mirror), `verify_share_otp(cmd)` (atomic single-use HMAC-SHA256 verify with 5-attempt lockout & share-scoped `OtpShareGrant` issuance), `verify_share_passphrase(cmd)`, `download_asset(cmd)` (validates lifecycle, access policy, passphrase, per-recipient limit; atomically increments counters under share lock; fetches & PQ-decrypts blob; verifies plaintext SHA-256; appends audit entry; notifies owner if enabled; triggers `ShareExpiredAlert` if limit reached), `download_group_zip(cmd)` (same checks + decrypts all group assets, builds uncompressed/deflated ZIP archive in-memory/temp, increments download count once, audits `GroupZipDownloaded`) |
| **`AuditUseCases`** | `list_audit_entries(caller, filter)` (owners see entries targeting their resources or performed by them; admins see all), `verify_audit_log(caller)`, `export_audit_json(caller, filter)`, `export_audit_csv(caller, filter)` |
| **`UserQuotaUseCases`** | `get_my_quota(user)`, `set_user_quota_override(admin, email, limit_bytes)`, `remove_user_quota_override(admin, email)`, `list_quota_overrides(admin)` |

### 4.3 Critical Concurrency Choreography: Atomic Download & Limit Enforcement

To prevent race conditions on `MaxDownloads(1)` (Burn-After-Read) or `MaxDownloadsPerRecipient`:

```mermaid
sequenceDiagram
    participant Client
    participant Web as distribuk-web
    participant App as DownloadService
    participant Meta as MetadataStorePort (fs2 lock)
    participant Blob as BlobStoragePort
    participant Crypto as CryptoPort
    participant Audit as AuditLogPort
    participant Email as EmailPort

    Client->>Web: GET /api/shares/{token}/download/{asset_id}
    Web->>App: download_asset(token, asset_id, caller, passphrase, ip)
    App->>Meta: update_share_atomic(share_id, |share| ...)
    Note over Meta: Acquires EXCLUSIVE fs2 lock on share lockfile
    App->>App: 1. Check lifecycle_state(now) == Active
    App->>App: 2. Check access_policy(caller)
    App->>App: 3. Verify Argon2id passphrase (if set)
    App->>App: 4. Check max_downloads_per_recipient
    App->>App: 5. Increment total_downloads & downloads_by_recipient[key], set last_download_at = now
    Meta-->>App: Committed encrypted share file & released lock
    App->>Blob: get_blob(asset.blob_key)
    App->>Crypto: decrypt_envelope(ciphertext, aad="blob:{asset_id}")
    App->>Crypto: sha256_hex(plaintext) == asset.sha256
    App->>Audit: append(AssetDownloaded)
    opt notify_owner_on_download
        App->>Email: send(DownloadReceipt)
    end
    opt newly exhausted
        App->>Email: send(ShareExpiredAlert)
    end
    App-->>Web: Plaintext stream + filename + MIME + SHA-256
    Web-->>Client: 200 OK (Content-Disposition: attachment)
```

> Note: If a failed access or wrong passphrase occurs inside step 2/3, the share counter is **not** incremented; instead, an `UnauthorizedAccessAttempt` or `PassphraseFailed` audit entry is appended and an `UnauthorizedAccessAlert` email is dispatched to the share owner.

---

## 5. Post-Quantum Cryptography Specification (`distribuk-crypto`)

### 5.1 Master Key Material & Bootstrapping

On first boot, if `data_dir/keys/master.key.json` does not exist, `distribuk-server` generates:
1. **ML-KEM-1024** keypair (`fips203::ml_kem_1024::{EncapsKey, DecapsKey}`) — 1,568-byte EK, 3,168-byte DK.
2. **X25519** static keypair (`x25519_dalek::{StaticSecret, PublicKey}`) — 32-byte secret, 32-byte public.
3. **ML-DSA-65** signing keypair (`fips204::ml_dsa_65::{PublicKey, PrivateKey}`) — 1,952-byte VK, 4,032-byte SK.
4. **IP Hashing Salt**: 32 random bytes (CSPRNG) for salted IP hashing in audit logs and anonymous recipient rate/download tracking.

**Protection & Permissions:**
- Written atomically to `data_dir/keys/master.key.json` with strict POSIX mode `0600` (and `keys/` directory `0700`).
- Optionally encrypted at rest with a KEK derived from `DISTRIBUK_MASTER_KEY_PASSPHRASE` (Argon2id + AES-256-GCM) when that environment variable is configured.
- All in-memory secret buffers implement `ZeroizeOnDrop`.
- `key_id` = first 16 bytes (32 hex chars) of `SHA-256(ml_kem_ek || x25519_pk)`.
- `signing_key_id` = first 16 bytes (32 hex chars) of `SHA-256(ml_dsa_vk)`.

### 5.2 Hybrid Post-Quantum Envelope Format (`PqEnvelopeV1`)

Every encrypted file on disk and every blob in LocalFS or S3 uses the exact self-describing binary format `PqEnvelopeV1`:

```text
+-------------------------------------------------------------------+
| Magic (4 bytes):        b"DSTB"                                   |
| Version (1 byte):       0x01                                      |
| Suite ID (1 byte):      0x01 = ML-KEM-1024 + X25519 + AES-256-GCM |
| Key ID (16 bytes):      SHA-256(ml_kem_ek || x25519_pk)[..16]     |
| ML-KEM-1024 CT (1568B): FIPS 203 encapsulated ciphertext          |
| Ephemeral X25519 PK(32B): Per-envelope ephemeral public key       |
| HKDF Salt (32 bytes):   CSPRNG random salt                        |
| Wrap Nonce (12 bytes):  AES-256-GCM nonce for DEK wrapping        |
| Wrapped DEK (48 bytes): AES-256-GCM(KEK, wrap_nonce, DEK, header) |
|                         = 32-byte DEK + 16-byte GCM tag           |
| Data Nonce (12 bytes):  AES-256-GCM nonce for payload             |
| Ciphertext (N + 16 B):  AES-256-GCM(DEK, data_nonce, PT, AAD)     |
+-------------------------------------------------------------------+
Fixed Header Overhead = 4 + 1 + 1 + 16 + 1568 + 32 + 32 + 12 + 48 + 12 = 1,726 bytes (+ 16B payload GCM tag)
```

**Encryption Algorithm:**
1. Encapsulate against master ML-KEM-1024 `EncapsKey` → `(ss_pq: [u8; 32], ct_pq: [u8; 1568])`.
2. Generate ephemeral X25519 `EphemeralSecret` → `(eph_pk: [u8; 32], ss_ecdh: [u8; 32]) = diffie_hellman(eph_sk, master_x25519_pk)`.
3. Generate 32-byte random `hkdf_salt`.
4. Derive 256-bit `KEK` via **HKDF-SHA256**:
   - `IKM = ss_pq || ss_ecdh` (64 bytes)
   - `salt = hkdf_salt`
   - `info = b"distribuk-pq-envelope-v1-kek" || key_id || eph_pk || ct_pq` (binds both public/ciphertext transcripts!)
5. Generate random 256-bit ephemeral `DEK` and 96-bit `wrap_nonce`.
6. Wrap `DEK` with `AES-256-GCM(KEK, wrap_nonce, plaintext = DEK, aad = envelope_prefix_bytes)`.
7. Generate random 96-bit `data_nonce`.
8. Encrypt payload with `AES-256-GCM(DEK, data_nonce, plaintext, aad = caller_aad)`.
9. Zeroize `ss_pq`, `ss_ecdh`, `KEK`, and `DEK` before returning.

**AAD Domain Separation Rules (prevents file-swap attacks):**
- Asset blob: `b"blob:{asset_id}"`
- User record: `b"user:{user_id}"`
- Asset metadata: `b"asset:{asset_id}"`
- Group metadata: `b"group:{group_id}"`
- Share metadata: `b"share:{share_id}"`
- Session: `b"session:{session_id}"`
- OAuth state: `b"oauth_state:{state}"`
- Quota overrides: `b"quotas:overrides"`
- Audit entry: `b"audit:{sequence}"`
- Captured email: `b"mail_capture:{email_id}"`
- OTP challenge: `b"distribuk:v1:otp_challenge:{sha256(share_id|email)}"` (stores HKDF-derived HMAC-SHA256 digest bound to `challenge_id`, never plaintext 6-digit code)
- OTP share grant: `b"distribuk:v1:otp_grant:{sha256(grant_token)}"` (bound to `(share_id, verified_email, expires_at)` with 30-min TTL)

### 5.3 Post-Quantum Audit Hashing & ML-DSA-65 Signatures

For each `AuditEntry`:
1. Construct `CanonicalAuditPayload` (all fields except `entry_hash`, `signature_alg`, `signature_b64`, `signer_key_id`) serialized deterministically via `serde_json::to_vec` (with `BTreeMap` guaranteeing deterministic key ordering).
2. `entry_hash = SHA-256(b"distribuk-audit-v1|" || canonical_payload_bytes)` encoded as 64 lowercase hex chars.
3. `signature = ML-DSA-65::try_sign(signing_key, hex::decode(entry_hash), context = b"distribuk-audit-v1")`.
4. Store `signature_b64 = base64_standard(signature)` (ML-DSA-65 signature is 3,309 bytes).

For `SignedAuditProofBundle` (exported via `GET /api/audit/export?format=json`):
- Contains `exported_at`, `signer_key_id`, `ml_dsa_65_public_key_b64`, `chain_verified: bool`, `total_entries: u64`, `entries: Vec<AuditEntry>`, and `bundle_signature_b64` (ML-DSA-65 signature over `SHA-256(canonical_bundle_without_signature)`), allowing offline third-party cryptographic verification!

### 5.4 Passphrase Hashing (Argon2id)
- Algorithm: **Argon2id v19** (`argon2::Argon2::default()` — `m_cost = 19456 KiB`, `t_cost = 2`, `p_cost = 1`, 16-byte CSPRNG salt, 32-byte output), encoded in standard PHC string format.
- Verification uses `Argon2::verify_password`, which performs constant-time hash comparison via `subtle`.

---

## 6. Plain-File Encrypted Persistence & Blob Storage (`distribuk-storage`)

### 6.1 Exact Directory Tree Under `data_dir`

Every data file is a `PqEnvelopeV1`-encrypted plain file. **Zero database files exist anywhere.**

```text
{data_dir}/
├── keys/                                  # mode 0700
│   └── master.key.json                    # mode 0600 (ML-KEM-1024 + X25519 + ML-DSA-65 + ip_salt)
├── locks/                                 # Advisory fs2 lock files (empty 0-byte sentinel files)
│   ├── metadata.lock                      # Global index/cross-entity lock (when needed)
│   ├── audit.lock                         # Exclusive append / checkpoint commit lock for audit log (NEVER held across S3 I/O)
│   ├── audit_archive.lock                 # Archiver-only lock serializing background S3 segment sealing without blocking appends
│   ├── quotas.lock                        # Exclusive lock for quota overrides
│   ├── user_quota_{user_id}.lock          # Per-user upload/delete quota lock
│   ├── share_{share_id}.lock              # Per-share atomic counter/revocation lock
│   └── otp_{share_id}.lock                # Per-share atomic OTP challenge mutation lock
├── otp_challenges/
│   └── {sha256(share_id|email)}.otp.enc   # PQ-encrypted OtpChallenge (no raw share_id or email in path)
├── otp_grants/
│   └── {sha256(grant_token)}.grant.enc    # PQ-encrypted OtpShareGrant (30-min share-scoped grant)
├── users/
│   └── {user_id}.user.enc                 # PQ-encrypted JSON User
├── assets/
│   └── {asset_id}.asset.enc               # PQ-encrypted JSON Asset
├── groups/
│   └── {group_id}.group.enc               # PQ-encrypted JSON AssetGroup
├── shares/
│   └── {share_id}.share.enc               # PQ-encrypted JSON Share
├── sessions/
│   └── {session_id_sha256}.session.enc    # PQ-encrypted JSON Session (filename is SHA-256 of token so raw token never appears in directory listings!)
├── oauth_states/
│   └── {state_sha256}.oauth.enc           # PQ-encrypted JSON OAuthPendingState
├── quotas/
│   └── overrides.quotas.enc               # PQ-encrypted JSON BTreeMap<Email, u64>
├── audit/
│   ├── head.audit.enc                     # PQ-encrypted JSON { last_sequence: u64, last_hash: Sha256Hex }
│   ├── checkpoints.audit.enc              # Optional PQ-encrypted ML-DSA-65 signed cold S3 segment checkpoints
│   ├── pending_archive.audit.enc          # Transient PQ-encrypted crash-recovery intent during S3 upload (deleted after commit)
│   └── entries/
│       ├── 000000000001.audit.enc         # PQ-encrypted JSON AuditEntry (zero-padded 12-digit sequence; pruned after S3 archival)
│       ├── 000000000002.audit.enc
│       └── ...
├── blobs/                                 # Used only when blob_storage.backend == "local_fs"
│   └── {owner_id}/
│       └── {asset_id}.blob.enc            # PQ-encrypted raw asset bytes
└── mail_capture/                          # Used only when email.provider == "file_capture"
    └── {timestamp_ms}_{uuid}.email.enc    # PQ-encrypted JSON CapturedEmailRecord
```

> **Why per-entity `.enc` files + zero-padded sequential audit files?**
> - Eliminates giant monolithic file rewrites on concurrent requests.
> - Each file is independently authenticated with its own `PqEnvelopeV1` and entity-bound AAD.
> - Audit entries are strictly append-only (`000000000001.audit.enc`, `000000000002.audit.enc`, ...), making tampering, deletion, or reordering immediately detectable by `verify_chain()` via sequence gap check + SHA-256 chain + ML-DSA-65 signatures.
> - Session filenames use `SHA-256(session_id)` so even directory listing leaks zero bearer tokens.

### 6.2 Atomic Write & Advisory File Locking Protocol

**Atomic Write (`atomic_write_file(path, bytes)`):**
1. Create sibling temporary file `{parent}/.{filename}.tmp.{random_hex}` with mode `0600`.
2. `write_all(bytes)` and `file.sync_all()` (flushes data + inode to disk).
3. `std::fs::rename(tmp_path, target_path)` (POSIX atomic replacement).
4. Open `parent` directory and call `dir.sync_all()` (persists directory entry).
5. On error, best-effort `remove_file(tmp_path)`.

**Advisory File Locking (`fs2`):**
- Readers acquire `lock_shared()`; writers acquire `lock_exclusive()`.
- **Deadlock-Free Lock Hierarchy** (if multiple locks are ever held simultaneously, they MUST be acquired in this strict order):
  1. `user_quota_{user_id}.lock`
  2. `share_{share_id}.lock`
  3. `otp_{share_id}.lock`
  4. `quotas.lock`
  5. `audit.lock`

### 6.3 Configurable `BlobStoragePort` Adapters

1. **`LocalFsBlobStorage`**:
   - Stores pre-encrypted `PqEnvelopeV1` bytes under `{data_dir}/blobs/{owner_id}/{asset_id}.blob.enc` using `atomic_write_file`.
   - Validates keys strictly against path traversal (only `[a-zA-Z0-9/_.-]`, no `..`, no leading `/`).
2. **`S3BlobStorage`**:
   - Stores pre-encrypted `PqEnvelopeV1` bytes in AWS S3 or any S3-compatible object store (MinIO, Cloudflare R2, LocalStack, E2E mock S3).
   - Configuration: `bucket`, `region`, `endpoint_url` (optional; defaults to `https://s3.{region}.amazonaws.com`), `prefix` (optional, e.g. `"distribuk/"`), `force_path_style: bool`, `access_key_id`, `secret_access_key`, `session_token` (optional).
   - Signs every HTTP request (`PUT`, `GET`, `DELETE`, `HEAD`) using standard **AWS Signature Version 4 (`AWS4-HMAC-SHA256`)** with `x-amz-content-sha256` payload digest and `x-amz-date` UTC timestamp.
   - Because `distribuk-application` encrypts payloads with `CryptoPort::encrypt_envelope` *before* calling `BlobStoragePort::put_blob`, S3 **never** sees plaintext data (zero-trust client-side PQ encryption).

---

## 7. Email Notification Adapters (`distribuk-email`)

### 7.1 Supported `EmailPort` Providers

| Provider Config Value | Adapter Struct | Mechanism |
|---|---|---|
| `"smtp"` | `SmtpEmailAdapter` | `lettre` async Tokio SMTP transport (`starttls`, `smtps`, or `plain`, auth credentials) |
| `"resend"` | `ResendEmailAdapter` | `POST https://api.resend.com/emails` (`Authorization: Bearer {api_key}`) |
| `"sendgrid"` | `SendGridEmailAdapter` | `POST https://api.sendgrid.com/v3/mail/send` (`Authorization: Bearer {api_key}`) |
| `"mailgun"` | `MailgunEmailAdapter` | `POST {api_base}/v3/{domain}/messages` (Basic Auth `api:{api_key}`, multipart/form-data) |
| `"file_capture"` | `FileCaptureEmailAdapter` | Encrypts each email with `CryptoPort` and atomically writes `{data_dir}/mail_capture/{ts}_{id}.email.enc`; also implements `EmailCaptureReadPort` for local dev & Playwright E2E assertions |
| `"noop"` | `NoopEmailAdapter` | Logs email metadata via `tracing::debug!` without external delivery |

### 7.2 Notification Event Types

All emails include both clean HTML and plain-text bodies, with strict HTML escaping on user-supplied filenames/titles:

1. **`ShareInvite`**: Sent to each email in `AccessPolicy::SpecificEmails` when `send_invite_emails == true`. Contains share title, owner name/email, direct share link (`{public_base_url}/s/{token}`), expiration summary, and whether a passphrase is required (passphrase itself is NEVER emailed!).
2. **`DownloadReceipt`**: Sent to `share.owner_email` when `notify_owner_on_download == true`. Contains asset/group name, downloader email (or `"Anonymous public link user"`), UTC timestamp, and remaining downloads (`N / M`).
3. **`ShareExpiredAlert`**: Sent once (`expiry_notified_at` guard) to `share.owner_email` when a share reaches `MaxDownloads`, `ExpiresAt`, or `InactivityDurationSecs`.
4. **`UnauthorizedAccessAlert`**: Sent to `share.owner_email` when a recipient fails `AccessPolicy` (`403`) or fails passphrase verification (`PassphraseFailed`). Rate-limited per share to avoid inbox flooding.
5. **`ShareOtpCode`**: Localized across all 6 locales (`en`, `es`, `fr`, `de`, `ja`, `ar`, with BiDi-isolated `dir="ltr"` code box for Arabic RTL). Sent to permitted recipients requesting an Email OTP verification code (never logged in plaintext, never includes passphrases).

---

## 8. Authentication & Session Architecture (`distribuk-auth`)

### 8.1 Google OAuth2 Authorization Code Flow + PKCE (S256)

1. **`GET /auth/google?return_to=/dashboard`**:
   - Generates 256-bit `state`, 256-bit `nonce`, and RFC 7636 `pkce_verifier` (64 random url-safe chars) + `code_challenge = base64url(SHA-256(pkce_verifier))`.
   - Persists encrypted `OAuthPendingState` via `MetadataStorePort` (10-minute TTL).
   - Redirects (`302 Found`) to `{oauth.auth_url}?client_id=...&redirect_uri=...&response_type=code&scope=openid%20email%20profile&state=...&nonce=...&code_challenge=...&code_challenge_method=S256&prompt=select_account`.
2. **`GET /auth/callback?code=...&state=...`**:
   - Atomically consumes `OAuthPendingState` via `take_oauth_state(state)` (prevents replay & CSRF). Rejects if missing or expired.
   - Exchanges `code` + `pkce_verifier` at `{oauth.token_url}` (`POST`, `application/x-www-form-urlencoded`).
   - Fetches verified user profile from `{oauth.userinfo_url}` (`GET`, `Authorization: Bearer {access_token}`). Requires `email_verified == true`.
   - Upserts encrypted `User` via `MetadataStorePort`, setting `is_admin = config.auth.admin_emails.contains(&email)`.
   - Generates 256-bit `SessionId` + 256-bit `csrf_token`, stores encrypted `Session` (configurable TTL, default 24h).
   - Sets cookie `distribuk_session={session_id}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400` (+ `; Secure` when `public_base_url` starts with `https://` or `secure_cookies = true`).
   - Appends `UserLoggedIn` audit entry.
   - Redirects (`302 Found`) to validated `return_to` (defaults to `/`).
3. **`POST /auth/logout`**:
   - Requires valid CSRF header (`X-Distribuk-CSRF: 1`).
   - Deletes server-side session file, clears `distribuk_session` cookie (`Max-Age=0`), appends `UserLoggedOut` audit entry.

### 8.2 Configurable OAuth2 Endpoints (Real Google + Local E2E Mock)

Defaults point to real Google OAuth2 endpoints:
- `auth_url = "https://accounts.google.com/o/oauth2/v2/auth"`
- `token_url = "https://oauth2.googleapis.com/token"`
- `userinfo_url = "https://openidconnect.googleapis.com/v1/userinfo"`

For E2E tests or private deployments, all three URLs can be overridden in `distribuk.toml` or via `DISTRIBUK_OAUTH_AUTH_URL`, `DISTRIBUK_OAUTH_TOKEN_URL`, `DISTRIBUK_OAUTH_USERINFO_URL` to point at a local OAuth2 mock server without changing a single line of application code.

---

## 9. HTTP Inbound Adapter & REST API Contract (`distribuk-web`)

### 9.1 Security Middleware Stack

Applied in outer-to-inner order on the Axum `Router`:
1. **Tracing & Request ID**: Generates `X-Request-Id` UUID and logs method, path, status, latency (never logs cookies, `X-Share-Passphrase`, or `ShareToken` secrets in full).
2. **Security Headers**:
   - `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`
   - `X-Frame-Options: DENY`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
   - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (enabled when `secure_cookies == true`)
3. **Rate Limiting** (in-memory sharded sliding-window limiter, configurable per route group):
   - General API: `120 req/min` per IP/user
   - Auth endpoints (`/auth/*`): `30 req/min` per IP
   - Share download & passphrase endpoints (`/api/shares/*`): `30 req/min` per IP; passphrase failures capped at `10 failures / 15 min` per `(IP, share_token)` returning `429 Too Many Requests` with `Retry-After` header.
   - Email OTP endpoints (`/api/shares/{token}/otp/request` & `/otp/verify`): `10 req / 10 min` per IP (`DISTRIBUK_RATE_LIMIT_OTP_REQ_IP_10M`), `20 verify / 10 min` per IP (`DISTRIBUK_RATE_LIMIT_OTP_VERIFY_IP_10M`), `20 sends / hour` per share (`DISTRIBUK_RATE_LIMIT_OTP_SHARE_HOUR`), plus persistent per-(share, email) `60s` resend cooldown and `3 sends / 10 min` window (mirrored synthetically for unpermitted emails).
4. **CSRF Protection**:
   - All mutating requests (`POST`, `PUT`, `PATCH`, `DELETE`) under `/api/*` and `/auth/logout` MUST include the custom header `X-Distribuk-CSRF: 1` (and when authenticated, optional `X-CSRF-Token` matching `/api/me`). Cross-origin browsers cannot set custom headers without explicit CORS opt-in, neutralizing CSRF attacks.
5. **Body Size Limits**:
   - Standard JSON routes: `1 MiB` (`DefaultBodyLimit`).
   - File upload route (`POST /api/assets`): `max_single_asset_bytes + 1 MiB` multipart overhead (enforced both at Axum `DefaultBodyLimit` and inside `AssetUseCases`).
   - Paste-text route (`POST /api/assets/text`): `max_single_asset_bytes * 2 + 64 KiB` JSON-escaping headroom at Axum `DefaultBodyLimit` (so valid quote/newline-heavy UTF-8 text up to `max_single_asset_bytes` never fails transport framing), while exact decoded UTF-8 byte length is strictly enforced against `max_single_asset_bytes` inside `AssetUseCases`.

### 9.2 Standardized Error Response Schema

Every non-2xx API error returns `application/json`:

```json
{
  "error": {
    "code": "SHARE_EXPIRED",
    "message": "This share has expired and is no longer available.",
    "details": {
      "reason": "expired_by_time"
    }
  }
}
```

| Domain / App Error | HTTP Status | `error.code` |
|---|---|---|
| Validation / bad payload | `400` | `VALIDATION_ERROR` |
| Email OTP share created or requested with `noop` provider | `400` | `EMAIL_PROVIDER_REQUIRED_FOR_OTP` |
| Missing/invalid session | `401` | `AUTHENTICATION_REQUIRED` |
| Email OTP verification required | `401` | `OTP_REQUIRED` |
| Verification code expired | `401` | `OTP_EXPIRED` |
| Passphrase required | `401` | `PASSPHRASE_REQUIRED` |
| Forbidden / wrong email/domain | `403` | `ACCESS_DENIED` |
| Invalid or already-consumed OTP code | `403` | `INVALID_OTP` |
| Wrong passphrase | `403` | `INVALID_PASSPHRASE` |
| Missing CSRF header | `403` | `CSRF_REQUIRED` |
| Entity or share token not found | `404` | `NOT_FOUND` |
| Revoked / expired / exhausted share | `410` | `SHARE_REVOKED` / `SHARE_EXPIRED` / `SHARE_EXHAUSTED` |
| Single asset / group / user quota exceeded | `413` | `SINGLE_ASSET_TOO_LARGE` / `GROUP_QUOTA_EXCEEDED` / `USER_QUOTA_EXCEEDED` |
| Share `available_from` in future | `425` | `SHARE_NOT_YET_AVAILABLE` |
| Rate limit, per-recipient cap, OTP lockout, or OTP cooldown hit | `429` | `RATE_LIMITED` / `RECIPIENT_DOWNLOAD_LIMIT_REACHED` / `OTP_LOCKED_OUT` / `OTP_COOLDOWN_ACTIVE` |
| Internal / storage / crypto error | `500` | `INTERNAL_ERROR` |

### 9.3 Complete REST & Web Endpoint Contract

#### Health & Public Configuration

| Method & Path | Auth | Description & Response |
|---|---|---|
| `GET /api/health` | Public | `200 OK` `{ "status": "ok", "version": "0.1.0", "blob_backend": "local_fs"|"s3", "email_provider": "...", "pq_kem": "ML-KEM-1024+X25519", "pq_sig": "ML-DSA-65" }` |
| `GET /api/config/public` | Public | `200 OK` `{ "max_single_asset_bytes": 52428800, "max_group_bytes": 209715200, "default_user_quota_bytes": 1073741824, "email_capture_enabled": true|false, "otp_shares_enabled": true|false }` |

#### Authentication & Identity

| Method & Path | Auth | Description & Response |
|---|---|---|
| `GET /auth/google` | Public | Query `?return_to=/...`. Redirects (`302`) to OAuth2 authorization endpoint with PKCE S256. |
| `GET /auth/callback` | Public | Query `?code=...&state=...`. Completes OAuth2 exchange, sets session cookie, redirects (`302`). |
| `POST /auth/logout` | Session + CSRF | Deletes session file, clears cookie. Returns `204 No Content`. |
| `GET /api/me` | Optional | If signed in: `200 OK` `{ "authenticated": true, "user": { "id", "email", "display_name", "avatar_url", "is_admin" }, "csrf_token": "..." }`. If anonymous: `200 OK` `{ "authenticated": false, "user": null }`. |

#### Assets & Asset Groups (Authenticated Owner Only)

| Method & Path | Auth | Request & Response |
|---|---|---|
| `POST /api/assets` | Session + CSRF | `multipart/form-data`: field `file` (binary), optional field `group_id` (UUID). Returns `201 Created` with `AssetDto` (`id`, `filename`, `content_type`, `size_bytes`, `sha256`, `group_id`, `created_at`). |
| `POST /api/assets/text` | Session + CSRF | JSON `{ "content": "...", "filename": "optional.md", "content_type": "text/plain\|text/markdown\|application/json\|text/csv\|application/xml\|text/yaml", "group_id": "optional-uuid" }` (also accepts `application/yaml` alias). Validates strict safe text MIME allowlist (rejects active-web types/extensions), auto-generates `note-YYYYMMDD-HHMMSS.{ext}` when filename is omitted, enforces UTF-8 byte quotas under per-user lock, PQ-encrypts identically to file uploads, and audits `AssetUploaded`. Returns `201 Created` `AssetDto`. |
| `GET /api/assets` | Session | Query optional `?group_id=...`. Returns `200 OK` `{ "assets": [AssetDto, ...] }`. |
| `GET /api/assets/{asset_id}` | Session | Returns `200 OK` `AssetDto` (owner only). |
| `GET /api/assets/{asset_id}/download` | Session | Owner direct download (bypasses share limits). Returns `200 OK` raw decrypted stream + `Content-Disposition: attachment; filename="..."` + `X-Content-SHA256`. |
| `DELETE /api/assets/{asset_id}` | Session + CSRF | Deletes blob + metadata, updates group & user quota. Returns `204 No Content`. |
| `POST /api/groups` | Session + CSRF | JSON `{ "name": "Q4 Pack", "description": "...", "asset_ids": ["uuid", ...] }`. Validates total size `<= max_group_bytes`. Returns `201 Created` `GroupDto`. |
| `GET /api/groups` | Session | Returns `200 OK` `{ "groups": [GroupDto, ...] }`. |
| `GET /api/groups/{group_id}` | Session | Returns `200 OK` `GroupDetailDto` (includes `assets: [AssetDto]`). |
| `PUT /api/groups/{group_id}` | Session + CSRF | JSON `{ "name": "...", "description": "...", "asset_ids": [...] }`. Re-checks `max_group_bytes`. Returns `200 OK` `GroupDto`. |
| `DELETE /api/groups/{group_id}` | Session + CSRF | Deletes group container (optionally `?delete_assets=true` to also delete contained assets). Returns `204 No Content`. |

#### Share Management (Authenticated Owner Only)

| Method & Path | Auth | Request & Response |
|---|---|---|
| `POST /api/shares` | Session + CSRF | Request JSON (see schema below). Returns `201 Created` `ShareDto` including `share_url: "{public_base_url}/s/{token}"`. |
| `GET /api/shares` | Session | Lists all shares created by current user with computed `lifecycle_state`. Returns `200 OK` `{ "shares": [ShareDto, ...] }`. |
| `GET /api/shares/{share_id}` | Session | Detailed view of owner's share including download stats and policy. Returns `200 OK` `ShareDto`. |
| `POST /api/shares/{share_id}/revoke` | Session + CSRF | Optional JSON `{ "reason": "No longer needed" }`. Immediately revokes share. Returns `200 OK` `ShareDto`. |

**`POST /api/shares` Request Schema:**
```json
{
  "target": { "type": "single_asset", "asset_id": "uuid" },
  "title": "Board Deck v2",
  "access_policy": {
    "type": "specific_emails",
    "emails": ["alice@example.com", "bob@example.com"]
  },
  "passphrase": "optional-secret-passphrase",
  "expiration_policy": {
    "available_from": "2026-12-10T10:00:00Z",
    "expires_at": "2026-12-17T10:00:00Z",
    "max_downloads": 5,
    "max_downloads_per_recipient": 2,
    "inactivity_duration_secs": 86400
  },
  "notify_owner_on_download": true,
  "send_invite_emails": true
}
```
*(Other `target` variant: `{ "type": "asset_group", "group_id": "uuid" }`. Other `access_policy` variants: `{ "type": "public_link" }`, `{ "type": "authenticated_any" }`, `{ "type": "allowed_domains", "domains": ["acme.com"] }`, `{ "type": "email_otp", "allowed_emails": ["alice@example.com"], "allowed_domains": ["acme.com"] }` where empty arrays permit any verified email.)*

#### Recipient Share Portal & Downloads

| Method & Path | Auth | Request & Response |
|---|---|---|
| `GET /s/{share_token}` | Public | Serves the HTML Share Download Portal (`frontend/index.html` or `share.html`) with `Cache-Control: no-store`. |
| `GET /api/shares/{token}/info` | Policy-dependent | Optional `X-Share-Passphrase` header and/or share-scoped `distribuk_otp_grant` cookie. Returns `200 OK` (`Cache-Control: no-store`) `PublicShareInfoDto`: `{ "title", "target_type", "lifecycle_state", "access_policy_type", "requires_authentication", "requires_email_otp", "otp_verified", "otp_verified_email", "requires_passphrase", "passphrase_verified", "access_granted", "available_from", "expires_at", "remaining_downloads", "assets": [...] }` (`assets` list is populated **only** when `lifecycle_state == "active"` AND `access_granted == true` AND (`!requires_passphrase` OR `passphrase_verified`)). |
| `POST /api/shares/{token}/otp/request` | Public + CSRF | JSON `{ "email": "..." }`. Enforces 4-layer anti-bombing limits (per-IP 10/10m, per-share 20/hr, per-(share,email) 60s cooldown + 3/10m persistent window, + synthetic anti-enumeration mirror). Always returns uniform `200 OK` `{ "sent": true, "cooldown_secs": 60, "expires_in_secs": 600 }` when allowlists are configured (sending zero emails and writing zero challenge files for unpermitted addresses while logging `UnauthorizedAccessAttempt`). |
| `POST /api/shares/{token}/otp/verify` | Public + CSRF | JSON `{ "email": "...", "code": "123456" }`. Constant-time HMAC-SHA256 verification under `otp_{share_id}.lock` with 5-attempt lockout (`429 OTP_LOCKED_OUT`) and atomic single-use consumption (mirrored synthetically for unpermitted emails to eliminate enumeration oracles). On success returns `200 OK` (`Cache-Control: no-store`) `PublicShareInfoDto` and sets `Set-Cookie: distribuk_otp_grant=<token>; HttpOnly; SameSite=Lax; Path=/api/shares/{token}; Max-Age=1800[; Secure]`. |
| `POST /api/shares/{token}/verify-passphrase` | Policy-dependent + CSRF | JSON `{ "passphrase": "..." }`. Verifies passphrase in constant time, returns `200 OK` with unlocked `PublicShareInfoDto`, or `403 INVALID_PASSPHRASE` (audits + alerts owner). |
| `GET /api/shares/{token}/download/{asset_id}` | Policy-dependent | Optional `X-Share-Passphrase` header. Atomically checks all policies, increments download counters, decrypts blob, verifies SHA-256, audits, notifies owner. Returns `200 OK` binary stream + `Content-Disposition: attachment; filename="..."` + `X-Content-SHA256` + `Cache-Control: no-store`. |
| `GET /api/shares/{token}/download-zip` | Policy-dependent | Optional `X-Share-Passphrase` header. For `AssetGroup` shares (or single asset wrapped in zip). Atomically checks all policies, increments download count by 1, decrypts & verifies every asset, streams `application/zip` (`Content-Disposition: attachment; filename="{group_name}.zip"`). |

#### Tamper-Evident Audit Trail

| Method & Path | Auth | Request & Response |
|---|---|---|
| `GET /api/audit` | Session | Query `?limit=50&offset=0&event_type=...&target_id=...&include_archived=false`. Owners see entries related to their actions/assets/shares; admins see all. Default `include_archived=false` reads local hot entries with zero S3 GETs and reports `archived_total`. |
| `GET /api/audit/verify` | Session | Query `?deep=false\|true`. Default `deep=false` verifies all signed checkpoints + hot local suffix with zero S3 GETs; `deep=true` fetches & decrypts every archived S3 segment and verifies every entry `1..=N` end-to-end. |
| `GET /api/audit/export` | Session | Query `?format=json\|csv&include_archived=true\|false` (+ optional filters; defaults `include_archived=true`). `json` returns signed `SignedAuditProofBundle` (`Content-Disposition: attachment; filename="distribuk-audit-proof.json"`); `csv` returns RFC 4180 CSV (`Content-Disposition: attachment; filename="distribuk-audit.csv"`). |

#### Quotas & Admin Overrides

| Method & Path | Auth | Request & Response |
|---|---|---|
| `GET /api/quota` | Session | Returns `200 OK` `UserQuotaStatus` (`used_bytes`, `limit_bytes`, `remaining_bytes`, `max_single_asset_bytes`, `max_group_bytes`, `is_custom_override`). |
| `GET /api/admin/quotas` | Admin Session | Lists all custom per-user quota overrides. Returns `200 OK` `{ "overrides": [{ "email", "limit_bytes" }] }`. |
| `PUT /api/admin/quotas/{email}` | Admin Session + CSRF | JSON `{ "limit_bytes": 5368709120 }`. Persists encrypted override, audits `QuotaOverrideUpdated`. Returns `200 OK`. |
| `DELETE /api/admin/quotas/{email}` | Admin Session + CSRF | Removes custom override (reverts user to `default_user_quota_bytes`). Returns `204 No Content`. |

#### Dev / E2E Email Capture Inspection (Conditional)

Mounted **only** when `email.provider == "file_capture"`:
- `GET /api/dev/emails` — Returns `200 OK` `{ "emails": [CapturedEmailRecord, ...] }` (decrypted via `EmailCaptureReadPort`).
- `DELETE /api/dev/emails` (with CSRF header) — Clears captured emails (`204 No Content`).

---

## 10. Composition Root, Configuration & Background Reaper (`distribuk-server`)

### 10.1 Configuration Precedence
1. Built-in safe defaults.
2. TOML file at path given by `DISTRIBUK_CONFIG` (defaults to `./distribuk.toml` if present).
3. `DISTRIBUK_*` environment variable overrides (highest precedence).

### 10.2 `distribuk.toml` Schema & Environment Mapping

```toml
[server]
bind_addr = "127.0.0.1:8080"                # DISTRIBUK_BIND_ADDR
public_base_url = "http://localhost:8080"   # DISTRIBUK_PUBLIC_BASE_URL
frontend_dir = "frontend"                   # DISTRIBUK_FRONTEND_DIR
secure_cookies = false                      # DISTRIBUK_SECURE_COOKIES (auto-true if public_base_url is https://)
reaper_interval_secs = 60                   # DISTRIBUK_REAPER_INTERVAL_SECS

[storage]
data_dir = "./data"                         # DISTRIBUK_DATA_DIR
blob_backend = "local_fs"                   # DISTRIBUK_BLOB_BACKEND ("local_fs" | "s3")

[storage.s3]
bucket = ""                                 # DISTRIBUK_S3_BUCKET
region = "us-east-1"                        # DISTRIBUK_S3_REGION
endpoint_url = ""                           # DISTRIBUK_S3_ENDPOINT_URL (optional custom S3-compatible URL)
prefix = "distribuk/"                         # DISTRIBUK_S3_PREFIX
force_path_style = false                    # DISTRIBUK_S3_FORCE_PATH_STYLE
access_key_id = ""                          # DISTRIBUK_S3_ACCESS_KEY_ID
secret_access_key = ""                      # DISTRIBUK_S3_SECRET_ACCESS_KEY
session_token = ""                          # DISTRIBUK_S3_SESSION_TOKEN

[storage.audit_archive]
local_retention_days = 0                    # DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS (0 = disabled; e.g. 7 or 30)
# local_retention_secs = 0                  # DISTRIBUK_AUDIT_LOCAL_RETENTION_SECS (optional seconds override)
min_entries = 1                             # DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES
max_entries_per_segment = 4000              # DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES
prefix = ""                                 # DISTRIBUK_AUDIT_ARCHIVE_PREFIX (empty inherits [storage.s3].prefix)
# s3_consistent = true                      # DISTRIBUK_AUDIT_S3_CONSISTENT (X-Tigris-Consistent: true)
# object_lock_mode = "GOVERNANCE"           # DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE ("GOVERNANCE"|"COMPLIANCE")
# object_lock_days = 365                    # DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS (1..=36500)

[storage.audit_archive.s3]                  # Optional dedicated WORM S3 target (unset fields fall back to [storage.s3])
bucket = ""                                 # DISTRIBUK_AUDIT_S3_BUCKET
region = ""                                 # DISTRIBUK_AUDIT_S3_REGION
endpoint_url = ""                           # DISTRIBUK_AUDIT_S3_ENDPOINT_URL
access_key_id = ""                          # DISTRIBUK_AUDIT_S3_ACCESS_KEY_ID
secret_access_key = ""                      # DISTRIBUK_AUDIT_S3_SECRET_ACCESS_KEY
session_token = ""                          # DISTRIBUK_AUDIT_S3_SESSION_TOKEN

[auth]
session_ttl_secs = 86400                    # DISTRIBUK_SESSION_TTL_SECS
admin_emails = []                           # DISTRIBUK_ADMIN_EMAILS (comma-separated)

[auth.google]
client_id = ""                              # DISTRIBUK_GOOGLE_CLIENT_ID
client_secret = ""                          # DISTRIBUK_GOOGLE_CLIENT_SECRET
auth_url = "https://accounts.google.com/o/oauth2/v2/auth"         # DISTRIBUK_OAUTH_AUTH_URL
token_url = "https://oauth2.googleapis.com/token"                 # DISTRIBUK_OAUTH_TOKEN_URL
userinfo_url = "https://openidconnect.googleapis.com/v1/userinfo" # DISTRIBUK_OAUTH_USERINFO_URL

[quotas]
max_single_asset_bytes = 52428800           # DISTRIBUK_MAX_SINGLE_ASSET_BYTES (50 MiB)
max_group_bytes = 209715200                 # DISTRIBUK_MAX_GROUP_BYTES (200 MiB)
default_user_quota_bytes = 1073741824       # DISTRIBUK_DEFAULT_USER_QUOTA_BYTES (1 GiB)

[quotas.overrides]
# "vip@example.com" = 10737418240

[email]
provider = "file_capture"                   # DISTRIBUK_EMAIL_PROVIDER ("smtp"|"resend"|"sendgrid"|"mailgun"|"file_capture"|"noop")
from_address = "Distribuk <noreply@distribuk.local>" # DISTRIBUK_EMAIL_FROM

[email.smtp]
host = "localhost"                          # DISTRIBUK_SMTP_HOST
port = 587                                  # DISTRIBUK_SMTP_PORT
username = ""                               # DISTRIBUK_SMTP_USERNAME
password = ""                               # DISTRIBUK_SMTP_PASSWORD
tls_mode = "starttls"                       # DISTRIBUK_SMTP_TLS_MODE ("starttls"|"smtps"|"plain")

[email.resend]
api_key = ""                                # DISTRIBUK_RESEND_API_KEY
api_base = "https://api.resend.com"         # DISTRIBUK_RESEND_API_BASE

[email.sendgrid]
api_key = ""                                # DISTRIBUK_SENDGRID_API_KEY
api_base = "https://api.sendgrid.com"       # DISTRIBUK_SENDGRID_API_BASE

[email.mailgun]
api_key = ""                                # DISTRIBUK_MAILGUN_API_KEY
domain = ""                                 # DISTRIBUK_MAILGUN_DOMAIN
api_base = "https://api.mailgun.net"        # DISTRIBUK_MAILGUN_API_BASE

[rate_limits]
api_per_minute = 120                        # DISTRIBUK_RATE_LIMIT_API_PER_MIN
auth_per_minute = 30                        # DISTRIBUK_RATE_LIMIT_AUTH_PER_MIN
download_per_minute = 30                    # DISTRIBUK_RATE_LIMIT_DOWNLOAD_PER_MIN
passphrase_failures_per_15m = 10            # DISTRIBUK_RATE_LIMIT_PASSPHRASE_FAIL_15M
otp_requests_per_ip_10m = 10                # DISTRIBUK_RATE_LIMIT_OTP_REQ_IP_10M
otp_verify_per_ip_10m = 20                  # DISTRIBUK_RATE_LIMIT_OTP_VERIFY_IP_10M
otp_requests_per_share_hour = 20            # DISTRIBUK_RATE_LIMIT_OTP_SHARE_HOUR
```

### 10.3 Startup Sequence & Background Reaper

1. Load config (`distribuk.toml` + `DISTRIBUK_*` overrides) and initialize structured `tracing`.
2. Ensure `data_dir` subdirectories exist (`keys/` mode `0700`, `locks/`, `users/`, `assets/`, `groups/`, `shares/`, `sessions/`, `oauth_states/`, `otp_challenges/`, `otp_grants/`, `quotas/`, `audit/entries/`, and `blobs/` or `mail_capture/` as configured).
3. Load or bootstrap `MasterKeyMaterial` in `distribuk-crypto` (`0600`).
4. Instantiate outbound adapters (`PqCryptoAdapter`, `EncryptedFileMetadataStore`, `EncryptedFileAuditLog`, `LocalFsBlobStorage` or `S3BlobStorage`, configured `EmailPort` adapter, `GoogleOAuth2Adapter`, `SystemClock`, `RandomIdGenerator`).
5. Apply static `[quotas.overrides]` from config if not already overridden in encrypted `overrides.quotas.enc`.
6. Wire application use-case services (`AuthService`, `AssetService`, `ShareService`, `DownloadService`, `AuditService`, `UserQuotaService`).
7. Spawn background Tokio reaper task (interval `reaper_interval_secs`) that:
   - Purges expired `sessions/*.session.enc`, `oauth_states/*.oauth.enc`, `otp_challenges/*.otp.enc`, and `otp_grants/*.grant.enc`.
   - Scans shares for newly expired (`ExpiredByTime` / `ExpiredByInactivity`) shares where `expiry_notified_at.is_none()`, appends `ShareExpired` audit entry, dispatches `ShareExpiredAlert` email, and atomically records `expiry_notified_at`.
   - When `[storage.audit_archive]` is enabled, seals expired hot audit entries into immutable PQ-encrypted S3/Tigris segments (`If-None-Match: *` + `HEAD` verification), commits ML-DSA-65 signed `audit/checkpoints.audit.enc`, and prunes the archived local `.audit.enc` files.
8. Bind Axum HTTP listener (`distribuk-web`) with graceful shutdown on `SIGINT`/`SIGTERM`.

---

## 11. Verification & Assurance Strategy

1. **Pure Domain Unit Tests (`distribuk-domain`)**: Exhaustive tests for all 6 expiration modes, combined AND-policy edge cases, scheduled + inactivity anchor rules, all 5 `AccessPolicy` modes (including `EmailOtp`), quota overflow checks, and filename/email/domain sanitization.
2. **Formal Verification (`formal/`)**: Verus proof specifications (`--no-cheating`, 200 verified, 0 errors across 5 modules) verifying critical pure invariants — expiration policy monotonicity & AND-completeness, access-control & Email OTP challenge/grant soundness (`formal/otp_access.rs`), quota overflow-freedom & conservation, compliance/GPC dominance, and audit hash-chain sequence monotonicity.
3. **Cryptographic & Storage Tests (`distribuk-crypto`, `distribuk-storage`)**: Round-trip ML-KEM-1024 + X25519 + AES-256-GCM envelope tests, AAD tamper rejection, ciphertext bit-flip rejection, ML-DSA-65 signature verification & tamper detection, concurrent `fs2` locking stress tests, atomic write crash safety, and SigV4 S3 tests against a local mock S3 server.
4. **Application & HTTP Integration Tests (`distribuk-application`, `distribuk-web`)**: Full use-case tests with deterministic `FakeClock` and in-memory/temp-dir adapters; HTTP contract tests covering CSRF, security headers, rate limiting, and all status codes.
5. **End-to-End Playwright Suite (`e2e/`)**: Runs the real compiled `distribuk-server` binary with local OAuth2 mock + `file_capture` email provider + local S3 mock, testing real browser OAuth2 login, asset & group uploads, quota enforcement, all expiration & access control modes, passphrase protection, email capture inspection, and audit log verification/export.
