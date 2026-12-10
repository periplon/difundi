# Distribuk — Internationalization, Accessibility & Multi-Country Regulatory Compliance Specification

> **Status:** Authoritative Engineering Specification (v1.0)
> **Scope:** Extends [ARCHITECTURE.md](./ARCHITECTURE.md) across all 8 workspace crates (`distribuk-domain`, `distribuk-application`, `distribuk-crypto`, `distribuk-storage`, `distribuk-email`, `distribuk-auth`, `distribuk-web`, `distribuk-server`), `frontend/`, `verus/`, and `e2e/` while preserving **Strict Hexagonal Architecture**, **Zero Database Dependencies**, **Post-Quantum Encryption at Rest**, and **ML-DSA-65 Tamper-Evident Audit Integrity**.

---

## 1. Compliance & Architecture Non-Negotiable Invariants

1. **Zero Dark Patterns (Privacy by Design & Default — GDPR Art. 25)**
   - Non-essential consent categories (`preferences`, `diagnostics`) default to `false`.
   - Consent banner actions ("Accept All", "Reject All", "Customize") have **identical visual weight, button size, contrast, and single-click depth**.
   - **No cookie walls**: core authenticated and share-download functionality operates identically when non-essential cookies are rejected.
   - Consent withdrawal is **as easy as giving consent** (single click from persistent footer link on every page).
2. **Automatic Global Privacy Control (`Sec-GPC: 1`) Enforcement**
   - Whenever the HTTP request carries `Sec-GPC: 1` (or the client payload asserts `gpc_signal: true`), non-essential categories (`preferences`, `diagnostics`) are unconditionally forced to `false` server-side and client-side, `gpc_honored: true` is returned, and audit records capture `gpc_signal = true`.
3. **Zero Database Guarantee Preserved**
   - `ConsentRecord` and `AbuseReport` entities are stored as individual `PqEnvelopeV1`-encrypted plain files under `{data_dir}/consents/` and `{data_dir}/abuse_reports/` using atomic temp-file + `fsync` + rename + `fs2` advisory locks.
4. **Audit Chain Integrity During DSAR Erasure**
   - GDPR Art. 17 account erasure deletes all user PII files, blobs, assets, groups, shares, quota overrides, and sessions, **without rewriting or truncating historical audit files**. Instead, a cryptographically linked `PersonalDataErased` entry is appended so `AuditLogPort::verify_chain()` remains **100% valid** (GDPR Art. 17(3)(b) & (e) security-integrity basis).
5. **Hexagonal Purity & Determinism**
   - All locale parsing, jurisdiction resolution rules, consent evaluation, retention ceiling math, and DSAR validation live as pure, deterministic functions in `distribuk-domain` with zero IO, zero `Utc::now()`, and formalizable invariants for Verus.

---

## 2. Internationalization (i18n) & Localization Architecture

### 2.1 `Locale` & `TextDirection` (`crates/distribuk-domain/src/i18n.rs`)

```rust
/// Writing direction for UI layout and HTML email rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextDirection {
    Ltr,
    Rtl,
}

impl TextDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ltr => "ltr",
            Self::Rtl => "rtl",
        }
    }
}

/// Officially supported Distribuk UI, legal metadata, and email locales.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Locale {
    #[default]
    En,
    Es,
    Fr,
    De,
    Ja,
    Ar,
}
```

| Variant | Code (`as_str`) | BCP-47 (`bcp47`) | Native Name (`native_name`) | Direction (`dir`) |
|---|---|---|---|---|
| `Locale::En` | `"en"` | `"en-US"` | `"English"` | `TextDirection::Ltr` (`"ltr"`) |
| `Locale::Es` | `"es"` | `"es-ES"` | `"Español"` | `TextDirection::Ltr` (`"ltr"`) |
| `Locale::Fr` | `"fr"` | `"fr-FR"` | `"Français"` | `TextDirection::Ltr` (`"ltr"`) |
| `Locale::De` | `"de"` | `"de-DE"` | `"Deutsch"` | `TextDirection::Ltr` (`"ltr"`) |
| `Locale::Ja` | `"ja"` | `"ja-JP"` | `"日本語"` | `TextDirection::Ltr` (`"ltr"`) |
| `Locale::Ar` | `"ar"` | `"ar"` | `"العربية"` | **`TextDirection::Rtl` (`"rtl"`)** |

**Pure Domain Methods on `Locale`:**
- `pub const ALL: [Locale; 6] = [Locale::En, Locale::Es, Locale::Fr, Locale::De, Locale::Ja, Locale::Ar];`
- `pub const fn as_str(self) -> &'static str`
- `pub const fn dir(self) -> TextDirection` — returns `TextDirection::Rtl` **iff** `self == Locale::Ar`, else `TextDirection::Ltr`.
- `pub const fn is_rtl(self) -> bool` — `matches!(self, Self::Ar)`.
- `pub fn parse(raw: &str) -> Option<Self>` — trims, lowercases, splits primary subtag on `'-'` or `'_'` (so `"fr-CA"` -> `Locale::Fr`, `"ar-SA"` -> `Locale::Ar`, `"de_DE"` -> `Locale::De`).
- `pub fn from_accept_language(header: &str) -> Option<Self>` — parses RFC 9110 `Accept-Language` weighted list (`es-MX,es;q=0.9,en;q=0.8`), ignores entries with `q=0` or invalid quality outside `0.0..=1.0`, sorts stably by descending `q` (integer milli-weights `0..=1000` to avoid float NaN), and returns the first supported primary subtag match.

### 2.2 Deterministic Locale Negotiation Order

Resolved per request by pure helper `Locale::negotiate(query_lang, user_preferred, cookie_lang, accept_language, configured_default) -> Locale` (exposed via Axum extractor `ResolvedLocale` in `distribuk-web`):

| Priority | Source | Validation / Notes |
|---|---|---|
| **1 (Highest)** | Explicit `?lang=` query parameter | Parsed via `Locale::parse`. Ignored if unsupported. |
| **2** | Authenticated user's encrypted `User.preferred_locale` | Persisted inside `{data_dir}/users/{user_id}.user.enc` (`Option<Locale>`). |
| **3** | `distribuk_locale` strictly-necessary preference cookie | Parsed via `Locale::parse`. Set when visitor selects a language in the UI switcher. |
| **4** | `Accept-Language` HTTP request header | Parsed via `Locale::from_accept_language`. |
| **5 (Fallback)** | Configured default `compliance.default_locale` | Defaults to `Locale::En` (`"en"`). |

Every compliance/legal response echoes `Content-Language: {locale.as_str()}` and `Vary: Accept-Language, Cookie, Sec-GPC`.

### 2.3 Backward-Compatible `User` Entity Extensions (`crates/distribuk-domain/src/entities.rs`)

All newly added fields carry `#[serde(default)]` so existing PQ-encrypted `{user_id}.user.enc` files deserialize seamlessly without migration:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: UserId,
    pub google_sub: String,
    pub email: Email,
    pub display_name: String,
    pub avatar_url: Option<String>,
    pub is_admin: bool,
    pub created_at: DateTime<Utc>,
    pub last_login_at: DateTime<Utc>,
    // --- Compliance & i18n extensions ---
    #[serde(default)]
    pub preferred_locale: Option<Locale>,
    #[serde(default)]
    pub marketing_opt_in: bool, // Always false; Distribuk performs zero marketing
    #[serde(default)]
    pub terms_accepted_version: Option<u32>,
    #[serde(default)]
    pub terms_accepted_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub privacy_policy_accepted_version: Option<u32>,
}
```

### 2.4 Localized Email Templates (`distribuk-application/src/email_templates.rs`)

Extend `EmailCategory` in `crates/distribuk-domain/src/email.rs`:

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailCategory {
    ShareInvite,
    DownloadReceipt,
    ShareExpiredAlert,
    UnauthorizedAccessAlert,
    PersonalDataExportedNotice,
    AccountErasedNotice,
    AbuseReportReceipt,
}
```

**Mandatory Rendering Contract (ALL 7 templates × ALL 6 locales = 42 variants):**
1. Every builder takes `locale: Locale` (defaulting to the recipient's `User.preferred_locale`, or sender/request `Locale`, or `Locale::En`).
2. Every HTML email sets `<html lang="{locale.as_str()}" dir="{locale.dir().as_str()}">` and `<body dir="{locale.dir().as_str()}" style="font-family:system-ui,-apple-system,sans-serif;color:#0F172A;line-height:1.6;">`.
3. Technical values (URLs, email addresses, UUIDs, RFC 3339 timestamps, SHA-256 digests) are wrapped in `<span dir="ltr" style="unicode-bidi:isolate;">...</span>` inside Arabic (`ar`) HTML templates so bidirectional text never scrambles URLs or hashes.
4. All user-supplied values pass through `escape_html()`. Passphrases are **never** placed in any email.
5. Every template emits both localized plain-text (`text_body`) and localized HTML (`html_body`).

| Template Builder | `EmailCategory` | Required Parameters | Localized Subject Prefix (`en` / `es` / `fr` / `de` / `ja` / `ar`) |
|---|---|---|---|
| `build_share_invite_email` | `ShareInvite` | `locale, recipient, owner_name, owner_email, share_title, share_url, expiration_policy, requires_passphrase` | `en`: `shared "{title}" with you` / `es`: `compartió "{title}" contigo` / `fr`: `a partagé « {title} » avec vous` / `de`: `hat „{title}“ mit Ihnen geteilt` / `ja`: `「{title}」を共有しました` / `ar`: `شارك "{title}" معك عبر Distribuk` |
| `build_download_receipt_email` | `DownloadReceipt` | `locale, owner_email, resource_name, downloader_label, downloaded_at, total_downloads, max_downloads` | `en`: `Distribuk download receipt:` / `es`: `Recibo de descarga de Distribuk:` / `fr`: `Accusé de téléchargement Distribuk :` / `de`: `Distribuk-Download-Bestätigung:` / `ja`: `Distribuk ダウンロード通知:` / `ar`: `إشعار تنزيل من Distribuk:` |
| `build_share_expired_email` | `ShareExpiredAlert` | `locale, owner_email, share_title, reason, expired_at` | `en`: `Distribuk share expired:` / `es`: `Enlace de Distribuk caducado:` / `fr`: `Partage Distribuk expiré :` / `de`: `Distribuk-Freigabe abgelaufen:` / `ja`: `Distribuk 共有リンクの有効期限切れ:` / `ar`: `انتهت صلاحية مشاركة Distribuk:` |
| `build_unauthorized_access_email` | `UnauthorizedAccessAlert` | `locale, owner_email, share_title, reason, actor_label, occurred_at` | `en`: `Security alert: Unauthorized access attempt` / `es`: `Alerta de seguridad: Intento de acceso no autorizado` / `fr`: `Alerte de sécurité : Tentative d'accès non autorisé` / `de`: `Sicherheitswarnung: Unbefugter Zugriffsversuch` / `ja`: `セキュリティ警告: 不正アクセス試行` / `ar`: `تنبيه أمني: محاولة وصول غير مصرح بها` |
| `build_personal_data_exported_email` | `PersonalDataExportedNotice` | `locale, user_email, display_name, exported_at, request_ip_hash, export_sha256` | `en`: `Your Distribuk personal data export is ready` / `es`: `Confirmación de exportación de tus datos personales en Distribuk` / `fr`: `Confirmation d'export de vos données personnelles Distribuk` / `de`: `Bestätigung Ihres Distribuk-Datenexports` / `ja`: `Distribuk 個人データエクスポート完了のお知らせ` / `ar`: `تأكيد تصدير بياناتك الشخصية في Distribuk` |
| `build_account_erased_email` | `AccountErasedNotice` | `locale, user_email, display_name, erased_at, erased_assets, erased_groups, erased_shares` | `en`: `Your Distribuk account and personal data have been erased` / `es`: `Tu cuenta y datos personales de Distribuk han sido eliminados` / `fr`: `Votre compte et vos données personnelles Distribuk ont été effacés` / `de`: `Ihr Distribuk-Konto und Ihre personenbezogenen Daten wurden gelöscht` / `ja`: `Distribuk アカウントおよび個人データの削除完了` / `ar`: `تم محو حسابك وبياناتك الشخصية في Distribuk` |
| `build_abuse_report_receipt_email` | `AbuseReportReceipt` | `locale, reporter_email, report_id, category, received_at` | `en`: `Distribuk notice received (Ref: {id})` / `es`: `Aviso recibido en Distribuk (Ref.: {id})` / `fr`: `Signalement reçu par Distribuk (Réf. : {id})` / `de`: `Distribuk-Meldung eingegangen (Ref.: {id})` / `ja`: `Distribuk 通報受付確認（受付番号: {id}）` / `ar`: `تم استلام بلاغك في Distribuk (المرجع: {id})` |

> **Unit test gate:** `distribuk-application` MUST include a parameterized test over `Locale::ALL` × all 7 email builders asserting non-empty `subject`, `text_body`, `html_body`, proper `lang="..."` and `dir="rtl"` (for `Ar`) / `dir="ltr"` (for others), HTML escaping of `<script>`, and distinct localized strings per locale.

---

## 3. Multi-Country Regulatory Profiles (`ComplianceJurisdiction`)

### 3.1 `ComplianceJurisdiction` Enum (`crates/distribuk-domain/src/compliance.rs`)

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComplianceJurisdiction {
    /// EU/EEA: GDPR (2016/679) + ePrivacy / German TDDDG §25 + DDG §5 Impressum + EU DSA Art. 16 + EAA (EN 301 549)
    EuEea,
    /// United Kingdom: UK GDPR + PECR + Data Protection Act 2018
    Uk,
    /// United States / California: CCPA / CPRA + Global Privacy Control (Sec-GPC: 1) + ADA
    UsCa,
    /// Brazil: LGPD (Lei nº 13.709/2018)
    Br,
    /// Japan: APPI (Act on the Protection of Personal Information)
    Jp,
    /// Switzerland: FADP / revDSG (2023)
    Ch,
    /// Canada: PIPEDA + Quebec Law 25 (Bill 64)
    Ca,
    /// Strictest superset of all supported regulatory regimes (safe default)
    #[default]
    GlobalStrict,
}
```

### 3.2 Country Code Mapping (`ComplianceJurisdiction::from_country_code`)

Pure mapping from ISO 3166-1 alpha-2 country codes (case-insensitive):
- **EU/EEA (`EuEea`)**: `AT`, `BE`, `BG`, `HR`, `CY`, `CZ`, `DK`, `EE`, `FI`, `FR`, `DE`, `GR`, `HU`, `IE`, `IT`, `LV`, `LT`, `LU`, `MT`, `NL`, `PL`, `PT`, `RO`, `SK`, `SI`, `ES`, `SE` (27 EU member states) + `IS`, `LI`, `NO` (3 EEA states).
- **UK (`Uk`)**: `GB`, `UK`.
- **US (`UsCa`)**: `US` (applies CCPA/CPRA + GPC across all US visitors as the strictest US baseline).
- **Brazil (`Br`)**: `BR`.
- **Japan (`Jp`)**: `JP`.
- **Switzerland (`Ch`)**: `CH`.
- **Canada (`Ca`)**: `CA`.
- **Any other / `"XX"` / `"T1"` (Tor) / empty**: `None` -> falls through to visitor override or `compliance.default_jurisdiction` (`GlobalStrict`).

### 3.3 Jurisdiction Resolution Order (Anti-Spoofing Enforced)

Resolved in `distribuk-web` by extractor `ResolvedJurisdiction`:

1. **Trusted-Proxy Country Header (ONLY when direct peer IP matches `server.trusted_proxies`)**:
   - Inspects direct TCP peer IP (`ConnectInfo<SocketAddr>`) via existing `distribuk_web::extractors::is_trusted_proxy(peer_ip, &state.trusted_proxies)`.
   - **If and only if trusted**, reads `CF-IPCountry` first, then `X-Country-Code`, and resolves via `ComplianceJurisdiction::from_country_code`.
   - If the direct peer IP is **not** in `server.trusted_proxies` (including when `trusted_proxies` is empty), both headers are **completely ignored** so untrusted clients cannot spoof jurisdiction headers to downgrade privacy protections.
2. **Optional Visitor / User Override**:
   - Query param `?jurisdiction=` (validated by `ComplianceJurisdiction::parse`), else `distribuk_jurisdiction` cookie (validated by `ComplianceJurisdiction::parse`).
3. **Configured Default**:
   - `compliance.default_jurisdiction` (defaults to `ComplianceJurisdiction::GlobalStrict`).

### 3.4 Regulatory Rules Matrix (`JurisdictionRules`)

Pure domain method `ComplianceJurisdiction::rules(&self) -> JurisdictionRules`:

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JurisdictionRules {
    /// True if prior affirmative opt-in is required before any non-essential cookies/storage.
    pub opt_in_required: bool,
    /// True if CCPA/CPRA "Do Not Sell or Share My Personal Information" & GPC disclosure applies.
    pub ccpa_do_not_sell: bool,
    /// True if German DDG §5 / EU legal notice (Impressum) link is mandatory in footer.
    pub impressum_required: bool,
    /// True if EU DSA Art. 16 notice-and-action reporting mechanism is prominently surfaced.
    pub dsa_reporting: bool,
    /// True if EU Accessibility Act (EN 301 549) / ADA accessibility statement & controls are surfaced.
    pub eaa_accessibility: bool,
    /// Statutory minimum age of digital consent without parental authorization.
    pub age_of_digital_consent: u8,
    /// Statutory DSAR fulfillment deadline in calendar days.
    pub dsar_response_days: u16,
    /// True if Global Privacy Control (Sec-GPC: 1) has mandatory opt-out legal effect.
    pub gpc_legally_binding: bool,
    /// Human-readable legal frameworks active for this profile.
    pub frameworks: Vec<&'static str>,
}
```

| Jurisdiction | `opt_in_required` | `ccpa_do_not_sell` | `impressum_required` | `dsa_reporting` | `eaa_accessibility` | `age_of_digital_consent` | `dsar_response_days` | `gpc_legally_binding` | Frameworks |
|---|---|---|---|---|---|---|---|---|---|
| `EuEea` | `true` | `false` | `true` | `true` | `true` | `16` | `30` | `true` | GDPR, ePrivacy/TDDDG §25, DDG §5, DSA Art. 16, EAA/EN 301 549 |
| `Uk` | `true` | `false` | `false` | `false` | `true` | `13` | `30` | `true` | UK GDPR, PECR, DPA 2018 |
| `UsCa` | `false` *(GPC/opt-out)* | `true` | `false` | `false` | `true` | `16` | `45` | `true` | CCPA/CPRA, Sec-GPC, ADA |
| `Br` | `true` | `false` | `false` | `false` | `true` | `16` | `15` | `true` | LGPD (Lei 13.709/2018) |
| `Jp` | `true` | `false` | `false` | `false` | `true` | `16` | `30` | `true` | APPI |
| `Ch` | `true` | `false` | `true` | `false` | `true` | `16` | `30` | `true` | FADP / revDSG |
| `Ca` | `true` | `false` | `false` | `false` | `true` | `14` | `30` | `true` | PIPEDA, Quebec Law 25 |
| `GlobalStrict` | `true` | `true` | `true` | `true` | `true` | `16` | `15` | `true` | Strictest Superset (GDPR, UK GDPR, CCPA/CPRA, LGPD, APPI, FADP, PIPEDA/Law 25, DSA, EAA) |

> Note: Distribuk **honors `Sec-GPC: 1` globally** across ALL 8 jurisdictions regardless of whether a local statute requires it.

---

## 4. Cookie & Consent Management Platform (CMP)

### 4.1 Domain Entities (`crates/distribuk-domain/src/compliance.rs`)

```rust
/// Strongly typed UUID wrapper for persisted consent proofs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConsentId(pub Uuid);

/// Granular cookie/storage consent categories.
/// Invariant: `necessary` is ALWAYS `true` and cannot be disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentPreferences {
    pub necessary: bool,    // Immutable invariant: always true
    pub preferences: bool,  // Default: false (non-essential UI ergonomics beyond strict necessity)
    pub diagnostics: bool,  // Default: false (optional privacy-preserving error diagnostics; zero third-party trackers)
}

impl Default for ConsentPreferences {
    fn default() -> Self {
        Self {
            necessary: true,
            preferences: false,
            diagnostics: false,
        }
    }
}

impl ConsentPreferences {
    /// Pure constructor enforcing invariants:
    /// 1. `necessary` is always `true`.
    /// 2. If `gpc_signal` is `true`, non-essential categories are forced to `false`.
    pub const fn evaluated(preferences: bool, diagnostics: bool, gpc_signal: bool) -> Self {
        if gpc_signal {
            Self {
                necessary: true,
                preferences: false,
                diagnostics: false,
            }
        } else {
            Self {
                necessary: true,
                preferences,
                diagnostics,
            }
        }
    }
}

/// Persisted GDPR Art. 7(1) proof-of-consent record stored PQ-encrypted at
/// `{data_dir}/consents/{consent_id}.consent.enc` with AAD `b"consent:{consent_id}"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentRecord {
    pub id: ConsentId,
    pub subject_user_id: Option<UserId>,
    pub subject_token_hash: Sha256Hex, // SHA-256 of consent cookie value (or user_id when signed in)
    pub jurisdiction: ComplianceJurisdiction,
    pub policy_version: u32,
    pub necessary: bool,               // Always true
    pub preferences: bool,             // Stored effective value (false if gpc_signal == true)
    pub diagnostics: bool,             // Stored effective value (false if gpc_signal == true)
    pub gpc_signal: bool,
    pub withdrawn: bool,
    pub recorded_at: DateTime<Utc>,
    pub withdrawn_at: Option<DateTime<Utc>>,
}
```

### 4.2 `Sec-GPC: 1` Detection & Evaluation Semantics

- Server detects GPC from the HTTP header `Sec-GPC` (case-insensitive name): `gpc_detected = headers.get("sec-gpc").and_then(|v| v.to_str().ok()).map(str::trim) == Some("1")`.
- Effective GPC flag on write (`POST /api/compliance/consent`): `effective_gpc = gpc_detected || req.gpc_signal`.
- Effective preferences evaluated on **both** write (`POST`) and read (`GET`):
  - If `withdrawn == true` OR `effective_gpc == true`: `preferences = false`, `diagnostics = false`, `necessary = true`.
  - `gpc_honored = effective_gpc`.
- **`requires_consent_prompt: bool` Deterministic Truth Table** (returned by `GET /api/compliance/consent`):
  - `false` if `gpc_detected == true` (GPC already expressed opt-out; UI shows a subtle non-blocking "Global Privacy Control honored" status badge in footer/preferences instead of a nag banner).
  - `false` if an active, non-withdrawn `ConsentRecord` exists **AND** `record.policy_version == config.cookie_policy_version`.
  - `true` otherwise (no consent record yet, consent was withdrawn, or `cookie_policy_version` was bumped after material policy changes).

### 4.3 Complete Cookie & Local Storage Catalog

Disclosed dynamically by `GET /api/compliance/config` (`cookie_catalog`) and `/api/compliance/legal/cookies`:

| Name | Storage | Category | Attributes | Max-Age | Purpose & Legal Basis |
|---|---|---|---|---|---|
| `distribuk_session` | Cookie | `necessary` | `HttpOnly; SameSite=Lax; Path=/` (+ `Secure` on HTTPS) | `session_ttl_secs` (default 24h) | Authenticated OAuth2 session identifier. Strictly necessary (TDDDG §25(2) Nr. 2 / ePrivacy Art. 5(3) / PECR Reg. 6(4)). |
| `distribuk_consent_id` | Cookie | `necessary` | `HttpOnly; SameSite=Lax; Path=/` (+ `Secure` on HTTPS) | `31536000` (365 days) | Opaque UUID linking visitor to their encrypted `ConsentRecord` proof. Strictly necessary to remember privacy choice. |
| `distribuk_locale` | Cookie | `necessary` | `SameSite=Lax; Path=/` (+ `Secure` on HTTPS) | `31536000` (365 days) | Visitor-selected UI language (`en\|es\|fr\|de\|ja\|ar`). Strictly necessary user-requested interface preference. |
| `distribuk_a11y_prefs` | Cookie / `localStorage` | `necessary` | `SameSite=Lax; Path=/` (+ `Secure` on HTTPS) | `31536000` (365 days) | Accessibility Drawer settings (contrast, font scale, reduced motion, dyslexia spacing). Strictly necessary for EAA / WCAG 2.2 accessibility. |
| `distribuk_ui_prefs` | `localStorage` | `preferences` | Client-only JSON (never sent to server) | Persistent until cleared/withdrawn | Optional non-essential UI convenience state (e.g., last dashboard tab, table sort order). **Cleared immediately** on withdrawal or `Sec-GPC: 1`. |
| `distribuk_diag_opt_in` | In-memory flag | `diagnostics` | Never stored third-party | Session only | Enables optional first-party client error reporting to operator logs. **Always disabled** when `Sec-GPC: 1` or not consented. |

> Distribuk uses **ZERO third-party advertising, analytics, social-pixel, or cross-site tracking cookies**.

### 4.4 New `AuditEventType` Variants (`crates/distribuk-domain/src/audit.rs`)

Add the following 7 variants to `AuditEventType` (serialized `snake_case`):

| Variant | `as_str()` | `target_type` | `target_id` | Mandatory `metadata` Keys |
|---|---|---|---|---|
| `ConsentRecorded` | `"consent_recorded"` | `"consent"` | `{consent_id}` | `jurisdiction`, `policy_version`, `preferences`, `diagnostics`, `gpc_signal` |
| `ConsentWithdrawn` | `"consent_withdrawn"` | `"consent"` | `{consent_id}` | `jurisdiction`, `policy_version`, `gpc_signal` |
| `PersonalDataExported` | `"personal_data_exported"` | `"user"` | `{user_id}` | `format` (`"signed_json"`), `export_sha256`, `locale` |
| `PersonalDataErased` | `"personal_data_erased"` | `"user"` | `{user_id}` | `erased_assets`, `erased_groups`, `erased_shares`, `erased_sessions`, `reason_provided` (`"true"\|"false"`) — **ZERO raw email/name PII** |
| `ProfileRectified` | `"profile_rectified"` | `"user"` | `{user_id}` | `fields_updated` (comma-separated field names, e.g., `"display_name,preferred_locale"`) |
| `TermsAccepted` | `"terms_accepted"` | `"user"` | `{user_id}` | `terms_version`, `policy_version`, `jurisdiction` |
| `AbuseReportSubmitted` | `"abuse_report_submitted"` | `"abuse_report"` | `{report_id}` | `category`, `has_reporter_email` (`"true"\|"false"`) |

---

## 5. DSAR, CMP & Legal Compliance REST API Contract (`distribuk-web`)

All endpoints adhere to Distribuk's standardized error schema (`{ "error": { "code", "message", "details" } }`) and security headers.

**CSRF Rule for Mutating Endpoints (`POST`, `PATCH`):**
- Always requires `X-Distribuk-CSRF: 1`.
- When an authenticated `distribuk_session` cookie is present, also validates `X-CSRF-Token` against `session.csrf_token` (constant-time comparison via `subtle::ConstantTimeEq`) if sent — and **requires** `X-CSRF-Token` on all `/api/privacy/*` endpoints!

### 5.1 `GET /api/compliance/config` (Public)

- **Query**: Optional `?lang=en|es|fr|de|ja|ar`, optional `?jurisdiction=...`.
- **Response `200 OK`**:
```json
{
  "jurisdiction": "eu_eea",
  "resolved_locale": "de",
  "resolved_dir": "ltr",
  "supported_locales": [
    { "code": "en", "bcp47": "en-US", "native_name": "English", "dir": "ltr" },
    { "code": "es", "bcp47": "es-ES", "native_name": "Español", "dir": "ltr" },
    { "code": "fr", "bcp47": "fr-FR", "native_name": "Français", "dir": "ltr" },
    { "code": "de", "bcp47": "de-DE", "native_name": "Deutsch", "dir": "ltr" },
    { "code": "ja", "bcp47": "ja-JP", "native_name": "日本語", "dir": "ltr" },
    { "code": "ar", "bcp47": "ar", "native_name": "العربية", "dir": "rtl" }
  ],
  "gpc_detected": false,
  "gpc_honored": false,
  "policy_version": 1,
  "terms_version": 1,
  "cookie_policy_version": 1,
  "controller": {
    "name": "Distribuk Operator Ltd.",
    "address": "Musterstraße 1, 10115 Berlin, Germany",
    "registration_id": "HRB 123456 B",
    "dpo_name": "Data Protection Officer",
    "dpo_email": "dpo@distribuk.example",
    "supervisory_authority": "BfDI / State Data Protection Authority",
    "data_residency_region": "eu-central-1",
    "retention_max_days": 365
  },
  "jurisdiction_rules": {
    "opt_in_required": true,
    "ccpa_do_not_sell": false,
    "impressum_required": true,
    "dsa_reporting": true,
    "eaa_accessibility": true,
    "age_of_digital_consent": 16,
    "dsar_response_days": 30,
    "gpc_legally_binding": true
  },
  "cookie_catalog": [
    {
      "name": "distribuk_session",
      "category": "necessary",
      "storage": "cookie",
      "max_age_secs": 86400,
      "http_only": true,
      "same_site": "Lax",
      "purpose_key": "cookie.purpose.session"
    }
  ]
}
```

### 5.2 `GET /api/compliance/consent` (Public / Optional Session)

- Reads `distribuk_consent_id` cookie (UUID) -> looks up encrypted `ConsentRecord` via `MetadataStorePort::get_consent(id)`. If absent and user is authenticated, falls back to `MetadataStorePort::get_latest_consent_by_user(user.id)`.
- Evaluates live `Sec-GPC: 1` header.
- **Response `200 OK`**:
```json
{
  "consent_id": "550e8400-e29b-41d4-a716-446655440000",
  "has_record": true,
  "requires_consent_prompt": false,
  "jurisdiction": "eu_eea",
  "policy_version": 1,
  "current_policy_version": 1,
  "preferences": {
    "necessary": true,
    "preferences": false,
    "diagnostics": false
  },
  "gpc_detected": true,
  "gpc_honored": true,
  "withdrawn": false,
  "recorded_at": "2026-12-10T05:30:00Z",
  "withdrawn_at": null
}
```
*(When no record exists: `consent_id: null`, `has_record: false`, `recorded_at: null`, `preferences: { necessary: true, preferences: false, diagnostics: false }`, `requires_consent_prompt: !gpc_detected`.)*

### 5.3 `POST /api/compliance/consent` (Public / Optional Session + CSRF)

- **Headers**: `X-Distribuk-CSRF: 1` (+ `X-CSRF-Token` verified if authenticated).
- **Request JSON**:
```json
{
  "preferences": true,
  "diagnostics": false,
  "jurisdiction": "eu_eea",
  "gpc_signal": false
}
```
  *(All fields optional except `preferences` and `diagnostics` booleans; `jurisdiction` falls back to server-resolved jurisdiction; `gpc_signal` defaults to `false` and is OR'd with server-detected `Sec-GPC: 1`.)*
- **Side Effects**:
  1. Evaluates `effective = ConsentPreferences::evaluated(req.preferences, req.diagnostics, effective_gpc)`.
  2. Allocates new `ConsentId(id_gen.new_uuid())`.
  3. Computes `subject_token_hash = crypto.sha256_hex(consent_id.to_string().as_bytes())`.
  4. Persists `ConsentRecord` PQ-encrypted at `{data_dir}/consents/{consent_id}.consent.enc` with AAD `b"consent:{consent_id}"`.
  5. Appends `AuditEventType::ConsentRecorded` to `AuditLogPort`.
  6. Sets cookie `Set-Cookie: distribuk_consent_id={consent_id}; HttpOnly; SameSite=Lax; Path=/; Max-Age=31536000` (+ `; Secure` when `effective_secure_cookies == true`).
- **Response `201 Created` (`ConsentReceiptDto`)**:
```json
{
  "consent_id": "550e8400-e29b-41d4-a716-446655440000",
  "jurisdiction": "eu_eea",
  "policy_version": 1,
  "preferences": {
    "necessary": true,
    "preferences": false,
    "diagnostics": false
  },
  "gpc_detected": true,
  "gpc_honored": true,
  "withdrawn": false,
  "recorded_at": "2026-12-10T05:35:00Z"
}
```

### 5.4 `POST /api/compliance/consent/withdraw` (Public / Optional Session + CSRF)

- **Headers**: `X-Distribuk-CSRF: 1` (+ `X-CSRF-Token` if authenticated).
- **Request JSON**: Empty body or `{}`.
- **Side Effects**:
  1. Locates active `ConsentRecord` via `distribuk_consent_id` cookie or authenticated `user.id`. If none exists, creates a withdrawn record documenting the opt-out.
  2. Sets `withdrawn = true`, `withdrawn_at = Some(now)`, `preferences = false`, `diagnostics = false`, `necessary = true`.
  3. Atomically persists updated encrypted `ConsentRecord`.
  4. Appends `AuditEventType::ConsentWithdrawn`.
  5. Keeps/sets `distribuk_consent_id` cookie referencing the withdrawn record (so the server knows consent was explicitly withdrawn; UI clears `distribuk_ui_prefs`).
- **Response `200 OK`**:
```json
{
  "consent_id": "550e8400-e29b-41d4-a716-446655440000",
  "withdrawn": true,
  "withdrawn_at": "2026-12-10T05:40:00Z",
  "preferences": {
    "necessary": true,
    "preferences": false,
    "diagnostics": false
  },
  "gpc_honored": false
}
```

### 5.5 `GET /api/privacy/export` (Authenticated Session — GDPR Art. 15 & 20 / CCPA / LGPD)

- **Auth**: `RequireAuth` (`401` if anonymous).
- **Response Headers**:
  - `Content-Type: application/json; charset=utf-8`
  - `Content-Disposition: attachment; filename="distribuk-personal-data-export.json"`
  - `Cache-Control: no-store`
  - `X-Content-SHA256: {sha256_hex_of_canonical_payload}`
- **Side Effects**:
  1. Gathers user's encrypted profile, `UserQuotaStatus`, all owned `Asset` metadata (no raw encrypted blob bytes; includes filename, MIME, size, SHA-256, timestamps), all owned `AssetGroup` records, all owned `Share` records (excluding `passphrase_hash` secret PHC string — emits `has_passphrase: bool`), all `ConsentRecord`s linked to `user.id`, and all user-scoped `AuditEntry` records.
  2. Builds `CanonicalPersonalDataExportPayload`, computes `payload_sha256 = crypto.sha256_hex(canonical_bytes)`, and signs `hex::decode(payload_sha256)` using `crypto.sign_pq(...)` (**FIPS 204 ML-DSA-65**) so the user has a cryptographically verifiable portability archive!
  3. Appends `AuditEventType::PersonalDataExported`.
  4. Dispatches localized `PersonalDataExportedNotice` email via `EmailPort` (best-effort; email failure logged, does not block DSAR fulfillment).
- **Response `200 OK` (`SignedPersonalDataExport`)**:
```json
{
  "schema_version": 1,
  "exported_at": "2026-12-10T05:45:00Z",
  "controller": {
    "name": "Distribuk Operator Ltd.",
    "dpo_email": "dpo@distribuk.example",
    "data_residency_region": "eu-central-1"
  },
  "profile": {
    "id": "uuid",
    "email": "alice@acme.test",
    "display_name": "Alice Example",
    "avatar_url": null,
    "is_admin": false,
    "preferred_locale": "en",
    "marketing_opt_in": false,
    "terms_accepted_version": 1,
    "terms_accepted_at": "2026-12-01T10:00:00Z",
    "created_at": "2026-12-01T10:00:00Z",
    "last_login_at": "2026-12-10T05:00:00Z"
  },
  "quota": {
    "used_bytes": 102400,
    "limit_bytes": 1073741824,
    "remaining_bytes": 1073639424,
    "is_custom_override": false
  },
  "assets": [ "..." ],
  "groups": [ "..." ],
  "shares": [ "..." ],
  "consents": [ "..." ],
  "audit_entries": [ "..." ],
  "payload_sha256": "64-hex-chars",
  "signature_alg": "ML-DSA-65",
  "signer_key_id": "32-hex-chars",
  "ml_dsa_65_public_key_b64": "...",
  "export_signature_b64": "..."
}
```

### 5.6 `PATCH /api/privacy/profile` (Authenticated Session + CSRF — GDPR Art. 16 Rectification)

- **Auth & CSRF**: `RequireAuth` + `X-Distribuk-CSRF: 1` + `X-CSRF-Token`.
- **Request JSON** (all fields optional; at least one field must be provided):
```json
{
  "display_name": "Alice M. Example",
  "preferred_locale": "fr",
  "marketing_opt_in": false,
  "terms_accepted_version": 1
}
```
- **Validation Rules**:
  - `display_name`: trimmed, 1..=120 UTF-8 chars, no control chars.
  - `preferred_locale`: must be a valid `Locale` (`en|es|fr|de|ja|ar`).
  - `marketing_opt_in`: if supplied as `true`, rejected with `400 VALIDATION_ERROR` (`"Distribuk does not send marketing communications; marketing_opt_in must be false"`), guaranteeing zero-marketing compliance.
  - `terms_accepted_version`: if supplied, must be `>= 1` and `<= config.terms_version`; sets `terms_accepted_at = Some(now)` and `privacy_policy_accepted_version = Some(config.policy_version)`.
- **Side Effects**:
  - Atomically updates `{data_dir}/users/{user_id}.user.enc`.
  - If `preferred_locale` changed, also sets `distribuk_locale` cookie to match.
  - Appends `AuditEventType::ProfileRectified` (and `AuditEventType::TermsAccepted` if `terms_accepted_version` changed).
- **Response `200 OK`**: Updated sanitized `UserProfileDto`.

### 5.7 `POST /api/privacy/erasure` (Authenticated Session + CSRF — GDPR Art. 17 / CCPA Delete / LGPD)

- **Auth & CSRF**: `RequireAuth` + `X-Distribuk-CSRF: 1` + `X-CSRF-Token`.
- **Request JSON**:
```json
{
  "confirm_email": "alice@acme.test",
  "reason": "No longer using the service"
}
```
  - `confirm_email` MUST match `user.email` (case-insensitive trimmed equality); mismatch returns `400 VALIDATION_ERROR` (`EMAIL_CONFIRMATION_MISMATCH`).
  - `reason` is optional, max 500 chars, no control chars.

- **Exact Atomic Erasure Choreography (Audit-Chain Preserving):**

```mermaid
sequenceDiagram
    participant Client
    participant Web as distribuk-web
    participant App as PrivacyService
    participant Meta as MetadataStorePort
    participant Blob as BlobStoragePort
    participant Audit as AuditLogPort
    participant Email as EmailPort

    Client->>Web: POST /api/privacy/erasure { confirm_email, reason }
    Web->>App: erase_account(user, confirm_email, reason, ip, locale)
    App->>App: 1. Validate confirm_email == user.email
    App->>Meta: 2. acquire_user_quota_lock(user.id)
    App->>Meta: 3. List & delete all user Shares (revokes links immediately)
    App->>Meta: 4. List & delete all user AssetGroups
    loop For each owned Asset
        App->>Blob: 5a. delete_blob(asset.blob_key) [LocalFS or S3]
        App->>Meta: 5b. delete_asset(asset.id)
    end
    App->>Meta: 6. remove_quota_override(&user.email)
    App->>Meta: 7. delete_sessions_by_user(user.id)
    App->>Meta: 8. anonymize_consents_for_user(user.id) [sets subject_user_id = None]
    App->>Meta: 9. delete_user(user.id) [removes users/{user_id}.user.enc]
    App->>Audit: 10. append(PersonalDataErased) [actor_email = None, preserves ML-DSA-65 chain!]
    App->>Email: 11. send(AccountErasedNotice in user's locale)
    Note over Meta: Drop user_quota lock
    App-->>Web: ErasureReceiptDto
    Web-->>Client: 200 OK + Set-Cookie: distribuk_session=; Max-Age=0
```

> **Why `anonymize_consents_for_user` instead of deleting consent files?**
> Under GDPR Art. 7(1) and Art. 17(3)(b), controllers must retain proof that valid consent was collected/withdrawn. Clearing `subject_user_id = None` decouples the `ConsentRecord` from any identifiable user record while retaining a pseudonymous hash-only accountability receipt.
>
> **Why `AuditLogPort::verify_chain()` stays 100% valid:**
> Historical `000000000001.audit.enc .. N.audit.enc` files are NEVER modified or deleted (every file is already PQ-encrypted at rest and access-restricted). The newly appended entry `N+1` (`PersonalDataErased`) chains directly to `entry_hash(N)` and omits `actor_email` so no new PII enters the log.

- **Response `200 OK` (`ErasureReceiptDto`)** + `Set-Cookie: distribuk_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`:
```json
{
  "erased": true,
  "user_id": "uuid",
  "erased_at": "2026-12-10T05:50:00Z",
  "erased_assets": 4,
  "erased_groups": 1,
  "erased_shares": 2,
  "erased_sessions": 1,
  "audit_sequence": 42,
  "confirmation_email_sent": true
}
```

### 5.8 `POST /api/compliance/abuse-reports` (Public / Optional Session + CSRF — EU DSA Art. 16 / DMCA)

- **Rate Limit**: Dedicated strict bucket `compliance_abuse_per_15m` (default `10 req / 15 min` per IP, `429 RATE_LIMITED`).
- **Headers**: `X-Distribuk-CSRF: 1` (+ `X-CSRF-Token` if authenticated).
- **Request JSON**:
```json
{
  "target_url_or_token": "https://distribuk.example/s/abc123...",
  "category": "illegal_content",
  "description": "Detailed factual explanation of the allegedly unlawful content.",
  "reporter_email": "reporter@example.org"
}
```
- **Validation Rules**:
  - `target_url_or_token`: trimmed, 1..=512 chars, no control chars.
  - `category`: enum `AbuseCategory`: `"illegal_content"` | `"copyright"` | `"privacy_violation"` | `"malware"` | `"other"`.
  - `description`: trimmed, 10..=4000 chars, no control chars (except `\n`, `\r`, `\t`).
  - `reporter_email`: optional; if present, validated via `Email::parse`.
- **Persistence**: `AbuseReport` struct stored PQ-encrypted at `{data_dir}/abuse_reports/{report_id}.report.enc` with AAD `b"abuse_report:{report_id}"` (zero DB!).
- **Side Effects**:
  1. Persists encrypted `AbuseReport` (`status: AbuseReportStatus::Received`, `reporter_ip_hash: crypto.hash_ip(&ip)`).
  2. Appends `AuditEventType::AbuseReportSubmitted`.
  3. If `reporter_email` is `Some(email)`, dispatches localized `AbuseReportReceipt` email (EU DSA Art. 16(4) confirmation of receipt without undue delay).
- **Response `201 Created`**:
```json
{
  "report_id": "uuid",
  "received_at": "2026-12-10T05:55:00Z",
  "status": "received"
}
```

### 5.9 `GET /api/compliance/legal/{doc}` (Public, Optional `?lang=en|es|fr|de|ja|ar`)

- **Allowed `{doc}` slugs** (any other value -> `404 NOT_FOUND`):
  - `privacy` — Privacy Notice (GDPR Art. 13/14, CCPA, LGPD, APPI, FADP, PIPEDA)
  - `terms` — Terms of Service
  - `cookies` — Cookie & Storage Policy (ePrivacy / TDDDG §25 / PECR)
  - `impressum` — Legal Notice / Provider Identification (German DDG §5 / Swiss revDSG)
  - `accessibility` — Accessibility Statement (EAA / EN 301 549 / WCAG 2.2 AA & AAA / ADA)
  - `subprocessors` — Subprocessor & Infrastructure Transparency Register (dynamically reflects active `blob_backend`, `email.provider`, and OAuth2 identity provider!)
- **Response `200 OK`**:
```json
{
  "doc": "privacy",
  "locale": "en",
  "dir": "ltr",
  "version": 1,
  "effective_date": "2026-12-10",
  "jurisdiction": "global_strict",
  "title": "Privacy Notice",
  "controller": {
    "name": "Distribuk Operator Ltd.",
    "address": "Musterstraße 1, 10115 Berlin, Germany",
    "registration_id": "HRB 123456 B",
    "dpo_name": "Data Protection Officer",
    "dpo_email": "dpo@distribuk.example",
    "supervisory_authority": "BfDI / State Data Protection Authority",
    "data_residency_region": "eu-central-1",
    "retention_max_days": 365
  },
  "runtime_disclosures": {
    "blob_storage_backend": "local_fs",
    "email_provider": "smtp",
    "identity_provider": "Google OAuth2 / OIDC (PKCE S256)",
    "encryption_at_rest": "ML-KEM-1024 + X25519 + AES-256-GCM (PqEnvelopeV1)",
    "audit_signatures": "FIPS 204 ML-DSA-65 + SHA-256 hash chain",
    "database_engine": "None (encrypted plain files only)",
    "third_party_trackers": "None"
  },
  "sections": [
    {
      "id": "controller_identity",
      "heading": "1. Data Controller & Data Protection Officer",
      "paragraphs": [ "..." ]
    }
  ]
}
```

---

## 6. Data Retention Enforcement & Configuration (`distribuk-server`)

### 6.1 `[compliance]` TOML Schema & `DISTRIBUK_COMPLIANCE_*` Environment Variables

Added to `DistribukConfig` in `crates/distribuk-server/src/config.rs` and `distribuk.toml.example`:

```toml
[compliance]
default_locale = "en"                                  # DISTRIBUK_COMPLIANCE_DEFAULT_LOCALE ("en"|"es"|"fr"|"de"|"ja"|"ar")
default_jurisdiction = "global_strict"                 # DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION
policy_version = 1                                     # DISTRIBUK_COMPLIANCE_POLICY_VERSION
terms_version = 1                                      # DISTRIBUK_COMPLIANCE_TERMS_VERSION
cookie_policy_version = 1                              # DISTRIBUK_COMPLIANCE_COOKIE_POLICY_VERSION
effective_date = "2026-12-10"                          # DISTRIBUK_COMPLIANCE_EFFECTIVE_DATE
controller_name = "Distribuk Self-Hosted Operator"       # DISTRIBUK_COMPLIANCE_CONTROLLER_NAME
controller_address = "Configure in distribuk.toml"       # DISTRIBUK_COMPLIANCE_CONTROLLER_ADDRESS
controller_registration_id = ""                        # DISTRIBUK_COMPLIANCE_CONTROLLER_REG_ID
dpo_name = "Data Protection Officer"                   # DISTRIBUK_COMPLIANCE_DPO_NAME
dpo_email = "privacy@distribuk.local"                    # DISTRIBUK_COMPLIANCE_DPO_EMAIL
supervisory_authority = "Local Data Protection Authority" # DISTRIBUK_COMPLIANCE_SUPERVISORY_AUTHORITY
data_residency_region = "local"                        # DISTRIBUK_COMPLIANCE_DATA_RESIDENCY_REGION
max_retention_days = 365                               # DISTRIBUK_COMPLIANCE_MAX_RETENTION_DAYS (0 = unlimited)
auto_clamp_retention = false                           # DISTRIBUK_COMPLIANCE_AUTO_CLAMP_RETENTION (false = reject exceeding expires_at; true = clamp to ceiling)

[rate_limits]
# Existing fields preserved, plus:
abuse_reports_per_15m = 10                             # DISTRIBUK_RATE_LIMIT_ABUSE_PER_15M
```

### 6.2 `ShareService::create_share` Retention Ceiling Rule

Pure domain enforcement method `ExpirationPolicy::enforce_retention_ceiling(&mut self, now: DateTime<Utc>, max_retention_days: u64, auto_clamp: bool) -> Result<(), DomainError>`:

1. If `max_retention_days == 0` -> no ceiling (`Ok(())`).
2. Let `ceiling = now + chrono::Duration::days(max_retention_days as i64)` (using checked arithmetic; overflow returns `DomainError::Validation`).
3. Inspect `self.expires_at`:
   - `None` -> automatically sets `self.expires_at = Some(ceiling)` so no share can outlive the configured legal retention window!
   - `Some(exp)` where `exp <= ceiling` -> `Ok(())`.
   - `Some(exp)` where `exp > ceiling`:
     - If `auto_clamp == true` -> clamps `self.expires_at = Some(ceiling)` (and re-verifies `available_from < expires_at`).
     - If `auto_clamp == false` (default) -> returns `Err(DomainError::Validation(format!("share expiration exceeds legal retention ceiling of {max_retention_days} days")))` (`400 VALIDATION_ERROR`).
4. `self.validate()` runs immediately after ceiling enforcement so `available_from < expires_at` is always preserved.

---

## 7. Hexagonal Architecture Extensions & Plain-File Storage Layout

### 7.1 Zero-DB Directory Tree Additions (`distribuk-storage`)

Extends Section 6.1 of [ARCHITECTURE.md](./ARCHITECTURE.md):

```text
{data_dir}/
├── locks/
│   ├── ... (existing locks)
│   └── compliance.lock                  # Advisory fs2 lock for consent/user-consent lookup & erasure coordination
├── consents/
│   └── {consent_id}.consent.enc         # PQ-encrypted JSON ConsentRecord (AAD: b"consent:{consent_id}")
└── abuse_reports/
    └── {report_id}.report.enc           # PQ-encrypted JSON AbuseReport (AAD: b"abuse_report:{report_id}")
```

**Updated Deadlock-Free Lock Hierarchy (strict acquisition order):**
1. `user_quota_{user_id}.lock`
2. `share_{share_id}.lock`
3. `quotas.lock`
4. `compliance.lock`
5. `audit.lock`

### 7.2 Outbound Port Additions (`MetadataStorePort` in `distribuk-application/src/ports.rs`)

```rust
// Users (addition for GDPR Art. 17 erasure)
async fn delete_user(&self, id: UserId) -> AppResult<()>;

// Sessions (addition for GDPR Art. 17 erasure)
async fn delete_sessions_by_user(&self, user_id: UserId) -> AppResult<u64>;

// Consents (CMP & GDPR Art. 7(1))
async fn put_consent(&self, record: &ConsentRecord) -> AppResult<()>;
async fn get_consent(&self, id: ConsentId) -> AppResult<Option<ConsentRecord>>;
async fn list_consents_by_user(&self, user_id: UserId) -> AppResult<Vec<ConsentRecord>>;
async fn anonymize_consents_for_user(&self, user_id: UserId) -> AppResult<u64>;

// Abuse Reports (EU DSA Art. 16)
async fn put_abuse_report(&self, report: &AbuseReport) -> AppResult<()>;
async fn get_abuse_report(&self, id: AbuseReportId) -> AppResult<Option<AbuseReport>>;
async fn list_abuse_reports(&self) -> AppResult<Vec<AbuseReport>>;
```

### 7.3 New Inbound Use-Case Traits (`distribuk-application/src/use_cases.rs`)

| Use-Case Trait | Service Struct | Methods |
|---|---|---|
| **`ComplianceUseCases`** | `ComplianceService` | `get_public_config(jurisdiction, locale, gpc_detected)`, `get_consent_state(consent_id_cookie, caller, jurisdiction, gpc_detected)`, `record_consent(cmd)`, `withdraw_consent(cmd)`, `submit_abuse_report(cmd)`, `get_legal_document(doc_slug, jurisdiction, locale)` |
| **`PrivacyUseCases`** | `PrivacyService` | `export_personal_data(user, ip, locale)`, `rectify_profile(cmd)`, `erase_account(cmd)` |

Wired into `AppState` in `distribuk-web/src/state.rs` and constructed in `distribuk-server/src/main.rs` alongside existing services.

---

## 8. Formalizable Invariants for Verus (`verus/compliance_invariants.rs`)

Mirror the following pure domain functions in Verus proof specs:

1. **CMP Necessity Invariant**:
   `forall |p: bool, d: bool, gpc: bool| ConsentPreferences::evaluated(p, d, gpc).necessary == true`
2. **GPC Supremacy Invariant**:
   `forall |p: bool, d: bool| ConsentPreferences::evaluated(p, d, true) == ConsentPreferences { necessary: true, preferences: false, diagnostics: false }`
3. **Withdrawal Soundness Invariant**:
   `record.withdrawn == true ==> effective_preferences(record, gpc) == ConsentPreferences { necessary: true, preferences: false, diagnostics: false }`
4. **Retention Ceiling Invariant**:
   `max_retention_days > 0 && enforce_retention_ceiling(policy, now, max_retention_days, clamp).is_ok() ==> exists |exp| policy.expires_at == Some(exp) && exp <= now + max_retention_days * 86400`
5. **Locale Direction Totality**:
   `forall |l: Locale| (l == Locale::Ar) <==> (l.dir() == TextDirection::Rtl)`
6. **Audit Chain Preservation Under Erasure**:
   `erasure_append(chain_len, prev_head_hash) ==> new_seq == chain_len + 1 && new_entry.prev_hash == prev_head_hash && new_entry.actor_email.is_none()`

---

## 9. WCAG 2.2 AA/AAA Accessibility & RTL Frontend Specification (`frontend/`)

### 9.1 Accessibility Drawer (`#a11y-drawer`)

Accessible from the top navigation bar and persistent footer (`aria-haspopup="dialog"`, `aria-controls="a11y-drawer"`), rendered as a slide-in dialog from the inline-end edge (`inset-inline-end: 0`):

| Control | HTML Attribute on `<html>` | Options | Visual / Behavioral Effect |
|---|---|---|---|
| **Contrast Mode** | `data-contrast` | `default` \| `high` (WCAG AAA >= 7:1 normal text, >= 4.5:1 large text, >= 3:1 UI borders) | Switches CSS custom properties to AAA high-contrast tokens; strengthens borders and focus outlines. |
| **Text Size** | `data-font-scale` | `100` \| `115` \| `130` | Scales root `font-size` (`1rem` / `1.15rem` / `1.3rem`); zero horizontal overflow at `320px` viewport width (WCAG 1.4.10 Reflow). |
| **Reduced Motion** | `data-motion` | `system` \| `reduce` | Disables CSS transitions, spinner animations, and smooth-scroll (respects `prefers-reduced-motion: reduce` by default). |
| **Readable Typography** | `data-dyslexia` | `off` \| `on` | Applies `line-height: 1.8`, `letter-spacing: 0.04em`, `word-spacing: 0.12em`, generous paragraph spacing (WCAG 1.4.12 Text Spacing). |
| **Enhanced Focus Ring** | `data-focus-ring` | `default` \| `enhanced` | Enforces `3px solid` dual-contrast (`outline` + `box-shadow`) focus indicator on every interactive element (WCAG 2.4.11 & 2.4.13 Focus Appearance AAA). |
| **Reset to Defaults** | — | Single button | Restores default attributes, updates `distribuk_a11y_prefs`, announces reset via `#sr-announcer`. |

### 9.2 Keyboard Navigation, ARIA Tablist & Focus Trap Requirements

1. **Roving Tabindex on `[role="tablist"]`** (dashboard tabs, legal modal tabs, consent tabs):
   - Active tab has `aria-selected="true"` and `tabindex="0"`; inactive tabs have `aria-selected="false"` and `tabindex="-1"`.
   - `ArrowRight` moves to next tab in **LTR** and previous tab in **RTL** (`document.documentElement.dir === 'rtl'`); `ArrowLeft` moves opposite.
   - `Home` focuses first tab; `End` focuses last tab; `Enter` / `Space` activates focused tab.
   - Every `[role="tab"]` links via `aria-controls="{panelId}"` to `[role="tabpanel"][aria-labelledby="{tabId}"]`.
2. **Focus Trap on All Modals, Consent Modal & Accessibility Drawer**:
   - Container has `role="dialog"`, `aria-modal="true"`, `aria-labelledby="..."`.
   - Background `#app` receives `inert` attribute while modal/drawer is open.
   - `Tab` on last focusable element wraps to first; `Shift+Tab` on first wraps to last.
   - `Escape` closes the dialog (except mandatory initial confirmation states if any — consent banner is non-blocking so `Escape` dismisses customization modal cleanly).
   - Closing restores `.focus()` to the exact element that opened the dialog.
3. **Touch Targets & Landmarks (WCAG 2.5.8 Target Size Minimum)**:
   - All buttons, icon triggers, checkboxes, toggles, and language/footer links enforce `min-height: 44px; min-width: 44px` (or `>= 24x24px` with sufficient spacing for inline links).
   - Landmarks: `<header role="banner">`, `<nav aria-label="...">`, `<main id="main-content" tabindex="-1">`, `<footer role="contentinfo">` with persistent compliance links (`Privacy`, `Terms`, `Cookies`, `Cookie Settings`, `Do Not Sell / Share` when applicable, `Impressum` when applicable, `Accessibility`, `Report Abuse`).
   - Live regions: `#toast-region` and `#sr-announcer` (`aria-live="polite" aria-atomic="true"`) announce language switches, consent saves, GPC detection, DSAR actions, and form errors (`role="alert"`).

### 9.3 RTL CSS Logical Property Conversion Checklist (`frontend/css/styles.css`)

Every physical horizontal property in `frontend/css/styles.css` MUST be migrated to CSS Logical Properties so `html[dir="rtl"]` mirrors seamlessly:

- [ ] `margin-left` / `margin-right` -> `margin-inline-start` / `margin-inline-end`
- [ ] `padding-left` / `padding-right` -> `padding-inline-start` / `padding-inline-end`
- [ ] `left` / `right` (positioned elements, drawers, badges, toasts) -> `inset-inline-start` / `inset-inline-end`
- [ ] `border-left` / `border-right` -> `border-inline-start` / `border-inline-end`
- [ ] `border-top-left-radius` / `border-top-right-radius` -> `border-start-start-radius` / `border-start-end-radius`
- [ ] `text-align: left` / `text-align: right` -> `text-align: start` / `text-align: end`
- [ ] Directional SVG icons (arrows, chevrons, back/next) carry `.icon-directional` with `[dir="rtl"] .icon-directional { transform: scaleX(-1); }`; non-directional icons (shields, locks, checkmarks, QR codes, Distribuk brand mark) are **never** mirrored.
- [ ] Technical identifiers (emails, share URLs, UUIDs, SHA-256 hashes, timestamps, filenames) carry `.bidi-ltr { direction: ltr; unicode-bidi: isolate; }` so Arabic RTL layouts never distort technical strings.

### 9.4 Zero-Missing-Key Frontend i18n Verification (`frontend/js/i18n/`)

**Module Layout:**
```text
frontend/js/i18n/
├── index.js      # t(key, vars), setLocale(code), getLocale(), getDir(), applyDocumentLocale()
├── en.js         # Canonical reference dictionary
├── es.js         # Spanish
├── fr.js         # French
├── de.js         # German
├── ja.js         # Japanese
└── ar.js         # Arabic (RTL)
```

**Mandatory Automated Verification Gates:**
1. **100% Key Parity Check** (Node script in `e2e/` run during CI & E2E):
   - Every locale dictionary (`es`, `fr`, `de`, `ja`, `ar`) MUST have the **exact same key set** as `en.js` (zero missing keys, zero orphan extra keys).
   - Every value MUST be a non-empty string.
   - Every `{placeholder}` interpolation token in `en.js[key]` MUST appear identically in all 5 other locales for that `key`.
2. **Runtime `t(key, vars)` Safety**:
   - In test/dev mode, missing keys log a warning and expose `window.__distribukMissingI18nKeys` (asserted empty `[]` by Playwright E2E!).
   - `applyDocumentLocale(locale)` atomically updates `document.documentElement.lang = locale.code`, `document.documentElement.dir = locale.dir`, sets `distribuk_locale` cookie, and re-renders active views + announces change in `#sr-announcer`.
3. **Playwright E2E Compliance & Accessibility Suite (`e2e/`)**:
   - Verifies all 6 locales switch cleanly, `ar` sets `html[dir="rtl"]`, and `window.__distribukMissingI18nKeys.length === 0`.
   - Verifies CMP zero dark patterns (equal Accept/Reject buttons, default opt-out, consent record persistence, withdrawal).
   - Verifies `Sec-GPC: 1` header automatically forces `preferences=false, diagnostics=false, gpc_honored=true`.
   - Verifies GDPR DSAR end-to-end: profile rectification (`PATCH /api/privacy/profile`), ML-DSA-65 signed data export (`GET /api/privacy/export`), and full account erasure (`POST /api/privacy/erasure`) followed by `GET /api/audit/verify` confirming `valid === true` with zero broken hashes!
   - Verifies EU DSA abuse report submission (`POST /api/compliance/abuse-reports`) and localized captured receipt email.
   - Verifies retention ceiling enforcement (`max_retention_days`) on `POST /api/shares`.
   - Verifies keyboard roving tabindex, modal focus trap, Accessibility Drawer AAA contrast/font-scale toggles, and zero critical WCAG 2.2 AA violations.
