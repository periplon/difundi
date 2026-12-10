# Google OAuth 2.0 Production & Brand Verification Guide

This guide documents every asset, public URL, OAuth scope justification, and Google Cloud Console setting needed to move **Distribuk** from **Testing** to **Production** and pass Google OAuth Brand Verification.

---

## 1. Google Cloud Console — OAuth Consent Screen Fields

In **Google Cloud Console → APIs & Services → OAuth consent screen (Google Auth Platform → Branding)**:

| Console Field | Value to Enter | Notes |
|---|---|---|
| **App name** | `Distribuk` | Matches the homepage `<title>`, header wordmark, `/privacy`, and `/terms`. |
| **User support email** | `info@distribuk.com` | Or your verified operator support email. |
| **App logo** | Upload [`frontend/assets/google-oauth-logo-120x120.png`](../frontend/assets/google-oauth-logo-120x120.png) | Exact `120 × 120` px square PNG, ~14 KB (limit: 1 MB), full-bleed obsidian plinth with 10%+ safe-zone inset so neither circular nor rounded-square Google masks clip the mark. |
| **Application home page** | `https://<your-domain>/` | Public `200 OK`, no login wall, raw crawlable HTML containing app description + direct `<a href="/privacy">` and `<a href="/terms">` links. |
| **Application privacy policy link** | `https://<your-domain>/privacy` | Public `200 OK` standalone HTML page (`/privacy-policy` permanently redirects to `/privacy`), full Google OAuth2 scope matrix & Limited Use disclosure. |
| **Application Terms of Service link** | `https://<your-domain>/terms` | Public `200 OK` standalone HTML page (`/terms-of-service` permanently redirects to `/terms`). |
| **Authorized domains** | `<your-domain>` (e.g. `distribuk.com`) | Must be verified in **Google Search Console** under the same Google account or Workspace org. |
| **Developer contact email** | `info@distribuk.com` | Monitored email for Google Trust & Safety review messages. |

### OAuth 2.0 Web Client Settings (**Credentials → OAuth 2.0 Client IDs**)

| Setting | Value |
|---|---|
| **Authorized JavaScript origins** | `https://<your-domain>` |
| **Authorized redirect URIs** | `https://<your-domain>/auth/callback` |

---

## 2. Scopes & Limited Use Verification Summary

Distribuk uses **Authorization Code + PKCE (`S256`)** with single-use cryptographic CSRF `state` and server-side `/v1/userinfo` exchange (`crates/distribuk-auth/src/google_oauth.rs`), requesting **only non-sensitive OpenID Connect scopes**:

| Scope | Claims Read from `/v1/userinfo` | Purpose | Persistence |
|---|---|---|---|
| `openid` | `sub` | Stable user identity linking across sign-ins | PQ-encrypted (`PqEnvelopeV1`) user file |
| `email` | `email`, `email_verified` | Account verification, email/domain share allowlists, quotas, transactional notices | `email` PQ-encrypted; `email_verified` checked at login only |
| `profile` | `name`, `picture` | Dashboard display name & avatar (`https://` validated) | PQ-encrypted; user-editable via `PATCH /api/privacy/profile` |

- **No sensitive or restricted scopes** (no Drive, Gmail, Calendar, Contacts, or offline refresh tokens).
- **Ephemeral `access_token`**: used once in memory for `/v1/userinfo` and immediately dropped (never written to disk, cookies, or logs).
- **Google API Services User Data Policy (Limited Use)**: explicitly disclosed on `/privacy` and via `GET /api/compliance/legal/privacy` across all 6 supported locales (`en`, `es`, `fr`, `de`, `ja`, `ar`), including zero ads, zero sale/brokering, zero generalized AI/ML training, revocation instructions (`https://myaccount.google.com/permissions`), and 1-click self-service erasure (`POST /api/privacy/erasure`).

---

## 3. Recommended Production Operator Environment Variables

Before clicking **Publish App / Verify Branding**, make sure your production deployment (e.g., Fly.io `fly.toml` / secrets) sets real operator details rather than `.local` development defaults:

```bash
DISTRIBUK_PUBLIC_BASE_URL="https://<your-domain>"
DISTRIBUK_COMPLIANCE_CONTROLLER_NAME="Distribuk"
DISTRIBUK_COMPLIANCE_CONTROLLER_ADDRESS="<Your Legal Address>"
DISTRIBUK_COMPLIANCE_DPO_NAME="Data Protection Officer"
DISTRIBUK_COMPLIANCE_DPO_EMAIL="info@distribuk.com"
DISTRIBUK_COMPLIANCE_SUPERVISORY_AUTHORITY="<Competent Supervisory Authority>"
DISTRIBUK_COMPLIANCE_DATA_RESIDENCY_REGION="EU / Amsterdam (Fly.io ams)"
```

---

## 4. Brand Asset Inventory

| Asset | Path | Dimensions | Usage |
|---|---|---|---|
| **Google OAuth Consent Logo** | [`frontend/assets/google-oauth-logo-120x120.png`](../frontend/assets/google-oauth-logo-120x120.png) | `120 × 120` px PNG (~14 KB) | Upload directly to Google Cloud Console OAuth Consent Screen |
| **Vector Brand Master** | [`frontend/assets/logo.svg`](../frontend/assets/logo.svg) | `512 × 512` SVG | Web app Sign-In card emblem & scalable brand mark |
| **High-Res Web / OG Icon** | [`frontend/assets/logo-512.png`](../frontend/assets/logo-512.png) | `512 × 512` PNG | OpenGraph (`og:image`), PWA, documentation |
| **Apple Touch Icon** | [`frontend/assets/apple-touch-icon.png`](../frontend/assets/apple-touch-icon.png) | `180 × 180` PNG | iOS home screen bookmark icon |
| **Optical Micro Favicon** | [`frontend/assets/favicon.svg`](../frontend/assets/favicon.svg) & [`favicon-32x32.png`](../frontend/assets/favicon-32x32.png) | `32 × 32` SVG / PNG | Browser tabs & navbar emblem (`28–30px`) |

---

## 5. Pre-Submission Verification Checklist

1. Verify `<your-domain>` ownership in **Google Search Console**.
2. Confirm `curl -fsS https://<your-domain>/` returns `200 OK` with visible app description and `<a href="/privacy">` & `<a href="/terms">` in raw HTML (without JS).
3. Confirm `curl -fsS https://<your-domain>/privacy` and `curl -fsS https://<your-domain>/terms` return `200 OK` publicly without authentication.
4. Upload `frontend/assets/google-oauth-logo-120x120.png` in Google Cloud Console → **Branding**.
5. Set **Publishing status** to **In production** and submit **Brand Verification** (avoid editing branding fields while review is pending).
