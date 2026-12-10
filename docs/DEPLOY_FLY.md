# Deploying Distribuk to Fly.io

[![Deploy to Fly.io](assets/deploy-to-fly.svg)](https://github.com/periplon/distribuk/actions/workflows/fly-deploy.yml)

Distribuk ships with a production-hardened **Fly.io v2 Apps** deployment stack:

- **Hardened Multi-Stage Container (`Dockerfile`)**: Built from `rust:1-bookworm` (Rust 1.89+ / Edition 2024) onto minimal `debian:bookworm-slim` with **only `ca-certificates`** installed. The binary (`/app/distribuk-server`) and frontend (`/app/frontend`) are immutable to the runtime process, and `distribuk-entrypoint.sh` enforces `0700` permissions on `/data` before immediately dropping all privileges via `exec setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs`.
- **Encrypted Persistent Volume (`/data`) + Single-Machine Invariant (`--ha=false`)**: Zero external database required. All PQ-encrypted metadata, master keys (`keys/master.key.json`), and the ML-DSA-65 signed audit log live on an encrypted Fly Volume protected by `fs2` advisory locks on a single Machine (`--ha=false`) to prevent split-brain.
- **First-Class S3 Blob Storage Support**: Store client-side post-quantum encrypted (`DSTB`) blobs either on the local encrypted `/data` Fly Volume (`local_fs`), **Fly.io Tigris** (native global S3-compatible object storage), or **External AWS S3 / Cloudflare R2 / MinIO**.
- **Zero Hardcoded Secrets**: All credentials are injected exclusively via `fly secrets import --stage` over stdin (never echoed to logs and never exposed in process arguments).

---

## Choose Your Deployment Method

### Option 1: 1-Click Deploy via GitHub Actions (Browser Button)

1. Fork or use `github.com/periplon/distribuk`.
2. Add your secrets under **Settings → Secrets and variables → Actions** (see [Exact Info & Secrets Needed](#exact-info--secrets-needed-to-test-and-deploy)).
3. Open **Actions → Deploy to Fly.io** (or click the **Deploy to Fly.io** button above) and click **Run workflow**.
4. Choose your app name, Fly region, encrypted volume size, blob backend (`local_fs` or `s3` + `tigris` / `aws_s3` / `r2_custom`), email provider, and compliance jurisdiction.
   - Tip: Run once with **`dry_run = true`** first to validate `fly.toml` and inspect your sanitized deployment plan before creating any Fly.io resources!
   - Redeploys & disk growth: Setting a larger `volume_size_gb` on redeploy extends your existing `/data` volume **in-place with zero data loss**. Leaving `volume_size_gb` at its default (`1`) or entering a smaller number safely keeps your existing larger volume untouched (Fly Volumes never shrink or wipe on redeploy). Make sure `fly_region` matches your existing volume's region.

### Option 2: Local CLI (`./scripts/fly-deploy.sh`)

Install [`flyctl`](https://fly.io/docs/flyctl/install/) (plus `jq` or `python3` for live deploys) and authenticate (`fly auth login` or export `FLY_API_TOKEN`), then run:

```bash
# 1. Always dry-run first (validates fly.toml, prints sanitized plan, zero Fly changes)
./scripts/fly-deploy.sh --dry-run --app my-distribuk-app --region ams

# 2. Live deploy with local encrypted Fly Volume (/data)
export DISTRIBUK_GOOGLE_CLIENT_ID="your-client-id.apps.googleusercontent.com"
export DISTRIBUK_GOOGLE_CLIENT_SECRET="GOCSPX-your-client-secret"
export DISTRIBUK_ADMIN_EMAILS="admin@example.com"

./scripts/fly-deploy.sh \
  --app my-distribuk-app \
  --region ams \
  --volume-gb 5
```

---

## Exact Info & Secrets Needed to Test and Deploy

### 1. Required for Every Live Deployment

| Secret / Input | Where to Get It | Needed For |
| --- | --- | --- |
| `FLY_API_TOKEN` | Fly.io CLI (see below) — required for GitHub Actions CI or non-interactive CLI | Authenticating `flyctl` |
| `DISTRIBUK_GOOGLE_CLIENT_ID` | Google Cloud Console → APIs & Services → Credentials → OAuth 2.0 Client ID (Web application) | Google OAuth2 sign-in |
| `DISTRIBUK_GOOGLE_CLIENT_SECRET` | Same Google OAuth 2.0 Client ID | Google OAuth2 token exchange |
| **Authorized Redirect URI** | Register `https://<your-app>.fly.dev/auth/callback` (or `https://<custom-domain>/auth/callback`) in Google Cloud Console | OAuth2 callback validation |

> **Dry-run testing requires ZERO secrets**: `./scripts/fly-deploy.sh --dry-run` and GitHub Actions with `dry_run: true` validate `fly.toml` and print a sanitized checklist without contacting Fly.io.

#### Generating `FLY_API_TOKEN`

```bash
# Option A: Organization token (allows creating a brand-new app + volume + Tigris bucket)
fly tokens create org -o personal -x 720h

# Option B: App-scoped deploy token (least privilege once the app already exists)
fly tokens create deploy --app my-distribuk-app -x 720h
```

Store the generated token as a GitHub Actions Repository Secret named `FLY_API_TOKEN` (never commit it to Git).

#### Registering the Google OAuth2 Callback URL

1. Open [Google Cloud Console → Credentials](https://console.cloud.google.com/apis/credentials).
2. Create (or edit) an **OAuth 2.0 Client ID** of type **Web application**.
3. Under **Authorized JavaScript origins**, add:
   - `https://<your-app>.fly.dev`
4. Under **Authorized redirect URIs**, add:
   - `https://<your-app>.fly.dev/auth/callback`
5. Save and wait ~1–2 minutes for Google OAuth propagation.

---

### 2. Conditional Secrets — S3 Blob Storage (`DISTRIBUK_BLOB_BACKEND=s3`)

See [S3 Blob Storage on Fly.io](#s3-blob-storage-on-flyio-fly-tigris-vs-aws-s3--cloudflare-r2--minio) below for full setup instructions.

| Mode | Variable / Secret | Required? | Notes |
| --- | --- | --- | --- |
| **Fly.io Tigris** | *(Auto-injected by `fly storage create`)* | Auto | Sets `BUCKET_NAME`, `AWS_ENDPOINT_URL_S3`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` directly in Fly secrets |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_BUCKET` | Required | Target bucket name |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_ACCESS_KEY_ID` | Required | IAM / R2 / MinIO access key ID |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_SECRET_ACCESS_KEY` | Required | IAM / R2 / MinIO secret access key |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_SESSION_TOKEN` | Optional | Only for temporary STS credentials |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_REGION` | Optional | Default `us-east-1` (`auto` for Cloudflare R2) |
| **R2 / MinIO / Custom** | `DISTRIBUK_S3_ENDPOINT_URL` | Required for R2/MinIO | e.g. `https://<account-id>.r2.cloudflarestorage.com` |
| **AWS S3 / R2 / MinIO** | `DISTRIBUK_S3_PREFIX` | Optional | Default `distribuk/` |
| **MinIO / Self-Hosted** | `DISTRIBUK_S3_FORCE_PATH_STYLE` | Optional | `"true"` for MinIO / path-style endpoints (default `"false"`) |

---

### 3. Conditional Secrets — Transactional Email Providers

Default is `DISTRIBUK_EMAIL_PROVIDER=noop` (zero email credentials needed to test and deploy).

| Provider | Required Secrets / Vars | Optional Vars |
| --- | --- | --- |
| `noop` | *(none)* | — |
| `resend` | `DISTRIBUK_EMAIL_FROM`, `DISTRIBUK_RESEND_API_KEY` | `DISTRIBUK_RESEND_API_BASE` |
| `sendgrid` | `DISTRIBUK_EMAIL_FROM`, `DISTRIBUK_SENDGRID_API_KEY` | `DISTRIBUK_SENDGRID_API_BASE` |
| `mailgun` | `DISTRIBUK_EMAIL_FROM`, `DISTRIBUK_MAILGUN_API_KEY`, `DISTRIBUK_MAILGUN_DOMAIN` | `DISTRIBUK_MAILGUN_API_BASE` (use `https://api.eu.mailgun.net` for EU) |
| `smtp` | `DISTRIBUK_EMAIL_FROM`, `DISTRIBUK_SMTP_HOST` | `DISTRIBUK_SMTP_PORT` (`587`), `DISTRIBUK_SMTP_USERNAME`, `DISTRIBUK_SMTP_PASSWORD`, `DISTRIBUK_SMTP_TLS_MODE` (`starttls`\|`smtps`\|`plain`) |

---

### 4. Optional Secrets & Runtime Overrides (Admin, Quotas, Compliance, Custom Domain)

| Variable | Default in `fly.toml` | Purpose |
| --- | --- | --- |
| `DISTRIBUK_ADMIN_EMAILS` | *(empty)* | Comma-separated admin emails allowed to view admin quota/audit endpoints |
| `DISTRIBUK_PUBLIC_BASE_URL` | `https://<app>.fly.dev` | Set this when using a custom domain (also register `<url>/auth/callback` in Google OAuth) |
| `DISTRIBUK_COMPLIANCE_DEFAULT_JURISDICTION` | `global_strict` | `eu_eea`, `uk`, `us_ca`, `br`, `jp`, `ch`, `ca`, or `global_strict` |
| `DISTRIBUK_COMPLIANCE_MAX_RETENTION_DAYS` | `365` | Maximum share retention ceiling in days (`0` = unlimited) |
| `DISTRIBUK_COMPLIANCE_CONTROLLER_NAME` | `Distribuk Self-Hosted Operator` | Displayed in legal notices & EU/DE Impressum |
| `DISTRIBUK_COMPLIANCE_DPO_EMAIL` | `privacy@distribuk.local` | Data Protection Officer contact email |
| `DISTRIBUK_MAX_SINGLE_ASSET_BYTES` | `52428800` (50 MiB) | Max upload size for a single asset |
| `DISTRIBUK_MAX_GROUP_BYTES` | `209715200` (200 MiB) | Max combined asset-group ZIP bundle size |
| `DISTRIBUK_DEFAULT_USER_QUOTA_BYTES` | `1073741824` (1 GiB) | Default encrypted storage quota per user |

---

## S3 Blob Storage on Fly.io (Fly Tigris vs AWS S3 / Cloudflare R2 / MinIO)

> **Post-Quantum End-to-End Storage Privacy**: Even when using S3 blob storage, Distribuk encrypts every asset blob **client-side inside `distribuk-server`** using hybrid **ML-KEM-1024 + X25519 + AES-256-GCM (`PqEnvelopeV1`, `DSTB`)** *before* issuing `PUT` to S3. Your S3 provider only ever receives authenticated post-quantum ciphertext.

> **Important Architecture Invariant**: Even with `DISTRIBUK_BLOB_BACKEND=s3`, the encrypted Fly Volume at `/data` still stores PQ-encrypted entity metadata, master keys (`keys/master.key.json`), and the hot ML-DSA-65 signed hash-chained audit log. **Always keep `--ha=false` (1 Machine)** and keep `[mounts]` attached to `/data`.

### Segmented Hot/Cold Audit Log Archival (Bound `/data` to 7 or 30 Days)

To keep `/data` disk usage permanently bounded even under high traffic, enable **hot/cold segmented audit archival**:

- Set `DISTRIBUK_AUDIT_LOCAL_RETENTION_DAYS=7` (1 week) or `30` (1 month). Optional tuning variables: `DISTRIBUK_AUDIT_ARCHIVE_MIN_ENTRIES` (default `1`), `DISTRIBUK_AUDIT_ARCHIVE_MAX_ENTRIES` (default `4000`, auto-bisected under 32 MiB), `DISTRIBUK_AUDIT_ARCHIVE_PREFIX` (defaults to `DISTRIBUK_S3_PREFIX`), and `DISTRIBUK_AUDIT_S3_CONSISTENT` (auto-`true` for Tigris/custom endpoints).
- The background reaper seals contiguous entries older than the retention window into immutable `PqEnvelopeV1`-encrypted S3/Tigris segments (`<prefix>/audit/segments/{from:012}-{to:012}.segment.enc`), uploads them atomically using `If-None-Match: *` + `X-Tigris-Consistent: true`, verifies with `HEAD`, writes a hash-chained ML-DSA-65 signed checkpoint (`audit/checkpoints.audit.enc`), and only then prunes the archived local entry files from `/data/audit/entries/`.
- **Fast vs. Deep Verification**: `GET /api/audit/verify` (default) verifies the signed checkpoint chain + hot local suffix in milliseconds with zero S3 GETs. `GET /api/audit/verify?deep=true` (**admin-only**) cross-checks `ListObjectsV2` for local rollback detection, downloads every archived segment from S3, checks ciphertext SHA-256 + `PqEnvelopeV1` decryption, and verifies every entry `1..=N` end-to-end.
- **GDPR Art. 17 & WORM Object Lock Isolation**: Never enable bucket-wide default Object Lock on the same bucket used for user `blobs/` (GDPR erasure, Burn-After-Read, and expiry reaping require deleting user blobs). Either attach a dedicated audit bucket via `DISTRIBUK_AUDIT_S3_*` with Object Lock enabled (`DISTRIBUK_AUDIT_S3_OBJECT_LOCK_MODE=GOVERNANCE|COMPLIANCE`, `DISTRIBUK_AUDIT_S3_OBJECT_LOCK_DAYS=365`) or share your Tigris bucket without bucket-wide lock.
- **Least-Privilege Audit IAM**: For a dedicated audit prefix/bucket, grant only `s3:PutObject`, `s3:GetObject`, `s3:ListBucket` (plus `s3:PutObjectRetention` if using Object Lock) — **`s3:DeleteObject` is never needed for `audit/segments/*`**.

### Mode A — Fly.io Tigris (Recommended Native S3 on Fly.io)

[Fly.io Tigris](https://fly.io/docs/tigris/) is Fly's native, globally distributed S3-compatible object store with zero egress fees between Fly Machines and Tigris.

With `scripts/fly-deploy.sh`, Tigris provisioning is fully automated:

```bash
./scripts/fly-deploy.sh \
  --app my-distribuk-app \
  --region ams \
  --blob-backend s3 \
  --s3-provider tigris
```

What happens under the hood:
1. If no Tigris bucket is attached yet, the script runs `fly storage create --app my-distribuk-app --yes` (with stdout suppressed so credentials are never printed to CI logs).
2. Fly automatically injects `BUCKET_NAME`, `AWS_ENDPOINT_URL_S3`, `AWS_REGION`, `AWS_ACCESS_KEY_ID`, and `AWS_SECRET_ACCESS_KEY` into your app's Fly secrets.
3. `distribuk-server` automatically detects these standard Tigris/AWS env variables as fallbacks for both `DISTRIBUK_BLOB_BACKEND=s3` and S3 audit log archival (even when `DISTRIBUK_BLOB_BACKEND=local_fs`) whenever explicit `DISTRIBUK_S3_*` / `DISTRIBUK_AUDIT_S3_*` overrides are not set.

### Mode B — External AWS S3, Cloudflare R2, or MinIO

#### AWS S3 Example

```bash
export DISTRIBUK_GOOGLE_CLIENT_ID="..."
export DISTRIBUK_GOOGLE_CLIENT_SECRET="..."
export DISTRIBUK_S3_BUCKET="my-distribuk-encrypted-blobs"
export DISTRIBUK_S3_ACCESS_KEY_ID="AKIA..."
export DISTRIBUK_S3_SECRET_ACCESS_KEY="..."

./scripts/fly-deploy.sh \
  --app my-distribuk-app \
  --region fra \
  --blob-backend s3 \
  --s3-provider aws_s3 \
  --s3-region eu-central-1 \
  --s3-prefix "distribuk/"
```

#### Cloudflare R2 Example

```bash
export DISTRIBUK_GOOGLE_CLIENT_ID="..."
export DISTRIBUK_GOOGLE_CLIENT_SECRET="..."
export DISTRIBUK_S3_BUCKET="my-distribuk-r2-blobs"
export DISTRIBUK_S3_ACCESS_KEY_ID="..."
export DISTRIBUK_S3_SECRET_ACCESS_KEY="..."

./scripts/fly-deploy.sh \
  --app my-distribuk-app \
  --region ams \
  --blob-backend s3 \
  --s3-provider r2_custom \
  --s3-region auto \
  --s3-endpoint-url "https://<YOUR_ACCOUNT_ID>.r2.cloudflarestorage.com" \
  --s3-prefix "distribuk/" \
  --s3-force-path-style false
```

*(For self-hosted MinIO, pass `--s3-force-path-style true` and your MinIO HTTPS endpoint URL.)*

#### Least-Privilege AWS IAM Policy (Scoped to `distribuk/*`)

Distribuk's SigV4 S3 adapter (`crates/distribuk-storage`) performs `PUT`, `GET`, `HEAD`, `DELETE` (for user blobs), and `ListObjectsV2` (for audit archival deep verification) under your configured prefix. Attach this minimal IAM policy to a dedicated IAM user/role:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "DistribukEncryptedBlobObjects",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject",
        "s3:GetObject",
        "s3:DeleteObject"
      ],
      "Resource": "arn:aws:s3:::YOUR_BUCKET_NAME/distribuk/*"
    },
    {
      "Sid": "DistribukPrefixHead404Semantics",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket"
      ],
      "Resource": "arn:aws:s3:::YOUR_BUCKET_NAME",
      "Condition": {
        "StringLike": {
          "s3:prefix": [
            "distribuk/*"
          ]
        }
      }
    }
  ]
}
```

*(In AWS IAM, `HeadObject` is authorized by `s3:GetObject`, and `s3:ListBucket` scoped by `s3:prefix` allows S3 to return `404 Not Found` rather than `403 Forbidden` for missing keys.)*

---

## Persistent Encrypted Volume, Security Model & Key Backups

### Why `--ha=false` (1 Machine) Is Enforced

Distribuk intentionally uses **zero databases** — all state is stored as PQ-encrypted plain files written atomically with `fs2` advisory file locks on `/data`. Running two Fly Machines simultaneously with separate Fly Volumes would cause split-brain state divergence. Always deploy with `--ha=false` and verify only 1 Machine is active:

```bash
fly machines list --app my-distribuk-app
```

### Auto-Stop vs Continuous Expiry Reaper

`fly.toml` defaults to `auto_stop_machines = "off"` and `min_machines_running = 1` so Distribuk's background expiry reaper runs continuously on schedule. If you prefer lower cost with scale-to-zero on idle traffic, edit `fly.toml`:

```toml
[http_service]
  auto_stop_machines = "stop"
  auto_start_machines = true
  min_machines_running = 0
```

*(Expiration and download caps are still strictly enforced on every request even if the machine wakes from stopped state.)*

### Resizing Your Encrypted `/data` Volume (Zero Data Loss)

> **Back Up Your Master Key First**: Before performing any volume resize, snapshot restore, or infrastructure change, ensure you have a current offline encrypted backup of `/data/keys/master.key.json` (see [Backing Up Your Master Key](#backing-up-your-master-key-keysmasterkeyjson--volume-snapshots) below).

#### Why Editing `initial_size` in `fly.toml` Does NOT Resize Existing Volumes

In `fly.toml`, `[mounts].initial_size` is only consulted by Fly.io when provisioning a **brand-new** volume (for example, during a raw `fly deploy` when no volume exists yet). Changing `initial_size` in `fly.toml` and redeploying will **not** grow an existing `distribuk_data` volume (and will not wipe your data either).

#### Method 1 — Automatic In-Place Resize on Redeploy (Recommended)

Simply redeploy with a larger `--volume-gb <N>` (CLI) or `volume_size_gb` (GitHub Actions **Deploy to Fly.io**):

```bash
./scripts/fly-deploy.sh \
  --app my-distribuk-app \
  --region ams \
  --volume-gb 10
```

`scripts/fly-deploy.sh` inspects your existing Fly Volumes before deploying and applies these zero-data-loss rules:

| Existing `distribuk_data` Volume | Requested `--volume-gb N` | Behavior |
| --- | --- | --- |
| None (fresh deploy) | Any `1..=500` | Creates a new encrypted `distribuk_data` volume of `N` GB in `--region` |
| Active volume (`current < N`) | Larger (`N > current`) | Runs `fly volumes extend <vol-id> --app <app> --size N --yes` **in-place** (zero data loss), then deploys |
| Active volume (`current == N`) | Equal (`N == current`) | No volume change; deploys normally |
| Active volume (`current > N`) | Smaller (e.g. default `1` on a `10` GB disk) | **Never shrinks, never wipes, never fails** — logs a warning and keeps the existing larger volume untouched |
| Region mismatch, >1 active volumes, transitional state (`hydrating`/`restoring`), `host_status != "ok"`, or Fly API/JSON error | Any | **Fails fast before any mutation** to prevent accidental split-brain or duplicate volume creation |

#### Method 2 — Manual In-Place Resize (`fly volumes extend`)

You can also grow the volume directly at any time without redeploying:

```bash
# 1. Inspect existing volume ID, region, and current size
fly volumes list --app my-distribuk-app

# 2. Extend in-place (zero data loss; target size in GB must exceed current size)
fly volumes extend <volume-id> --size 10 --app my-distribuk-app --yes

# 3. Verify the mounted filesystem sees the expanded disk
fly ssh console --app my-distribuk-app -C "df -h /data"
```

- **Restartless on modern Machines**: Fly resizes the block device and ext4 filesystem online. If `fly volumes extend` reports that a restart is required (or `df -h /data` still shows the old size), stop and start the Machine cleanly (waiting for stop to finish before starting):
  ```bash
  fly machines list --app my-distribuk-app
  fly machine stop <machine-id> --app my-distribuk-app --wait-timeout 60s
  fly machine start <machine-id> --app my-distribuk-app --wait
  ```
- **Volumes cannot be shrunk**: Fly Volumes are grow-only. To move to a smaller volume, you must copy data to a new volume rather than shrinking in-place.
- **If the physical host is out of disk capacity** (`fly volumes extend` fails because the pinned host has no free NVMe space), migrate safely to a larger volume on another host without split-brain:
  1. Back up `/data/keys/master.key.json` offline (see below).
  2. Stop the existing Machine cleanly to quiesce `/data` writes:
     ```bash
     fly machines list --app my-distribuk-app
     fly machine stop <old-machine-id> --app my-distribuk-app --wait-timeout 60s
     ```
  3. Trigger an on-demand snapshot and **poll until its status is `created`** (snapshots run asynchronously):
     ```bash
     fly volumes snapshots create <old-vol-id> --app my-distribuk-app
     fly volumes snapshots list <old-vol-id> --app my-distribuk-app
     ```
  4. Provision the larger volume from `<snapshot-id>` (default `--require-unique-zone=true` places it on a different host/zone):
     ```bash
     fly volumes create distribuk_data \
       --app my-distribuk-app \
       --region <region> \
       --snapshot-id <snapshot-id> \
       --size <new-size-gb> \
       --yes
     ```
  5. Clone the stopped Machine onto the new volume (keeping the old Machine stopped so only 1 Machine serves traffic):
     ```bash
     fly machine clone <old-machine-id> --attach-volume <new-vol-id> --app my-distribuk-app
     ```
  6. Verify `/data`, disk capacity, `/api/health`, and Audit Log **Verify Chain** on the new Machine:
     ```bash
     fly ssh console --machine <new-machine-id> --app my-distribuk-app -C "sh -c 'df -h /data && ls -la /data/keys/master.key.json'"
     ```
  7. Destroy the old stopped Machine first, then destroy the old unattached volume so exactly **1** Machine and **1** `distribuk_data` volume remain:
     ```bash
     fly machine destroy <old-machine-id> --app my-distribuk-app
     fly volumes destroy <old-vol-id> --app my-distribuk-app
     ```

#### Method 3 — Optional Automatic Volume Growth (`auto_extend_size_*` in `fly.toml`)

If you prefer Fly.io to expand `/data` automatically before it fills up, uncomment all three `auto_extend_size_*` keys under `[mounts]` in `fly.toml` and redeploy via `./scripts/fly-deploy.sh` or GitHub Actions **Deploy to Fly.io** *(avoid bare `fly deploy`, which defaults to `--ha=true` and drops `-e` runtime overrides; if running `flyctl` directly, pass `fly deploy --ha=false --app <your-app>` along with any `-e` overrides)*:

```toml
[mounts]
  source = "distribuk_data"
  destination = "/data"
  initial_size = "1gb"
  auto_extend_size_threshold = 80    # int 50..=99 (% usage trigger)
  auto_extend_size_increment = "1GB" # "1GB".."100GB" added per extension
  auto_extend_size_limit = "10GB"    # "1GB".."500GB" hard billing cap (volumes never shrink)
```

> **Note**: Fly.io requires **all three** `auto_extend_size_*` keys to be defined together (`fly config validate --strict` rejects partial configs). Auto-extension is intentionally opt-in because extended volumes cannot be shrunk later, so `auto_extend_size_limit` serves as your billing cap. If you also manually grow the disk with `--volume-gb` or `fly volumes extend`, increase `auto_extend_size_limit` so it remains `>=` your current volume size (otherwise auto-extension will stop triggering).

### Backing Up Your Master Key (`keys/master.key.json`) & Volume Snapshots

On first boot, Distribuk generates its ML-KEM-1024 + X25519 + ML-DSA-65 master keypair at `/data/keys/master.key.json` (`0600`). **Without this key file, encrypted files on `/data` and S3 blobs cannot be decrypted.**

1. **Automated Daily Volume Snapshots** (enabled by default by Fly.io for 5 days; adjust retention or trigger on-demand snapshots before major changes):
   ```bash
   fly volumes list --app my-distribuk-app
   fly volumes snapshots list <volume-id> --app my-distribuk-app
   # Optional: increase daily snapshot retention (e.g. 14 days) or take an on-demand snapshot
   fly volumes update <volume-id> --snapshot-retention 14 --app my-distribuk-app
   fly volumes snapshots create <volume-id> --app my-distribuk-app
   ```
2. **Offline Encrypted Master Key Backup** *(requires a running Machine; fails rather than overwriting an existing local file)*:
   ```bash
   # Download master key over WireGuard-encrypted Fly SSH SFTP into a 0600 local file
   umask 077
   fly ssh sftp get /data/keys/master.key.json ./master.key.json.backup --app my-distribuk-app
   ```
   Encrypt `./master.key.json.backup` with your offline password manager / hardware key (e.g. `age` or `gpg`) and securely delete the plaintext local copy immediately. *(Fly volume snapshots live inside your Fly org and do not replace an offline encrypted backup of `master.key.json`.)*
3. **Restoring from a Volume Snapshot** (`--size` must be `>=` the source volume's size; follow the host-migration cutover steps above so only **1** Machine and **1** `distribuk_data` volume remain active for `--ha=false`):
   ```bash
   fly volumes create distribuk_data \
     --app my-distribuk-app \
     --region ams \
     --snapshot-id <snapshot-id> \
     --size 5 \
     --yes
   ```

---

## Verification & Testing Checklist

### 1. Local Pre-Deploy Validation (Zero Fly Account Needed)

```bash
# Validate fly.toml schema locally with flyctl (zero Fly account needed)
FLY_API_TOKEN=offline fly config validate --strict --config fly.toml

# Syntax-check deploy scripts and run fast mock-CLI unit tests (zero Fly account needed)
sh -n scripts/docker-entrypoint.sh
bash -n scripts/fly-deploy.sh
bash -n scripts/test-fly-deploy.sh
./scripts/test-fly-deploy.sh

# Dry-run Local FS mode
./scripts/fly-deploy.sh --dry-run --app distribuk-test --region ams

# Dry-run Fly Tigris S3 mode
./scripts/fly-deploy.sh --dry-run --app distribuk-test --region fra --blob-backend s3 --s3-provider tigris

# Dry-run External AWS S3 / R2 mode
./scripts/fly-deploy.sh --dry-run --app distribuk-test --region iad --blob-backend s3 --s3-provider aws_s3 --s3-bucket my-bucket --s3-region us-east-1
```

### 2. Post-Deploy Health & PQ Cryptography Verification

```bash
curl -fsS https://<your-app>.fly.dev/api/health
```

Expected response:

```json
{
  "status": "ok",
  "version": "0.1.0",
  "blob_backend": "local_fs",
  "email_provider": "noop",
  "pq_kem": "ML-KEM-1024+X25519",
  "pq_sig": "ML-DSA-65",
  "fly_region": "ams"
}
```

*(When using S3/Tigris, `"blob_backend"` reports `"s3"`; `"fly_region"` is included automatically when running on Fly.io.)*

### 3. Functional Smoke Test

1. Visit `https://<your-app>.fly.dev` and confirm HTTPS redirect + `Secure` cookies.
2. Sign in via **Google OAuth2** (`https://<your-app>.fly.dev/auth/callback`).
3. Upload a test file, create a burn-after-read share (`max_downloads = 1`), open the share link in a private window, download once, and confirm the second download is rejected as expired.
4. Open the **Audit Log** tab and click **Verify Chain** to confirm live SHA-256 + ML-DSA-65 cryptographic verification succeeds.
5. Check live logs to confirm zero secret values or runtime permission errors:
   ```bash
   fly logs --app <your-app>
   ```
