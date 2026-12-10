# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Rust Release Builder (Edition 2024 / Rust 1.89+)
# ==============================================================================
FROM rust:1-bookworm AS builder

WORKDIR /usr/src/distribuk

# Copy Cargo workspace manifests and crate sources first so frontend-only edits
# do not invalidate the Rust compilation layer.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Build the statically-linked-crates release binary with Cargo cache mounts
# (supported by Fly.io remote BuildKit builders and Docker BuildKit).
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,target=/usr/local/cargo/git,sharing=locked \
    cargo build --release --locked --bin distribuk-server && \
    strip /usr/src/distribuk/target/release/distribuk-server

# ==============================================================================
# Stage 2: Minimal Hardened Debian Bookworm Runtime
# ==============================================================================
FROM debian:bookworm-slim AS runtime

# Install ONLY ca-certificates for rustls TLS verification (Google OAuth2,
# AWS S3 / Tigris / R2, Resend / SendGrid / Mailgun / SMTP TLS).
# Zero extra runtime tools (no curl/wget/python) to minimize attack surface.
RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create unprivileged system account `distribuk` (UID 10001, GID 10001)
# and strict 0700 encrypted data mountpoint.
RUN groupadd --gid 10001 --system distribuk && \
    useradd --uid 10001 --gid 10001 --system --home-dir /app --shell /usr/sbin/nologin distribuk && \
    mkdir -p /app /data && \
    chown 10001:10001 /data && \
    chmod 0700 /data

WORKDIR /app

# Copy immutable application binary (0555) and static frontend assets (read-only
# for UID 10001) plus the privilege-dropping entrypoint.
COPY --from=builder --chown=root:root --chmod=0555 \
    /usr/src/distribuk/target/release/distribuk-server /app/distribuk-server
COPY --chown=root:root frontend /app/frontend
COPY --chown=root:root --chmod=0555 scripts/docker-entrypoint.sh /usr/local/bin/distribuk-entrypoint.sh

RUN chmod -R a+rX,a-w /app/frontend

ENV DISTRIBUK_BIND_ADDR="0.0.0.0:8080" \
    DISTRIBUK_DATA_DIR="/data" \
    DISTRIBUK_FRONTEND_DIR="/app/frontend" \
    RUST_LOG="info,distribuk=info"

EXPOSE 8080

# Package-free local HTTP healthcheck (Fly.io also probes /api/health via fly.toml).
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["/bin/bash", "-c", "exec 3<>\"/dev/tcp/127.0.0.1/${PORT:-8080}\" && printf 'GET /api/health HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && grep -q '\"status\":\"ok\"' <&3"]

# Note on Fly.io Volumes & non-root execution:
# Fresh Fly Volumes mount at /data owned by root:root. `distribuk-entrypoint.sh`
# enforces `chown -hR 10001:10001 /data && chmod 0700 /data` on startup and
# immediately drops all privileges via `exec setpriv --reuid=10001 --regid=10001
# --clear-groups --no-new-privs /app/distribuk-server`. If started with
# `--user 10001:10001` (pre-chowned volume), the entrypoint execs directly as 10001.
ENTRYPOINT ["/usr/local/bin/distribuk-entrypoint.sh"]
