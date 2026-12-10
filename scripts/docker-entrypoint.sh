#!/bin/sh
set -eu

DATA_DIR="${DISTRIBUK_DATA_DIR:-/data}"

# Fly.io encrypted Volumes mount at /data owned by root:root on first boot.
# When started as root, enforce strict 0700 ownership for UID/GID 10001
# (the unprivileged `distribuk` user) and immediately drop privileges via
# `setpriv --no-new-privs` before exec'ing `distribuk-server` as PID 1 so
# SIGTERM/SIGINT graceful shutdown signals are delivered directly.
if [ "$(id -u)" -eq 0 ]; then
    mkdir -p "$DATA_DIR"
    chown -hR 10001:10001 "$DATA_DIR"
    chmod 0700 "$DATA_DIR"
    exec setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs /app/distribuk-server "$@"
fi

exec /app/distribuk-server "$@"
