#!/usr/bin/env bash
# Run the live native recall net (tests/pg_native_soundness.rs) inside the
# pg-argon-matrix Docker image: install the extension, stand up a throwaway PG,
# CREATE EXTENSION, and assert the native (in-DB am_scan) detection set equals a
# full in-process scan. From the argon-matrix repo root:
#
#   docker build -t pg-argon-matrix -f pg_argon_matrix/Dockerfile .
#   docker run --rm -v "$PWD":/work pg-argon-matrix bash /work/pg_argon_matrix/run-native-net.sh
set -euxo pipefail

export PATH="/usr/lib/postgresql/16/bin:$HOME/.cargo/bin:$PATH"
export USER="${USER:-dev}"
# A user-writable target dir so the mounted /work tree is never written to (its
# ownership in a fresh container may not match the build user).
export CARGO_TARGET_DIR="$HOME/am-target"

# Build + install the extension into the cluster pg_config points at.
cd /work/pg_argon_matrix
cargo pgrx install --pg-config "$(which pg_config)"

# Throwaway PostgreSQL (PG refuses to run as root, hence the non-root image user).
PGDATA="$HOME/pgdata"
rm -rf "$PGDATA"
initdb -D "$PGDATA" --locale=C.UTF-8 -U "$USER" >/dev/null
pg_ctl -D "$PGDATA" -o "-c unix_socket_directories=/tmp -c listen_addresses=" -w start
psql -h /tmp -U "$USER" -d postgres -c "create extension if not exists pg_argon_matrix;"

# Run the net.
cd /work
ARGON_MATRIX_PG_NATIVE_TEST="host=/tmp user=$USER dbname=postgres" \
  cargo test --features pg-live --test pg_native_soundness -- --nocapture

pg_ctl -D "$PGDATA" stop >/dev/null 2>&1 || true
echo "NATIVE_NET_OK"
