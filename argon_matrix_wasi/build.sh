#!/usr/bin/env bash
# Build the argon-matrix WASI engine module (the FULL engine incl. PCRE2).
#
# WASI (unlike bare wasm32-unknown-unknown) has a C sysroot, so PCRE2's C compiles —
# interpreter-only, since wasm forbids the sljit JIT's runtime codegen. That needs a
# wasi-sdk clang (set WASI_SDK to its root) and the vendored, JIT-disabled pcre2-sys
# ([patch.crates-io] in the repo Cargo.toml).
#
#   WASI_SDK=/path/to/wasi-sdk ./argon_matrix_wasi/build.sh
#
# Get wasi-sdk from https://github.com/WebAssembly/wasi-sdk/releases
set -euo pipefail

: "${WASI_SDK:?set WASI_SDK to your wasi-sdk root (has bin/clang, share/wasi-sysroot)}"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"

rustup target add wasm32-wasip1 >/dev/null 2>&1 || true

export CC_wasm32_wasip1="$WASI_SDK/bin/clang"
export AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar"
export CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"

( cd "$root" && cargo build --release --target wasm32-wasip1 --features capi )
cp "$root/target/wasm32-wasip1/release/argon_matrix.wasm" "$here/argon_matrix.wasm"
echo "built $here/argon_matrix.wasm ($(du -h "$here/argon_matrix.wasm" | cut -f1))"
echo "run the proof: node $here/test.mjs"
