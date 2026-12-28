#!/bin/bash
set -eu
: "${PROXY_SRC:?Set PROXY_SRC to a 3proxy Linux source tree}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --release
# The optional host features change struct extparam layout. Always build the
# host and plugin from the same source tree, compiler and make settings.
flags=$(make -s -C "$PROXY_SRC" -f Makefile.Linux --eval 'argonflags:;@echo $(CFLAGS)' argonflags)
read -ra args <<< "$flags"
obj="$CARGO_TARGET_DIR/argon-plugin.o"
"${CC:-cc}" "${args[@]}" -fPIC -I"$PROXY_SRC/src" -c plugin.c -o "$obj"
"${CC:-cc}" -shared -pthread "$obj" "$CARGO_TARGET_DIR/release/libargon_3proxy.a" -ldl -lm -lpcre2-8 -Wl,-z,defs -o "$CARGO_TARGET_DIR/argon-http.so"
