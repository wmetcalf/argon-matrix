#!/usr/bin/env bash
# Run inside the target Ubuntu release with the source at /src.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
export PATH="/rust/bin:$PATH" RUSTC=/rust/bin/rustc CARGO_HOME=/cargo CARGO_BUILD_JOBS=4
. /etc/os-release
case "$ID:$VERSION_ID" in ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) exit 2;; esac

release=${ARGON_PACKAGE_RELEASE:-1}
if [[ ! "$release" =~ ^[1-9][0-9]*$ ]]; then
    printf '%s\n' 'ARGON_PACKAGE_RELEASE must be a positive integer' >&2
    exit 2
fi
engine_version=$(awk -F '"' '/^version = / { print $2; exit }' /src/Cargo.toml)
test -n "$engine_version"
version="$engine_version-$release+ubuntu$VERSION_ID"
arch=$(dpkg --print-architecture)
runtime=libargon-matrix0
development=libargon-matrix-dev
soname=libargon_matrix.so.0

apt-get -o Acquire::Retries=3 update
apt-get -o Acquire::Retries=3 install -y --no-install-recommends \
    ca-certificates build-essential dpkg-dev pkg-config libre2-dev
abi=$(dpkg-architecture -qDEB_HOST_MULTIARCH)
libdir="/usr/lib/$abi"
cargo rustc --manifest-path /src/Cargo.toml --locked --release --lib \
    --features capi,re2 --target-dir /work/target -- "-C" "link-arg=-Wl,-soname,$soname"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
install -D -m 0755 /work/target/release/libargon_matrix.so "$stage/runtime$libdir/$soname"
install -d "$stage/runtime/DEBIAN" "$stage/dev/DEBIAN" "$stage/dev$libdir"
ln -s "$soname" "$stage/dev$libdir/libargon_matrix.so"
install -D -m 0644 /src/include/argon_match.h "$stage/dev/usr/include/argon_match.h"
install -D -m 0644 /src/include/argon_matrix.h "$stage/dev/usr/include/argon_matrix.h"

for notice in LICENSE-APACHE LICENSE-MIT THIRD_PARTY_NOTICES.md licenses/PCRE2-LICENCE.md \
    licenses/SLJIT-LICENSE licenses/Rosetta-Squint-LICENSE vendor/pcre2-sys/LICENSE-MIT \
    vendor/pcre2-sys/UNLICENSE; do
    install -D -m 0644 "/src/$notice" "$stage/runtime/usr/share/doc/$runtime/$notice"
done
install -d "$stage/dev/usr/share/doc"
ln -s "$runtime" "$stage/dev/usr/share/doc/$development"

# Derive system library dependencies from the ELF file in the target distro.
mkdir -p "$stage/meta/debian"
cd "$stage/meta"
printf 'Source: argon-matrix\nSection: libs\nPriority: optional\nMaintainer: Argon Matrix maintainers\n\nPackage: %s\nArchitecture: any\nDescription: Argon Matrix shared library\n' "$runtime" > debian/control
deps=$(dpkg-shlibdeps -O -e"$stage/runtime$libdir/$soname")
depends=${deps#shlibs:Depends=}
test -n "$depends"
printf 'libargon_matrix 0 %s (>= %s)\n' "$runtime" "$version" > "$stage/runtime/DEBIAN/shlibs"
printf 'activate-noawait ldconfig\n' > "$stage/runtime/DEBIAN/triggers"
cat > "$stage/runtime/DEBIAN/control" <<CONTROL
Package: $runtime
Version: $version
Section: libs
Priority: optional
Architecture: $arch
Maintainer: Argon Matrix maintainers
Depends: $depends
Description: Argon Matrix shared library
 Native matching engine with the C ABI and optional RE2 regex backend enabled.
CONTROL
cat > "$stage/dev/DEBIAN/control" <<CONTROL
Package: $development
Version: $version
Section: libdevel
Priority: optional
Architecture: $arch
Maintainer: Argon Matrix maintainers
Depends: $runtime (= $version)
Description: Argon Matrix C development files
 Headers and linker symlink for the Argon Matrix shared library.
CONTROL
dpkg-deb --root-owner-group --build "$stage/runtime" "/out/${runtime}_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage/dev" "/out/${development}_${version}_${arch}.deb"
