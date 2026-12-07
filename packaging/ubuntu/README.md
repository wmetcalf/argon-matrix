# Ubuntu packages for the native matcher

Build in the target Ubuntu release and architecture. The builder supports Ubuntu 22.04, 24.04 and 26.04. It compiles the C API with RE2 enabled and generates two Debian packages.

- `libargon-matrix0` installs the shared library with SONAME `libargon_matrix.so.0`.
- `libargon-matrix-dev` installs the C headers and linker symlink. It requires the same version of the runtime package.

Use the source for the version you intend to distribute. Set `RUST_TOOLCHAIN` to an absolute path containing `bin/cargo` and `bin/rustc`.

```bash
release=24.04
mkdir -p "$PWD/build-ubuntu/$release" "$PWD/debs/$release"
docker volume create argon-matrix-cargo
docker run --rm \
  -v "$PWD:/src:ro" \
  -v "$RUST_TOOLCHAIN:/rust:ro" \
  -v argon-matrix-cargo:/cargo \
  -v "$PWD/build-ubuntu/$release:/work" \
  -v "$PWD/debs/$release:/out" \
  "ubuntu:$release" bash /src/packaging/ubuntu/build-deb.sh
```

The package version comes from the engine manifest and the Debian package revision. Set `ARGON_PACKAGE_RELEASE` to a higher integer when rebuilding the same engine version for distribution. If a future release breaks the C ABI, bump the SONAME and runtime package name together.
