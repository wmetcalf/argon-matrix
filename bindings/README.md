# argon-matrix language bindings

Thin, idiomatic wrappers over the argon-matrix **C ABI** (`../include/argon_matrix.h`, built with
the `capi` cargo feature). Build the native library once:

```sh
cargo build --release --features capi   # -> target/release/libargon_matrix.{so,a}
```

Then use one of the wrappers below. Each exposes the same shape: compile a
ruleset from JSON, scan a byte buffer or a JSON document (returning the
detections as a JSON string), and release the handle.

| Language | Mechanism                | Path             | Verified with             |
|----------|--------------------------|------------------|---------------------------|
| Go       | cgo                      | [`go/`](go/)     | `go test` (Go 1.22)       |
| Java     | FFM / Panama (JDK 22+)   | [`java/`](java/) | `javac` + demo (JDK 25)   |
| Swift    | C interop (module map)   | [`swift/`](swift/)| `swiftc` + demo (Swift 5.9)|

These are reference bindings — intentionally small. They are **not** part of the
cargo build/test matrix; rebuild `libargon_matrix` after changing the engine, and rerun
the per-language steps in each subdirectory's README.
