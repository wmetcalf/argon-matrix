# argon-matrix — Java binding (FFM / Panama)

Uses the JDK Foreign Function & Memory API (`java.lang.foreign`), stable since
JDK 22 — no external dependency (no JNA jar).

```sh
# from the repo root, build the native library:
cargo build --release --features capi

# then, in this directory:
javac -d build ArgonMatrix.java ArgonMatrixTest.java
# Linux demo using the OS loader path:
LD_LIBRARY_PATH="$PWD/../../target/release" \
  java -cp build --enable-native-access=ALL-UNNAMED argonmatrix.ArgonMatrix

# Linux demo using an explicit library path:
java -cp build --enable-native-access=ALL-UNNAMED \
  -Dargon_matrix.library="$PWD/../../target/release/libargon_matrix.so" argonmatrix.ArgonMatrix

# Verify closing the owner twice is safe:
java -cp build --enable-native-access=ALL-UNNAMED \
  -Dargon_matrix.library="$PWD/../../target/release/libargon_matrix.so" argonmatrix.ArgonMatrixTest
```

By default, the constructor uses the platform library filename (for example,
`libargon_matrix.so` on Linux). Set `-Dargon_matrix.library` to an explicit path or
a filename on the OS loader path to override it.

```java
try (ArgonMatrix engine = new ArgonMatrix(); ArgonMatrix.RuleSet rs = engine.compile(rulesJson)) {
    String hits = rs.scanBytes("sample", data);   // detections as a JSON string
    String doc  = rs.scanJson("{\"ocr\":\"...\"}");
}
```
