# argon-matrix — Java binding (FFM / Panama)

Uses the JDK Foreign Function & Memory API (`java.lang.foreign`), stable since
JDK 22 — no external dependency (no JNA jar).

```sh
# from the repo root, build the native library:
cargo build --release --features capi

# then, in this directory:
javac -d build ArgonMatrix.java
java -cp build --enable-native-access=ALL-UNNAMED \
     -Dargon_matrix.library=../../target/release/libargon_matrix.so argonmatrix.ArgonMatrix   # runs the demo
```

`-Dargon_matrix.library` may be a full path or a bare name resolvable by the OS loader.

```java
try (ArgonMatrix argon-matrix = new ArgonMatrix(); ArgonMatrix.RuleSet rs = argon-matrix.compile(rulesJson)) {
    String hits = rs.scanBytes("sample", data);   // detections as a JSON string
    String doc  = rs.scanJson("{\"ocr\":\"...\"}");
}
```
