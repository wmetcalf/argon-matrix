# argon-matrix — Swift binding (C interop)

`CArgonMatrix/module.modulemap` exposes the C header as a clang module; `ArgonMatrix.swift`
wraps it in a `RuleSet` class.

```sh
# from the repo root, build the native library:
cargo build --release --features capi

# then, in this directory — type-check the wrapper:
swiftc -typecheck ArgonMatrix.swift -I CArgonMatrix

# or build and run a binary against it (add your own main.swift with top-level code):
swiftc ArgonMatrix.swift main.swift -I CArgonMatrix -L ../../target/release -largon_matrix -o argonmatrixdemo
LD_LIBRARY_PATH=../../target/release ./argonmatrixdemo
```

```swift
let rs = try RuleSet(rules: rulesJSON)
let hits = try rs.scanBytes(name: "sample", data: Array(bytes))  // JSON string
let doc  = try rs.scanJSON("{\"ocr\":\"...\"}")
```

For a real project, prefer a SwiftPM `systemLibrary` target wrapping
`CArgonMatrix/module.modulemap`.
