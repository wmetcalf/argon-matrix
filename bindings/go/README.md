# argon-matrix — Go binding (cgo)

```sh
# from the repo root, build the native library:
cargo build --release --features capi

# then, in this directory:
go vet ./...
LD_LIBRARY_PATH=../../target/release go test ./...
```

`argon-matrix.go` resolves the header (`-I ${SRCDIR}/../../include`) and library
(`-L ${SRCDIR}/../../target/release -largon_matrix`) via cgo directives. At run time the
shared object must be on the loader path (`LD_LIBRARY_PATH`, or install it).

```go
rs, err := argon-matrix.Compile(rulesJSON)
if err != nil { /* ... */ }
defer rs.Close()
out, _ := rs.ScanBytes("sample", data)   // detections as a JSON string
doc, _ := rs.ScanJSON(`{"ocr":"..."}`)
```
