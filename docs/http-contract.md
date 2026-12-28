# HTTP exchanges

Enable the optional `http-contract` Cargo feature to compile an ordinary JSON rule set for two ordered phases. [Example policy](../examples/http.json) and [shared fixtures](../integrations/exchanges.json).

```sh
cargo test --locked --features http-contract --test http_contract
cargo build --release --locked --features http-contract --bin argon-http
target/release/argon-http examples/http.json --har < integrations/exchanges.json
echo '[{"request.url":"https://example.test/review","request.method":"GET","request.headers_present":true,"request.size":0,"response.status":200,"response.headers_present":true,"response.body":"CROSS_MARKER","response.size":12}]' | target/release/argon-http examples/http.json --catalog
```

The CLI compiles once per batch. Input is one HAR or one array of flat catalog records, bounded to 32 MiB, 4,096 exchanges and 262,144 structural separators or container starts. The CLI limits output to 8 MiB. Output is newline-delimited JSON in input order. Exit 0 means every attempted exchange completed. Exit 2 means at least one entry was incomplete. Other failures invalidate the batch. The consumer must inspect the returned IDs for detections.

## Shared buffers

| Buffer | Meaning |
| --- | --- |
| request.method | HTTP method |
| request.path_raw | Path as seen by this adapter before contract decoding |
| request.path | Unreserved ASCII escapes decoded once |
| request.query | Raw query without the question mark |
| request.header.NAME and response.header.NAME | One buffer per observed value with lowercase names |
| request.body and response.body | Identity bytes, up to 8 MiB per phase |
| response.status | Decimal status |
| request.hit | One pipe-delimited request marker per hit in this transaction |
| session.hit | Prior live session markers supplied by the host |

Use `http_contract::compile_policy` once, then build documents with `request_document` and `response_document`. Call `match_ids` on the corresponding phase. The live adapter must check protocol support, remove hop headers, isolate private cookies, supply complete bodies and manage marker expiry. The example cookie helpers are for the single-site adapter. Blocking, session persistence and response release are host responsibilities.

The offline adapter stops at a request ID prefixed with `deny.` and returns a null response. A missing response after an allowed request retains request evidence and reports incomplete. Each entry starts with no previous markers. Offline results describe the no-history case. They cannot establish a session-dependent verdict, including conditions that negate a session marker.

## Catalog mapping

Keep each exchange together. Map a source URI to `request.url` (absolute HTTP or HTTPS), the method to `request.method`, and a numeric status to `response.status`. Give each phase an integer byte count in `.size`, and a string in `.body` for nonempty payloads. Set `.encoding` to `base64` for binary data. Supply each `.header.NAME` as a string or array. Use `.headers_present: true` to distinguish a captured empty header set from unavailable headers. Missing evidence, ambiguous framing, unsupported encodings, ranges and truncated payloads are outside full parity. Do not infer request/response pairs by matching URLs across arrays.

The adapter consumes normalized catalog rows. Field discovery alone cannot recover a missing response or reverse redaction. Technology identification and its existing fingerprint hash remain independent.

## Python consumers

Add `integrations/python` to the application import path. Call `argon_http.scan(binary, policy, data, mode="har")` once per report. Binary and policy paths come from trusted configuration. The runner checks exit status, output count and row order. It uses a subprocess per batch. It does not intercept HTTPS or create persistent session state.

## 3proxy proof of concept

Tested on Linux against 3proxy source revision 418a0a1. Build the host from a clean tree with Makefile.Linux. The plugin reads its build flags from the same tree. Use identical compiler, environment and optional features. ABI mismatches can silently disable filtering. Verify the positive and negative controls against the actual binary before any use. Use a fresh process on policy changes.

```sh
export PROXY_SRC=/absolute/path/to/3proxy
make -C "$PROXY_SRC" -f Makefile.Linux
cd integrations/3proxy
bash build.sh
python3 check.py "$PROXY_SRC/bin/3proxy" "$PWD/target/argon-http.so" "$PWD/../../examples/http.json"
```

Load before the HTTP service with `plugin /absolute/path/argon-http.so argon_http_plugin /absolute/path/http.json deny.path deny.query`. Only select simple deny rules that depend on the request line. Unsupported selections fail startup. The host maps a filter rejection to 503. CONNECT goes through the host ACL. The plugin cannot inspect encrypted tunnels, headers, bodies, response rules or sessions. Never treat this as full exchange coverage.

Replay accepts one chunked transfer header only for already dechunked bytes. Each phase accepts at most 4096 headers. Catalog expansion allows up to 256 KiB of repeated header names per phase.
