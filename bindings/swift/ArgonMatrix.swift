// Thin Swift wrapper over the argon-matrix C ABI (../../include/argon_matrix.h) via the CArgonMatrix
// clang module (see CArgonMatrix/module.modulemap).
//
// Build the native library first:
//     cargo build --release --features capi
// Type-check this wrapper:
//     swiftc -typecheck ArgonMatrix.swift -I CArgonMatrix
// Build/link a binary against it:
//     swiftc ArgonMatrix.swift -I CArgonMatrix -L ../../target/release -largon_matrix
//     LD_LIBRARY_PATH=../../target/release ./ArgonMatrix

import CArgonMatrix
#if canImport(Glibc)
import Glibc
#elseif canImport(Darwin)
import Darwin
#endif

public enum ArgonMatrixError: Error {
    case compile(String)
    case scanFailed
}

/// A compiled set of detection rules.
public final class RuleSet {
    private let handle: OpaquePointer

    /// Compile a ruleset from a JSON string.
    public init(rules: String) throws {
        var err: UnsafeMutablePointer<CChar>?
        guard let h = rules.withCString({ argon_matrix_compile($0, &err) }) else {
            let msg = err.map { String(cString: $0) } ?? "argon_matrix_compile failed"
            if let e = err { argon_matrix_string_free(e) }
            throw ArgonMatrixError.compile(msg)
        }
        handle = h
    }

    deinit { argon_matrix_ruleset_free(handle) }

    /// Scan a JSON document string; returns the detections as JSON.
    public func scanJSON(_ doc: String) throws -> String {
        guard let out = doc.withCString({ argon_matrix_scan_json(handle, $0) }) else {
            throw ArgonMatrixError.scanFailed
        }
        defer { argon_matrix_string_free(out) }
        return String(cString: out)
    }

    /// Scan a raw byte buffer; returns the detections as JSON.
    public func scanBytes(name: String, data: [UInt8]) throws -> String {
        let out = name.withCString { cName in
            data.withUnsafeBufferPointer { buf in
                argon_matrix_scan_bytes(handle, cName, buf.baseAddress, data.count)
            }
        }
        guard let out else { throw ArgonMatrixError.scanFailed }
        defer { argon_matrix_string_free(out) }
        return String(cString: out)
    }
}
