/*
 * argon-matrix — C ABI for the embeddable detection-rule engine.
 *
 * Build the library with the `capi` cargo feature, e.g.
 *   cargo build --release --features capi
 * which produces libargon_matrix.{so,a} (cdylib + staticlib). The symbols below are
 * defined in src/ffi.rs; this header is hand-maintained to match it (cbindgen
 * may be used to regenerate it once installed).
 *
 * Strings and handles returned by argon_matrix_* belong to the caller. Release
 * each one once with its matching argon_matrix_*_free function. Keep handles,
 * NUL-terminated strings, and byte buffers valid for the duration of each call.
 */
#ifndef ARGON_MATRIX_H
#define ARGON_MATRIX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque compiled ruleset. */
typedef struct ArgonMatrixRuleSet ArgonMatrixRuleSet;

/*
 * Compile a ruleset from a JSON string.
 *
 * Returns a non-null handle on success and sets *err_out to NULL. On failure
 * returns NULL and, when err_out is non-null, sets *err_out to an allocated
 * error string (free it with argon_matrix_string_free). Free the handle with
 * argon_matrix_ruleset_free.
 */
ArgonMatrixRuleSet *argon_matrix_compile(const char *rules_json, char **err_out);

/*
 * Scan a raw byte buffer. Returns an allocated Detections-JSON string (free with
 * argon_matrix_string_free) or NULL on error. A NULL `name` defaults to empty.
 * A NULL `data` with positive `len` returns NULL. A zero `len` scans an empty
 * buffer, including when `data` is NULL.
 */
char *argon_matrix_scan_bytes(const ArgonMatrixRuleSet *handle, const char *name,
                      const uint8_t *data, size_t len);

/*
 * Scan a JSON document string (flattened into the node model). Returns an
 * allocated Detections-JSON string (free with argon_matrix_string_free) or NULL on error.
 */
char *argon_matrix_scan_json(const ArgonMatrixRuleSet *handle, const char *doc_json);

/* Free a ruleset handle from argon_matrix_compile. NULL is a no-op. */
void argon_matrix_ruleset_free(ArgonMatrixRuleSet *handle);

/* Free a string returned by any argon_matrix_* function. NULL is a no-op.
 * Preserve the original terminating NUL and do not insert an earlier NUL.
 */
void argon_matrix_string_free(char *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* ARGON_MATRIX_H */
