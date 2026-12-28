/*
 * argon-matrix — C ABI for the embeddable detection-rule engine.
 *
 * Build the library with the `capi` cargo feature, e.g.
 *   cargo build --release --features capi
 * which produces libargon_matrix.{so,a} (cdylib + staticlib). The symbols below are
 * defined in src/ffi.rs; this header is hand-maintained to match it (cbindgen
 * may be used to regenerate it once installed).
 *
 * Release each owned allocation once with its matching release function. Keep handles,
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

/* Opaque correlation state. */
typedef struct ArgonMatrixState ArgonMatrixState;

/* Engine version. Borrowed read-only string, valid while the library is loaded. */
const char *argon_matrix_version(void);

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
/* Score a JSON array of external findings in input order. Returns a JSON array
 * of decisions or NULL on error. Free with argon_matrix_string_free. */
char *argon_matrix_score_json(const ArgonMatrixRuleSet *handle, const char *findings);


/* Create a correlation state store. Negative ttl or max_keys disables that
 * bound. Release the returned store with argon_matrix_state_free. */
ArgonMatrixState *argon_matrix_state_new(int64_t ttl, int64_t max_keys);

/* Free a state store. NULL is a no-op. */
void argon_matrix_state_free(ArgonMatrixState *state);

/* Scan one JSON event, updating state. Sequence events in timestamp order and
 * give each call exclusive access to state. Returns an owned Detections-JSON
 * string or NULL on error. */
char *argon_matrix_scan_stateful_json(const ArgonMatrixRuleSet *handle,
                                     const char *doc_json, ArgonMatrixState *state);

/* Explain a JSON scan. Returns owned text or NULL on error. */
char *argon_matrix_explain_json(const ArgonMatrixRuleSet *handle, const char *doc_json);

/* Explain a stateful JSON scan without changing state. Returns owned text or
 * NULL on error. */
char *argon_matrix_explain_stateful_json(const ArgonMatrixRuleSet *handle,
                                        const char *doc_json, const ArgonMatrixState *state);

/* Allocate a buffer of len bytes. A zero length returns NULL. Release a
 * non-NULL buffer with argon_matrix_dealloc and the original length. */
uint8_t *argon_matrix_alloc(size_t len);

/* Release a buffer returned by argon_matrix_alloc using its original length. */
void argon_matrix_dealloc(uint8_t *ptr, size_t len);

/* Hash row-major RGBA8 pixels. Supply width * height * 4 bytes. Returns an
 * owned hex string or NULL on error. A hash_size of 8 gives a 64-bit hash. */
char *argon_matrix_phash_rgba(uint32_t width, uint32_t height, const uint8_t *rgba,
                             size_t rgba_len, size_t hash_size);

/* Free a ruleset handle from argon_matrix_compile. NULL is a no-op. */
void argon_matrix_ruleset_free(ArgonMatrixRuleSet *handle);

/* Free an owned string returned by this API. NULL is a no-op.
 * Preserve the original terminating NUL and do not insert an earlier NUL.
 */
void argon_matrix_string_free(char *s);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* ARGON_MATRIX_H */
