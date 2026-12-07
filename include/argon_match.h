/* Standalone borrowed-byte matchers. Build Argon Matrix with capi. */
#ifndef ARGON_MATCH_H
#define ARGON_MATCH_H
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct ArgonMatrixLiteralSet ArgonMatrixLiteralSet;
typedef struct ArgonMatrixLiteralPresence ArgonMatrixLiteralPresence;
typedef struct ArgonMatrixLiteralPositions ArgonMatrixLiteralPositions;
typedef struct ArgonMatrixByteRegex ArgonMatrixByteRegex;
typedef struct {
    const uint8_t *data;
    size_t len;
} ArgonMatrixBytes;

enum {
    ARGON_REGEX_LINEAR = 0,
    ARGON_REGEX_RE2 = 1,
    ARGON_REGEX_PCRE2_JIT = 2,
    ARGON_REGEX_PCRE2_INTERPRETER = 3,
    ARGON_REGEX_FANCY = 4
};

/* Compile calls return NULL on invalid input or an unavailable engine. Literal
 * sets require at least one nonempty pattern. Compiled handles own their data.
 * Zero selects PCRE2's default limit. The depth limit applies to the
 * interpreter. PCRE2 JIT can use the interpreter when JIT is unavailable. */
ArgonMatrixLiteralSet *argon_matrix_literal_set_compile(const ArgonMatrixBytes *patterns, size_t count,
                                                       int require_unique);
ArgonMatrixByteRegex *argon_matrix_byte_regex_compile(const char *expr, int engine,
                                                     uint32_t match_limit, uint32_t depth_limit);

/* Return 1 for a match, 0 for no match, or -1 for an error. Buffers are borrowed
 * for the call and may be NULL only at length zero. Regex offsets are absolute,
 * with an exclusive end, and are written only on a match. Handles are immutable
 * and may be shared for scans. Free only after all calls using a handle finish.
 * Supply valid, correctly aligned buffers of the documented sizes. Writable
 * outputs must not overlap input buffers or memory owned by matcher handles. */
int argon_matrix_literal_set_is_match(const ArgonMatrixLiteralSet *set, const uint8_t *data, size_t len);
/* Return the earliest hit and its index in the original pattern list.
 * At equal start offsets, the earlier pattern takes precedence. */
int argon_matrix_literal_set_find(const ArgonMatrixLiteralSet *set, const uint8_t *data, size_t len,
                                  size_t start, size_t *pattern, size_t *match_start, size_t *match_end);
int argon_matrix_byte_regex_find(const ArgonMatrixByteRegex *regex, const uint8_t *data, size_t len,
                                 size_t start, size_t *match_start, size_t *match_end);
void argon_matrix_literal_set_free(ArgonMatrixLiteralSet *set);
void argon_matrix_byte_regex_free(ArgonMatrixByteRegex *regex);

/* Compile distinct nonempty literals, numbered by input order. With
 * ascii_nocase, callers must deduplicate after ASCII case folding.
 * The immutable handle can be shared by concurrent scans. */
ArgonMatrixLiteralPresence *argon_matrix_literal_presence_compile(const ArgonMatrixBytes *patterns,
                                                                 size_t count, int ascii_nocase);
/* Overwrite count bytes with per-pattern presence, including overlapping
 * matches. Return 0 on success or -1 on error. Ignore slots on error. */
int argon_matrix_literal_presence_scan(const ArgonMatrixLiteralPresence *set, const uint8_t *data,
                                       size_t len, uint8_t *slots, size_t count);
size_t argon_matrix_literal_presence_memory(const ArgonMatrixLiteralPresence *set);
void argon_matrix_literal_presence_free(ArgonMatrixLiteralPresence *set);

/* For each literal hit, mark hit.start + each signed displacement in its
 * adjacency list. Supply count distinct ASCII-folded atoms, count + 1
 * nondecreasing offsets, and offsets[count] displacements. Adjacent equal
 * offsets describe an empty list. Displacements may be NULL when all lists
 * are empty. Markers has len bytes and is
 * overwritten on success. Ignore markers if the scan returns -1. */
ArgonMatrixLiteralPositions *argon_matrix_literal_positions_compile(const ArgonMatrixBytes *patterns,
    size_t count, const uint32_t *offsets, const int32_t *displacements);
int argon_matrix_literal_positions_scan(const ArgonMatrixLiteralPositions *set, const uint8_t *data,
                                       size_t len, uint8_t *markers);
void argon_matrix_literal_positions_free(ArgonMatrixLiteralPositions *set);

/* Candidate filter for validated 8-bit PCRE2 patterns using default character
 * tables. Only CASELESS and DOTALL compile options are supported. Pass NULL
 * in any slot that cannot meet those constraints. A candidate byte of zero
 * proves a miss. Keep the original verifier for all other slots and on error. */
typedef struct ArgonMatrixPcreAtomGate ArgonMatrixPcreAtomGate;
ArgonMatrixPcreAtomGate *argon_matrix_pcre_atom_gate_compile(const char *const *expressions,
                                                           size_t count, size_t *covered);
int argon_matrix_pcre_atom_gate_candidates(const ArgonMatrixPcreAtomGate *gate,
                                          const uint8_t *data, size_t len, uint8_t *slots, size_t count);
void argon_matrix_pcre_atom_gate_free(ArgonMatrixPcreAtomGate *gate);

/* Internal ClamAV certificate for the PCRE2/Vectorscan byte-language overlap.
 * Caller must separately certify PCRE2 flags, tables, newline and subject. */
int argon_matrix_pcre_vectorscan_syntax(const char *expression, int ascii_caseless);

#ifdef __cplusplus
}
#endif
#endif
