//! THE OS NET: prove `OpenSearchBackend` is recall-complete against a live cluster
//! — the `search_after` pagination must return EVERY matching doc, not one `size`
//! page (the bug the review flagged). Opt-in:
//!   ARGON_MATRIX_OS_TEST=http://localhost:9200 \
//!   ARGON_MATRIX_OS_BIG_INDEX=<index with >10k docs> \
//!   ARGON_MATRIX_OS_SMALL_INDEX=<small index> \
//!     cargo test --features os-live --test os_live_soundness
//! Skips silently if unset.
#![cfg(feature = "os-live")]

use std::collections::BTreeSet;

use argon_matrix::{CorpusBackend, FieldMapping, OpenSearchBackend};

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok()
}

/// Independent ground truth: the index's `_count`.
fn count(base: &str, index: &str) -> u64 {
    let url = format!("{base}/{index}/_count");
    let v: serde_json::Value = reqwest::blocking::get(&url)
        .expect("count request")
        .json()
        .expect("count json");
    v["count"].as_u64().expect("count field")
}

fn backend(base: &str, index: &str) -> OpenSearchBackend {
    OpenSearchBackend::new(base, index, FieldMapping::identity("doc_text"))
}

// The cap bug: the old code capped at `size` (default 10000). On a >10k index,
// `all_ids` must now paginate and return ALL docs == `_count`.
#[test]
fn all_ids_paginates_past_the_old_size_cap() {
    let (Some(base), Some(index)) = (
        env("ARGON_MATRIX_OS_TEST"),
        env("ARGON_MATRIX_OS_BIG_INDEX"),
    ) else {
        return;
    };
    let n = count(&base, &index);
    assert!(
        n > 10_000,
        "BIG_INDEX must exceed the old 10k page (got {n})"
    );
    let ids = backend(&base, &index).all_ids(); // default page size 10000
    assert_eq!(
        ids.len() as u64,
        n,
        "all_ids must paginate ALL {n} docs, not a single page"
    );
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(
        unique.len(),
        ids.len(),
        "paginated ids must be unique (deduped)"
    );
}

// Tiny page size forces many pages; the candidate set must be complete and
// independent of the page size. Also exercises `fetch` chunking.
#[test]
fn pagination_complete_and_page_size_invariant() {
    let (Some(base), Some(index)) = (
        env("ARGON_MATRIX_OS_TEST"),
        env("ARGON_MATRIX_OS_SMALL_INDEX"),
    ) else {
        return;
    };
    let n = count(&base, &index);
    let tiny: BTreeSet<String> = backend(&base, &index)
        .with_size(50)
        .all_ids()
        .into_iter()
        .collect();
    // 10000 = the common index.max_result_window ceiling; a larger page size is
    // rejected by the cluster, so this is the widest valid single-page size.
    let wide: BTreeSet<String> = backend(&base, &index)
        .with_size(10_000)
        .all_ids()
        .into_iter()
        .collect();
    assert_eq!(tiny.len() as u64, n, "tiny-page pagination returns all {n}");
    assert_eq!(tiny, wide, "candidate set must be page-size-invariant");

    // fetch chunking: request more ids than the page size so `fetch` must chunk.
    let want: Vec<String> = tiny.iter().take(120).cloned().collect();
    if want.len() >= 60 {
        let be = backend(&base, &index).with_size(50);
        let got: BTreeSet<String> = be.fetch(&want).into_iter().map(|(id, _)| id).collect();
        assert!(
            want.iter().all(|id| got.contains(id)),
            "fetch must return every requested id across chunks"
        );
    }
}
