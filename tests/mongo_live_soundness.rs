//! THE MONGO NET: prove `MongoBackend` is recall-complete against a live CAPE/cuckoo
//! `analysis` collection — the unfiltered scan AND the candidate query must each
//! return EVERY doc they select, with no silent `.limit()` cap (the bug the review
//! removed from the candidacy path). Unlike the unit + golden suite (which checks the
//! emitter against argon-matrix's own semantics), this measures the live driver
//! plumbing against an INDEPENDENT `mongodb` query, so a cursor/pagination/limit
//! regression in the real backend is caught.
//!
//! Opt-in — point at a reachable mongod (e.g. a READ-ONLY SSH tunnel to the sandbox
//! host) that holds a `cuckoo.analysis` collection:
//!   ARGON_MATRIX_MONGO_URL=mongodb://localhost:27017 \
//!     cargo test --features mongo-live --test mongo_live_soundness
//! Skips silently if unset.
#![cfg(feature = "mongo-live")]

use std::collections::BTreeSet;

use argon_matrix::{parse_ruleset, CorpusBackend, FieldMapping, MongoBackend, RuleSet};
use mongodb::bson::{doc, Document as BsonDoc};
use mongodb::sync::Client;

const DB: &str = "cuckoo";
const COLL: &str = "analysis";

/// A signature id that, in CAPE reports, only ever appears as a `signatures.name`
/// value — so the in-memory buffer `name` (any `name` leaf) and the mapped store
/// probe (`signatures.name`) select the SAME documents: an apples-to-apples field
/// where the store pushdown can be exact, not merely a superset.
const SIG: &str = "injection_runpe";

fn uri() -> Option<String> {
    std::env::var("ARGON_MATRIX_MONGO_URL").ok()
}

fn rule() -> RuleSet {
    let json = format!(
        r#"[{{"id":"r:inj","name":"injection","category":"cape","severity":50,
            "strings":{{"m":{{"buffer":"name","content":"{SIG}"}}}},"condition":"m"}}]"#
    );
    RuleSet::compile(parse_ruleset(&json).unwrap()).unwrap()
}

fn backend(uri: &str) -> MongoBackend {
    let mapping = FieldMapping::identity("__none__").map_name("name", ["signatures.name"]);
    MongoBackend::connect(uri, DB, COLL, mapping).expect("connect mongo")
}

fn client(uri: &str) -> mongodb::sync::Collection<BsonDoc> {
    Client::with_uri_str(uri)
        .expect("client")
        .database(DB)
        .collection::<BsonDoc>(COLL)
}

/// SIG is a fixed `[a-z_]` literal, but escape defensively: a stray regex metachar
/// would silently WIDEN the ground truth and mask an under-selection.
fn regex_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if "\\.^$|?*+()[]{}".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Independent ground truth: the hex `_id`s of every doc whose `signatures.name`
/// contains SIG, via a hand-written driver query (NOT the emitter). argon-matrix's
/// `content` is an unanchored substring match, and `$regex` without anchors is too,
/// so the two predicates are semantically identical over this field.
fn ground_truth_ids(uri: &str) -> BTreeSet<String> {
    let filter = doc! { "signatures.name": { "$regex": regex_escape(SIG) } };
    let cursor = client(uri)
        .find(filter)
        .projection(doc! {"_id": 1})
        .run()
        .expect("ground-truth query");
    let mut out = BTreeSet::new();
    for r in cursor {
        if let Ok(oid) = r.expect("ground-truth doc").get_object_id("_id") {
            out.insert(oid.to_hex());
        }
    }
    out
}

// The unfiltered scan must stream the WHOLE collection — `all_ids` had no `.limit`,
// and this proves it returns exactly `count_documents` with no dupes (the cursor is
// drained completely, not capped).
#[test]
fn all_ids_streams_whole_collection_uncapped() {
    let Some(uri) = uri() else {
        eprintln!("ARGON_MATRIX_MONGO_URL unset — skipping live mongo net");
        return;
    };
    let n = client(&uri).count_documents(doc! {}).run().expect("count");
    let ids = backend(&uri).all_ids();
    assert_eq!(
        ids.len() as u64,
        n,
        "all_ids must stream every doc ({n}); a silent cap would truncate"
    );
    let unique: BTreeSet<&String> = ids.iter().collect();
    assert_eq!(unique.len(), ids.len(), "streamed ids must be unique");
}

// The candidate query must retain EVERY true match (recall-completeness — the hard
// invariant) and, because the regex pushdown is exact over this field, equal the
// independent ground truth while strictly narrowing the corpus.
#[test]
fn candidacy_is_recall_complete_vs_independent_query() {
    let Some(uri) = uri() else { return };
    let rs = rule();
    let ir = rs.rules()[0].prefilter_ir().expect("rule is pushable");
    let be = backend(&uri);

    let cand: BTreeSet<String> = be.candidates(&[&ir]).into_iter().collect();
    let gt = ground_truth_ids(&uri);

    assert!(
        !gt.is_empty(),
        "ground truth empty — '{SIG}' is absent from this corpus; pick a present signature"
    );
    // RECALL: candidacy may over-select, but must never DROP a true match.
    let dropped = gt.difference(&cand).count();
    assert_eq!(
        dropped, 0,
        "UNSOUND: candidacy dropped {dropped} doc(s) the independent query matched"
    );
    // For an exact regex pushdown the two sets coincide (no junk either).
    assert_eq!(
        cand, gt,
        "exact pushdown must equal the independent ground truth"
    );

    // Narrowing: the pushdown actually reduced the corpus below the full count.
    let all = be.all_ids().len();
    assert!(
        cand.len() < all,
        "candidacy ({}) must narrow the corpus ({all})",
        cand.len()
    );
}
