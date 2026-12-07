//! **Live store pushdown.** These backends translate rules into native
//! Postgres/Mongo/OpenSearch queries, a complex layer where an adversarial review
//! found several recall bugs (all fixed; see ADR 001 and the round-by-round notes).
//! The in-process engine ([`RuleSet::scan`](crate::scanner::RuleSet::scan)) and the
//! in-memory [`MemoryCorpusBackend`](crate::store::MemoryCorpusBackend) are the
//! *verified-sound* core. The live backends are recall-complete **given a faithful
//! `FieldMapping`** (each buffer mapped to every store path its nodes occupy), and
//! each is now backed by a real-datastore recall net that asserts no true match is
//! dropped, cross-checked against an independent driver query:
//!   * `tests/pg_live_soundness.rs`     — Postgres candidacy (and `pg_native_soundness.rs`)
//!   * `tests/mongo_live_soundness.rs`  — Mongo candidacy + uncapped full-stream scan
//!   * `tests/os_live_soundness.rs`     — OpenSearch `search_after` pagination completeness
//!
//! Live [`CorpusBackend`](crate::store::CorpusBackend) implementations that run
//! the existing store emitters' queries against a real datastore, each behind its
//! own cargo feature so the default build pulls in no database client:
//!
//!   * [`MongoBackend`]      — `mongo-live` (the `mongodb` sync driver)
//!   * [`PostgresBackend`]   — `pg-live`    (the `postgres` sync client)
//!   * [`OpenSearchBackend`] — `os-live`    (`reqwest` blocking HTTP)
//!
//! Every backend only decides **which documents Stage 2 looks at** — the verdict
//! is still [`RuleSet::scan`](crate::scanner::RuleSet::scan), so a store-backed run
//! and a full in-memory scan emit identical detections for the documents they both
//! see. The candidate query is the emitter's recall-complete over-approximation
//! (false positives fine, a true match never dropped); if a candidate query
//! *errors*, the backend falls back to its full id window rather than returning an
//! under-selecting (and therefore unsound) empty set.
//!
//! Page size controls the round trip, while broad candidacy can require fetching
//! the entire corpus. For complete OpenSearch scans that surface incomplete
//! results as errors, use `OpenSearchBackend::scan_bounded`. The legacy corpus
//! interface cannot report transport failures.

#[cfg(feature = "mongo-live")]
pub use self::mongo::{MongoBackend, MongoCorrelationBackend, MongoEventStream};
#[cfg(feature = "os-live")]
pub use self::opensearch::{OpenSearchBackend, OpenSearchCorrelationBackend, OpenSearchScanError};
#[cfg(feature = "pg-live")]
pub use self::postgres_backend::{
    PostgresBackend, PostgresCorrelationBackend, PostgresEventStream, PostgresNativeBackend,
};

// ---------------------------------------------------------------------------
// MongoDB (cuckoo/CAPE-style JSON document collections map directly to argon-matrix docs)
// ---------------------------------------------------------------------------
#[cfg(feature = "mongo-live")]
mod mongo {
    use mongodb::bson::{doc, oid::ObjectId, Bson, Document as BsonDoc};
    use mongodb::sync::{Client, Collection};

    use std::collections::{BTreeMap, BTreeSet};

    use crate::model::{Document, Selector};
    use crate::rule::RulePrefilterIr;
    use crate::scanner::{EventBatch, EventStream};
    use crate::store::{
        normalize_event, presence_candidacy, windowed_candidacy, CandidateKeys, CorpusBackend,
        CorrelationBackend, CorrelationIr, FieldMapping, MongoEmitter, WindowCount,
    };

    /// A live MongoDB collection of JSON documents. Keys candidacy/fetch on the
    /// collection's `_id` (assumed `ObjectId`, rendered as its hex string).
    pub struct MongoBackend {
        coll: Collection<BsonDoc>,
        emitter: MongoEmitter,
    }

    impl MongoBackend {
        /// Connect to `db.collection` at `uri` (e.g. `mongodb://localhost:27017`).
        pub fn connect(
            uri: &str,
            db: &str,
            collection: &str,
            mapping: FieldMapping,
        ) -> mongodb::error::Result<Self> {
            let client = Client::with_uri_str(uri)?;
            let coll = client.database(db).collection::<BsonDoc>(collection);
            Ok(MongoBackend {
                coll,
                emitter: MongoEmitter::new(mapping),
            })
        }

        /// Run a projection-only `find` and collect `_id` hex strings. No `limit`:
        /// the candidate set must be recall-complete (a cap would drop candidates
        /// beyond it → under-selection); egress is the inherent pushdown ceiling.
        fn ids_for(&self, filter: BsonDoc) -> mongodb::error::Result<Vec<String>> {
            let cursor = self.coll.find(filter).projection(doc! {"_id": 1}).run()?;
            let mut out = Vec::new();
            for r in cursor {
                if let Ok(oid) = r?.get_object_id("_id") {
                    out.push(oid.to_hex());
                }
            }
            Ok(out)
        }
    }

    impl CorpusBackend for MongoBackend {
        fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
            if irs.is_empty() {
                return Vec::new();
            }
            // If THIS backend can't express some given (IR-pushable) rule, that rule
            // has no narrowing here and could match any doc → scan the full window.
            // (A union would otherwise silently DROP the inexpressible rule while
            // still running the narrowed query for the rest — under-selecting.)
            if irs.iter().any(|ir| self.emitter.filter(ir).is_none()) {
                return self.all_ids();
            }
            let filter = match self.emitter.filter_union(irs.iter().copied()) {
                Some(v) => mongodb::bson::to_document(&v).unwrap_or_default(),
                None => BsonDoc::new(),
            };
            // On a query error, fall back to the full window (over-select) rather
            // than silently returning an empty (under-selecting) set.
            self.ids_for(filter).unwrap_or_else(|_| self.all_ids())
        }

        fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
            let oids: Vec<Bson> = ids
                .iter()
                .filter_map(|s| ObjectId::parse_str(s).ok())
                .map(Bson::ObjectId)
                .collect();
            if oids.is_empty() {
                return Vec::new();
            }
            let Ok(cursor) = self.coll.find(doc! {"_id": {"$in": oids}}).run() else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for r in cursor.flatten() {
                let Ok(oid) = r.get_object_id("_id") else {
                    continue;
                };
                let json = Bson::Document(r.clone()).into_relaxed_extjson();
                out.push((oid.to_hex(), Document::from_json(&json)));
            }
            out
        }

        fn all_ids(&self) -> Vec<String> {
            self.ids_for(BsonDoc::new()).unwrap_or_default()
        }
    }

    /// A live [`EventStream`](crate::scanner::EventStream) over a MongoDB collection
    /// of per-event documents, delivered **sorted ascending by a timestamp field**
    /// — the store doing the `ORDER BY ts` for correlation. Lazy: the mongodb cursor
    /// batches from the server, so the whole collection is never held in memory.
    pub struct MongoEventStream {
        cursor: mongodb::sync::Cursor<BsonDoc>,
    }

    impl MongoEventStream {
        /// Stream `db.collection`, sorted ascending by `ts_field`, optionally
        /// pre-filtered by `filter` (pass `None` for the whole collection).
        pub fn connect(
            uri: &str,
            db: &str,
            collection: &str,
            ts_field: &str,
            filter: Option<BsonDoc>,
        ) -> mongodb::error::Result<Self> {
            let client = Client::with_uri_str(uri)?;
            let coll = client.database(db).collection::<BsonDoc>(collection);
            let cursor = coll
                .find(filter.unwrap_or_default())
                .sort(doc! { ts_field: 1 })
                .run()?;
            Ok(MongoEventStream { cursor })
        }
    }

    impl crate::scanner::EventStream for MongoEventStream {
        fn next_event(&mut self) -> Option<Document> {
            // Preserve the legacy best-effort interface.
            loop {
                if let Ok(document) = self.try_next_event() {
                    return document;
                }
            }
        }

        fn try_next_event(&mut self) -> Result<Option<Document>, String> {
            self.cursor
                .next()
                .transpose()
                .map(|result| {
                    result.map(|bson| {
                        Document::from_json(&Bson::Document(bson).into_relaxed_extjson())
                    })
                })
                .map_err(|_| "MongoDB cursor read failed".to_string())
        }
    }

    /// One source collection in a cross-collection correlation, with the dotted paths
    /// to its join key and timestamp (which may differ per collection).
    struct MongoCorrSource {
        coll: Collection<BsonDoc>,
        join_path: String,
        ts_path: String,
    }

    /// Live multi-source correlation [`CorrelationBackend`](crate::store::CorrelationBackend)
    /// over MongoDB: candidacy is computed in-store (`$setWindowFields` window counts /
    /// distinct-key `$group`), and only the candidate keys' events are streamed back,
    /// normalized onto canonical key/ts fields and ts-merged across collections. The
    /// engine confirms — identical detections to a full in-process stream.
    pub struct MongoCorrelationBackend {
        sources: Vec<MongoCorrSource>,
        emitter: MongoEmitter,
        key_field: String,
        ts_field: String,
    }

    impl MongoCorrelationBackend {
        /// Connect to `db` at `uri`. Each `(collection, join_path, ts_path)` is a
        /// source; `key_field`/`ts_field` are the canonical names the rule's `key`/`ts`
        /// select on. `mapping` translates the rules' buffer selectors to store fields
        /// (as in the atom pushdown).
        pub fn connect(
            uri: &str,
            db: &str,
            sources: &[(&str, &str, &str)],
            mapping: FieldMapping,
            key_field: impl Into<String>,
            ts_field: impl Into<String>,
        ) -> mongodb::error::Result<Self> {
            let client = Client::with_uri_str(uri)?;
            let database = client.database(db);
            let sources = sources
                .iter()
                .map(|(c, j, t)| MongoCorrSource {
                    coll: database.collection::<BsonDoc>(c),
                    join_path: (*j).to_string(),
                    ts_path: (*t).to_string(),
                })
                .collect();
            Ok(MongoCorrelationBackend {
                sources,
                emitter: MongoEmitter::new(mapping),
                key_field: key_field.into(),
                ts_field: ts_field.into(),
            })
        }

        /// An atom IR as a BSON match filter, or `None` if the emitter can't express it.
        fn bfilter(&self, ir: &RulePrefilterIr) -> Option<BsonDoc> {
            self.emitter
                .filter(ir)
                .and_then(|v| mongodb::bson::to_document(&v).ok())
        }

        /// Distinct string keys for a match filter across every source (`$toString` of
        /// the join field, array joins unwound).
        fn keys_for_filter(&self, filter: &BsonDoc) -> Option<BTreeSet<String>> {
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let jref = format!("${}", s.join_path);
                let pipeline = vec![
                    doc! {"$match": filter.clone()},
                    doc! {"$unwind": {"path": &jref, "preserveNullAndEmptyArrays": false}},
                    doc! {"$group": {"_id": {"$toString": &jref}}},
                ];
                // A query error → `None`: the driver streams everything rather than
                // under-select on a partial result.
                let cursor = s.coll.aggregate(pipeline).run().ok()?;
                for r in cursor.flatten() {
                    if let Ok(k) = r.get_str("_id") {
                        out.insert(k.to_string());
                    }
                }
            }
            Some(out)
        }

        /// Keys meeting one window-count lower bound (producer atoms counted per key in
        /// a trailing `within` window), or `None` if a producer can't be expressed.
        fn window_keys(&self, w: &WindowCount) -> Option<BTreeSet<String>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(Bson::Document(self.bfilter(p)?));
            }
            let prod_filter = doc! {"$or": branches};
            let min = w.min_count as i64;
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let jref = format!("${}", s.join_path);
                let mut pipeline = vec![
                    doc! {"$match": prod_filter.clone()},
                    doc! {"$unwind": {"path": &jref, "preserveNullAndEmptyArrays": false}},
                ];
                match w.within {
                    None => {
                        pipeline
                            .push(doc! {"$group": {"_id": {"$toString": &jref}, "c": {"$sum": 1}}});
                        pipeline.push(doc! {"$match": {"c": {"$gte": min}}});
                    }
                    Some(within) => {
                        let mut sort_by = BsonDoc::new();
                        sort_by.insert(s.ts_path.clone(), 1i32);
                        pipeline.push(doc! {"$setWindowFields": {
                            "partitionBy": {"$toString": &jref},
                            "sortBy": sort_by,
                            "output": {"c": {"$count": {}, "window": {"range": [-(within as i64), 0i64]}}},
                        }});
                        pipeline.push(doc! {"$match": {"c": {"$gte": min}}});
                        pipeline.push(doc! {"$group": {"_id": {"$toString": &jref}}});
                    }
                }
                let cursor = s.coll.aggregate(pipeline).run().ok()?;
                for r in cursor.flatten() {
                    if let Ok(k) = r.get_str("_id") {
                        out.insert(k.to_string());
                    }
                }
            }
            Some(out)
        }

        /// Per-key TOTAL producer-match count (non-windowed), summed across sources —
        /// the raw counts the composite merges across stores before thresholding.
        fn compute_window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(Bson::Document(self.bfilter(p)?));
            }
            let prod_filter = doc! {"$or": branches};
            let mut out: BTreeMap<String, u64> = BTreeMap::new();
            for s in &self.sources {
                let jref = format!("${}", s.join_path);
                let pipeline = vec![
                    doc! {"$match": prod_filter.clone()},
                    doc! {"$unwind": {"path": &jref, "preserveNullAndEmptyArrays": false}},
                    doc! {"$group": {"_id": {"$toString": &jref}, "c": {"$sum": 1}}},
                ];
                let cursor = s.coll.aggregate(pipeline).run().ok()?;
                for r in cursor.flatten() {
                    if let Ok(k) = r.get_str("_id") {
                        let c = r
                            .get_i64("c")
                            .or_else(|_| r.get_i32("c").map(i64::from))
                            .unwrap_or(0);
                        *out.entry(k.to_string()).or_insert(0) += c.max(0) as u64;
                    }
                }
            }
            Some(out)
        }
    }

    // window_keys' cursor handling already returns `None` on a query error via `?`.

    /// String + numeric variants of a key, so an `$in` matches whether the stored join
    /// field is a string or a number (recall-safe over-match).
    fn key_variants(k: &str) -> Vec<Bson> {
        let mut v = vec![Bson::String(k.to_string())];
        if let Ok(i) = k.parse::<i64>() {
            v.push(Bson::Int64(i));
        }
        if let Ok(f) = k.parse::<f64>() {
            v.push(Bson::Double(f));
        }
        v
    }

    impl CorrelationBackend for MongoCorrelationBackend {
        fn prunable(&self, ir: &CorrelationIr) -> bool {
            // Every rule's atoms AND every window's producers must be expressible,
            // else candidacy would under-select → fall back to a full stream.
            ir.rules.iter().all(|r| {
                self.bfilter(&r.ir).is_some()
                    && r.windows
                        .iter()
                        .all(|w| w.producers.iter().all(|p| self.bfilter(p).is_some()))
            })
        }

        fn window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            self.compute_window_counts(w)
        }

        fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            presence_candidacy(ir, |r| self.keys_for_filter(&self.bfilter(&r.ir)?))
        }

        fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            windowed_candidacy(
                ir,
                |r| self.keys_for_filter(&self.bfilter(&r.ir)?),
                |_r, w| self.window_keys(w),
            )
        }

        fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            let variants: Option<Vec<Bson>> = keys.map(|ck| {
                let all: BTreeSet<&String> =
                    ck.per_rule.iter().flat_map(|(_, k)| k.iter()).collect();
                all.into_iter().flat_map(|k| key_variants(k)).collect()
            });
            let mut flat = Vec::new();
            for s in &self.sources {
                let filter = match &variants {
                    Some(vals) => {
                        let mut m = BsonDoc::new();
                        m.insert(s.join_path.clone(), doc! {"$in": vals.clone()});
                        m
                    }
                    None => BsonDoc::new(),
                };
                // A fetch error → Err: a partial stream would silently under-detect.
                let cursor = s
                    .coll
                    .find(filter)
                    .run()
                    .map_err(|e| format!("mongo stream (join {}): {e}", s.join_path))?;
                for r in cursor {
                    let r = r.map_err(|e| format!("mongo stream (join {}): {e}", s.join_path))?;
                    let json = Bson::Document(r).into_relaxed_extjson();
                    normalize_event(
                        &json,
                        &s.join_path,
                        &s.ts_path,
                        &self.key_field,
                        &self.ts_field,
                        &mut flat,
                    );
                }
            }
            Ok(Box::new(EventBatch::sorted_by_ts(
                flat,
                &Selector::Name(self.ts_field.clone()),
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// PostgreSQL — the emitter's `corpus(id text, doc jsonb, doc_text text)` schema
// ---------------------------------------------------------------------------
#[cfg(feature = "pg-live")]
mod postgres_backend {
    use std::sync::Mutex;

    use postgres::{Client, NoTls};

    use std::collections::{BTreeMap, BTreeSet};

    use crate::dsl::parse_ruleset;
    use crate::model::{Document, Selector};
    use crate::rule::{Detection, RulePrefilterIr};
    use crate::scanner::{EventBatch, EventStream, RuleSet};
    use crate::store::{
        normalize_event, presence_candidacy, safe_corr_path, windowed_candidacy, CandidateKeys,
        CorpusBackend, CorrelationBackend, CorrelationIr, FieldMapping, PostgresEmitter,
        WindowCount,
    };

    /// The rule ids of a ruleset, sorted — a cheap fingerprint to detect a
    /// `rules_json` that diverges from the `StoreScanner`'s `RuleSet`.
    fn rule_ids(rs: &RuleSet) -> Vec<String> {
        let mut ids: Vec<String> = rs.rules().iter().map(|r| r.id.clone()).collect();
        ids.sort();
        ids
    }

    /// A live PostgreSQL `corpus` table (`id text`, `doc jsonb`, plus the
    /// `doc_text` all-scalars column the [`PostgresEmitter`] targets). The client
    /// needs `&mut self`, so it is held behind a `Mutex` (the trait is `&self`).
    pub struct PostgresBackend {
        client: Mutex<Client>,
        emitter: PostgresEmitter,
        table: String,
    }

    impl PostgresBackend {
        /// Connect with a libpq connection string (e.g.
        /// `host=localhost user=argon-matrix dbname=corpus`). `table` is the corpus table.
        pub fn connect(
            conn: &str,
            table: &str,
            mapping: FieldMapping,
        ) -> Result<Self, postgres::Error> {
            let client = Client::connect(conn, NoTls)?;
            Ok(PostgresBackend {
                client: Mutex::new(client),
                emitter: PostgresEmitter::new(mapping),
                table: table.to_string(),
            })
        }

        fn query_ids(&self, where_sql: &str) -> Result<Vec<String>, postgres::Error> {
            // No LIMIT: the candidate set must be recall-complete (a cap would drop
            // candidates beyond it → under-selection); egress is the pushdown ceiling.
            let sql = format!("SELECT id FROM {} WHERE {}", self.table, where_sql);
            let mut client = self.client.lock().expect("pg client mutex");
            Ok(client
                .query(sql.as_str(), &[])?
                .iter()
                .map(|row| row.get::<_, String>(0))
                .collect())
        }
    }

    impl CorpusBackend for PostgresBackend {
        fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
            if irs.is_empty() {
                return Vec::new();
            }
            // A rule this backend can't express → full window (see MongoBackend).
            if irs.iter().any(|ir| self.emitter.where_clause(ir).is_none()) {
                return self.all_ids();
            }
            let where_sql = self
                .emitter
                .where_union(irs.iter().copied())
                .unwrap_or_else(|| "TRUE".to_string());
            self.query_ids(&where_sql)
                .unwrap_or_else(|_| self.all_ids())
        }

        fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
            if ids.is_empty() {
                return Vec::new();
            }
            let sql = format!("SELECT id, doc FROM {} WHERE id = ANY($1)", self.table);
            let mut client = self.client.lock().expect("pg client mutex");
            let Ok(rows) = client.query(sql.as_str(), &[&ids]) else {
                return Vec::new();
            };
            rows.iter()
                .map(|row| {
                    let id: String = row.get(0);
                    let json: serde_json::Value = row.get(1);
                    (id, Document::from_json(&json))
                })
                .collect()
        }

        fn all_ids(&self) -> Vec<String> {
            self.query_ids("TRUE").unwrap_or_default()
        }
    }

    /// A live [`EventStream`](crate::scanner::EventStream) over a PostgreSQL table
    /// of per-event rows, delivered **ordered ascending by `ts_col`** — the store
    /// doing the `ORDER BY ts` for correlation. `doc_col` is a `jsonb` column
    /// holding each event.
    ///
    /// Streams via a server-side `DECLARE ... CURSOR WITH HOLD` + batched
    /// `FETCH FORWARD n`, so the client holds only one batch at a time (bounded
    /// memory) rather than the whole ordered result set. The cursor is `CLOSE`d on
    /// drop. `WITH HOLD` keeps it valid across the implicit per-`FETCH` transaction.
    /// Use [`RuleSet::try_scan_stream`] to distinguish a cursor failure from exhaustion.
    pub struct PostgresEventStream {
        client: Client,
        cursor: String,
        batch: i64,
        buf: std::vec::IntoIter<Document>,
        done: bool,
        failure: Option<String>,
    }

    impl PostgresEventStream {
        /// Connect with a libpq `conn`, streaming `table` ordered by `ts_col`
        /// (default batch 1024 — tune with [`batch_size`](Self::batch_size)).
        pub fn connect(
            conn: &str,
            table: &str,
            doc_col: &str,
            ts_col: &str,
        ) -> Result<Self, postgres::Error> {
            let mut client = Client::connect(conn, NoTls)?;
            // A connection-unique cursor name (one stream per connection here).
            let cursor = "argon_evstream".to_string();
            client.batch_execute(&format!(
                "BEGIN; \
                 DECLARE {cursor} CURSOR WITH HOLD FOR \
                   SELECT {doc_col} FROM {table} ORDER BY {ts_col} ASC; \
                 COMMIT;"
            ))?;
            Ok(PostgresEventStream {
                client,
                cursor,
                batch: 1024,
                buf: Vec::new().into_iter(),
                done: false,
                failure: None,
            })
        }

        /// Rows fetched from the server per round trip (default 1024). Larger = fewer
        /// round trips, more client memory per batch.
        pub fn batch_size(mut self, n: usize) -> Self {
            self.batch = i64::try_from(n.max(1)).unwrap_or(i64::MAX);
            self
        }

        /// Fetch the next batch into `buf`; sets `done` when the cursor is exhausted.
        fn fill(&mut self) -> Result<(), postgres::Error> {
            let sql = format!("FETCH FORWARD {} FROM {}", self.batch, self.cursor);
            let rows = self.client.query(sql.as_str(), &[])?;
            if rows.is_empty() {
                self.done = true;
            }
            let docs: Vec<Document> = rows
                .iter()
                .map(|row| {
                    let json: serde_json::Value = row.try_get(0)?;
                    Ok(Document::from_json(&json))
                })
                .collect::<Result<_, postgres::Error>>()?;
            self.buf = docs.into_iter();
            Ok(())
        }
    }

    impl crate::scanner::EventStream for PostgresEventStream {
        fn next_event(&mut self) -> Option<Document> {
            self.try_next_event().ok().flatten()
        }

        fn try_next_event(&mut self) -> Result<Option<Document>, String> {
            if let Some(error) = &self.failure {
                return Err(error.clone());
            }
            if let Some(doc) = self.buf.next() {
                return Ok(Some(doc));
            }
            if self.done {
                return Ok(None);
            }
            if let Err(error) = self.fill() {
                let message = format!("PostgreSQL cursor fetch failed: {error}");
                self.failure = Some(message.clone());
                return Err(message);
            }
            Ok(self.buf.next())
        }
    }

    impl Drop for PostgresEventStream {
        fn drop(&mut self) {
            // Best-effort close of the held cursor; ignore errors (conn may be gone).
            let _ = self.client.batch_execute(&format!("CLOSE {}", self.cursor));
        }
    }

    /// **Native methodology** for PostgreSQL: runs the engine *inside* the database
    /// via the [`pg_argon_matrix`](../pg_argon_matrix) extension (`am_match` /
    /// `am_scan`), so a corpus scan returns the authoritative detections with no
    /// candidacy approximation and no document egress. The DB must have
    /// `CREATE EXTENSION pg_argon_matrix` available.
    ///
    /// The compiled [`RuleSet`](crate::scanner::RuleSet) lives in PostgreSQL (the
    /// extension compiles + caches it per backend process), so this backend carries
    /// the *rules JSON text* it passes to the extension — it must be the same
    /// ruleset the owning [`StoreScanner`](crate::store::StoreScanner) was built
    /// from (the `rs` argument to `detections` is therefore unused).
    pub struct PostgresNativeBackend {
        client: Mutex<Client>,
        table: String,
        id_col: String,
        doc_col: String,
        rules_json: String,
        /// Sorted rule ids parsed from `rules_json` at connect — used to detect a
        /// `rules_json` that diverges from the `StoreScanner`'s `RuleSet`.
        expected_ids: Vec<String>,
    }

    impl PostgresNativeBackend {
        /// Connect to a libpq `conn` over `table(id_col text, doc_col jsonb)`.
        /// `rules_json` is the argon-matrix ruleset passed to `am_scan` — it MUST be
        /// the same ruleset the `StoreScanner` was built from; a divergence is
        /// detected at `detections()` time and degrades to the sound generic path.
        pub fn connect(
            conn: &str,
            table: &str,
            id_col: &str,
            doc_col: &str,
            rules_json: &str,
        ) -> Result<Self, postgres::Error> {
            let client = Client::connect(conn, NoTls)?;
            // Fingerprint the rules text now (empty if it doesn't parse — which then
            // mismatches any real ruleset, forcing the generic fallback).
            let expected_ids = parse_ruleset(rules_json)
                .map(|rules| {
                    let mut ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
                    ids.sort();
                    ids
                })
                .unwrap_or_default();
            Ok(PostgresNativeBackend {
                client: Mutex::new(client),
                table: table.to_string(),
                id_col: id_col.to_string(),
                doc_col: doc_col.to_string(),
                rules_json: rules_json.to_string(),
                expected_ids,
            })
        }
    }

    impl CorpusBackend for PostgresNativeBackend {
        // The native methodology answers the whole scan in `detections`; the generic
        // hooks below exist only so a caller can still force `Methodology::Generic`
        // (candidates → fetch → Stage-2). `candidates` returns the full window
        // (sound; no in-DB narrowing here — narrowing IS the native path).
        fn candidates(&self, _irs: &[&RulePrefilterIr]) -> Vec<String> {
            self.all_ids()
        }

        fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
            if ids.is_empty() {
                return Vec::new();
            }
            let sql = format!(
                "SELECT {}, {} FROM {} WHERE {} = ANY($1)",
                self.id_col, self.doc_col, self.table, self.id_col
            );
            let mut client = self.client.lock().expect("pg client mutex");
            let Ok(rows) = client.query(sql.as_str(), &[&ids]) else {
                return Vec::new();
            };
            rows.iter()
                .map(|row| {
                    let id: String = row.get(0);
                    let json: serde_json::Value = row.get(1);
                    (id, Document::from_json(&json))
                })
                .collect()
        }

        fn all_ids(&self) -> Vec<String> {
            // No LIMIT: this is the generic methodology's full window — capping it
            // would under-select (drop true matches), violating recall-completeness.
            let sql = format!("SELECT {} FROM {}", self.id_col, self.table);
            let mut client = self.client.lock().expect("pg client mutex");
            client
                .query(sql.as_str(), &[])
                .map(|rows| rows.iter().map(|r| r.get::<_, String>(0)).collect())
                .unwrap_or_default()
        }

        /// Native: `am_scan` runs the real engine in-DB; `am_match` filters to the
        /// matching rows so only their detections are transferred. The result is
        /// recall-identical to a full in-process scan over the same rows.
        fn detections(&self, rs: &RuleSet) -> Option<Vec<Detection>> {
            // The native path scans with `rules_json` (compiled in PG), not the
            // passed `rs`. If they diverge, the in-DB result would not match what the
            // caller's `rs` expects — return None so the dispatch falls back to the
            // (authoritative-via-`rs`) generic path instead of trusting wrong rules.
            if rule_ids(rs) != self.expected_ids {
                return None;
            }
            // No LIMIT: this is the AUTHORITATIVE path — it must equal a full scan,
            // so it may not cap (an unordered LIMIT would silently drop matches).
            let sql = format!(
                "SELECT am_scan({doc}, $1) FROM {table} WHERE am_match({doc}, $1)",
                doc = self.doc_col,
                table = self.table,
            );
            let mut client = self.client.lock().ok()?;
            let rows = client.query(sql.as_str(), &[&self.rules_json]).ok()?;
            let mut out = Vec::new();
            for row in &rows {
                let v: serde_json::Value = row.get(0);
                if let Ok(dets) = serde_json::from_value::<Vec<Detection>>(v) {
                    out.extend(dets);
                }
            }
            Some(out)
        }
    }

    /// One source table in a cross-collection correlation: a table with a `doc jsonb`
    /// column (the event), plus the dotted JSON paths to this source's join key and
    /// timestamp inside `doc`.
    struct PgCorrSource {
        table: String,
        join_path: String,
        ts_path: String,
    }

    /// Render a dotted path as a Postgres jsonb text extraction: `info.id` →
    /// `doc#>>'{info,id}'`. Paths come from trusted config, not rule input.
    fn key_expr(path: &str) -> String {
        let segs: Vec<&str> = path.split('.').collect();
        format!("doc#>>'{{{}}}'", segs.join(","))
    }

    /// The jsonb value (NOT text) at a dotted path: `info.id` → `doc#>'{info,id}'`.
    fn path_jsonb(path: &str) -> String {
        let segs: Vec<&str> = path.split('.').collect();
        format!("doc#>'{{{}}}'", segs.join(","))
    }

    /// A LATERAL that fans the join key into one `kj.kk` TEXT row per element — an
    /// array value (`task_ids:[1,2]`) yields a row per element, a scalar yields one,
    /// matching the engine's `normalize_event` array fan-out. `jsonb_build_array`
    /// wraps a scalar so both flow through `jsonb_array_elements_text`; a scalar's
    /// fanned text equals the old `doc#>>` extraction, so scalar keys are unchanged.
    fn key_fanout_lateral(path: &str) -> String {
        let j = path_jsonb(path);
        format!(
            "CROSS JOIN LATERAL jsonb_array_elements_text(\
             CASE WHEN jsonb_typeof({j}) = 'array' THEN {j} ELSE jsonb_build_array({j}) END\
             ) AS kj(kk)"
        )
    }

    /// `WHERE EXISTS` predicate matching a row when ANY of its fanned join-key
    /// elements is in the candidate set `$1` — the array-aware twin of `key = ANY($1)`.
    fn key_in_candidates(path: &str) -> String {
        let j = path_jsonb(path);
        format!(
            "EXISTS (SELECT 1 FROM jsonb_array_elements_text(\
             CASE WHEN jsonb_typeof({j}) = 'array' THEN {j} ELSE jsonb_build_array({j}) END\
             ) AS kj(kk) WHERE kj.kk = ANY($1))"
        )
    }

    /// Live multi-source correlation [`CorrelationBackend`](crate::store::CorrelationBackend)
    /// over PostgreSQL: candidacy is computed in-store (window-function counts /
    /// `GROUP BY ... HAVING`), and only candidate keys' events are streamed back,
    /// normalized onto canonical key/ts fields and ts-merged. The SQL twin of
    /// `MongoCorrelationBackend`, including **array join-key fan-out** (a
    /// `task_ids:[1,2]` event correlates under each element, via a `jsonb_array_
    /// elements_text` LATERAL — see `key_fanout_lateral`).
    pub struct PostgresCorrelationBackend {
        client: Mutex<Client>,
        sources: Vec<PgCorrSource>,
        emitter: PostgresEmitter,
        key_field: String,
        ts_field: String,
    }

    impl PostgresCorrelationBackend {
        /// Connect with a libpq `conn`. Each `(table, join_path, ts_path)` is a source
        /// over a `doc jsonb` (+ `doc_text`) table; `key_field`/`ts_field` are the
        /// canonical names the rule's `key`/`ts` select on.
        pub fn connect(
            conn: &str,
            sources: &[(&str, &str, &str)],
            mapping: FieldMapping,
            key_field: impl Into<String>,
            ts_field: impl Into<String>,
        ) -> Result<Self, postgres::Error> {
            let client = Client::connect(conn, NoTls)?;
            let sources = sources
                .iter()
                .map(|(t, j, ts)| PgCorrSource {
                    table: (*t).to_string(),
                    join_path: (*j).to_string(),
                    ts_path: (*ts).to_string(),
                })
                .collect();
            Ok(PostgresCorrelationBackend {
                client: Mutex::new(client),
                sources,
                emitter: PostgresEmitter::new(mapping),
                key_field: key_field.into(),
                ts_field: ts_field.into(),
            })
        }

        /// Run a key query; `None` on a query error (the driver then streams the full
        /// set rather than under-select).
        fn query_keys(&self, sql: &str) -> Option<Vec<String>> {
            let mut client = self.client.lock().expect("pg client mutex");
            let rows = client.query(sql, &[]).ok()?;
            rows.iter()
                .map(|row| row.try_get::<_, String>(0))
                .collect::<Result<_, _>>()
                .ok()
        }

        /// Distinct string keys for an atom `WHERE` across every source (array join
        /// keys fanned to one key per element).
        fn keys_for_where(&self, where_sql: &str) -> Option<BTreeSet<String>> {
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let lat = key_fanout_lateral(&s.join_path);
                let sql = format!(
                    "SELECT DISTINCT kj.kk FROM {} {lat} WHERE ({where_sql}) AND kj.kk IS NOT NULL",
                    s.table
                );
                out.extend(self.query_keys(&sql)?);
            }
            Some(out)
        }

        /// Keys meeting one window-count lower bound, or `None` if a producer can't be
        /// expressed as SQL.
        fn window_keys(&self, w: &WindowCount) -> Option<BTreeSet<String>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(format!("({})", self.emitter.where_clause(p)?));
            }
            let prod_where = branches.join(" OR ");
            let min = w.min_count;
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let lat = key_fanout_lateral(&s.join_path);
                let t = key_expr(&s.ts_path);
                let sql = match w.within {
                    None => format!(
                        "SELECT kj.kk AS kk FROM {} {lat} WHERE ({prod_where}) AND kj.kk IS NOT NULL \
                         GROUP BY kj.kk HAVING count(*) >= {min}",
                        s.table
                    ),
                    Some(within) => format!(
                        "SELECT DISTINCT kk FROM (SELECT kj.kk AS kk, count(*) OVER (\
                         PARTITION BY kj.kk ORDER BY ({t})::numeric \
                         RANGE BETWEEN {within} PRECEDING AND CURRENT ROW) AS c \
                         FROM {} {lat} WHERE ({prod_where}) AND kj.kk IS NOT NULL) q WHERE c >= {min}",
                        s.table
                    ),
                };
                out.extend(self.query_keys(&sql)?);
            }
            Some(out)
        }

        /// Per-key TOTAL producer-match count (non-windowed), summed across sources —
        /// the raw counts the composite merges across stores before thresholding.
        /// `None` if a producer can't be expressed or a query errors.
        fn compute_window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(format!("({})", self.emitter.where_clause(p)?));
            }
            let prod_where = branches.join(" OR ");
            let mut out: BTreeMap<String, u64> = BTreeMap::new();
            let mut client = self.client.lock().expect("pg client mutex");
            for s in &self.sources {
                let lat = key_fanout_lateral(&s.join_path);
                let sql = format!(
                    "SELECT kj.kk AS kk, count(*) AS c FROM {} {lat} \
                     WHERE ({prod_where}) AND kj.kk IS NOT NULL GROUP BY kj.kk",
                    s.table
                );
                let rows = client.query(&sql, &[]).ok()?;
                for r in &rows {
                    let k: String = r.try_get(0).ok()?;
                    let c: i64 = r.try_get(1).ok()?;
                    *out.entry(k).or_insert(0) += c.max(0) as u64;
                }
            }
            Some(out)
        }
    }

    impl CorrelationBackend for PostgresCorrelationBackend {
        fn prunable(&self, ir: &CorrelationIr) -> bool {
            // Every source's interpolated join/ts path must be a safe identifier path,
            // else we don't build candidacy SQL at all (→ recall-complete full stream).
            self.sources
                .iter()
                .all(|s| safe_corr_path(&s.join_path) && safe_corr_path(&s.ts_path))
                && ir.rules.iter().all(|r| {
                    self.emitter.where_clause(&r.ir).is_some()
                        && r.windows.iter().all(|w| {
                            w.producers
                                .iter()
                                .all(|p| self.emitter.where_clause(p).is_some())
                        })
                })
        }

        fn window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            self.compute_window_counts(w)
        }

        fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            presence_candidacy(ir, |r| {
                self.keys_for_where(&self.emitter.where_clause(&r.ir)?)
            })
        }

        fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            windowed_candidacy(
                ir,
                |r| self.keys_for_where(&self.emitter.where_clause(&r.ir)?),
                |_r, w| self.window_keys(w),
            )
        }

        fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            let all_keys: Option<Vec<String>> = keys.map(|ck| {
                let set: BTreeSet<&String> =
                    ck.per_rule.iter().flat_map(|(_, k)| k.iter()).collect();
                set.into_iter().cloned().collect()
            });
            let mut flat = Vec::new();
            let mut client = self.client.lock().expect("pg client mutex");
            for s in &self.sources {
                // Match a doc when ANY of its (fanned) join-key elements is a
                // candidate — array-aware, so array-keyed docs are streamed and then
                // fanned per element by `normalize_event` below.
                let cand = key_in_candidates(&s.join_path);
                // A fetch error → Err: a partial stream would silently under-detect.
                let rows = match &all_keys {
                    Some(vals) => client.query(
                        format!("SELECT doc FROM {} WHERE {cand}", s.table).as_str(),
                        &[vals],
                    ),
                    None => client.query(format!("SELECT doc FROM {}", s.table).as_str(), &[]),
                }
                .map_err(|e| format!("pg stream {}: {e}", s.table))?;
                for row in &rows {
                    let json: serde_json::Value = row
                        .try_get(0)
                        .map_err(|error| format!("pg stream {}: {error}", s.table))?;
                    normalize_event(
                        &json,
                        &s.join_path,
                        &s.ts_path,
                        &self.key_field,
                        &self.ts_field,
                        &mut flat,
                    );
                }
            }
            Ok(Box::new(EventBatch::sorted_by_ts(
                flat,
                &Selector::Name(self.ts_field.clone()),
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// OpenSearch / Elasticsearch — blocking HTTP via reqwest
// ---------------------------------------------------------------------------
#[cfg(feature = "os-live")]
mod opensearch {
    use std::collections::BTreeSet;
    use std::ops::Range;
    use std::time::Duration;

    use serde_json::{json, Value};

    use crate::model::{Document, Selector};
    use crate::rule::{Detection, RulePrefilterIr};
    use crate::scanner::{EventBatch, EventStream, RuleSet};
    use crate::store::{
        json_scalar_string, normalize_event, presence_candidacy, CandidateKeys, CorpusBackend,
        CorrelationBackend, CorrelationIr, FieldMapping, OpenSearchEmitter,
    };

    /// A live OpenSearch index queried over HTTP. Use [`Self::scan_bounded`]
    /// for complete scans. The legacy [`CorpusBackend`] interface is best-effort.
    pub struct OpenSearchBackend {
        base: String,
        index: String,
        emitter: OpenSearchEmitter,
        client: reqwest::blocking::Client,
        size: usize,
        pit_tiebreaker: Option<String>,
    }

    /// Why an OpenSearch bounded scan could not return complete detections.
    #[derive(Debug, thiserror::Error)]
    pub enum OpenSearchScanError {
        #[error("OpenSearch bounded scan requires a timestamp field, start < end, and a nonzero page size")]
        InvalidWindow,
        #[error("OpenSearch bounded scan requires a nonempty PIT tiebreaker field")]
        InvalidTiebreaker,
        #[error("OpenSearch bounded document scan does not support stateful rule {0}")]
        StatefulRule(String),
        #[error("OpenSearch bounded document scan does not support enrichment rule {0}")]
        EnrichmentRule(String),
        #[error("OpenSearch scan incomplete ({stage}): {reason}")]
        Incomplete { stage: &'static str, reason: String },
    }

    const PIT_KEEP_ALIVE: &str = "2m";

    fn incomplete(stage: &'static str, reason: impl Into<String>) -> OpenSearchScanError {
        OpenSearchScanError::Incomplete {
            stage,
            reason: reason.into(),
        }
    }

    fn request_json(
        stage: &'static str,
        request: reqwest::blocking::RequestBuilder,
    ) -> Result<Value, OpenSearchScanError> {
        request
            .timeout(Duration::from_secs(60))
            .send()
            .and_then(|response| response.error_for_status())
            .and_then(|response| response.json())
            .map_err(|error| incomplete(stage, error.without_url().to_string()))
    }

    fn complete_shards(stage: &'static str, response: &Value) -> Result<u64, OpenSearchScanError> {
        let shards = &response["_shards"];
        let total = shards["total"]
            .as_u64()
            .filter(|&count| count != 0)
            .ok_or_else(|| incomplete(stage, "missing shard coverage"))?;
        if shards["successful"].as_u64() != Some(total) || shards["failed"].as_u64() != Some(0) {
            return Err(incomplete(stage, "one or more shards did not complete"));
        }
        if let Some(clusters) = response.get("_clusters") {
            let all_succeeded = clusters["total"]
                .as_u64()
                .is_some_and(|n| clusters["successful"].as_u64() == Some(n));
            if !all_succeeded {
                return Err(incomplete(stage, "one or more clusters did not complete"));
            }
        }
        Ok(total)
    }

    fn complete_search(stage: &'static str, response: &Value) -> Result<u64, OpenSearchScanError> {
        let shards = complete_shards(stage, response)?;
        if response["timed_out"].as_bool() != Some(false) {
            return Err(incomplete(
                stage,
                "search timed out or omitted timeout status",
            ));
        }
        if response
            .get("terminated_early")
            .is_some_and(|value| value.as_bool() != Some(false))
        {
            return Err(incomplete(
                stage,
                "search terminated early or omitted completion status",
            ));
        }
        Ok(shards)
    }

    /// Track the proof of a complete search_after traversal before exposing results.
    #[derive(Default)]
    struct HitPager {
        cursor: Option<Vec<Value>>,
        shards: Option<u64>,
        expected: Option<u64>,
        examined: u64,
    }

    impl HitPager {
        fn body(&self, size: usize, sort: &Value, query: &Value) -> Value {
            let mut body = json!({
                "_source": true,
                "size": size,
                "track_total_hits": self.expected.is_none(),
                "query": query,
                "sort": sort,
            });
            if let Some(after) = &self.cursor {
                body["search_after"] = json!(after);
            }
            body
        }

        fn visit(
            &mut self,
            stage: &'static str,
            size: usize,
            sort_fields: usize,
            response: &Value,
            mut visit: impl FnMut(&Value) -> Result<(), OpenSearchScanError>,
        ) -> Result<bool, OpenSearchScanError> {
            let shards = complete_search(stage, response)?;
            if *self.shards.get_or_insert(shards) != shards {
                return Err(incomplete(stage, "shard count changed"));
            }
            let hits = &response["hits"];
            let total = match self.expected {
                Some(total) => total,
                None => {
                    let count = hits["total"]["value"]
                        .as_u64()
                        .filter(|_| hits["total"]["relation"] == "eq")
                        .ok_or_else(|| incomplete(stage, "missing exact hit count"))?;
                    self.expected = Some(count);
                    count
                }
            };
            let hits = hits["hits"]
                .as_array()
                .ok_or_else(|| incomplete(stage, "malformed hits"))?;
            self.examined += hits.len() as u64;
            if hits.len() > size
                || self.examined > total
                || (self.examined < total && hits.len() < size)
            {
                return Err(incomplete(
                    stage,
                    format!(
                        "read {} of {total} expected hits with page size {size}",
                        self.examined
                    ),
                ));
            }

            let mut after = self.cursor.as_deref();
            for hit in hits {
                let sort = hit["sort"]
                    .as_array()
                    .map(Vec::as_slice)
                    .filter(|values| values.len() == sort_fields)
                    .filter(|values| {
                        compare_sort_keys(values, values) == Some(std::cmp::Ordering::Equal)
                    })
                    .ok_or_else(|| incomplete(stage, "malformed sort cursor"))?;
                if after.is_some_and(|previous| {
                    compare_sort_keys(previous, sort) != Some(std::cmp::Ordering::Less)
                }) {
                    return Err(incomplete(stage, "sort cursor did not advance uniquely"));
                }
                after = Some(sort);
                let source = &hit["_source"];
                if !source.is_object() {
                    return Err(incomplete(stage, "hit has no document source"));
                }
                visit(source)?;
            }
            self.cursor = after.map(<[Value]>::to_vec);
            Ok(self.examined == total)
        }
    }

    fn compare_sort_keys(left: &[Value], right: &[Value]) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;

        let (left, right, timestamp) = match (left, right) {
            ([a, left @ ..], [b, right @ ..]) if left.len() == 2 && right.len() == 2 => {
                (left, right, compare_sort_timestamp(a, b)?)
            }
            ([_, _], [_, _]) => (left, right, Ordering::Equal),
            _ => return None,
        };
        let left = (left[0].as_str()?, left[1].as_str()?);
        let right = (right[0].as_str()?, right[1].as_str()?);
        Some(timestamp.then_with(|| left.cmp(&right)))
    }

    fn compare_sort_timestamp(left: &Value, right: &Value) -> Option<std::cmp::Ordering> {
        use std::cmp::Ordering;

        match (left, right) {
            (Value::Null, Value::Null) => Some(Ordering::Equal),
            (Value::Null, Value::String(_) | Value::Number(_)) => Some(Ordering::Greater),
            (Value::String(_) | Value::Number(_), Value::Null) => Some(Ordering::Less),
            (Value::String(a), Value::String(b)) => Some(a.cmp(b)),
            (Value::Number(a), Value::Number(b)) => {
                // Preserve the exact order of integer timestamp values.
                let integer = |n: &serde_json::Number| {
                    n.as_i64()
                        .map(i128::from)
                        .or_else(|| n.as_u64().map(i128::from))
                };
                match (integer(a), integer(b)) {
                    (Some(a), Some(b)) => Some(a.cmp(&b)),
                    _ => a.as_f64()?.partial_cmp(&b.as_f64()?),
                }
            }
            _ => None,
        }
    }

    impl OpenSearchBackend {
        /// `base` is the cluster URL (e.g. `http://localhost:9200`), `index` the
        /// index (or alias/pattern) to search.
        pub fn new(
            base: impl Into<String>,
            index: impl Into<String>,
            mapping: FieldMapping,
        ) -> Self {
            OpenSearchBackend {
                base: base.into().trim_end_matches('/').to_string(),
                index: index.into(),
                emitter: OpenSearchEmitter::new(mapping),
                client: reqwest::blocking::Client::new(),
                size: 10_000,
                pit_tiebreaker: None,
            }
        }

        /// The per-request PAGE size for `search_after` pagination (default 10000).
        /// Not a result cap — pagination fetches every matching hit; this only tunes
        /// how many come back per round-trip. Keep it ≤ the index's
        /// `index.max_result_window` (default 10000): a larger page is rejected by the
        /// cluster, which this best-effort layer would see as a failed page.
        pub fn with_size(mut self, size: usize) -> Self {
            self.size = size;
            self
        }

        /// Set the required tiebreaker for bounded scans. Use a single-valued,
        /// always-present keyword sort field with doc values and values unique
        /// within each index.
        pub fn with_pit_tiebreaker(mut self, field: impl Into<String>) -> Self {
            self.pit_tiebreaker = Some(field.into());
            self
        }

        /// Evaluate stateless rules over a point-in-time snapshot. `timestamp_field`
        /// is a searchable root date field. `window` is half-open and uses epoch
        /// milliseconds. Only documents with a searchable timestamp within it qualify.
        /// Rules requiring external enrichment are rejected before opening the PIT.
        ///
        /// Requires OpenSearch 2.4+, access to document `_source`, and a unique sort
        /// key within each index (see [`Self::with_pit_tiebreaker`]). Mappings used to
        /// prefilter must faithfully represent the source value. Stored source and
        /// security filters define the fields visible to the matcher.
        pub fn scan_bounded(
            &self,
            rules: &RuleSet,
            timestamp_field: &str,
            window: Range<i64>,
        ) -> Result<Vec<Detection>, OpenSearchScanError> {
            if timestamp_field.trim().is_empty() || window.is_empty() || self.size == 0 {
                return Err(OpenSearchScanError::InvalidWindow);
            }
            let tiebreaker = self
                .pit_tiebreaker
                .as_deref()
                .filter(|field| !field.trim().is_empty())
                .ok_or(OpenSearchScanError::InvalidTiebreaker)?;
            if let Some(rule) = rules.rules().iter().find(|rule| rule.is_correlated()) {
                return Err(OpenSearchScanError::StatefulRule(rule.id.clone()));
            }
            if let Some(rule) = rules.rules().iter().find(|rule| rule.enrich.is_some()) {
                return Err(OpenSearchScanError::EnrichmentRule(rule.id.clone()));
            }
            if rules.rules().is_empty() {
                return Ok(Vec::new());
            }

            let mut filters = vec![json!({"range": {timestamp_field: {
                "gte": window.start, "lt": window.end, "format": "epoch_millis"
            }}})];
            let irs: Option<Vec<_>> = rules
                .rules()
                .iter()
                .map(|rule| rule.prefilter_ir())
                .collect();
            if let Some(query) = irs.and_then(|irs| self.emitter.source_query_union(irs.iter())) {
                filters.push(query);
            }
            let query = json!({"bool": {"filter": filters}});
            let opened = request_json(
                "open snapshot",
                self.client
                    .post(format!(
                        "{}/{}/_search/point_in_time",
                        self.base, self.index
                    ))
                    .query(&[
                        ("keep_alive", PIT_KEEP_ALIVE),
                        ("allow_partial_pit_creation", "false"),
                        ("allow_no_indices", "false"),
                        ("ignore_unavailable", "false"),
                    ]),
            )?;
            let mut pit_id = opened["pit_id"]
                .as_str()
                .filter(|id| !id.is_empty())
                .ok_or_else(|| incomplete("open snapshot", "missing PIT ID"))?
                .to_owned();
            let result = complete_shards("open snapshot", &opened)
                .and_then(|shards| self.scan_pit(rules, &query, &mut pit_id, shards, tiebreaker));
            // The short keep-alive releases the PIT if the cleanup request cannot reach it.
            let _ = self
                .client
                .delete(format!("{}/_search/point_in_time", self.base))
                .json(&json!({"pit_id": [pit_id]}))
                .timeout(Duration::from_secs(5))
                .send();
            result
        }

        fn scan_pit(
            &self,
            rules: &RuleSet,
            query: &Value,
            pit_id: &mut String,
            shards: u64,
            tiebreaker: &str,
        ) -> Result<Vec<Detection>, OpenSearchScanError> {
            let mut detections = Vec::new();
            let mut pager = HitPager {
                shards: Some(shards),
                ..HitPager::default()
            };
            let sort = json!([{"_index":"asc"}, {tiebreaker:"asc"}]);
            loop {
                let mut body = pager.body(self.size, &sort, query);
                body["pit"] = json!({"id": pit_id, "keep_alive": PIT_KEEP_ALIVE});
                let response = request_json(
                    "read page",
                    self.client
                        .post(format!("{}/_search", self.base))
                        .query(&[("allow_partial_search_results", "false")])
                        .json(&body),
                )?;
                if let Some(id) = response["pit_id"].as_str().filter(|id| !id.is_empty()) {
                    pit_id.replace_range(.., id);
                }
                let done = pager.visit("read page", self.size, 2, &response, |source| {
                    let (matches, diagnostics) =
                        rules.scan_with_diagnostics(&Document::from_json(source));
                    if diagnostics.any_capped() {
                        return Err(incomplete(
                            "evaluate document",
                            format!("matcher did not finish: {diagnostics:?}"),
                        ));
                    }
                    detections.extend(matches);
                    Ok(())
                })?;
                if done {
                    return Ok(detections);
                }
            }
        }

        /// The concrete indices to query. A pattern (`*` or `,`) is expanded via
        /// `_cat/indices` so each `_search` targets ONE index at a time — Arkime's
        /// resource-usage plugin emits a response header per shard, and a
        /// many-shard pattern in a single request can exceed the HTTP client's
        /// header limit (a silent failure that degrades to a full-window scan). A
        /// plain index name needs no extra request.
        fn index_list(&self) -> Vec<String> {
            if !self.index.contains('*') && !self.index.contains(',') {
                return vec![self.index.clone()];
            }
            let url = format!(
                "{}/_cat/indices/{}?h=index&format=json",
                self.base, self.index
            );
            let resolved = self
                .client
                .get(url)
                .send()
                .ok()
                .and_then(|r| r.json::<Value>().ok())
                .and_then(|v| {
                    v.as_array().map(|a| {
                        a.iter()
                            .filter_map(|e| e["index"].as_str().map(str::to_string))
                            .collect::<Vec<_>>()
                    })
                });
            match resolved {
                Some(v) if !v.is_empty() => v,
                // Couldn't expand → fall back to the raw pattern (best-effort).
                _ => vec![self.index.clone()],
            }
        }

        // Best-effort HTTP: `None` on any transport/parse error. Callers treat a
        // failed candidate query as "fall back to the full window" (recall-safe),
        // never as "no candidates".
        fn search_index(&self, index: &str, body: &Value) -> Option<Value> {
            let url = format!("{}/{}/_search", self.base, index);
            self.client.post(url).json(body).send().ok()?.json().ok()
        }

        /// Union of `_id` hits for `query` across every concrete index, deduped.
        /// Paginates each index with `search_after` (sort `_id`) so the candidate set
        /// is RECALL-COMPLETE — `size` is the page size, never a cap. `None` only if
        /// *every* index request failed (the caller then falls back to the full
        /// window); a per-index transport failure mid-pagination is best-effort (that
        /// index's remaining pages are skipped).
        fn hit_ids(&self, query: Value) -> Option<Vec<String>> {
            let mut seen = std::collections::BTreeSet::new();
            let mut out = Vec::new();
            let mut any_ok = false;
            for idx in self.index_list() {
                let mut after: Option<Value> = None;
                loop {
                    let mut body = json!({
                        "_source": false,
                        "size": self.size,
                        "query": query,
                        "sort": [{"_id": "asc"}],
                    });
                    if let Some(a) = &after {
                        body["search_after"] = a.clone();
                    }
                    let Some(resp) = self.search_index(&idx, &body) else {
                        break;
                    };
                    any_ok = true;
                    let Some(hits) = resp["hits"]["hits"].as_array() else {
                        break;
                    };
                    if hits.is_empty() {
                        break;
                    }
                    for h in hits {
                        if let Some(id) = h["_id"].as_str() {
                            if seen.insert(id.to_string()) {
                                out.push(id.to_string());
                            }
                        }
                    }
                    if hits.len() < self.size {
                        break; // last page for this index
                    }
                    match hits.last().and_then(|h| h.get("sort").cloned()) {
                        Some(s) => after = Some(s),
                        None => break, // no sort key returned → cannot paginate
                    }
                }
            }
            any_ok.then_some(out)
        }
    }

    impl CorpusBackend for OpenSearchBackend {
        fn candidates(&self, irs: &[&RulePrefilterIr]) -> Vec<String> {
            if irs.is_empty() {
                return Vec::new();
            }
            // Source evaluation can see values such as null that are absent from the index.
            let Some(query) = self.emitter.source_query_union(irs.iter().copied()) else {
                return self.all_ids();
            };
            self.hit_ids(query).unwrap_or_else(|| self.all_ids())
        }

        fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
            if ids.is_empty() {
                return Vec::new();
            }
            // Chunk the id list so a single `ids` query never exceeds the page size
            // (a search is capped at index.max_result_window) — every requested id is
            // fetched. Per-index (header-limit reason); each index returns the subset
            // of the chunk it holds.
            let indices = self.index_list();
            let mut out = Vec::new();
            for chunk in ids.chunks(self.size.max(1)) {
                let body = json!({"size": chunk.len(), "query": {"ids": {"values": chunk}}});
                for idx in &indices {
                    let Some(resp) = self.search_index(idx, &body) else {
                        continue;
                    };
                    if let Some(hits) = resp["hits"]["hits"].as_array() {
                        for h in hits {
                            if let Some(id) = h["_id"].as_str() {
                                out.push((id.to_string(), Document::from_json(&h["_source"])));
                            }
                        }
                    }
                }
            }
            out
        }

        fn all_ids(&self) -> Vec<String> {
            self.hit_ids(json!({"match_all": {}})).unwrap_or_default()
        }
    }

    /// One source index in a cross-collection correlation. `join_path`/`ts_path` are
    /// dotted field names that double as the ES field (for agg/query) and the `_source`
    /// JSON path (for normalization) — ES uses dotted names, so the two coincide. The
    /// join field must be aggregatable (numeric/keyword).
    struct OsCorrSource {
        index: String,
        join_path: String,
        ts_path: String,
    }

    /// Correlation backend over stable OpenSearch or Elasticsearch sources.
    /// A paginated composite aggregation identifies keys with a candidate event.
    /// Replay checks every page and locally sorts normalized events by timestamp.
    /// Use a join field whose indexed values faithfully represent the source keys,
    /// and document IDs unique within each index.
    pub struct OpenSearchCorrelationBackend {
        base: String,
        sources: Vec<OsCorrSource>,
        emitter: OpenSearchEmitter,
        client: reqwest::blocking::Client,
        key_field: String,
        ts_field: String,
        size: usize,
    }

    impl OpenSearchCorrelationBackend {
        /// `base` is the cluster URL; each `(index, join_path, ts_path)` is a source.
        pub fn new(
            base: impl Into<String>,
            sources: &[(&str, &str, &str)],
            mapping: FieldMapping,
            key_field: impl Into<String>,
            ts_field: impl Into<String>,
        ) -> Self {
            OpenSearchCorrelationBackend {
                base: base.into().trim_end_matches('/').to_string(),
                sources: sources
                    .iter()
                    .map(|(i, j, t)| OsCorrSource {
                        index: (*i).to_string(),
                        join_path: (*j).to_string(),
                        ts_path: (*t).to_string(),
                    })
                    .collect(),
                emitter: OpenSearchEmitter::new(mapping),
                client: reqwest::blocking::Client::new(),
                key_field: key_field.into(),
                ts_field: ts_field.into(),
                size: 1000,
            }
        }

        fn search(
            &self,
            stage: &'static str,
            index: &str,
            body: &Value,
        ) -> Result<Value, OpenSearchScanError> {
            request_json(
                stage,
                self.client
                    .post(format!("{}/{index}/_search", self.base))
                    .query(&[
                        ("allow_partial_search_results", "false"),
                        ("allow_no_indices", "false"),
                        ("ignore_unavailable", "false"),
                    ])
                    .json(body),
            )
        }

        /// Keys present in candidate documents. Counting those documents cannot
        /// bound state writes because several rules can write the same flag for
        /// one document. The correlation engine evaluates the counts during replay.
        fn keys_for_query(&self, query: &Value) -> Option<BTreeSet<String>> {
            let mut keys = BTreeSet::new();
            const STAGE: &str = "read correlation keys";
            for source in &self.sources {
                let mut after: Option<Value> = None;
                let mut cursors = BTreeSet::new();
                let mut shard_count = None;
                loop {
                    let mut composite = json!({
                        "size": self.size,
                        "sources": [{"k": {"terms": {"field": source.join_path}}}],
                    });
                    if let Some(cursor) = &after {
                        composite["after"] = cursor.clone();
                    }
                    let body = json!({
                        "size":0, "query":query, "aggs":{"ks":{"composite":composite}}
                    });
                    let response = self.search(STAGE, &source.index, &body).ok()?;
                    let shards = complete_search(STAGE, &response).ok()?;
                    if *shard_count.get_or_insert(shards) != shards {
                        return None;
                    }
                    let aggregation = &response["aggregations"]["ks"];
                    let buckets = aggregation["buckets"].as_array()?;
                    if buckets.is_empty() {
                        break;
                    }
                    for bucket in buckets {
                        if bucket["doc_count"].as_u64()? == 0 {
                            return None;
                        }
                        keys.insert(json_scalar_string(&bucket["key"]["k"])?);
                    }
                    let cursor = &aggregation["after_key"];
                    if cursor.is_null() {
                        break;
                    }
                    // Repeated cursors cannot prove that pagination got to the end.
                    json_scalar_string(&cursor["k"])?;
                    if !cursors.insert(cursor.to_string()) {
                        return None;
                    }
                    after = Some(cursor.clone());
                }
            }
            Some(keys)
        }
    }

    /// String + numeric variants of a key, so a `terms` query matches a numeric or a
    /// keyword join field.
    fn key_terms(keys: &BTreeSet<&String>) -> Vec<Value> {
        let mut out = Vec::new();
        for k in keys {
            out.push(Value::String((*k).clone()));
            if let Ok(number) = serde_json::from_str::<serde_json::Number>(k) {
                out.push(Value::Number(number));
            }
        }
        out
    }

    impl CorrelationBackend for OpenSearchCorrelationBackend {
        fn prunable(&self, ir: &CorrelationIr) -> bool {
            ir.rules
                .iter()
                .all(|r| self.emitter.source_query(&r.ir).is_some())
        }

        fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            presence_candidacy(ir, |r| {
                self.keys_for_query(&self.emitter.source_query(&r.ir)?)
            })
        }

        fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            let all: BTreeSet<&String> = keys
                .map(|ck| ck.per_rule.iter().flat_map(|(_, k)| k.iter()).collect())
                .unwrap_or_default();
            if keys.is_some() && all.is_empty() {
                return Ok(Box::new(EventBatch::new(Vec::new())));
            }
            let terms = key_terms(&all);
            let mut flat = Vec::new();
            const STAGE: &str = "read correlation events";
            for source in &self.sources {
                // Preserve source timestamp and ID order before normalization.
                // The index name makes the cursor unique across indices.
                let sort = json!([{&source.ts_path:"asc"}, {"_id":"asc"}, {"_index":"asc"}]);
                let query = match keys {
                    Some(_) => {
                        json!({"bool": {"filter": [{"terms": {&source.join_path: terms}}]}})
                    }
                    None => json!({"match_all": {}}),
                };
                let mut pager = HitPager::default();
                loop {
                    let body = pager.body(self.size, &sort, &query);
                    let response = match self.search(STAGE, &source.index, &body) {
                        Ok(response) => response,
                        // A terms filter can exceed the index's size limit.
                        // Restart with a complete unfiltered replay before
                        // exposing any of the filtered scan's events.
                        Err(_) if keys.is_some() => return self.stream(None),
                        Err(error) => return Err(error.to_string()),
                    };
                    let done = pager
                        .visit(STAGE, self.size, 3, &response, |event| {
                            normalize_event(
                                event,
                                &source.join_path,
                                &source.ts_path,
                                &self.key_field,
                                &self.ts_field,
                                &mut flat,
                            );
                            Ok(())
                        })
                        .map_err(|e| e.to_string())?;
                    if done {
                        break;
                    }
                }
            }
            Ok(Box::new(EventBatch::sorted_by_ts(
                flat,
                &Selector::Name(self.ts_field.clone()),
            )))
        }
    }
}

// ---------------------------------------------------------------------------
// SQLite — the *native* methodology: run the real engine INSIDE the database via
// a scalar UDF, instead of approximating it with a candidacy query.
// ---------------------------------------------------------------------------
#[cfg(feature = "sqlite-live")]
mod sqlite_backend {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use rusqlite::functions::FunctionFlags;
    use rusqlite::{params_from_iter, Connection};

    use crate::model::{Document, Selector};
    use crate::rule::{AnchorGroup, Detection, RulePrefilterIr};
    use crate::scanner::{EventBatch, EventStream, RuleSet};
    use crate::store::{
        normalize_event, or_join, presence_candidacy, safe_corr_path, windowed_candidacy,
        CandidateKeys, CorpusBackend, CorrelationBackend, CorrelationIr, FieldMapping, Methodology,
        WindowCount,
    };

    /// A native SQLite corpus: a table with a text id column and a TEXT column
    /// holding each document as JSON. SQLite is embedded (`bundled`), so this
    /// needs no server or install.
    ///
    /// Unlike the Postgres/Mongo/OpenSearch backends, which translate rules into
    /// an *approximate* candidacy query and confirm centrally (the **generic**
    /// methodology), SQLite runs the unchanged engine **in-process inside the
    /// database** via a scalar UDF (the **native** methodology): the `WHERE`
    /// predicate *is* [`RuleSet::scan`], so the store returns exactly the matching
    /// rows — sound by construction, no over-approximation, no full-document
    /// egress for non-matches. Both methodologies are recall-identical to a full
    /// in-process scan; [`crate::store::Methodology`] selects between them.
    ///
    /// **Safety contract:** the native UDF borrows the compiled `RuleSet` through a
    /// raw pointer for the duration of a single `scan_native` call (the function is
    /// registered and removed within it). This is sound **only** under synchronous,
    /// single-threaded connection use — which the embedded `Mutex<Connection>` here
    /// guarantees. Do not reuse the underlying connection with asynchronous execution
    /// or a progress/preupdate handler that could re-enter the UDF after the borrow's
    /// scope ends.
    pub struct SqliteBackend {
        // SQLite connections are `!Sync`; the trait is `&self`, so guard with a
        // Mutex (mirrors `PostgresBackend`).
        conn: Mutex<Connection>,
        table: String,
        id_col: String,
        doc_col: String,
    }

    /// A raw pointer to the borrowed [`RuleSet`], moved into the `'static` UDF
    /// closure that `rusqlite` requires. `RuleSet` is neither `Clone` nor cheaply
    /// ownable, so it cannot be moved/`Arc`'d into the closure; the pointer is the
    /// safe-in-practice alternative (see the SAFETY note on `scan_native`).
    struct RsPtr(*const RuleSet);
    // SAFETY: the pointer is only dereferenced inside the UDF, which SQLite calls
    // synchronously while the `SELECT` in `scan_native` is stepping. The function
    // is registered and removed within that same `scan_native` call (the `FnGuard`
    // removes it on scope exit, including on panic/early return), during which
    // `rs` is borrowed and therefore alive. The pointer is never observed by any
    // thread once `scan_native` returns.
    unsafe impl Send for RsPtr {}
    unsafe impl Sync for RsPtr {}

    impl RsPtr {
        /// SAFETY: caller guarantees the pointee outlives this borrow (see the
        /// note on `detections`). Going through a `&self` method also forces the
        /// UDF closure to capture the whole (Send) `RsPtr` rather than the raw
        /// `*const` field under Rust 2021 disjoint closure capture.
        unsafe fn rules(&self) -> &RuleSet {
            &*self.0
        }
    }

    /// Removes the registered UDF when `scan_native` returns, so the raw pointer it
    /// captured can never be invoked after `rs`'s borrow ends.
    struct FnGuard<'c> {
        conn: &'c Connection,
        name: &'static str,
    }
    impl Drop for FnGuard<'_> {
        fn drop(&mut self) {
            let _ = self.conn.remove_function(self.name, 2);
        }
    }

    impl SqliteBackend {
        /// Open `path` (a file, or `":memory:"`) over `table(id_col text, doc_col
        /// text-json)`.
        pub fn open(
            path: &str,
            table: &str,
            id_col: &str,
            doc_col: &str,
        ) -> rusqlite::Result<Self> {
            Ok(Self::from_connection(
                Connection::open(path)?,
                table,
                id_col,
                doc_col,
            ))
        }

        /// Wrap an already-open connection (e.g. an in-memory DB the caller has
        /// populated). Lets a single connection both set up and serve the corpus.
        pub fn from_connection(conn: Connection, table: &str, id_col: &str, doc_col: &str) -> Self {
            SqliteBackend {
                conn: Mutex::new(conn),
                table: table.to_string(),
                id_col: id_col.to_string(),
                doc_col: doc_col.to_string(),
            }
        }

        /// Create the corpus table if absent: `(id_col TEXT PRIMARY KEY, doc_col
        /// TEXT)`. A convenience for building an embedded corpus; an existing table
        /// is left untouched.
        pub fn create_table(&self) -> rusqlite::Result<()> {
            let conn = self.conn.lock().expect("sqlite conn mutex");
            conn.execute_batch(&format!(
                "CREATE TABLE IF NOT EXISTS {} ({} TEXT PRIMARY KEY, {} TEXT)",
                self.table, self.id_col, self.doc_col
            ))
        }

        /// Insert (or replace) a document stored as JSON text under `id`.
        pub fn insert(&self, id: &str, doc: &serde_json::Value) -> rusqlite::Result<()> {
            let conn = self.conn.lock().expect("sqlite conn mutex");
            conn.execute(
                &format!(
                    "INSERT OR REPLACE INTO {} ({}, {}) VALUES (?1, ?2)",
                    self.table, self.id_col, self.doc_col
                ),
                rusqlite::params![id, doc.to_string()],
            )?;
            Ok(())
        }
    }

    impl CorpusBackend for SqliteBackend {
        // Generic methodology (the fallback): no candidacy narrowing yet — return
        // the full window so Stage 2 confirms every row. Sound (over-select); a
        // future `instr`-substring emitter can narrow this. The native path
        // (`detections`) is the accelerated one for SQLite.
        fn candidates(&self, _irs: &[&RulePrefilterIr]) -> Vec<String> {
            self.all_ids()
        }

        fn fetch(&self, ids: &[String]) -> Vec<(String, Document)> {
            if ids.is_empty() {
                return Vec::new();
            }
            // A single array parameter keeps the query within SQLite's variable
            // limit regardless of how many distinct IDs candidacy produced.
            let sql = format!(
                "SELECT {}, {} FROM {} WHERE {} IN (SELECT value FROM json_each(?1))",
                self.id_col, self.doc_col, self.table, self.id_col
            );
            let Ok(ids_json) = serde_json::to_string(ids) else {
                return Vec::new();
            };
            let conn = self.conn.lock().expect("sqlite conn mutex");
            let Ok(mut stmt) = conn.prepare(&sql) else {
                return Vec::new();
            };
            let rows = stmt.query_map([ids_json], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            });
            let Ok(rows) = rows else {
                return Vec::new();
            };
            let mut out = Vec::new();
            for r in rows.flatten() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&r.1) {
                    out.push((r.0, Document::from_json(&v)));
                }
            }
            out
        }

        fn all_ids(&self) -> Vec<String> {
            // No LIMIT: this is the generic methodology's full window — capping it
            // would under-select (drop true matches), breaking recall-completeness.
            let sql = format!("SELECT {} FROM {}", self.id_col, self.table);
            let conn = self.conn.lock().expect("sqlite conn mutex");
            let Ok(mut stmt) = conn.prepare(&sql) else {
                return Vec::new();
            };
            let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
                return Vec::new();
            };
            rows.flatten().collect()
        }

        /// Native methodology: register a UDF that runs the unchanged engine on a
        /// row's document and run it as the `WHERE` predicate, so SQLite returns
        /// exactly the rows that fire. Per-rule [`Detection`]s are then built in
        /// Rust over the (small) matching set — recall-identical to a full
        /// in-process scan.
        fn detections(&self, rs: &RuleSet) -> Option<Vec<Detection>> {
            let conn = self.conn.lock().ok()?;
            self.scan_native(&conn, rs, false).ok()
        }
    }

    impl SqliteBackend {
        /// Scan a single SQLite read snapshot, surfacing query, row, JSON decode
        /// and structured flattening errors. The legacy [`crate::store::StoreScanner`]
        /// interface is best-effort. Both checked methodologies use the same
        /// matcher. `Auto` and `Native` use SQLite's native filter.
        pub fn scan_checked(
            &self,
            rules: &RuleSet,
            methodology: Methodology,
        ) -> Result<Vec<Detection>, String> {
            let conn = self.conn.lock().map_err(|error| error.to_string())?;
            match methodology {
                Methodology::Generic => {
                    let sql = format!(
                        "SELECT {}, {} FROM {}",
                        self.id_col, self.doc_col, self.table
                    );
                    Self::scan_rows(&conn, &sql, rules, true)
                }
                Methodology::Auto | Methodology::Native => self.scan_native(&conn, rules, true),
            }
        }

        fn scan_native(
            &self,
            conn: &Connection,
            rs: &RuleSet,
            checked: bool,
        ) -> Result<Vec<Detection>, String> {
            // SAFETY: SQLite calls `am_match` synchronously. _guard removes it
            // before this function returns, while rs is still borrowed.
            let ptr = RsPtr(rs as *const RuleSet);
            conn.create_scalar_function(
                "am_match",
                2,
                FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
                move |ctx| {
                    // Keep unreadable IDs in the result so scan_rows reports the
                    // same decoding error even when the document has no matches.
                    if checked && ctx.get_raw(0).as_str().is_err() {
                        return Ok(1_i64);
                    }
                    let doc_text = ctx.get::<String>(1)?;
                    let rs: &RuleSet = unsafe { ptr.rules() };
                    let hit = match serde_json::from_str::<serde_json::Value>(&doc_text) {
                        Ok(v) => {
                            let doc = Document::from_json(&v);
                            (checked && doc.flatten_truncations() != 0) || !rs.scan(&doc).is_empty()
                        }
                        // Pass invalid JSON to the Rust scan so it can report the row.
                        Err(_) => true,
                    };
                    Ok(hit as i64)
                },
            )
            .map_err(|error| error.to_string())?;
            let _guard = FnGuard {
                conn,
                name: "am_match",
            };

            // Legacy native detections depend only on the document. A placeholder
            // keeps row decoding independent of that row's stored ID.
            let id = if checked { self.id_col.as_str() } else { "''" };
            let sql = format!(
                "SELECT {id}, {doc} FROM {table} WHERE am_match({id}, {doc}) = 1",
                doc = self.doc_col,
                table = self.table,
            );
            Self::scan_rows(conn, &sql, rs, checked)
        }

        fn scan_rows(
            conn: &Connection,
            sql: &str,
            rs: &RuleSet,
            checked: bool,
        ) -> Result<Vec<Detection>, String> {
            let mut stmt = conn.prepare(sql).map_err(|error| error.to_string())?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|error| error.to_string())?;
            let mut out = Vec::new();
            for row in rows {
                let (id, doc_text) = match row {
                    Ok(row) => row,
                    Err(error) if checked => return Err(error.to_string()),
                    Err(_) => continue,
                };
                let doc = match serde_json::from_str::<serde_json::Value>(&doc_text) {
                    Ok(v) => Document::from_json(&v),
                    Err(error) if checked => {
                        return Err(format!("invalid JSON for SQLite document {id:?}: {error}"))
                    }
                    Err(_) => continue,
                };
                if checked {
                    out.extend(
                        rs.scan_checked(&doc)
                            .map_err(|error| format!("SQLite document {id:?}: {error}"))?,
                    );
                } else {
                    out.extend(rs.scan(&doc));
                }
            }
            Ok(out)
        }
    }

    // ---- correlation pushdown over SQLite (the `doc` column is JSON text) ----

    /// Single-quote a string literal for inline SQL (paths/values come from config or
    /// the rule's own literals, which we restrict to NUL-free UTF-8).
    fn sql_str(s: &str) -> String {
        format!("'{}'", s.replace('\'', "''"))
    }

    /// `json_extract(doc, '$.<path>')` for a dotted field path.
    fn jx(path: &str) -> String {
        format!("json_extract(doc, '$.{path}')")
    }

    /// A `json_each` cross-join that fans the join key to one `kj.value` row per
    /// element — the SQLite twin of the PG `key_fanout_lateral`. The two-arg
    /// `json_each(doc, '$.path')` yields ONE row for a scalar and one per element for
    /// an array (and none if missing), so scalar keys behave exactly as before.
    fn key_fanout_join(path: &str) -> String {
        format!(", json_each(doc, '$.{path}') AS kj")
    }

    /// Minimal atom IR → SQLite `WHERE` predicate over a JSON `doc` column. Handles the
    /// common anchors (literal substring, equality-as-substring, exists/range as
    /// field-present) via `instr`/`json_extract`; returns `None` when any clause has no
    /// expressible anchor (unmapped/any-field buffer, nocase, <3-byte, non-UTF-8) so the
    /// backend falls back to a full stream (recall-safe).
    fn sqlite_where(ir: &RulePrefilterIr, mapping: &FieldMapping) -> Option<String> {
        // Shares the soundness-critical DNF walk with the Postgres emitter; only the
        // per-dialect leaf rendering (below) differs.
        crate::store::lower_dnf(ir, |group| sqlite_group(group, mapping))
    }

    /// Render one anchor group as an OR of its SQLite leaf predicates, or `None` if the
    /// group can't be fully expressed (unmapped/any-field buffer, nocase, <3-byte,
    /// non-UTF-8) — `lower_dnf` then drops it (recall-safe).
    fn sqlite_group(group: &AnchorGroup, mapping: &FieldMapping) -> Option<String> {
        let mut terms: Vec<String> = Vec::new();
        let mut complete = true;
        // None ⇒ this anchor isn't expressible (unmapped → would need an any-field text
        // column the correlation tables don't have) ⇒ the group is incomplete.
        let mut substr = |sel: &Selector, bytes: &[u8], comp: &mut bool| {
            let Some(s) = std::str::from_utf8(bytes)
                .ok()
                .filter(|s| s.len() >= 3 && !s.as_bytes().contains(&0))
            else {
                *comp = false;
                return;
            };
            let r = mapping.resolve(sel);
            if r.fell_back {
                *comp = false;
                return;
            }
            match or_join(
                r.fields
                    .iter()
                    .map(|f| format!("instr({}, {}) > 0", jx(f), sql_str(s)))
                    .collect(),
            ) {
                Some(t) => terms.push(t),
                None => *comp = false,
            }
        };
        for lit in &group.literals {
            if lit.nocase {
                complete = false;
                continue;
            }
            substr(&lit.field, &lit.bytes, &mut complete);
        }
        for eq in &group.equals {
            substr(&eq.field, &eq.value, &mut complete);
        }
        let mut present = |sel: &Selector, comp: &mut bool| {
            let r = mapping.resolve(sel);
            if r.fell_back {
                *comp = false;
                return;
            }
            match or_join(
                r.fields
                    .iter()
                    .map(|f| format!("json_type(doc, '$.{f}') IS NOT NULL"))
                    .collect(),
            ) {
                Some(t) => terms.push(t),
                None => *comp = false,
            }
        };
        for rng in &group.ranges {
            present(&rng.field, &mut complete);
        }
        for sel in &group.exists {
            present(sel, &mut complete);
        }
        if complete {
            or_join(terms)
        } else {
            None
        }
    }

    /// One source table in a cross-collection correlation: a `(doc TEXT-json)` table
    /// with dotted JSON paths to its join key and timestamp.
    struct SqliteCorrSource {
        table: String,
        join_path: String,
        ts_path: String,
    }

    /// Correlation [`CorrelationBackend`](crate::store::CorrelationBackend) over
    /// SQLite — the embedded twin of `PostgresCorrelationBackend`. Candidacy uses
    /// SQLite window functions / `GROUP BY ... HAVING`; the `doc` column is JSON text
    /// (`json_extract`), with **array join-key fan-out** via two-arg `json_each`
    /// (a `task_ids:[1,2]` event correlates under each element — see `key_fanout_join`).
    ///
    /// **Intended for tests/CI and single-node/edge/offline use** — SQLite is
    /// single-writer with whole-database locking, so it is *not* the backend for a
    /// live, concurrently-ingested event store (use Postgres/Mongo/OpenSearch there).
    /// For an embedded corpus that is *also* being written to, run the DB in WAL mode;
    /// this backend sets a `busy_timeout` on its connection so transient locks retry
    /// rather than surface as a candidacy error (which would force a full-stream
    /// fallback).
    pub struct SqliteCorrelationBackend {
        conn: Mutex<Connection>,
        sources: Vec<SqliteCorrSource>,
        mapping: FieldMapping,
        key_field: String,
        ts_field: String,
    }

    impl SqliteCorrelationBackend {
        /// Wrap an open connection. Each `(table, join_path, ts_path)` is a source over
        /// a `doc` JSON-text column; `key_field`/`ts_field` are the canonical names the
        /// rule's `key`/`ts` select on.
        pub fn from_connection(
            conn: Connection,
            sources: &[(&str, &str, &str)],
            mapping: FieldMapping,
            key_field: impl Into<String>,
            ts_field: impl Into<String>,
        ) -> Self {
            // Retry briefly on a locked DB instead of erroring (which would force a
            // full-stream fallback). Best-effort — ignored if it can't be set.
            let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
            let sources = sources
                .iter()
                .map(|(t, j, ts)| SqliteCorrSource {
                    table: (*t).to_string(),
                    join_path: (*j).to_string(),
                    ts_path: (*ts).to_string(),
                })
                .collect();
            SqliteCorrelationBackend {
                conn: Mutex::new(conn),
                sources,
                mapping,
                key_field: key_field.into(),
                ts_field: ts_field.into(),
            }
        }

        /// Run a key query; `None` on a SQL error (incl. `SQLITE_BUSY` under write
        /// contention) so the driver streams the full set rather than under-select.
        fn run_keys(&self, sql: &str) -> Option<BTreeSet<String>> {
            let conn = self.conn.lock().expect("sqlite conn mutex");
            let mut stmt = conn.prepare(sql).ok()?;
            let rows = stmt.query_map([], |r| r.get::<_, Option<String>>(0)).ok()?;
            let keys: rusqlite::Result<Vec<Option<String>>> = rows.collect();
            Some(keys.ok()?.into_iter().flatten().collect())
        }

        fn keys_for_where(&self, where_sql: &str) -> Option<BTreeSet<String>> {
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let join = key_fanout_join(&s.join_path);
                let sql = format!(
                    "SELECT DISTINCT CAST(kj.value AS TEXT) FROM {}{join} \
                     WHERE ({where_sql}) AND kj.value IS NOT NULL",
                    s.table
                );
                out.extend(self.run_keys(&sql)?);
            }
            Some(out)
        }

        fn window_keys(&self, w: &WindowCount) -> Option<BTreeSet<String>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(format!("({})", sqlite_where(p, &self.mapping)?));
            }
            let prod = branches.join(" OR ");
            let min = w.min_count;
            let mut out = BTreeSet::new();
            for s in &self.sources {
                let join = key_fanout_join(&s.join_path);
                let t = jx(&s.ts_path);
                let sql = match w.within {
                    None => format!(
                        "SELECT CAST(kj.value AS TEXT) AS kk FROM {}{join} \
                         WHERE ({prod}) AND kj.value IS NOT NULL \
                         GROUP BY kk HAVING count(*) >= {min}",
                        s.table
                    ),
                    // CAST ts to REAL so the RANGE frame is numeric, not lexicographic
                    // (a JSON-string ts would otherwise mis-order the window).
                    Some(within) => format!(
                        "SELECT DISTINCT kk FROM (SELECT CAST(kj.value AS TEXT) AS kk, count(*) OVER (\
                         PARTITION BY kj.value ORDER BY CAST({t} AS REAL) \
                         RANGE BETWEEN {within} PRECEDING AND CURRENT ROW) AS c \
                         FROM {}{join} WHERE ({prod}) AND kj.value IS NOT NULL) WHERE c >= {min}",
                        s.table
                    ),
                };
                out.extend(self.run_keys(&sql)?);
            }
            Some(out)
        }

        /// Per-key TOTAL producer-match count (non-windowed), summed across sources —
        /// the raw counts the composite merges across stores before thresholding.
        fn compute_window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            let mut branches = Vec::with_capacity(w.producers.len());
            for p in &w.producers {
                branches.push(format!("({})", sqlite_where(p, &self.mapping)?));
            }
            let prod = branches.join(" OR ");
            let mut out: BTreeMap<String, u64> = BTreeMap::new();
            let conn = self.conn.lock().expect("sqlite conn mutex");
            for s in &self.sources {
                let join = key_fanout_join(&s.join_path);
                let sql = format!(
                    "SELECT CAST(kj.value AS TEXT) AS kk, count(*) AS c FROM {}{join} \
                     WHERE ({prod}) AND kj.value IS NOT NULL GROUP BY kk",
                    s.table
                );
                let mut stmt = conn.prepare(&sql).ok()?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((r.get::<_, Option<String>>(0)?, r.get::<_, i64>(1)?))
                    })
                    .ok()?;
                for row in rows {
                    let (k, c) = row.ok()?;
                    if let Some(k) = k {
                        *out.entry(k).or_insert(0) += c.max(0) as u64;
                    }
                }
            }
            Some(out)
        }
    }

    impl CorrelationBackend for SqliteCorrelationBackend {
        fn prunable(&self, ir: &CorrelationIr) -> bool {
            // Interpolated join/ts paths must be safe identifier paths, else skip
            // pushdown entirely (→ recall-complete full stream) — no crafted SQL.
            self.sources
                .iter()
                .all(|s| safe_corr_path(&s.join_path) && safe_corr_path(&s.ts_path))
                && ir.rules.iter().all(|r| {
                    sqlite_where(&r.ir, &self.mapping).is_some()
                        && r.windows.iter().all(|w| {
                            w.producers
                                .iter()
                                .all(|p| sqlite_where(p, &self.mapping).is_some())
                        })
                })
        }

        fn window_counts(&self, w: &WindowCount) -> Option<BTreeMap<String, u64>> {
            self.compute_window_counts(w)
        }

        fn candidate_keys(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            presence_candidacy(ir, |r| {
                self.keys_for_where(&sqlite_where(&r.ir, &self.mapping)?)
            })
        }

        fn candidate_keys_windowed(&self, ir: &CorrelationIr) -> Option<CandidateKeys> {
            windowed_candidacy(
                ir,
                |r| self.keys_for_where(&sqlite_where(&r.ir, &self.mapping)?),
                |_r, w| self.window_keys(w),
            )
        }

        fn stream(&self, keys: Option<&CandidateKeys>) -> Result<Box<dyn EventStream>, String> {
            let all: Option<Vec<String>> = keys.map(|ck| {
                let set: BTreeSet<&String> =
                    ck.per_rule.iter().flat_map(|(_, k)| k.iter()).collect();
                set.into_iter().cloned().collect()
            });
            let mut flat = Vec::new();
            let conn = self.conn.lock().expect("sqlite conn mutex");
            for s in &self.sources {
                let (sql, params): (String, Vec<String>) = match &all {
                    // Pruned to no keys for this source → no events (don't emit IN ()).
                    Some(vals) if vals.is_empty() => continue,
                    Some(vals) => {
                        let ph = vals.iter().map(|_| "?").collect::<Vec<_>>().join(",");
                        // Match a doc when ANY fanned join-key element is a candidate
                        // (array-aware). EXISTS (not a join) so an array doc is
                        // returned once, then fanned per element by normalize_event.
                        (
                            format!(
                                "SELECT doc FROM {} WHERE EXISTS (SELECT 1 FROM \
                                 json_each(doc, '$.{}') je WHERE CAST(je.value AS TEXT) IN ({ph}))",
                                s.table, s.join_path
                            ),
                            vals.clone(),
                        )
                    }
                    None => (format!("SELECT doc FROM {}", s.table), Vec::new()),
                };
                // A fetch error → Err: a partial stream would silently under-detect.
                let mut stmt = conn
                    .prepare(&sql)
                    .map_err(|e| format!("sqlite stream {}: {e}", s.table))?;
                let rows = stmt
                    .query_map(params_from_iter(params.iter()), |r| r.get::<_, String>(0))
                    .map_err(|e| format!("sqlite stream {}: {e}", s.table))?;
                for doc_text in rows {
                    let doc_text =
                        doc_text.map_err(|e| format!("sqlite stream {}: {e}", s.table))?;
                    let value =
                        serde_json::from_str::<serde_json::Value>(&doc_text).map_err(|error| {
                            format!("sqlite stream {}: invalid JSON: {error}", s.table)
                        })?;
                    normalize_event(
                        &value,
                        &s.join_path,
                        &s.ts_path,
                        &self.key_field,
                        &self.ts_field,
                        &mut flat,
                    );
                }
            }
            Ok(Box::new(EventBatch::sorted_by_ts(
                flat,
                &Selector::Name(self.ts_field.clone()),
            )))
        }
    }
}

#[cfg(feature = "sqlite-live")]
pub use self::sqlite_backend::{SqliteBackend, SqliteCorrelationBackend};

// ---------------------------------------------------------------------------
// Declarative topology: build a correlation backend from JSON config, so a
// deployment is `rules.json` + `topology.json` with no per-deployment code.
// ---------------------------------------------------------------------------
#[cfg(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
))]
mod topology {
    use std::collections::BTreeMap;

    use serde::Deserialize;

    use crate::store::{CompositeCorrelationBackend, CorrelationBackend, FieldMapping};

    /// One source within a store: a collection/table/index, plus the dotted paths to
    /// its join key and timestamp. `name` accepts the `collection`/`table`/`index`
    /// aliases so the JSON reads naturally per store type.
    #[derive(Debug, Deserialize)]
    struct SourceConfig {
        #[serde(alias = "collection", alias = "table", alias = "index")]
        name: String,
        join: String,
        ts: String,
    }

    /// One store in a topology. Connection fields are per type: `uri`(+`db`) for
    /// mongo, `uri` for opensearch, `conn` for postgres, `path` for sqlite. Any
    /// connection string may be `env:VAR` to pull from the environment (no secrets in
    /// the file).
    // Which connection fields are read depends on which `*-live` features are compiled
    // in, so some are unread in a single-feature build.
    #[allow(dead_code)]
    #[derive(Debug, Deserialize)]
    struct StoreConfig {
        #[serde(rename = "type")]
        kind: String,
        uri: Option<String>,
        db: Option<String>,
        conn: Option<String>,
        path: Option<String>,
        #[serde(default)]
        sources: Vec<SourceConfig>,
        #[serde(default)]
        mapping: BTreeMap<String, Vec<String>>,
        #[serde(default)]
        keyword_fields: Vec<String>,
        any_field: Option<String>,
    }

    /// A declarative cross-store correlation topology (the data twin of the wiring
    /// code). Deserialized from JSON by [`build_correlation_backend`].
    #[derive(Debug, Deserialize)]
    struct CorrelationTopology {
        key_field: String,
        ts_field: String,
        stores: Vec<StoreConfig>,
    }

    /// Resolve a connection string, expanding a leading `env:VAR` from the environment.
    fn resolve(s: &str) -> Result<String, String> {
        match s.strip_prefix("env:") {
            Some(var) => std::env::var(var).map_err(|_| format!("env var '{var}' is not set")),
            None => Ok(s.to_string()),
        }
    }

    fn field_mapping(s: &StoreConfig) -> FieldMapping {
        let any = s
            .any_field
            .clone()
            .unwrap_or_else(|| "doc_text".to_string());
        let mut fm = FieldMapping::identity(any);
        for (k, v) in &s.mapping {
            fm = fm.map_name(k.clone(), v.clone());
        }
        fm
    }

    fn source_tuples(s: &StoreConfig) -> Vec<(String, String, String)> {
        s.sources
            .iter()
            .map(|src| (src.name.clone(), src.join.clone(), src.ts.clone()))
            .collect()
    }

    /// Build the running correlation backend from a topology JSON document. A single
    /// store yields that backend; two or more are wrapped in a
    /// [`CompositeCorrelationBackend`] (cross-store). A store whose `type` was not
    /// compiled into this binary (its `*-live` feature is off) is a clean error, never
    /// a silent skip.
    pub fn build_correlation_backend(json: &str) -> Result<Box<dyn CorrelationBackend>, String> {
        let topo: CorrelationTopology =
            serde_json::from_str(json).map_err(|e| format!("topology JSON: {e}"))?;
        if topo.stores.is_empty() {
            return Err("topology has no stores".into());
        }
        let mut backends: Vec<Box<dyn CorrelationBackend>> = Vec::with_capacity(topo.stores.len());
        for s in &topo.stores {
            backends.push(build_store(s, &topo.key_field, &topo.ts_field)?);
        }
        if backends.len() == 1 {
            Ok(backends.pop().unwrap())
        } else {
            Ok(Box::new(CompositeCorrelationBackend::new(
                backends,
                topo.ts_field,
            )))
        }
    }

    fn build_store(
        s: &StoreConfig,
        key: &str,
        ts: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        match s.kind.as_str() {
            "mongo" => build_mongo(s, key, ts),
            "postgres" | "pg" => build_pg(s, key, ts),
            "sqlite" => build_sqlite(s, key, ts),
            "opensearch" | "os" => build_os(s, key, ts),
            other => Err(format!("unknown store type '{other}'")),
        }
    }

    fn refs(owned: &[(String, String, String)]) -> Vec<(&str, &str, &str)> {
        owned
            .iter()
            .map(|(a, b, c)| (a.as_str(), b.as_str(), c.as_str()))
            .collect()
    }

    #[cfg(feature = "mongo-live")]
    fn build_mongo(
        s: &StoreConfig,
        key: &str,
        ts: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        let uri = resolve(s.uri.as_deref().ok_or("mongo store needs 'uri'")?)?;
        let db = s.db.as_deref().ok_or("mongo store needs 'db'")?;
        let owned = source_tuples(s);
        let b = super::MongoCorrelationBackend::connect(
            &uri,
            db,
            &refs(&owned),
            field_mapping(s),
            key,
            ts,
        )
        .map_err(|e| format!("mongo connect: {e}"))?;
        Ok(Box::new(b))
    }
    #[cfg(not(feature = "mongo-live"))]
    fn build_mongo(
        _: &StoreConfig,
        _: &str,
        _: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        Err("store type 'mongo' requires the mongo-live feature".into())
    }

    #[cfg(feature = "pg-live")]
    fn build_pg(
        s: &StoreConfig,
        key: &str,
        ts: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        let conn = resolve(s.conn.as_deref().ok_or("postgres store needs 'conn'")?)?;
        let owned = source_tuples(s);
        let b = super::PostgresCorrelationBackend::connect(
            &conn,
            &refs(&owned),
            field_mapping(s),
            key,
            ts,
        )
        .map_err(|e| format!("postgres connect: {e}"))?;
        Ok(Box::new(b))
    }
    #[cfg(not(feature = "pg-live"))]
    fn build_pg(_: &StoreConfig, _: &str, _: &str) -> Result<Box<dyn CorrelationBackend>, String> {
        Err("store type 'postgres' requires the pg-live feature".into())
    }

    #[cfg(feature = "sqlite-live")]
    fn build_sqlite(
        s: &StoreConfig,
        key: &str,
        ts: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        let path = resolve(s.path.as_deref().ok_or("sqlite store needs 'path'")?)?;
        let conn = rusqlite::Connection::open(&path).map_err(|e| format!("sqlite open: {e}"))?;
        let owned = source_tuples(s);
        Ok(Box::new(super::SqliteCorrelationBackend::from_connection(
            conn,
            &refs(&owned),
            field_mapping(s),
            key,
            ts,
        )))
    }
    #[cfg(not(feature = "sqlite-live"))]
    fn build_sqlite(
        _: &StoreConfig,
        _: &str,
        _: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        Err("store type 'sqlite' requires the sqlite-live feature".into())
    }

    #[cfg(feature = "os-live")]
    fn build_os(
        s: &StoreConfig,
        key: &str,
        ts: &str,
    ) -> Result<Box<dyn CorrelationBackend>, String> {
        let uri = resolve(s.uri.as_deref().ok_or("opensearch store needs 'uri'")?)?;
        let owned = source_tuples(s);
        let mut mapping = field_mapping(s);
        for field in &s.keyword_fields {
            mapping = mapping.set_kind(field, crate::store::FieldKind::Keyword);
        }
        Ok(Box::new(super::OpenSearchCorrelationBackend::new(
            &uri,
            &refs(&owned),
            mapping,
            key,
            ts,
        )))
    }
    #[cfg(not(feature = "os-live"))]
    fn build_os(_: &StoreConfig, _: &str, _: &str) -> Result<Box<dyn CorrelationBackend>, String> {
        Err("store type 'opensearch' requires the os-live feature".into())
    }
}

#[cfg(any(
    feature = "mongo-live",
    feature = "pg-live",
    feature = "os-live",
    feature = "sqlite-live"
))]
pub use self::topology::build_correlation_backend;
