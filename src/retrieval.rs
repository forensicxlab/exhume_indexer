//! Rebuildable, source-scoped evidence search. Model inference belongs to callers.
//! The canonical index is never written by this module; only the derived sidecar is.
use crate::publication::validate_projection_target as validate_target;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::{sqlite::SqliteConnectOptions, QueryBuilder, Row, Sqlite, SqlitePool};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::mpsc::Sender;

const VERSION: &str = "evidence-search-v2";
const MAX_TEXT: usize = 65_536;
const MAX_PACKET: usize = 262_144;
const BATCH: i64 = 64;
const PASSAGE_COLUMNS:&str="p.id,substr(p.passage_id,1,128) AS passage_id,substr(p.record_table,1,32) AS record_table,substr(p.row_id,1,32) AS row_id,p.partition_id,substr(p.file_id,1,32) AS file_id,substr(p.filesystem_id,1,32) AS filesystem_id,substr(p.path,1,8192) AS path,substr(p.parser,1,128) AS parser,substr(p.kind,1,128) AS kind,substr(p.field,1,64) AS field,substr(p.text,1,8192) AS text,p.start_byte,p.end_byte,p.utc_ms";
const NODE_COLUMNS:&str="substr(n.node_id,1,128) AS node_id,substr(n.kind,1,64) AS kind,substr(n.label,1,512) AS label,substr(n.record_table,1,32) AS record_table,substr(n.row_id,1,32) AS row_id,n.partition_id";
const EDGE_COLUMNS:&str="substr(e.edge_id,1,128) AS edge_id,substr(e.source,1,128) AS source,substr(e.target,1,128) AS target,substr(e.relation,1,128) AS relation,substr(e.record_table,1,32) AS record_table,substr(e.row_id,1,32) AS row_id,e.partition_id";
fn top_k() -> usize {
    20
}
fn one() -> u8 {
    1
}
fn node_limit() -> usize {
    100
}
fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}
/// Stable within a canonical record publication; does not assert global identity.
pub fn record_node_id(evidence: i64, reference: &RecordLocator) -> String {
    digest(format!(
        "{evidence}:{}:{}:{}",
        reference.table.sql(),
        reference.partition_id,
        reference.row_id
    ))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BuildOptions {
    pub max_records: usize,
    pub max_passages: usize,
    pub timeout_secs: u64,
}
impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            max_records: 500_000,
            max_passages: 1_000_000,
            timeout_secs: 1800,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BuildProgress {
    pub records: usize,
    pub passages: usize,
    pub phase: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct IndexStatus {
    pub available: bool,
    pub stale: bool,
    pub generation: Option<String>,
    pub source_revision: String,
    pub tracked_revision: bool,
    pub records: usize,
    pub passages: usize,
    pub nodes: usize,
    pub edges: usize,
    pub partial: bool,
    pub limitations: Vec<String>,
    pub embedding_profiles: Vec<String>,
    pub embedding_coverage: Vec<EmbeddingCoverage>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddingCoverage {
    pub profile: String,
    pub embedded: usize,
    pub total: usize,
    pub complete: bool,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordTable {
    SystemFiles,
    #[default]
    ArtifactObjects,
}
impl RecordTable {
    fn sql(self) -> &'static str {
        match self {
            Self::SystemFiles => "system_files",
            Self::ArtifactObjects => "artifact_objects",
        }
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Filters {
    pub partition_ids: Vec<i64>,
    pub parser: Option<String>,
    pub kind: Option<String>,
    pub table: Option<RecordTable>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordLocator {
    pub table: RecordTable,
    pub row_id: String,
    pub partition_id: i64,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchMode {
    #[default]
    Keyword,
    Semantic,
    Hybrid,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryEmbedding {
    pub profile: String,
    pub vector: Vec<f32>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateBy {
    #[default]
    Parser,
    Kind,
    Partition,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum RetrievalRequest {
    Search {
        query: String,
        #[serde(default)]
        filters: Filters,
        #[serde(default = "top_k")]
        top_k: usize,
        #[serde(default)]
        mode: SearchMode,
        #[serde(default)]
        embedding: Option<QueryEmbedding>,
    },
    Records {
        references: Vec<RecordLocator>,
        #[serde(default)]
        filters: Filters,
    },
    Traverse {
        seed_ids: Vec<String>,
        #[serde(default)]
        filters: Filters,
        #[serde(default = "one")]
        hops: u8,
        #[serde(default = "node_limit")]
        max_nodes: usize,
    },
    Aggregate {
        #[serde(default)]
        filters: Filters,
        #[serde(default)]
        group_by: AggregateBy,
    },
}
impl RetrievalRequest {
    pub fn filters(&self) -> &Filters {
        match self {
            Self::Search { filters, .. }
            | Self::Records { filters, .. }
            | Self::Traverse { filters, .. }
            | Self::Aggregate { filters, .. } => filters,
        }
    }
    pub fn filters_mut(&mut self) -> &mut Filters {
        match self {
            Self::Search { filters, .. }
            | Self::Records { filters, .. }
            | Self::Traverse { filters, .. }
            | Self::Aggregate { filters, .. } => filters,
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Passage {
    pub id: String,
    pub reference: RecordLocator,
    pub file_id: Option<String>,
    pub filesystem_id: Option<String>,
    pub path: Option<String>,
    pub parser: String,
    pub kind: String,
    pub field: String,
    pub text: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub utc_ms: Option<i64>,
    pub score: f64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub reference: RecordLocator,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: String,
    pub reference: RecordLocator,
    pub rule: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Aggregate {
    pub label: String,
    pub count: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RetrievalTimings {
    pub validation_ms: u64,
    pub search_ms: u64,
    pub hydration_ms: u64,
    pub total_ms: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetrievalPacket {
    pub version: String,
    pub generation: String,
    pub source_revision: String,
    pub evidence_id: i64,
    pub passages: Vec<Passage>,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub aggregates: Vec<Aggregate>,
    pub truncated: bool,
    pub coverage: IndexStatus,
    pub limitations: Vec<String>,
    pub timings: RetrievalTimings,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddingInput {
    pub passage_id: String,
    pub text: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmbeddingValue {
    pub passage_id: String,
    pub vector: Vec<f32>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmbeddingBatch {
    pub generation: String,
    pub source_revision: String,
    pub inputs: Vec<EmbeddingInput>,
}

fn check(cancel: &AtomicBool, deadline: Instant) -> Result<()> {
    if cancel.load(Ordering::Relaxed) {
        bail!("Search indexing or retrieval cancelled");
    }
    if Instant::now() >= deadline {
        bail!("Search indexing or retrieval deadline exceeded");
    }
    Ok(())
}
fn text_prefix(text: &str, cap: usize) -> &str {
    let mut n = text.len().min(cap);
    while !text.is_char_boundary(n) {
        n -= 1;
    }
    &text[..n]
}
fn ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
fn validate_filters(f: &Filters) -> Result<()> {
    if f.partition_ids.len() > 128
        || f.partition_ids.iter().any(|p| *p < 0)
        || f.parser.as_ref().is_some_and(|s| s.len() > 128)
        || f.kind.as_ref().is_some_and(|s| s.len() > 128)
    {
        bail!("Invalid retrieval filters");
    }
    if matches!((f.start_ms, f.end_ms), (Some(a), Some(b)) if a>b) {
        bail!("Invalid time range");
    }
    Ok(())
}
fn push_filters(q: &mut QueryBuilder<'_, Sqlite>, f: &Filters, alias: &str) {
    if !f.partition_ids.is_empty() {
        q.push(format!(" AND {alias}.partition_id IN ("));
        let mut s = q.separated(",");
        for p in &f.partition_ids {
            s.push_bind(*p);
        }
        s.push_unseparated(")");
    }
    if let Some(parser) = &f.parser {
        q.push(format!(" AND {alias}.parser="))
            .push_bind(parser.clone());
    }
    if let Some(kind) = &f.kind {
        q.push(format!(" AND {alias}.kind="))
            .push_bind(kind.clone());
    }
    if let Some(table) = f.table {
        q.push(format!(" AND {alias}.record_table="))
            .push_bind(table.sql());
    }
    if let Some(t) = f.start_ms {
        q.push(format!(" AND {alias}.utc_ms>=")).push_bind(t);
    }
    if let Some(t) = f.end_ms {
        q.push(format!(" AND {alias}.utc_ms<=")).push_bind(t);
    }
}
async fn sidecar(path: &Path, write: bool) -> Result<SqlitePool> {
    sidecar_bounded(
        path,
        write,
        Arc::new(AtomicBool::new(false)),
        Instant::now() + Duration::from_secs(30),
    )
    .await
}
async fn sidecar_bounded(
    path: &Path,
    write: bool,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(write)
        .read_only(!write)
        .busy_timeout(Duration::from_secs(2));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .after_connect(move |connection, _| {
            let cancel = cancel.clone();
            Box::pin(async move {
                connection
                    .lock_handle()
                    .await?
                    .set_progress_handler(1000, move || {
                        !cancel.load(Ordering::Relaxed) && Instant::now() < deadline
                    });
                Ok(())
            })
        })
        .connect_with(options)
        .await?;
    if write {
        sqlx::raw_sql("PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS search_generations (generation TEXT PRIMARY KEY,evidence_id INTEGER NOT NULL,revision TEXT NOT NULL,records INTEGER NOT NULL,passages INTEGER NOT NULL,nodes INTEGER NOT NULL,edges INTEGER NOT NULL,partial INTEGER NOT NULL,limitations TEXT NOT NULL); CREATE TABLE IF NOT EXISTS search_active (evidence_id INTEGER PRIMARY KEY,generation TEXT NOT NULL); CREATE TABLE IF NOT EXISTS search_passages (id INTEGER PRIMARY KEY,generation TEXT NOT NULL,passage_id TEXT NOT NULL,record_table TEXT NOT NULL,row_id TEXT NOT NULL,partition_id INTEGER NOT NULL,file_id TEXT,filesystem_id TEXT,path TEXT,parser TEXT NOT NULL,kind TEXT NOT NULL,field TEXT NOT NULL,text TEXT NOT NULL,start_byte INTEGER NOT NULL,end_byte INTEGER NOT NULL,utc_ms INTEGER); CREATE INDEX IF NOT EXISTS search_passages_scope ON search_passages(generation,partition_id,record_table,row_id); CREATE INDEX IF NOT EXISTS search_passages_id ON search_passages(generation,passage_id); CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(text,label); CREATE TABLE IF NOT EXISTS search_nodes (generation TEXT NOT NULL,node_id TEXT NOT NULL,kind TEXT NOT NULL,label TEXT NOT NULL,record_table TEXT NOT NULL,row_id TEXT NOT NULL,partition_id INTEGER NOT NULL,PRIMARY KEY(generation,node_id)); CREATE TABLE IF NOT EXISTS search_edges (generation TEXT NOT NULL,edge_id TEXT NOT NULL,source TEXT NOT NULL,target TEXT NOT NULL,relation TEXT NOT NULL,record_table TEXT NOT NULL,row_id TEXT NOT NULL,partition_id INTEGER NOT NULL,PRIMARY KEY(generation,edge_id)); CREATE INDEX IF NOT EXISTS search_edges_source ON search_edges(generation,source); CREATE INDEX IF NOT EXISTS search_edges_target ON search_edges(generation,target); CREATE TABLE IF NOT EXISTS search_vectors (generation TEXT NOT NULL,profile TEXT NOT NULL,passage_id TEXT NOT NULL,dimensions INTEGER NOT NULL,vector BLOB NOT NULL,PRIMARY KEY(generation,profile,passage_id));").execute(&pool).await?;
    }
    Ok(pool)
}

async fn validate_owner(pool: &SqlitePool, evidence: i64) -> Result<()> {
    let foreign:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM search_generations WHERE evidence_id<>? UNION ALL SELECT 1 FROM search_active WHERE evidence_id<>?)").bind(evidence).bind(evidence).fetch_one(pool).await?;
    if foreign {
        bail!("Search sidecar belongs to another evidence source");
    }
    Ok(())
}
/// Inspect the active derived generation without modifying either database.
pub async fn status(source: &SqlitePool, path: &Path, evidence_id: i64) -> Result<IndexStatus> {
    validate_target(source, path).await?;
    let revision = crate::publication::state(source, evidence_id).await?;
    let mut result = IndexStatus {
        source_revision: revision.token.clone(),
        tracked_revision: revision.tracked,
        ..Default::default()
    };
    if !path.exists() {
        return Ok(result);
    }
    let pool = sidecar(path, false).await?;
    validate_owner(&pool, evidence_id).await?;
    if let Some(row)=sqlx::query("SELECT g.* FROM search_generations g JOIN search_active a ON a.generation=g.generation WHERE a.evidence_id=? AND g.evidence_id=?").bind(evidence_id).bind(evidence_id).fetch_optional(&pool).await? {
        result.available=true; result.generation=Some(row.try_get("generation")?); result.stale=row.try_get::<String,_>("revision")? != revision.token;
        result.records=usize::try_from(row.try_get::<i64,_>("records")?)?; result.passages=usize::try_from(row.try_get::<i64,_>("passages")?)?;
        result.nodes=usize::try_from(row.try_get::<i64,_>("nodes")?)?; result.edges=usize::try_from(row.try_get::<i64,_>("edges")?)?;
        result.partial=row.try_get("partial")?; result.limitations=serde_json::from_str(&row.try_get::<String,_>("limitations")?)?;
        result.embedding_profiles=sqlx::query_scalar("SELECT DISTINCT profile FROM search_vectors WHERE generation=? AND length(CAST(profile AS BLOB))<=1024 ORDER BY profile LIMIT 32").bind(&result.generation).fetch_all(&pool).await?;
        for profile in &result.embedding_profiles {
            let count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM search_vectors WHERE generation=? AND profile=?").bind(&result.generation).bind(profile).fetch_one(&pool).await?;
            let embedded=usize::try_from(count)?;result.embedding_coverage.push(EmbeddingCoverage{profile:profile.clone(),embedded,total:result.passages,complete:embedded==result.passages});
        }
    }
    pool.close().await;
    Ok(result)
}

#[derive(Clone)]
struct Document {
    table: RecordTable,
    row_id: String,
    partition: i64,
    file: Option<String>,
    filesystem: Option<String>,
    path: Option<String>,
    parser: String,
    kind: String,
    field: String,
    text: String,
    time: Option<i64>,
    json: Value,
    issues: Vec<&'static str>,
}
fn passage_identity(evidence: i64, d: &Document, start: usize, end: usize, text: &str) -> String {
    digest(format!(
        "{evidence}:{}:{}:{}:{}:{start}:{end}:{VERSION}",
        d.table.sql(),
        d.row_id,
        d.partition,
        digest(text)
    ))
}
async fn source_documents(
    source: &SqlitePool,
    evidence: i64,
    table: RecordTable,
    last: i64,
) -> Result<Vec<Document>> {
    load_documents(source, evidence, table, last, None).await
}
async fn load_documents(
    source: &SqlitePool,
    evidence: i64,
    table: RecordTable,
    last: i64,
    exact_partition: Option<i64>,
) -> Result<Vec<Document>> {
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
    )
    .bind(table.sql())
    .fetch_one(source)
    .await?;
    if !exists {
        return Ok(vec![]);
    }
    let columns=match table {
        RecordTable::SystemFiles=>"id,partition_id,CAST(identifier AS TEXT) AS filesystem_id,substr(absolute_path,1,8192) AS path,substr(name,1,8192) AS name",
        RecordTable::ArtifactObjects=>"id,partition_id,file_id,substr(parser,1,128) AS parser,substr(kind,1,128) AS kind,substr(text,1,65536) AS text,length(CAST(text AS BLOB)) AS text_bytes,length(CAST(json AS BLOB)) AS json_bytes,CASE WHEN length(CAST(json AS BLOB))<=262144 THEN json ELSE '{}' END AS json",
    };
    let mut q = QueryBuilder::new(format!(
        "SELECT {columns} FROM {} WHERE evidence_id=",
        table.sql()
    ));
    q.push_bind(evidence);
    if let Some(partition) = exact_partition {
        q.push(" AND id=")
            .push_bind(last)
            .push(" AND partition_id=")
            .push_bind(partition);
    } else {
        q.push(" AND id>").push_bind(last);
    }
    q.push(" ORDER BY id LIMIT ")
        .push_bind(if exact_partition.is_some() { 1 } else { BATCH });
    let rows = q.build().fetch_all(source).await?;
    rows.into_iter()
        .map(|r| {
            let id = r.try_get::<i64, _>("id")?.to_string();
            let partition = r.try_get("partition_id")?;
            Ok(match table {
                RecordTable::SystemFiles => {
                    let path = r.try_get::<String, _>("path")?;
                    let name = r.try_get::<String, _>("name")?;
                    Document {
                        table,
                        row_id: id.clone(),
                        partition,
                        file: Some(id),
                        filesystem: Some(r.try_get("filesystem_id")?),
                        path: Some(path.clone()),
                        parser: "filesystem".into(),
                        kind: "file".into(),
                        field: "name+absolute_path".into(),
                        text: format!("{name}\n{path}"),
                        time: None,
                        json: Value::Null,
                        issues: vec![],
                    }
                }
                RecordTable::ArtifactObjects => {
                    let parsed = serde_json::from_str(&r.try_get::<String, _>("json")?);
                    let mut issues = vec![];
                    if r.try_get::<i64, _>("json_bytes")? > 262144 {
                        issues.push(
                            "Oversized structured records omitted from relationship projection",
                        );
                    }
                    if r.try_get::<Option<i64>, _>("text_bytes")?
                        .is_some_and(|n| n > MAX_TEXT as i64)
                    {
                        issues.push("Parser text truncated at 64 KiB");
                    }
                    if parsed.is_err() {
                        issues.push(
                            "Malformed structured records omitted from relationship projection",
                        );
                    }
                    let json: Value = parsed.unwrap_or(Value::Null);
                    let is_chat = json.get("schema").and_then(Value::as_str) == Some("chat.v1");
                    let body = json.get("body").and_then(Value::as_str);
                    if body.filter(|_| is_chat).is_some_and(|s| s.len() > MAX_TEXT) {
                        issues.push("Message bodies truncated at 64 KiB");
                    }
                    Document {
                        table,
                        row_id: id,
                        partition,
                        file: r
                            .try_get::<Option<i64>, _>("file_id")?
                            .map(|v| v.to_string()),
                        filesystem: None,
                        path: None,
                        parser: r.try_get("parser")?,
                        kind: r.try_get("kind")?,
                        field: if is_chat && body.is_some() {
                            "body"
                        } else {
                            "text"
                        }
                        .into(),
                        text: text_prefix(
                            body.filter(|_| is_chat).unwrap_or(
                                &r.try_get::<Option<String>, _>("text")?.unwrap_or_default(),
                            ),
                            MAX_TEXT,
                        )
                        .to_string(),
                        time: json
                            .pointer("/timestamps/message/unix_ms")
                            .and_then(Value::as_i64),
                        json,
                        issues,
                    }
                }
            })
        })
        .collect()
}

/// Build a new generation and activate it only after the canonical revision is verified.
pub async fn build(
    source: &SqlitePool,
    path: &Path,
    evidence_id: i64,
    options: &BuildOptions,
    cancel: Arc<AtomicBool>,
    progress: Option<Sender<BuildProgress>>,
) -> Result<IndexStatus> {
    if evidence_id < 0
        || options.max_records == 0
        || options.max_records > 2_000_000
        || options.max_passages == 0
        || options.max_passages > 4_000_000
        || options.timeout_secs == 0
        || options.timeout_secs > 7200
    {
        bail!("Invalid search indexing limits");
    }
    check(
        &cancel,
        Instant::now() + Duration::from_secs(options.timeout_secs),
    )?;
    validate_target(source, path).await?;
    let publication = crate::publication::state(source, evidence_id).await?;
    if !publication.tracked {
        bail!("Initialize publication tracking in the derived evidence index before building search; legacy fingerprints cannot detect concurrent change-and-restore cycles");
    }
    let revision = publication.token;
    let generation = digest(format!(
        "{VERSION}:{evidence_id}:{revision}:{}",
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
    ));
    let deadline = Instant::now() + Duration::from_secs(options.timeout_secs);
    let pool = sidecar_bounded(path, true, cancel.clone(), deadline).await?;
    validate_owner(&pool, evidence_id).await?;
    let mut tx = pool.begin().await?;
    let mut records = 0usize;
    let mut passages = 0usize;
    let mut partial = false;
    let mut skipped = 0usize;
    let mut omissions = BTreeMap::<&'static str, usize>::new();
    'tables: for table in [RecordTable::ArtifactObjects, RecordTable::SystemFiles] {
        let mut last = 0i64;
        loop {
            check(&cancel, deadline)?;
            let docs = source_documents(source, evidence_id, table, last).await?;
            if docs.is_empty() {
                break;
            }
            for d in docs {
                check(&cancel, deadline)?;
                last = d.row_id.parse()?;
                if records >= options.max_records || passages >= options.max_passages {
                    partial = true;
                    break 'tables;
                }
                if d.parser == "ai_specialist" {
                    skipped += 1;
                    continue;
                }
                records += 1;
                for issue in &d.issues {
                    *omissions.entry(issue).or_default() += 1;
                    partial = true;
                }
                let mut start = 0;
                while start < d.text.len() {
                    if passages >= options.max_passages {
                        partial = true;
                        break 'tables;
                    }
                    let text = text_prefix(&d.text[start..], 2048);
                    let end = start + text.len();
                    let pid = passage_identity(evidence_id, &d, start, end, text);
                    let row=sqlx::query("INSERT INTO search_passages(generation,passage_id,record_table,row_id,partition_id,file_id,filesystem_id,path,parser,kind,field,text,start_byte,end_byte,utc_ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING id").bind(&generation).bind(pid).bind(table.sql()).bind(&d.row_id).bind(d.partition).bind(&d.file).bind(&d.filesystem).bind(&d.path).bind(&d.parser).bind(&d.kind).bind(&d.field).bind(text).bind(i64::try_from(start)?).bind(i64::try_from(end)?).bind(d.time).fetch_one(&mut *tx).await?;
                    sqlx::query("INSERT INTO search_fts(rowid,text,label) VALUES(?,?,?)")
                        .bind(row.try_get::<i64, _>("id")?)
                        .bind(text)
                        .bind(&d.kind)
                        .execute(&mut *tx)
                        .await?;
                    passages += 1;
                    start = end;
                }
                graph_document(&mut tx, &generation, evidence_id, &d).await?;
            }
            if let Some(p) = &progress {
                let _ = p.try_send(BuildProgress {
                    records,
                    passages,
                    phase: "indexing".into(),
                });
            }
        }
    }
    check(&cancel, deadline)?;
    if crate::publication::revision(source, evidence_id).await? != revision {
        bail!("Evidence content changed during search indexing; previous generation retained");
    }
    let nodes: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM search_nodes WHERE generation=?")
        .bind(&generation)
        .fetch_one(&mut *tx)
        .await?;
    let edges: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM search_edges WHERE generation=?")
        .bind(&generation)
        .fetch_one(&mut *tx)
        .await?;
    // Reuse vectors for unchanged passages without conflating their source observations.
    sqlx::query("INSERT OR IGNORE INTO search_vectors(generation,profile,passage_id,dimensions,vector) SELECT ?,v.profile,v.passage_id,v.dimensions,v.vector FROM search_vectors v JOIN search_passages p ON p.passage_id=v.passage_id AND p.generation=? WHERE v.generation<>?").bind(&generation).bind(&generation).bind(&generation).execute(&mut *tx).await?;
    let mut limitations=vec!["Search covers indexed names, paths and parser text; undecoded document/audio content is not searched. Similarity and graph links are discovery aids, not proof of identity or independence.".to_string()];
    limitations.extend(
        omissions
            .into_iter()
            .map(|(issue, count)| format!("{issue}: {count} records.")),
    );
    if records >= options.max_records || passages >= options.max_passages {
        limitations
            .push("Configured indexing limits reached; remaining records were not indexed.".into());
    }
    if skipped > 0 {
        limitations.push(format!(
            "Excluded {skipped} historical AI interpretations from source evidence search."
        ));
    }
    sqlx::query("INSERT INTO search_generations VALUES(?,?,?,?,?,?,?,?,?)")
        .bind(&generation)
        .bind(evidence_id)
        .bind(&revision)
        .bind(i64::try_from(records)?)
        .bind(i64::try_from(passages)?)
        .bind(nodes)
        .bind(edges)
        .bind(partial)
        .bind(serde_json::to_string(&limitations)?)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO search_active VALUES(?,?) ON CONFLICT(evidence_id) DO UPDATE SET generation=excluded.generation").bind(evidence_id).bind(&generation).execute(&mut *tx).await?;
    // Cleanup is part of the activation transaction, so cancellation/failure retains the old index.
    sqlx::query("DELETE FROM search_fts WHERE rowid IN (SELECT id FROM search_passages WHERE generation<>?)").bind(&generation).execute(&mut *tx).await?;
    for table in [
        "search_passages",
        "search_nodes",
        "search_edges",
        "search_vectors",
        "search_generations",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE generation<>?"))
            .bind(&generation)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    pool.close().await;
    status(source, path, evidence_id).await
}

fn graph_projection(evidence: i64, d: &Document) -> (Vec<GraphNode>, Vec<GraphEdge>) {
    let reference = RecordLocator {
        table: d.table,
        row_id: d.row_id.clone(),
        partition_id: d.partition,
    };
    let record_id = record_node_id(evidence, &reference);
    let mut nodes = BTreeMap::<String, GraphNode>::new();
    let mut edges = BTreeMap::<String, GraphEdge>::new();
    let mut node = |id: &str, kind: &str, label: &str| {
        nodes.entry(id.into()).or_insert_with(|| GraphNode {
            id: id.into(),
            kind: kind.into(),
            label: text_prefix(label, 512).into(),
            reference: reference.clone(),
        });
    };
    let mut edge = |source: &str, target: &str, relation: &str| {
        let id = digest(format!("{source}:{relation}:{target}:{}", d.row_id));
        edges.entry(id.clone()).or_insert_with(|| GraphEdge {
            id,
            source: source.into(),
            target: target.into(),
            relation: relation.into(),
            reference: reference.clone(),
            rule: "parsed-record-v1".into(),
        });
    };
    node(
        &record_id,
        if d.table == RecordTable::SystemFiles {
            "file"
        } else {
            "record"
        },
        d.path.as_deref().unwrap_or(&d.kind),
    );
    let ns = serde_json::json!([evidence, d.partition, d.file, d.path, d.parser]).to_string();
    let mut typed_parties = Vec::new();
    if let Some(contact) = d
        .json
        .get("contact_observation")
        .and_then(|value| {
            serde_json::from_value::<exhume_artefacts::core::identity::ContactObservation>(
                value.clone(),
            )
            .ok()
        })
        .filter(|contact| contact.schema == exhume_artefacts::core::identity::CONTACT_SCHEMA)
    {
        typed_parties.push((contact.account, "recorded_contact"));
    }
    if let Some(identity) = d
        .json
        .get("communication_identity")
        .and_then(|value| {
            serde_json::from_value::<exhume_artefacts::core::identity::MessageIdentity>(
                value.clone(),
            )
            .ok()
        })
        .filter(|identity| {
            identity.schema == exhume_artefacts::core::identity::MESSAGE_IDENTITY_SCHEMA
        })
    {
        typed_parties.extend(
            identity
                .sender
                .into_iter()
                .map(|account| (account, "recorded_sender")),
        );
        typed_parties.extend(
            identity
                .recipients
                .into_iter()
                .take(64)
                .map(|account| (account, "recorded_recipient")),
        );
    }
    for (party, relation) in typed_parties {
        if let Ok(party) = party.normalize(None) {
            let account = digest(
                serde_json::json!(["typed-account", ns, party.provider, party.local_id])
                    .to_string(),
            );
            node(&account, "account", &party.local_id);
            edge(&record_id, &account, relation);
            for key in party
                .identifiers
                .iter()
                .filter_map(exhume_artefacts::core::identity::Identifier::association_key)
            {
                let identifier = digest(
                    serde_json::json!(["typed-identifier", evidence, d.partition, key]).to_string(),
                );
                node(&identifier, "identifier", &key);
                edge(&account, &identifier, "records_identifier");
            }
        }
    }
    if d.json.get("schema").and_then(Value::as_str) == Some("chat.v1") {
        let ns = format!(
            "{evidence}:{}:{}:{}",
            d.partition,
            d.file
                .clone()
                .unwrap_or_else(|| format!("record:{}", d.row_id)),
            d.parser
        );
        if let Some(conversation) = d
            .json
            .pointer("/conversation/id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            let id = digest(format!("conversation:{ns}:{conversation}"));
            node(
                &id,
                "conversation",
                d.json
                    .pointer("/conversation/display_name")
                    .and_then(Value::as_str)
                    .unwrap_or(conversation),
            );
            edge(&record_id, &id, "recorded_in");
        }
        // Old chat.v1 records remain browsable but never acquire typed identity
        // semantics by interpreting their untyped display handles as account IDs.
        if d.json.get("communication_identity").is_none() {
            let parties = d
                .json
                .pointer("/conversation/participants")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|p| (p, "recorded_participant"))
                .chain(d.json.get("sender").map(|p| (p, "recorded_sender")));
            for (party, relation) in parties.take(65) {
                if let Some(raw) = party
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty() && s.len() <= 1024)
                {
                    let account = digest(format!("account:{ns}:{raw}"));
                    let identifier = digest(format!("identifier:{evidence}:{}:{raw}", d.partition));
                    node(
                        &account,
                        "account",
                        party
                            .get("display_name")
                            .and_then(Value::as_str)
                            .unwrap_or(raw),
                    );
                    node(&identifier, "identifier", raw);
                    edge(&record_id, &account, relation);
                    edge(&account, &identifier, "records_identifier");
                }
            }
        }
        for (i, attachment) in d
            .json
            .get("attachments")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(32)
            .enumerate()
        {
            let id = digest(format!("attachment:{record_id}:{i}"));
            node(
                &id,
                "attachment_reference",
                attachment
                    .get("filename")
                    .and_then(Value::as_str)
                    .unwrap_or("Attachment reference"),
            );
            edge(&record_id, &id, "references_attachment");
        }
    }
    (nodes.into_values().collect(), edges.into_values().collect())
}
async fn graph_document(
    tx: &mut sqlx::Transaction<'_, Sqlite>,
    generation: &str,
    evidence: i64,
    d: &Document,
) -> Result<()> {
    let (nodes, edges) = graph_projection(evidence, d);
    for node in nodes {
        sqlx::query("INSERT OR IGNORE INTO search_nodes VALUES(?,?,?,?,?,?,?)")
            .bind(generation)
            .bind(node.id)
            .bind(node.kind)
            .bind(node.label)
            .bind(node.reference.table.sql())
            .bind(node.reference.row_id)
            .bind(node.reference.partition_id)
            .execute(&mut **tx)
            .await?;
    }
    for edge in edges {
        sqlx::query("INSERT OR IGNORE INTO search_edges VALUES(?,?,?,?,?,?,?,?)")
            .bind(generation)
            .bind(edge.id)
            .bind(edge.source)
            .bind(edge.target)
            .bind(edge.relation)
            .bind(edge.reference.table.sql())
            .bind(edge.reference.row_id)
            .bind(edge.reference.partition_id)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

fn locator(row: &sqlx::sqlite::SqliteRow) -> Result<RecordLocator> {
    let table = match row.try_get::<String, _>("record_table")?.as_str() {
        "system_files" => RecordTable::SystemFiles,
        "artifact_objects" => RecordTable::ArtifactObjects,
        _ => bail!("Unsupported search record type"),
    };
    Ok(RecordLocator {
        table,
        row_id: row.try_get("row_id")?,
        partition_id: row.try_get("partition_id")?,
    })
}
fn passage(row: &sqlx::sqlite::SqliteRow, score: f64) -> Result<Passage> {
    Ok(Passage {
        id: row.try_get("passage_id")?,
        reference: locator(row)?,
        file_id: row.try_get("file_id")?,
        filesystem_id: row.try_get("filesystem_id")?,
        path: row.try_get("path")?,
        parser: row.try_get("parser")?,
        kind: row.try_get("kind")?,
        field: row.try_get("field")?,
        text: row.try_get("text")?,
        start_byte: usize::try_from(row.try_get::<i64, _>("start_byte")?)?,
        end_byte: usize::try_from(row.try_get::<i64, _>("end_byte")?)?,
        utc_ms: row.try_get("utc_ms")?,
        score,
    })
}
fn matches_filter(d: &Document, f: &Filters) -> bool {
    (f.partition_ids.is_empty() || f.partition_ids.contains(&d.partition))
        && f.table.is_none_or(|t| t == d.table)
        && f.parser.as_ref().is_none_or(|v| v == &d.parser)
        && f.kind.as_ref().is_none_or(|v| v == &d.kind)
        && f.start_ms.is_none_or(|t| d.time.is_some_and(|dt| dt >= t))
        && f.end_ms.is_none_or(|t| d.time.is_some_and(|dt| dt <= t))
}
async fn current_document(
    source: &SqlitePool,
    evidence: i64,
    reference: &RecordLocator,
) -> Result<Document> {
    let id = reference
        .row_id
        .parse::<i64>()
        .context("Invalid record row ID")?;
    if id <= 0 {
        bail!("Invalid record row ID");
    }
    load_documents(
        source,
        evidence,
        reference.table,
        id,
        Some(reference.partition_id),
    )
    .await?
    .into_iter()
    .find(|d| d.row_id == reference.row_id && d.partition == reference.partition_id)
    .context("Referenced record is unavailable or outside the selected source")
}
#[derive(Default)]
struct DocumentCache {
    docs: BTreeMap<String, Document>,
    bytes: usize,
}
impl DocumentCache {
    async fn get(
        &mut self,
        source: &SqlitePool,
        evidence: i64,
        reference: &RecordLocator,
    ) -> Result<Document> {
        let key = format!(
            "{}:{}:{}",
            reference.table.sql(),
            reference.partition_id,
            reference.row_id
        );
        if let Some(document) = self.docs.get(&key) {
            return Ok(document.clone());
        }
        let document = current_document(source, evidence, reference).await?;
        let bytes = document.text.len() + serde_json::to_vec(&document.json)?.len();
        if self.bytes.saturating_add(bytes) > 16 * 1024 * 1024 || self.docs.len() >= 256 {
            self.docs.clear();
            self.bytes = 0;
        }
        self.bytes += bytes;
        self.docs.insert(key, document.clone());
        Ok(document)
    }
}
async fn hydrate(
    source: &SqlitePool,
    evidence: i64,
    p: &mut Passage,
    f: &Filters,
    cache: &mut DocumentCache,
) -> Result<()> {
    let d = cache.get(source, evidence, &p.reference).await?;
    if !matches_filter(&d, f)
        || d.parser == "ai_specialist"
        || d.field != p.field
        || d.text.get(p.start_byte..p.end_byte) != Some(p.text.as_str())
        || p.id != passage_identity(evidence, &d, p.start_byte, p.end_byte, &p.text)
    {
        bail!("Search passage no longer matches canonical evidence");
    }
    p.file_id = d.file;
    p.filesystem_id = d.filesystem;
    p.path = d.path;
    p.parser = d.parser;
    p.kind = d.kind;
    p.utc_ms = d.time;
    if p.filesystem_id.is_none() {
        if let Some(id) = &p.file_id {
            let exists:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='system_files' AND type='table')").fetch_one(source).await?;
            if exists {
                if let Some(row)=sqlx::query("SELECT CAST(identifier AS TEXT) AS filesystem_id,substr(absolute_path,1,8192) AS path FROM system_files WHERE id=? AND evidence_id=? AND partition_id=?").bind(id).bind(evidence).bind(p.reference.partition_id).fetch_optional(source).await? {p.filesystem_id=Some(row.try_get("filesystem_id")?);p.path=Some(row.try_get("path")?);}
            }
        }
    }
    Ok(())
}
fn lexical_query(query: &str) -> Result<String> {
    if query.len() > 1024 {
        bail!("Search query exceeds 1024 bytes");
    }
    let words = query
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .take(33)
        .collect::<Vec<_>>();
    if words.is_empty() || words.len() > 32 {
        bail!("Search needs 1–32 words");
    }
    Ok(words
        .into_iter()
        .map(|w| format!("\"{w}\""))
        .collect::<Vec<_>>()
        .join(" OR "))
}
fn normalize(vector: &[f32]) -> Result<Vec<f32>> {
    if vector.is_empty() || vector.len() > 4096 || vector.iter().any(|v| !v.is_finite()) {
        bail!("Embedding must have 1–4096 finite dimensions");
    }
    let norm = vector
        .iter()
        .map(|v| f64::from(*v).powi(2))
        .sum::<f64>()
        .sqrt();
    if norm <= f64::EPSILON || !norm.is_finite() {
        bail!("Embedding has no finite direction");
    }
    Ok(vector
        .iter()
        .map(|v| (f64::from(*v) / norm) as f32)
        .collect())
}
fn vector_bytes(vector: &[f32]) -> Vec<u8> {
    vector.iter().flat_map(|v| v.to_le_bytes()).collect()
}
fn decode_vector(bytes: &[u8], dimensions: usize) -> Result<Vec<f32>> {
    if dimensions == 0 || dimensions > 4096 || bytes.len() != dimensions * 4 {
        bail!("Invalid stored embedding dimensions");
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| f32::from_le_bytes(*b))
        .collect())
}
fn validate_profile(profile: &str) -> Result<()> {
    if profile.is_empty() || profile.len() > 1024 {
        bail!("Invalid embedding profile");
    }
    Ok(())
}

struct CancelQueryOnDrop(Option<Arc<AtomicBool>>);
impl Drop for CancelQueryOnDrop {
    fn drop(&mut self) {
        if let Some(signal) = &self.0 {
            signal.store(true, Ordering::Relaxed);
        }
    }
}
async fn bounded_aggregate(
    source: &SqlitePool,
    evidence_id: i64,
    filters: Filters,
    group_by: AggregateBy,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<Vec<sqlx::sqlite::SqliteRow>> {
    let pool = source.clone();
    let abandoned = Arc::new(AtomicBool::new(false));
    let signal = abandoned.clone();
    let mut guard = CancelQueryOnDrop(Some(abandoned));
    let worker = tokio::spawn(async move {
        let table = filters.table.unwrap_or_default();
        let group = match (table, group_by) {
            (_, AggregateBy::Partition) => "CAST(partition_id AS TEXT)",
            (RecordTable::SystemFiles, AggregateBy::Parser) => "'filesystem'",
            (RecordTable::SystemFiles, AggregateBy::Kind) => "'file'",
            (_, AggregateBy::Parser) => "parser",
            (_, AggregateBy::Kind) => "kind",
        };
        let mut q: QueryBuilder<'_, Sqlite> = QueryBuilder::new(format!(
            "SELECT {group} AS label,CAST(COUNT(*) AS TEXT) AS count FROM {} WHERE evidence_id=",
            table.sql()
        ));
        q.push_bind(evidence_id);
        if !filters.partition_ids.is_empty() {
            q.push(" AND partition_id IN (");
            let mut s = q.separated(",");
            for p in &filters.partition_ids {
                s.push_bind(*p);
            }
            s.push_unseparated(")");
        }
        if table == RecordTable::ArtifactObjects {
            q.push(" AND parser<>'ai_specialist'");
            if let Some(p) = &filters.parser {
                q.push(" AND parser=").push_bind(p.clone());
            }
            if let Some(k) = &filters.kind {
                q.push(" AND kind=").push_bind(k.clone());
            }
        } else if filters.parser.as_ref().is_some_and(|p| p != "filesystem")
            || filters.kind.as_ref().is_some_and(|p| p != "file")
        {
            bail!("File aggregate filters do not match the filesystem record type");
        }
        q.push(format!(
            " GROUP BY {group} ORDER BY COUNT(*) DESC,label LIMIT 201"
        ));

        let mut connection = pool.acquire().await?;
        connection
            .lock_handle()
            .await?
            .set_progress_handler(1000, move || {
                !signal.load(Ordering::Relaxed)
                    && !cancel.load(Ordering::Relaxed)
                    && Instant::now() < deadline
            });
        let result = q.build().fetch_all(&mut *connection).await;
        connection.lock_handle().await?.remove_progress_handler();
        Ok::<_, anyhow::Error>(result?)
    });
    let result = worker.await.context("Canonical retrieval worker stopped")?;
    guard.0 = None;
    result
}
/// Native retrieval does not invoke a model. All snippets are checked against current records.
pub async fn retrieve(
    source: &SqlitePool,
    path: &Path,
    evidence_id: i64,
    request: &RetrievalRequest,
    cancel: Arc<AtomicBool>,
) -> Result<RetrievalPacket> {
    let started = Instant::now();
    let deadline = started + Duration::from_secs(30);
    check(&cancel, deadline)?;
    validate_filters(request.filters())?;
    let coverage = status(source, path, evidence_id).await?;
    let needs_index = matches!(
        request,
        RetrievalRequest::Search { .. } | RetrievalRequest::Traverse { .. }
    );
    if coverage.stale && needs_index {
        bail!("Search index is stale; rebuild it before retrieval");
    }
    if needs_index && !coverage.available {
        bail!("Build the evidence search index before using search or graph retrieval");
    }
    let generation = coverage
        .generation
        .clone()
        .unwrap_or_else(|| format!("canonical:{}", coverage.source_revision));
    let mut packet = RetrievalPacket {
        version: VERSION.into(),
        generation: generation.clone(),
        source_revision: coverage.source_revision.clone(),
        evidence_id,
        passages: vec![],
        nodes: vec![],
        edges: vec![],
        aggregates: vec![],
        truncated: false,
        limitations: coverage.limitations.clone(),
        coverage,
        timings: RetrievalTimings::default(),
    };
    if request.filters().start_ms.is_some() || request.filters().end_ms.is_some() {
        packet.limitations.push("Time filters apply to canonical chat message timestamps; files and records with absent or unsupported timestamps are excluded.".into());
    }
    packet.timings.validation_ms = ms(started);
    let search_started = Instant::now();
    match request {
        RetrievalRequest::Search {
            query,
            filters,
            top_k,
            mode,
            embedding,
        } => {
            if *top_k == 0 || *top_k > 100 {
                bail!("Search top_k must be 1–100");
            }
            let pool = sidecar_bounded(path, false, cancel.clone(), deadline).await?;
            let mut rankings: Vec<Vec<Passage>> = vec![];
            if matches!(mode, SearchMode::Keyword | SearchMode::Hybrid) {
                let mut q=QueryBuilder::new(format!("SELECT {PASSAGE_COLUMNS},bm25(search_fts) AS rank FROM search_fts JOIN search_passages p ON p.id=search_fts.rowid WHERE search_fts MATCH "));
                q.push_bind(lexical_query(query)?)
                    .push(" AND p.generation=")
                    .push_bind(&generation);
                push_filters(&mut q, filters, "p");
                q.push(" ORDER BY rank,p.id LIMIT ")
                    .push_bind(i64::try_from(top_k.saturating_mul(3).min(300))?);
                rankings.push(
                    q.build()
                        .fetch_all(&pool)
                        .await?
                        .iter()
                        .map(|r| passage(r, -r.try_get::<f64, _>("rank")?))
                        .collect::<Result<_>>()?,
                );
            }
            if matches!(mode, SearchMode::Semantic | SearchMode::Hybrid) {
                let embedding = embedding.as_ref().context(
                    "Semantic retrieval needs an explicit query embedding and matching profile",
                )?;
                validate_profile(&embedding.profile)?;
                let vector = normalize(&embedding.vector)?;
                let dimension:Option<i64>=sqlx::query_scalar("SELECT dimensions FROM search_vectors WHERE generation=? AND profile=? LIMIT 1").bind(&generation).bind(&embedding.profile).fetch_optional(&pool).await?;
                if dimension != Some(i64::try_from(vector.len())?) {
                    bail!("Embedding profile is missing or its dimensions do not match the query");
                }
                let mut q=QueryBuilder::new(format!("SELECT {PASSAGE_COLUMNS},CASE WHEN length(v.vector)<=16384 THEN v.vector ELSE NULL END AS vector,v.dimensions FROM search_vectors v JOIN search_passages p ON p.generation=v.generation AND p.passage_id=v.passage_id WHERE p.generation="));
                q.push_bind(&generation)
                    .push(" AND v.profile=")
                    .push_bind(&embedding.profile);
                push_filters(&mut q, filters, "p");
                q.push(" ORDER BY p.id LIMIT 50001");
                let query = q.build();
                let mut stream = query.fetch(&pool);
                let mut visited = 0usize;
                let mut candidates = Vec::<Passage>::new();
                let candidate_limit = top_k.saturating_mul(3).min(300);
                while let Some(row) = std::future::poll_fn(|cx| stream.as_mut().poll_next(cx))
                    .await
                    .transpose()?
                {
                    check(&cancel, deadline)?;
                    visited += 1;
                    if visited > 50_000 {
                        packet.truncated = true;
                        packet.limitations.push("Exact semantic scan stopped at 50,000 eligible vectors; ranking covers only that subset.".into());
                        break;
                    }
                    let bytes: Vec<u8> = row.try_get("vector")?;
                    let dimensions = usize::try_from(row.try_get::<i64, _>("dimensions")?)?;
                    if dimensions != vector.len() {
                        bail!("Stored embedding dimensions do not match profile");
                    }
                    let v = decode_vector(&bytes, dimensions)?;
                    let score = vector
                        .iter()
                        .zip(v)
                        .map(|(a, b)| f64::from(*a) * f64::from(b))
                        .sum::<f64>();
                    if !score.is_finite() {
                        bail!("Stored embedding contains invalid values");
                    }
                    if candidates.len() < candidate_limit
                        || candidates.last().is_some_and(|p| score >= p.score)
                    {
                        candidates.push(passage(&row, score)?);
                        candidates
                            .sort_by(|a, b| b.score.total_cmp(&a.score).then(a.id.cmp(&b.id)));
                        candidates.truncate(candidate_limit);
                    }
                }
                drop(stream);
                rankings.push(candidates);
                let embedded: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*) FROM search_vectors WHERE generation=? AND profile=?",
                )
                .bind(&generation)
                .bind(&embedding.profile)
                .fetch_one(&pool)
                .await?;
                if usize::try_from(embedded)? < packet.coverage.passages {
                    packet.limitations.push(format!(
                        "Semantic profile covers {embedded} of {} indexed passages.",
                        packet.coverage.passages
                    ));
                    packet.truncated = true;
                }
            }
            if rankings.len() == 1 {
                packet.passages = rankings.pop().unwrap_or_default();
            } else {
                let mut fused = BTreeMap::<String, (f64, Passage)>::new();
                for ranking in rankings {
                    for (rank, p) in ranking.into_iter().enumerate() {
                        let score = 1.0 / (60.0 + rank as f64 + 1.0);
                        fused
                            .entry(p.id.clone())
                            .and_modify(|(s, _)| *s += score)
                            .or_insert((score, p));
                    }
                }
                packet.passages = fused
                    .into_values()
                    .map(|(score, mut p)| {
                        p.score = score;
                        p
                    })
                    .collect();
                packet
                    .passages
                    .sort_by(|a, b| b.score.total_cmp(&a.score).then(a.id.cmp(&b.id)));
            }
            packet.passages.truncate(*top_k);
            pool.close().await;
        }
        RetrievalRequest::Records {
            references,
            filters,
        } => {
            if references.is_empty() || references.len() > 50 {
                bail!("Record retrieval needs 1–50 references");
            }
            for reference in references {
                check(&cancel, deadline)?;
                let d = current_document(source, evidence_id, reference).await?;
                if !matches_filter(&d, filters) || d.parser == "ai_specialist" {
                    bail!("Record is outside the retrieval filters");
                }
                let text = text_prefix(&d.text, 8192).to_string();
                let end = text.len();
                let id = passage_identity(evidence_id, &d, 0, end, &text);
                packet.passages.push(Passage {
                    id,
                    reference: reference.clone(),
                    file_id: d.file,
                    filesystem_id: d.filesystem,
                    path: d.path,
                    parser: d.parser,
                    kind: d.kind,
                    field: d.field,
                    text,
                    start_byte: 0,
                    end_byte: end,
                    utc_ms: d.time,
                    score: 1.0,
                });
            }
        }
        RetrievalRequest::Traverse {
            seed_ids,
            filters,
            hops,
            max_nodes,
        } => {
            if seed_ids.is_empty()
                || seed_ids.len() > 32
                || seed_ids
                    .iter()
                    .any(|s| s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()))
                || *hops == 0
                || *hops > 3
                || *max_nodes < 1
                || *max_nodes > 200
            {
                bail!("Graph traversal needs 1–32 valid seeds, 1–3 hops and at most 200 nodes");
            }
            if filters.parser.is_some()
                || filters.kind.is_some()
                || filters.table.is_some()
                || filters.start_ms.is_some()
                || filters.end_ms.is_some()
            {
                bail!("Graph traversal supports partition filters; use search to select time/parser seeds first");
            }
            let pool = sidecar_bounded(path, false, cancel.clone(), deadline).await?;
            let mut frontier = seed_ids.iter().cloned().collect::<BTreeSet<_>>();
            let mut seen = frontier.clone();
            let mut edge_ids = BTreeSet::new();
            for _ in 0..*hops {
                check(&cancel, deadline)?;
                let mut q = QueryBuilder::new(format!(
                    "SELECT {EDGE_COLUMNS} FROM search_edges e WHERE e.generation="
                ));
                q.push_bind(&generation);
                if !filters.partition_ids.is_empty() {
                    q.push(" AND e.partition_id IN (");
                    let mut p = q.separated(",");
                    for part in &filters.partition_ids {
                        p.push_bind(*part);
                    }
                    p.push_unseparated(")");
                }
                q.push(" AND (e.source IN (");
                {
                    let mut p = q.separated(",");
                    for id in &frontier {
                        p.push_bind(id.clone());
                    }
                    p.push_unseparated(") OR e.target IN (");
                }
                {
                    let mut p = q.separated(",");
                    for id in &frontier {
                        p.push_bind(id.clone());
                    }
                    p.push_unseparated("))");
                }
                q.push(" ORDER BY e.edge_id LIMIT 501");
                let rows = q.build().fetch_all(&pool).await?;
                if rows.len() > 500 {
                    packet.truncated = true;
                }
                let mut next = BTreeSet::new();
                for r in rows.iter().take(500) {
                    let id: String = r.try_get("edge_id")?;
                    if edge_ids.contains(&id) {
                        continue;
                    }
                    let source_id: String = r.try_get("source")?;
                    let target: String = r.try_get("target")?;
                    if seen
                        .union(&BTreeSet::from([source_id.clone(), target.clone()]))
                        .count()
                        > *max_nodes
                    {
                        packet.truncated = true;
                        continue;
                    }
                    for n in [&source_id, &target] {
                        if seen.insert(n.clone()) {
                            next.insert(n.clone());
                        }
                    }
                    edge_ids.insert(id.clone());
                    packet.edges.push(GraphEdge {
                        id,
                        source: source_id,
                        target,
                        relation: r.try_get("relation")?,
                        reference: locator(r)?,
                        rule: "parsed-record-v1".into(),
                    });
                }
                frontier = next;
                if frontier.is_empty() {
                    break;
                }
            }
            for id in seen.into_iter().take(*max_nodes) {
                let mut q = QueryBuilder::new(format!(
                    "SELECT {NODE_COLUMNS} FROM search_nodes n WHERE n.generation="
                ));
                q.push_bind(&generation)
                    .push(" AND n.node_id=")
                    .push_bind(id);
                if !filters.partition_ids.is_empty() {
                    q.push(" AND n.partition_id IN (");
                    let mut s = q.separated(",");
                    for p in &filters.partition_ids {
                        s.push_bind(*p);
                    }
                    s.push_unseparated(")");
                }
                if let Some(r) = q.build().fetch_optional(&pool).await? {
                    packet.nodes.push(GraphNode {
                        id: r.try_get("node_id")?,
                        kind: r.try_get("kind")?,
                        label: r.try_get("label")?,
                        reference: locator(&r)?,
                    });
                }
            }
            let visible = packet
                .nodes
                .iter()
                .map(|n| n.id.as_str())
                .collect::<BTreeSet<_>>();
            packet.edges.retain(|e| {
                visible.contains(e.source.as_str()) && visible.contains(e.target.as_str())
            });
            pool.close().await;
        }
        RetrievalRequest::Aggregate { filters, group_by } => {
            if filters.start_ms.is_some() || filters.end_ms.is_some() {
                bail!("Canonical aggregates do not support time filters yet");
            }
            let rows = bounded_aggregate(
                source,
                evidence_id,
                filters.clone(),
                group_by.clone(),
                cancel.clone(),
                deadline,
            )
            .await?;
            packet.truncated = rows.len() > 200;
            for r in rows.iter().take(200) {
                packet.aggregates.push(Aggregate {
                    label: r.try_get("label")?,
                    count: r.try_get("count")?,
                });
            }
        }
    }
    packet.timings.search_ms = ms(search_started);
    let hydration = Instant::now();
    let mut document_cache = DocumentCache::default();
    for p in &mut packet.passages {
        check(&cancel, deadline)?;
        hydrate(
            source,
            evidence_id,
            p,
            request.filters(),
            &mut document_cache,
        )
        .await?;
    }
    let mut node_ids = packet
        .nodes
        .iter()
        .map(|n| n.id.clone())
        .collect::<BTreeSet<_>>();
    for p in &packet.passages {
        let id = record_node_id(evidence_id, &p.reference);
        if node_ids.insert(id.clone()) {
            packet.nodes.push(GraphNode {
                id,
                kind: if p.reference.table == RecordTable::SystemFiles {
                    "file"
                } else {
                    "record"
                }
                .into(),
                label: text_prefix(
                    if p.reference.table == RecordTable::SystemFiles {
                        p.path.as_deref().unwrap_or(&p.kind)
                    } else {
                        &p.kind
                    },
                    512,
                )
                .to_string(),
                reference: p.reference.clone(),
            });
        }
    }
    // Derived graph rows are untrusted: verify every assertion by regenerating
    // its canonical source projection, including identity, label and relation.
    for node in &packet.nodes {
        check(&cancel, deadline)?;
        let d = document_cache
            .get(source, evidence_id, &node.reference)
            .await?;
        let (expected, _) = graph_projection(evidence_id, &d);
        if !expected.contains(node) {
            bail!("Graph node does not match canonical evidence");
        }
    }
    for edge in &packet.edges {
        check(&cancel, deadline)?;
        let d = document_cache
            .get(source, evidence_id, &edge.reference)
            .await?;
        let (_, expected) = graph_projection(evidence_id, &d);
        if !expected.contains(edge) {
            bail!("Graph relationship does not match canonical evidence");
        }
    }
    packet.timings.hydration_ms = ms(hydration);
    if crate::publication::revision(source, evidence_id).await? != packet.source_revision {
        bail!("Evidence content changed during retrieval; retry against a fresh generation");
    }
    if needs_index {
        let pool = sidecar(path, false).await?;
        let active: Option<String> =
            sqlx::query_scalar("SELECT generation FROM search_active WHERE evidence_id=?")
                .bind(evidence_id)
                .fetch_optional(&pool)
                .await?;
        pool.close().await;
        if active.as_deref() != Some(&generation) {
            bail!("Search generation changed during retrieval; retry");
        }
    }
    check(&cancel, deadline)?;
    while serde_json::to_vec(&packet)?.len() > MAX_PACKET {
        packet.truncated = true;
        if !packet.passages.is_empty() {
            packet.passages.pop();
        } else if !packet.edges.is_empty() {
            packet.edges.pop();
        } else if !packet.nodes.is_empty() {
            packet.nodes.pop();
        } else {
            bail!("Retrieval metadata exceeds packet byte limit");
        }
    }
    let visible = packet
        .nodes
        .iter()
        .map(|n| n.id.as_str())
        .collect::<BTreeSet<_>>();
    packet
        .edges
        .retain(|e| visible.contains(e.source.as_str()) && visible.contains(e.target.as_str()));
    if packet.truncated {
        packet
            .limitations
            .push("Retrieval limits reached; omitted results were not examined.".into());
    }
    packet.timings.total_ms = ms(started);
    Ok(packet)
}

/// Get a bounded batch not yet embedded for this exact generation/profile.
pub async fn embedding_inputs(
    source: &SqlitePool,
    path: &Path,
    evidence: i64,
    profile: &str,
    limit: usize,
) -> Result<EmbeddingBatch> {
    validate_profile(profile)?;
    if limit == 0 || limit > 128 {
        bail!("Embedding batches must contain 1–128 passages");
    }
    let state = status(source, path, evidence).await?;
    if !state.available || state.stale {
        bail!("Embedding requires a current search index");
    }
    let generation = state.generation.context("Missing search generation")?;
    let pool = sidecar(path, false).await?;
    let sql=format!("SELECT {PASSAGE_COLUMNS} FROM search_passages p WHERE p.generation=? AND NOT EXISTS(SELECT 1 FROM search_vectors v WHERE v.generation=p.generation AND v.profile=? AND v.passage_id=p.passage_id) ORDER BY p.id LIMIT ?");
    let rows = sqlx::query(&sql)
        .bind(&generation)
        .bind(profile)
        .bind(i64::try_from(limit)?)
        .fetch_all(&pool)
        .await?;
    let mut inputs = vec![];
    let mut cache = DocumentCache::default();
    for row in rows {
        let mut p = passage(&row, 0.0)?;
        hydrate(source, evidence, &mut p, &Filters::default(), &mut cache).await?;
        inputs.push(EmbeddingInput {
            passage_id: p.id,
            text: p.text,
        });
    }
    let active: Option<String> =
        sqlx::query_scalar("SELECT generation FROM search_active WHERE evidence_id=?")
            .bind(evidence)
            .fetch_optional(&pool)
            .await?;
    if active.as_deref() != Some(&generation)
        || crate::publication::revision(source, evidence).await? != state.source_revision
    {
        bail!("Search generation changed while collecting embedding inputs");
    }
    pool.close().await;
    Ok(EmbeddingBatch {
        generation,
        source_revision: state.source_revision,
        inputs,
    })
}
/// Store caller-produced vectors, normalized once, without changing source evidence.
pub async fn store_embeddings(
    source: &SqlitePool,
    path: &Path,
    evidence: i64,
    generation: &str,
    profile: &str,
    values: &[EmbeddingValue],
) -> Result<usize> {
    validate_target(source, path).await?;
    validate_profile(profile)?;
    if values.is_empty() || values.len() > 128 {
        bail!("Embedding batches must contain 1–128 vectors");
    }
    let state = status(source, path, evidence).await?;
    if state.stale || state.generation.as_deref() != Some(generation) {
        bail!("Search generation changed before embedding storage");
    }
    let pool = sidecar(path, true).await?;
    let mut tx = pool.begin().await?;
    let active: Option<String> =
        sqlx::query_scalar("SELECT generation FROM search_active WHERE evidence_id=?")
            .bind(evidence)
            .fetch_optional(&mut *tx)
            .await?;
    if active.as_deref() != Some(generation) {
        bail!("Search generation changed before embedding storage");
    }
    let mut dimensions: Option<i64> = sqlx::query_scalar(
        "SELECT dimensions FROM search_vectors WHERE generation=? AND profile=? LIMIT 1",
    )
    .bind(generation)
    .bind(profile)
    .fetch_optional(&mut *tx)
    .await?;
    for value in values {
        if value.passage_id.len() != 64 {
            bail!("Invalid embedding passage ID");
        }
        let vector = normalize(&value.vector)?;
        let dims = i64::try_from(vector.len())?;
        if dimensions.is_some_and(|n| n != dims) {
            bail!("Embedding dimensions changed within one profile");
        }
        dimensions = Some(dims);
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM search_passages WHERE generation=? AND passage_id=?)",
        )
        .bind(generation)
        .bind(&value.passage_id)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            bail!("Embedding refers to an unknown passage");
        }
        sqlx::query("INSERT INTO search_vectors VALUES(?,?,?,?,?) ON CONFLICT(generation,profile,passage_id) DO UPDATE SET dimensions=excluded.dimensions,vector=excluded.vector").bind(generation).bind(profile).bind(&value.passage_id).bind(dims).bind(vector_bytes(&vector)).execute(&mut *tx).await?;
    }
    if crate::publication::revision(source, evidence).await? != state.source_revision {
        bail!("Evidence changed while storing embeddings");
    }
    tx.commit().await?;
    pool.close().await;
    Ok(values.len())
}

#[cfg(test)]
#[path = "retrieval_tests.rs"]
mod tests;
