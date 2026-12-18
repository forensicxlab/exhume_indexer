//! Rebuildable contact and communication projections, independent of desktop UI.
//!
//! Canonical artefact records remain authoritative. This module writes only a
//! separately bound derivative and rejects reads after its source publication
//! changes. Counts describe observed message rows, without deduplication across
//! evidence or a claim that the source contains every historical message.

use crate::{
    correlation::{digest, RecordReference},
    publication,
};
use anyhow::{ensure, Context, Result};
use exhume_artefacts::core::identity::{
    AccountReference, ContactObservation, ConversationKind, Identifier, MessageIdentity,
    CONTACT_SCHEMA, MESSAGE_IDENTITY_SCHEMA, NORMALIZATION_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const VERSION: &str = "contacts-v1";
const MAX_JSON: i64 = 1024 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BuildOptions {
    /// Explicit assumption for national numbers in this selected evidence source.
    pub phone_region: Option<String>,
    pub max_records: usize,
    pub timeout_secs: u64,
}
impl Default for BuildOptions {
    fn default() -> Self {
        Self {
            phone_region: None,
            max_records: 500_000,
            timeout_secs: 1800,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Scope {
    /// Persistent ID supplied by the owning case/source catalog, not a row ID.
    pub source_id: String,
    pub evidence_id: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BuildReport {
    pub generation: String,
    #[serde(default)]
    pub phone_region: Option<String>,
    pub source_revision: String,
    pub records_examined: usize,
    pub contacts: usize,
    pub counted_messages: usize,
    pub issues: usize,
    pub partial: bool,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ContactRecord {
    pub id: String,
    /// Store-scoped node; does not merge unrelated sources on a phone number.
    pub account_id: String,
    pub account_key: Option<String>,
    pub observation: ContactObservation,
    pub reference: RecordReference,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub account_key: Option<String>,
    pub recorded_account: AccountReference,
    #[serde(default)]
    pub observed_names: Vec<String>,
    pub contact_observations: i64,
    pub messages_sent: i64,
    pub messages_received: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ContactQuery {
    pub generation: Option<String>,
    pub search: Option<String>,
    pub provider: Option<String>,
    pub partition_id: Option<i64>,
    pub account_id: Option<String>,
    /// An exact Identifier::association_key(), including its namespace.
    pub identifier_key: Option<String>,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Page<T> {
    pub generation: String,
    pub partial: bool,
    pub rows: Vec<T>,
    pub has_more: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MessageQuery {
    pub generation: Option<String>,
    pub partition_id: Option<i64>,
    pub account_id: Option<String>,
    pub start_ms: Option<i64>,
    pub end_ms: Option<i64>,
    pub offset: u32,
    pub limit: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MessageRecord {
    pub id: String,
    pub conversation_id: String,
    pub conversation_kind: ConversationKind,
    pub sender_account: Option<String>,
    pub recipient_accounts: Vec<String>,
    pub timestamp_ms: Option<i64>,
    pub native_message_id: Option<String>,
    pub reference: RecordReference,
}

/// Conversations containing observed messages involving the selected account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConversationRecord {
    pub id: String,
    pub kind: String,
    pub messages: i64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
    pub reference: RecordReference,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InteractionCount {
    pub sender_account: Option<String>,
    /// A direct recipient, or None for a group/unknown conversation.
    pub recipient_account: Option<String>,
    pub conversation_id: String,
    pub conversation_kind: String,
    pub messages: i64,
    pub first_ms: Option<i64>,
    pub last_ms: Option<i64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProjectionIssue {
    pub reference: RecordReference,
    pub reason: String,
}

/// Bounded canonical record for a generation-checked source drill-down.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SourceRecord {
    pub parser: String,
    pub artifact_id: String,
    pub json_raw: String,
    pub file_id: Option<String>,
}

/// Resolve an exact source reference only while its canonical publication is current.
pub async fn source_record(
    source: &SqlitePool,
    scope: &Scope,
    reference: &RecordReference,
    cancel: Arc<AtomicBool>,
) -> Result<SourceRecord> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let revision = bounded(
        publication::revision(source, scope.evidence_id),
        &cancel,
        deadline,
    )
    .await?;
    ensure!(
        reference.source_id == scope.source_id
            && reference.evidence_id == scope.evidence_id
            && reference.table == "artifact_objects"
            && reference.generation == revision,
        "Source reference is stale or outside this evidence; refresh contacts"
    );
    let id = reference.row_id.parse::<i64>()?;
    let partition = reference
        .partition_id
        .context("Source partition is missing")?;
    ensure!(id > 0 && partition > 0, "Invalid canonical source locator");
    let row=bounded(sqlx::query("SELECT parser,CAST(artifact_id AS TEXT) AS artifact,json AS raw,CAST(file_id AS TEXT) AS file FROM artifact_objects WHERE id=? AND evidence_id=? AND partition_id=? AND length(CAST(json AS BLOB))<=1048576").bind(id).bind(scope.evidence_id).bind(partition).fetch_one(source),&cancel,deadline).await?;
    let result = SourceRecord {
        parser: row.try_get("parser")?,
        artifact_id: row.try_get("artifact")?,
        json_raw: row.try_get("raw")?,
        file_id: row.try_get("file")?,
    };
    ensure!(
        bounded(
            publication::revision(source, scope.evidence_id),
            &cancel,
            deadline
        )
        .await?
            == revision,
        "Source changed while opening the record; refresh contacts"
    );
    Ok(result)
}

fn check(cancel: &AtomicBool, deadline: Instant) -> Result<()> {
    ensure!(
        !cancel.load(Ordering::Relaxed),
        "Contact projection cancelled"
    );
    ensure!(Instant::now() < deadline, "Contact projection timed out");
    Ok(())
}

async fn bounded<T, E: Into<anyhow::Error>>(
    operation: impl std::future::Future<Output = std::result::Result<T, E>>,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<T> {
    tokio::pin!(operation);
    loop {
        check(cancel, deadline)?;
        tokio::select! {
            result = &mut operation => return result.map_err(Into::into),
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }
}

async fn open(
    path: &Path,
    write: bool,
    scope: &Scope,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .after_connect(move |conn, _| {
            let cancel = cancel.clone();
            Box::pin(async move {
                conn.lock_handle()
                    .await?
                    .set_progress_handler(1000, move || {
                        !cancel.load(Ordering::Relaxed) && Instant::now() < deadline
                    });
                Ok(())
            })
        })
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .read_only(!write)
                .create_if_missing(write)
                .busy_timeout(Duration::from_secs(2)),
        )
        .await?;
    if write {
        let bound: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='contact_binding')").fetch_one(&pool).await?;
        if bound {
            binding(&pool, scope, false).await?;
        } else {
            let populated: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%')",
            )
            .fetch_one(&pool)
            .await?;
            ensure!(
                !populated,
                "Contact projection destination is an unrelated existing database"
            );
        }
        sqlx::raw_sql("PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS contact_binding(id INTEGER PRIMARY KEY CHECK(id=1),version TEXT NOT NULL,source_id TEXT NOT NULL,evidence_id INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS contact_generations(generation TEXT PRIMARY KEY,revision TEXT NOT NULL,report_json TEXT NOT NULL,options_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS contact_active(id INTEGER PRIMARY KEY CHECK(id=1),generation TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS contact_accounts(generation TEXT NOT NULL,id TEXT NOT NULL,provider TEXT NOT NULL,local_id TEXT NOT NULL,account_key TEXT,json TEXT NOT NULL,PRIMARY KEY(generation,id));
CREATE TABLE IF NOT EXISTS contact_observations(generation TEXT NOT NULL,id TEXT NOT NULL,account_id TEXT NOT NULL,partition_id INTEGER NOT NULL,json TEXT NOT NULL,PRIMARY KEY(generation,id));
CREATE INDEX IF NOT EXISTS contact_observation_accounts ON contact_observations(generation,account_id);
CREATE TABLE IF NOT EXISTS contact_identifiers(generation TEXT NOT NULL,contact_id TEXT NOT NULL,identifier_key TEXT NOT NULL,PRIMARY KEY(generation,contact_id,identifier_key));
CREATE INDEX IF NOT EXISTS contact_identifier_lookup ON contact_identifiers(generation,identifier_key,contact_id);
CREATE TABLE IF NOT EXISTS contact_messages(generation TEXT NOT NULL,id TEXT NOT NULL,conversation_id TEXT NOT NULL,conversation_kind TEXT NOT NULL,sender_account TEXT,utc_ms INTEGER,json TEXT NOT NULL,PRIMARY KEY(generation,id));
CREATE INDEX IF NOT EXISTS contact_message_times ON contact_messages(generation,utc_ms);
CREATE TABLE IF NOT EXISTS contact_message_parties(generation TEXT NOT NULL,message_id TEXT NOT NULL,role TEXT NOT NULL,account_id TEXT NOT NULL,PRIMARY KEY(generation,message_id,role,account_id));
CREATE INDEX IF NOT EXISTS contact_party_lookup ON contact_message_parties(generation,account_id,message_id);
CREATE TABLE IF NOT EXISTS contact_projection_issues(generation TEXT NOT NULL,object_id INTEGER NOT NULL,json TEXT NOT NULL,PRIMARY KEY(generation,object_id));").execute(&pool).await?;
    }
    Ok(pool)
}

async fn binding(pool: &SqlitePool, scope: &Scope, write: bool) -> Result<()> {
    ensure!(
        !scope.source_id.is_empty() && scope.source_id.len() <= 256,
        "Invalid source catalog ID"
    );
    if write {
        sqlx::query("INSERT OR IGNORE INTO contact_binding(id,version,source_id,evidence_id) VALUES(1,?,?,?)")
            .bind(VERSION).bind(&scope.source_id).bind(scope.evidence_id).execute(pool).await?;
    }
    let row: (String, String, i64) =
        sqlx::query_as("SELECT version,source_id,evidence_id FROM contact_binding WHERE id=1")
            .fetch_one(pool)
            .await?;
    ensure!(
        row == (VERSION.into(), scope.source_id.clone(), scope.evidence_id),
        "Contact projection belongs to another source or schema version"
    );
    Ok(())
}

fn account_key(account: &AccountReference) -> Option<String> {
    if account.provider != "signal" {
        return None;
    }
    let keys: BTreeSet<_> = account
        .identifiers
        .iter()
        .filter_map(Identifier::account_key)
        .collect();
    if keys.len() == 1 {
        keys.into_iter().next()
    } else {
        None
    }
}

fn account_id(store: &str, account: &AccountReference) -> String {
    let identity = match account_key(account) {
        Some(key) => serde_json::json!(["qualified_account", key]),
        None => serde_json::json!(["source_local", account.local_id]),
    };
    digest(serde_json::json!([store, account.provider, identity]).to_string())
}

async fn put_account(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    generation: &str,
    store: &str,
    account: &AccountReference,
) -> Result<String> {
    let id = account_id(store, account);
    sqlx::query("INSERT OR IGNORE INTO contact_accounts(generation,id,provider,local_id,account_key,json) VALUES(?,?,?,?,?,?)")
        .bind(generation).bind(&id).bind(&account.provider).bind(&account.local_id).bind(account_key(account)).bind(serde_json::to_string(account)?).execute(&mut **tx).await?;
    Ok(id)
}

/// Build and atomically publish a derivative. Failure/cancellation leaves the
/// previously active generation intact. max_records truncation is explicit.
pub async fn build(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    options: BuildOptions,
    cancel: Arc<AtomicBool>,
) -> Result<BuildReport> {
    ensure!(
        options.max_records > 0
            && options.max_records <= 2_000_000
            && (1..=7200).contains(&options.timeout_secs),
        "Invalid contact projection limits"
    );
    if let Some(region) = &options.phone_region {
        // A parsing failure must not silently turn an invalid option into no hint.
        ensure!(
            exhume_artefacts::core::identity::valid_phone_region(region),
            "Unknown phone parsing region"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(options.timeout_secs);
    check(&cancel, deadline)?;
    ensure!(
        scope.evidence_id > 0 && !scope.source_id.is_empty() && scope.source_id.len() <= 256,
        "Invalid contact source scope"
    );
    let registered: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM evidence WHERE id=?)")
        .bind(scope.evidence_id)
        .fetch_one(source)
        .await?;
    ensure!(
        registered,
        "Evidence is not registered in this canonical index"
    );
    publication::validate_projection_target(source, path).await?;
    let revision = bounded(
        publication::revision(source, scope.evidence_id),
        &cancel,
        deadline,
    )
    .await?;
    let generation = digest(
        serde_json::json!([
            VERSION,
            NORMALIZATION_VERSION,
            scope.source_id,
            scope.evidence_id,
            revision,
            options
        ])
        .to_string(),
    );
    let pool = open(path, true, scope, cancel.clone(), deadline).await?;
    binding(&pool, scope, true).await?;
    let mut tx = pool.begin().await?;
    for table in [
        "contact_accounts",
        "contact_observations",
        "contact_identifiers",
        "contact_messages",
        "contact_message_parties",
        "contact_projection_issues",
        "contact_generations",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE generation=?"))
            .bind(&generation)
            .execute(&mut *tx)
            .await?;
    }
    let mut report = BuildReport { phone_region: options.phone_region.clone(), generation: generation.clone(), source_revision: revision.clone(), limitations: vec![
        "Counts describe observed message rows. Copies across evidence are not deduplicated.".into(),
        "Matching identifiers do not establish a person's ownership; phone-derived WhatsApp JIDs are associations.".into(),
    ], ..Default::default() };
    let mut last_id = i64::MIN;
    loop {
        check(&cancel, deadline)?;
        let query = sqlx::query("SELECT id,partition_id,artifact_id,file_id,parser,kind,CASE WHEN length(CAST(json AS BLOB))<=1048576 THEN json ELSE NULL END AS json,length(CAST(json AS BLOB)) AS bytes FROM artifact_objects WHERE evidence_id=? AND id>? AND kind IN ('mobile.communication.chat','mobile.communication.message','mobile.contact.person') ORDER BY id LIMIT 64")
            .bind(scope.evidence_id).bind(last_id);
        let rows = bounded(query.fetch_all(source), &cancel, deadline).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            check(&cancel, deadline)?;
            if report.records_examined == options.max_records {
                report.partial = true;
                break;
            }
            let id: i64 = row.try_get("id")?;
            last_id = id;
            report.records_examined += 1;
            let reference = RecordReference {
                source_id: scope.source_id.clone(),
                evidence_id: scope.evidence_id,
                generation: revision.clone(),
                table: "artifact_objects".into(),
                row_id: id.to_string(),
                partition_id: Some(row.try_get("partition_id")?),
                file_id: row
                    .try_get::<Option<i64>, _>("file_id")?
                    .map(|v| v.to_string()),
                path: None,
            };
            let result = if row.try_get::<i64, _>("bytes")? > MAX_JSON {
                Err(anyhow::anyhow!(
                    "Canonical contact/message exceeds projection byte limit"
                ))
            } else {
                project_record(
                    &mut tx,
                    &generation,
                    &reference,
                    row.try_get("artifact_id")?,
                    row.try_get("parser")?,
                    row.try_get("kind")?,
                    row.try_get("json")?,
                    options.phone_region.as_deref(),
                )
                .await
            };
            match result {
                Ok((contacts, messages)) => {
                    report.contacts += contacts;
                    report.counted_messages += messages;
                }
                Err(error) => {
                    // Persistence errors must abort, never become a parse issue.
                    if error.downcast_ref::<sqlx::Error>().is_some() {
                        return Err(error);
                    }
                    report.issues += 1;
                    report.partial = true;
                    let issue = ProjectionIssue {
                        reference,
                        reason: error.to_string(),
                    };
                    sqlx::query("INSERT INTO contact_projection_issues(generation,object_id,json) VALUES(?,?,?)").bind(&generation).bind(id).bind(serde_json::to_string(&issue)?).execute(&mut *tx).await?;
                }
            }
        }
        if report.records_examined == options.max_records {
            let remaining: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM artifact_objects WHERE evidence_id=? AND id>? AND kind IN ('mobile.communication.chat','mobile.communication.message','mobile.contact.person'))").bind(scope.evidence_id).bind(last_id).fetch_one(source).await?;
            report.partial |= remaining;
            break;
        }
    }
    check(&cancel, deadline)?;
    ensure!(
        bounded(
            publication::revision(source, scope.evidence_id),
            &cancel,
            deadline
        )
        .await?
            == revision,
        "Canonical source changed during contact projection; rebuild required"
    );
    report.contacts = usize::try_from(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM contact_observations WHERE generation=?",
        )
        .bind(&generation)
        .fetch_one(&mut *tx)
        .await?,
    )?;
    report.counted_messages = usize::try_from(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM contact_messages WHERE generation=?")
            .bind(&generation)
            .fetch_one(&mut *tx)
            .await?,
    )?;
    sqlx::query("INSERT INTO contact_generations(generation,revision,report_json,options_json) VALUES(?,?,?,?)").bind(&generation).bind(&revision).bind(serde_json::to_string(&report)?).bind(serde_json::to_string(&options)?).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO contact_active(id,generation) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET generation=excluded.generation").bind(&generation).execute(&mut *tx).await?;
    for table in [
        "contact_accounts",
        "contact_observations",
        "contact_identifiers",
        "contact_messages",
        "contact_message_parties",
        "contact_projection_issues",
        "contact_generations",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE generation<>?"))
            .bind(&generation)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    pool.close().await;
    Ok(report)
}

type ReadView = (
    SqlitePool,
    sqlx::Transaction<'static, sqlx::Sqlite>,
    BuildReport,
    Arc<AtomicBool>,
    Instant,
);

async fn read_view(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    expected: Option<&str>,
    cancel: Arc<AtomicBool>,
) -> Result<ReadView> {
    check(&cancel, Instant::now() + Duration::from_secs(30))?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let pool = open(path, false, scope, cancel.clone(), deadline).await?;
    binding(&pool, scope, false).await?;
    let mut tx = pool.begin().await?;
    let json: String = sqlx::query_scalar("SELECT g.report_json FROM contact_active a JOIN contact_generations g ON g.generation=a.generation WHERE a.id=1").fetch_optional(&mut *tx).await?.context("No published contact projection; build it first")?;
    let report: BuildReport = serde_json::from_str(&json)?;
    ensure!(
        expected.is_none_or(|value| value == report.generation),
        "Contact projection generation changed; restart pagination"
    );
    ensure!(
        bounded(
            publication::revision(source, scope.evidence_id),
            &cancel,
            deadline
        )
        .await?
            == report.source_revision,
        "Contact projection is stale; rebuild after re-extracting the source"
    );
    Ok((pool, tx, report, cancel, deadline))
}

async fn finish_read(source: &SqlitePool, scope: &Scope, view: ReadView) -> Result<()> {
    let (pool, tx, report, cancel, deadline) = view;
    ensure!(
        bounded(
            publication::revision(source, scope.evidence_id),
            &cancel,
            deadline
        )
        .await?
            == report.source_revision,
        "Source changed during contact query; retry required"
    );
    tx.commit().await?;
    pool.close().await;
    Ok(())
}

fn page_limit(limit: u32, offset: u32) -> Result<usize> {
    ensure!(
        limit <= 200 && offset <= 2_000_000,
        "Contact query page exceeds limits"
    );
    Ok(if limit == 0 { 50 } else { limit as usize })
}

fn page<T>(report: &BuildReport, mut rows: Vec<T>, limit: usize) -> Page<T> {
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    Page {
        generation: report.generation.clone(),
        partial: report.partial,
        rows,
        has_more,
    }
}

pub async fn status(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    cancel: Arc<AtomicBool>,
) -> Result<BuildReport> {
    let view = read_view(source, path, scope, None, cancel).await?;
    let report = view.2.clone();
    finish_read(source, scope, view).await?;
    Ok(report)
}

// Search only recorded values, never SQL syntax or JSON field names.
const CONTACT_TEXT: &str = "lower(coalesce(json_extract(c.json,'$.observation.account.local_id'),'') || ' ' || coalesce((SELECT group_concat(json_extract(n.value,'$.value'),' ') FROM json_each(c.json,'$.observation.names') n),'') || ' ' || coalesce((SELECT group_concat(coalesce(json_extract(i.value,'$.canonical'),'') || ' ' || coalesce(json_extract(i.value,'$.raw'),''),' ') FROM json_each(c.json,'$.observation.account.identifiers') i),'') || ' ' || coalesce(json_extract(c.json,'$.reference.path'),''))";
fn validate_contact_query(query: &ContactQuery) -> Result<()> {
    ensure!(
        query.partition_id.is_none_or(|id| id > 0),
        "Invalid contact partition"
    );
    ensure!(
        query.search.as_ref().is_none_or(|v| v.len() <= 256)
            && query.provider.as_ref().is_none_or(|v| v.len() <= 128)
            && query.account_id.as_ref().is_none_or(|v| v.len() <= 256)
            && query.generation.as_ref().is_none_or(|v| v.len() <= 256)
            && query
                .identifier_key
                .as_ref()
                .is_none_or(|v| v.len() <= 2048),
        "Contact filter exceeds limits"
    );
    Ok(())
}
fn contact_filters(builder: &mut sqlx::QueryBuilder<'_, sqlx::Sqlite>, query: &ContactQuery) {
    if let Some(partition) = query.partition_id {
        builder.push(" AND c.partition_id=").push_bind(partition);
    }
    if let Some(provider) = &query.provider {
        builder
            .push(" AND json_extract(c.json,'$.observation.account.provider')=")
            .push_bind(provider.clone());
    }
    if let Some(search) = query.search.as_ref().filter(|v| !v.is_empty()) {
        builder
            .push(" AND instr(")
            .push(CONTACT_TEXT)
            .push(",lower(")
            .push_bind(search.clone())
            .push("))>0");
    }
}

/// Contacts include address-book entries and application contacts with no messages.
pub async fn query_contacts(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: ContactQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<ContactRecord>> {
    validate_contact_query(&query)?;
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let mut sql =
        sqlx::QueryBuilder::new("SELECT c.json FROM contact_observations c WHERE c.generation=");
    sql.push_bind(view.2.generation.clone());
    contact_filters(&mut sql, &query);
    if let Some(id) = &query.account_id {
        sql.push(" AND c.account_id=").push_bind(id);
    }
    if let Some(key) = &query.identifier_key {
        sql.push(" AND EXISTS(SELECT 1 FROM contact_identifiers i WHERE i.generation=c.generation AND i.contact_id=c.id AND i.identifier_key=").push_bind(key).push(")");
    }
    sql.push(" ORDER BY c.id LIMIT ")
        .push_bind((limit + 1) as i64)
        .push(" OFFSET ")
        .push_bind(query.offset);
    let rows: Vec<String> = sql.build_query_scalar().fetch_all(&mut *view.1).await?;
    let result = page(
        &view.2,
        rows.into_iter()
            .map(|json| serde_json::from_str(&json))
            .collect::<std::result::Result<Vec<_>, _>>()?,
        limit,
    );
    finish_read(source, scope, view).await?;
    Ok(result)
}

/// Unique store-scoped accounts, including authors only observed in messages.
/// Consult query_contacts for every name/identifier observation and its source.
pub async fn query_accounts(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: ContactQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<AccountRecord>> {
    validate_contact_query(&query)?;
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let mut sql = sqlx::QueryBuilder::new("SELECT a.id,a.account_key,a.json,(SELECT json_group_array(value) FROM (SELECT DISTINCT json_extract(n.value,'$.value') AS value FROM contact_observations c,json_each(c.json,'$.observation.names') n WHERE c.generation=a.generation AND c.account_id=a.id ORDER BY value LIMIT 16)) AS names,(SELECT COUNT(*) FROM contact_observations c WHERE c.generation=a.generation AND c.account_id=a.id");
    if let Some(partition) = query.partition_id {
        sql.push(" AND c.partition_id=").push_bind(partition);
    }
    sql.push(") AS observations");
    for (role, label) in [("sender", "sent"), ("recipient", "received")] {
        sql.push(",(SELECT COUNT(*) FROM contact_message_parties p JOIN contact_messages m ON m.generation=p.generation AND m.id=p.message_id WHERE p.generation=a.generation AND p.account_id=a.id AND p.role=").push_bind(role);
        if let Some(partition) = query.partition_id {
            sql.push(" AND json_extract(m.json,'$.reference.partition_id')=")
                .push_bind(partition);
        }
        sql.push(") AS ").push(label);
    }
    sql.push(" FROM contact_accounts a WHERE a.generation=")
        .push_bind(view.2.generation.clone());
    if let Some(id) = &query.account_id {
        sql.push(" AND a.id=").push_bind(id);
    }
    if let Some(provider) = &query.provider {
        sql.push(" AND a.provider=").push_bind(provider);
    }
    if let Some(partition) = query.partition_id {
        sql.push(" AND (EXISTS(SELECT 1 FROM contact_observations c WHERE c.generation=a.generation AND c.account_id=a.id AND c.partition_id=").push_bind(partition).push(") OR EXISTS(SELECT 1 FROM contact_message_parties p JOIN contact_messages m ON m.generation=p.generation AND m.id=p.message_id WHERE p.generation=a.generation AND p.account_id=a.id AND json_extract(m.json,'$.reference.partition_id')=").push_bind(partition).push("))");
    }
    if query.search.as_ref().is_some_and(|v| !v.is_empty()) || query.identifier_key.is_some() {
        sql.push(" AND (EXISTS(SELECT 1 FROM contact_observations c WHERE c.generation=a.generation AND c.account_id=a.id");
        contact_filters(&mut sql, &query);
        if let Some(key) = &query.identifier_key {
            sql.push(" AND EXISTS(SELECT 1 FROM contact_identifiers i WHERE i.generation=c.generation AND i.contact_id=c.id AND i.identifier_key=").push_bind(key).push(")");
        }
        sql.push(")");
        if let Some(search) = query
            .search
            .as_ref()
            .filter(|v| !v.is_empty() && query.identifier_key.is_none())
        {
            sql.push(" OR instr(lower(a.local_id),lower(").push_bind(search).push("))>0 OR EXISTS(SELECT 1 FROM json_each(a.json,'$.identifiers') i WHERE instr(lower(coalesce(json_extract(i.value,'$.raw'),'') || ' ' || coalesce(json_extract(i.value,'$.canonical'),'')),lower(").push_bind(search).push("))>0)");
        }
        sql.push(")");
    }
    sql.push(" ORDER BY a.id LIMIT ")
        .push_bind((limit + 1) as i64)
        .push(" OFFSET ")
        .push_bind(query.offset);
    let rows = sql.build().fetch_all(&mut *view.1).await?;
    let rows = rows
        .into_iter()
        .map(|row| {
            Ok(AccountRecord {
                id: row.try_get("id")?,
                account_key: row.try_get("account_key")?,
                recorded_account: serde_json::from_str(row.try_get("json")?)?,
                observed_names: serde_json::from_str(row.try_get("names")?)?,
                contact_observations: row.try_get("observations")?,
                messages_sent: row.try_get("sent")?,
                messages_received: row.try_get("received")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let result = page(&view.2, rows, limit);
    finish_read(source, scope, view).await?;
    Ok(result)
}

fn validate_times(query: &MessageQuery) -> Result<()> {
    ensure!(
        query.account_id.as_ref().is_none_or(|v| v.len() <= 256)
            && query.generation.as_ref().is_none_or(|v| v.len() <= 256),
        "Message filter exceeds limits"
    );
    ensure!(
        query.partition_id.is_none_or(|id| id > 0),
        "Invalid message partition"
    );
    ensure!(
        !matches!((query.start_ms,query.end_ms),(Some(a),Some(b)) if a>=b),
        "Use a nonempty half-open UTC time interval"
    );
    Ok(())
}

/// Message references provide drill-down for every count. Missing timestamps are
/// included without a time filter, and excluded when a UTC interval is selected.
pub async fn query_messages(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: MessageQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<MessageRecord>> {
    validate_times(&query)?;
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let rows: Vec<String> = sqlx::query_scalar("SELECT m.json FROM contact_messages m WHERE m.generation=? AND (? IS NULL OR json_extract(m.json,'$.reference.partition_id')=?) AND (? IS NULL OR EXISTS(SELECT 1 FROM contact_message_parties p WHERE p.generation=m.generation AND p.message_id=m.id AND p.account_id=?)) AND (? IS NULL OR m.utc_ms>=?) AND (? IS NULL OR m.utc_ms<?) ORDER BY m.id LIMIT ? OFFSET ?")
        .bind(&view.2.generation).bind(query.partition_id).bind(query.partition_id).bind(&query.account_id).bind(&query.account_id).bind(query.start_ms).bind(query.start_ms).bind(query.end_ms).bind(query.end_ms).bind((limit+1) as i64).bind(query.offset).fetch_all(&mut *view.1).await?;
    let result = page(
        &view.2,
        rows.into_iter()
            .map(|json| serde_json::from_str(&json))
            .collect::<std::result::Result<Vec<_>, _>>()?,
        limit,
    );
    finish_read(source, scope, view).await?;
    Ok(result)
}

/// One row per conversation, including source reference for canonical drill-down.
pub async fn query_conversations(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: MessageQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<ConversationRecord>> {
    validate_times(&query)?;
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let rows = sqlx::query("SELECT m.conversation_id,m.conversation_kind,COUNT(*) AS messages,MIN(m.utc_ms) AS first_ms,MAX(m.utc_ms) AS last_ms,MIN(m.json) AS sample FROM contact_messages m WHERE m.generation=? AND (? IS NULL OR json_extract(m.json,'$.reference.partition_id')=?) AND (? IS NULL OR EXISTS(SELECT 1 FROM contact_message_parties p WHERE p.generation=m.generation AND p.message_id=m.id AND p.account_id=?)) AND (? IS NULL OR m.utc_ms>=?) AND (? IS NULL OR m.utc_ms<?) GROUP BY m.conversation_id,m.conversation_kind ORDER BY m.conversation_id LIMIT ? OFFSET ?")
        .bind(&view.2.generation).bind(query.partition_id).bind(query.partition_id).bind(&query.account_id).bind(&query.account_id).bind(query.start_ms).bind(query.start_ms).bind(query.end_ms).bind(query.end_ms).bind((limit+1) as i64).bind(query.offset).fetch_all(&mut *view.1).await?;
    let records = rows
        .into_iter()
        .map(|row| {
            Ok(ConversationRecord {
                id: row.try_get("conversation_id")?,
                kind: row.try_get("conversation_kind")?,
                messages: row.try_get("messages")?,
                first_ms: row.try_get("first_ms")?,
                last_ms: row.try_get("last_ms")?,
                reference: serde_json::from_str::<MessageRecord>(row.try_get("sample")?)?.reference,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let result = page(&view.2, records, limit);
    finish_read(source, scope, view).await?;
    Ok(result)
}

/// Group counts target the conversation, never every pair of current members.
/// Each contributing source row is counted once per recorded direct recipient.
pub async fn query_interactions(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: MessageQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<InteractionCount>> {
    validate_times(&query)?;
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let rows = sqlx::query("SELECT m.sender_account,r.account_id AS recipient_account,m.conversation_id,m.conversation_kind,COUNT(DISTINCT m.id) AS messages,MIN(m.utc_ms) AS first_ms,MAX(m.utc_ms) AS last_ms FROM contact_messages m LEFT JOIN contact_message_parties r ON r.generation=m.generation AND r.message_id=m.id AND r.role='recipient' WHERE m.generation=? AND (? IS NULL OR json_extract(m.json,'$.reference.partition_id')=?) AND (? IS NULL OR EXISTS(SELECT 1 FROM contact_message_parties p WHERE p.generation=m.generation AND p.message_id=m.id AND p.account_id=?)) AND (? IS NULL OR m.utc_ms>=?) AND (? IS NULL OR m.utc_ms<?) GROUP BY m.sender_account,r.account_id,m.conversation_id,m.conversation_kind ORDER BY m.conversation_id,m.sender_account,r.account_id LIMIT ? OFFSET ?")
        .bind(&view.2.generation).bind(query.partition_id).bind(query.partition_id).bind(&query.account_id).bind(&query.account_id).bind(query.start_ms).bind(query.start_ms).bind(query.end_ms).bind(query.end_ms).bind((limit+1) as i64).bind(query.offset).fetch_all(&mut *view.1).await?;
    let records = rows
        .into_iter()
        .map(|row| {
            Ok(InteractionCount {
                sender_account: row.try_get("sender_account")?,
                recipient_account: row.try_get("recipient_account")?,
                conversation_id: row.try_get("conversation_id")?,
                conversation_kind: row.try_get("conversation_kind")?,
                messages: row.try_get("messages")?,
                first_ms: row.try_get("first_ms")?,
                last_ms: row.try_get("last_ms")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let result = page(&view.2, records, limit);
    finish_read(source, scope, view).await?;
    Ok(result)
}

/// Read row-specific coverage issues using the same stable paging contract.
pub async fn query_issues(
    source: &SqlitePool,
    path: &Path,
    scope: &Scope,
    query: ContactQuery,
    cancel: Arc<AtomicBool>,
) -> Result<Page<ProjectionIssue>> {
    let limit = page_limit(query.limit, query.offset)?;
    let mut view = read_view(source, path, scope, query.generation.as_deref(), cancel).await?;
    let rows: Vec<String> = sqlx::query_scalar("SELECT json FROM contact_projection_issues WHERE generation=? ORDER BY object_id LIMIT ? OFFSET ?").bind(&view.2.generation).bind((limit+1) as i64).bind(query.offset).fetch_all(&mut *view.1).await?;
    let result = page(
        &view.2,
        rows.into_iter()
            .map(|json| serde_json::from_str(&json))
            .collect::<std::result::Result<Vec<_>, _>>()?,
        limit,
    );
    finish_read(source, scope, view).await?;
    Ok(result)
}

#[cfg(test)]
mod tests;

#[allow(clippy::too_many_arguments)]
async fn project_record(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    generation: &str,
    reference: &RecordReference,
    artifact: i64,
    parser: &str,
    kind: &str,
    raw: &str,
    region: Option<&str>,
) -> Result<(usize, usize)> {
    let json: Value = serde_json::from_str(raw).context("Malformed canonical JSON")?;
    let mut reference = reference.clone();
    reference.path = json
        .pointer("/source/path")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let primary_file = json
        .pointer("/source/files")
        .and_then(Value::as_array)
        .and_then(|files| {
            files
                .iter()
                .find(|f| f.get("role").and_then(Value::as_str) == Some("primary"))
        });
    let native_file = primary_file
        .and_then(|file| file.get("fs_identifier"))
        .and_then(Value::as_u64);
    let primary_path = primary_file
        .and_then(|file| file.get("path"))
        .and_then(Value::as_str);
    let store_identity = if let Some(native) = native_file {
        serde_json::json!(["native_file", native])
    } else if let Some(path) = primary_path
        .or(reference.path.as_deref())
        .filter(|path| !path.starts_with('<'))
    {
        serde_json::json!(["source_path", path])
    } else {
        serde_json::json!(["artifact", artifact])
    };
    let store = digest(
        serde_json::json!([
            reference.source_id,
            reference.evidence_id,
            reference.partition_id,
            store_identity,
            parser
        ])
        .to_string(),
    );
    let mut contacts = 0;
    ensure!(kind == "mobile.communication.message" || json.get("contact_observation").is_some(), "Record has no typed contact observation; re-extract a supported parser or add identity support for this parser");
    if let Some(value) = json.get("contact_observation").filter(|v| !v.is_null()) {
        let mut observation: ContactObservation =
            serde_json::from_value(value.clone()).context("Invalid contact observation")?;
        ensure!(
            observation.schema == CONTACT_SCHEMA
                && observation.names.len() <= 32
                && observation
                    .names
                    .iter()
                    .all(|n| n.value.len() <= 4096 && n.field.len() <= 1024),
            "Unsupported or oversized contact observation"
        );
        observation.account = observation.account.normalize(region)?;
        let account_id = put_account(tx, generation, &store, &observation.account).await?;
        let record = ContactRecord {
            id: digest(
                serde_json::json!([reference.source_id, generation, reference.row_id, "contact"])
                    .to_string(),
            ),
            account_id,
            account_key: account_key(&observation.account),
            observation,
            reference: reference.clone(),
        };
        sqlx::query("INSERT INTO contact_observations(generation,id,account_id,partition_id,json) VALUES(?,?,?,?,?)").bind(generation).bind(&record.id).bind(&record.account_id).bind(reference.partition_id).bind(serde_json::to_string(&record)?).execute(&mut **tx).await?;
        for key in record
            .observation
            .account
            .identifiers
            .iter()
            .filter_map(Identifier::association_key)
            .collect::<BTreeSet<_>>()
        {
            sqlx::query("INSERT INTO contact_identifiers(generation,contact_id,identifier_key) VALUES(?,?,?)").bind(generation).bind(&record.id).bind(key).execute(&mut **tx).await?;
        }
        contacts = 1;
    }
    if kind != "mobile.communication.message" {
        return Ok((contacts, 0));
    }
    let value = json
        .get("communication_identity")
        .context("Message has no typed identity; re-extract a supported parser or add identity support for this parser")?;
    let identity: MessageIdentity =
        serde_json::from_value(value.clone()).context("Invalid message identity")?;
    ensure!(
        identity.schema == MESSAGE_IDENTITY_SCHEMA
            && identity.recipients.len() <= 64
            && identity.conversation_id.len() <= 1024,
        "Unsupported or oversized message identity"
    );
    if !identity.counted_message {
        return Ok((contacts, 0));
    }
    let sender = identity
        .sender
        .map(|account| account.normalize(region))
        .transpose()?;
    let recipients = identity
        .recipients
        .into_iter()
        .map(|a| a.normalize(region))
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        identity.conversation_kind == ConversationKind::Direct || recipients.is_empty(),
        "Group/unknown recipients cannot be inferred from membership"
    );
    let sender_account = if let Some(account) = &sender {
        Some(put_account(tx, generation, &store, account).await?)
    } else {
        None
    };
    let mut recipient_accounts = BTreeSet::new();
    for account in &recipients {
        recipient_accounts.insert(put_account(tx, generation, &store, account).await?);
    }
    let message = MessageRecord {
        id: digest(
            serde_json::json!([reference.source_id, generation, reference.row_id]).to_string(),
        ),
        conversation_id: digest(serde_json::json!([store, identity.conversation_id]).to_string()),
        conversation_kind: identity.conversation_kind,
        sender_account,
        recipient_accounts: recipient_accounts.into_iter().collect(),
        timestamp_ms: json
            .pointer("/timestamps/message/unix_ms")
            .and_then(Value::as_i64),
        native_message_id: identity.native_message_id,
        reference,
    };
    let kind = match message.conversation_kind {
        ConversationKind::Direct => "direct",
        ConversationKind::Group => "group",
        ConversationKind::Unknown => "unknown",
    };
    sqlx::query("INSERT INTO contact_messages(generation,id,conversation_id,conversation_kind,sender_account,utc_ms,json) VALUES(?,?,?,?,?,?,?)").bind(generation).bind(&message.id).bind(&message.conversation_id).bind(kind).bind(&message.sender_account).bind(message.timestamp_ms).bind(serde_json::to_string(&message)?).execute(&mut **tx).await?;
    for (role, account) in message
        .sender_account
        .iter()
        .map(|a| ("sender", a))
        .chain(message.recipient_accounts.iter().map(|a| ("recipient", a)))
    {
        sqlx::query("INSERT INTO contact_message_parties(generation,message_id,role,account_id) VALUES(?,?,?,?)").bind(generation).bind(&message.id).bind(role).bind(account).execute(&mut **tx).await?;
    }
    Ok((contacts, 1))
}
