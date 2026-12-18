//! Transactional invalidation tokens for derived evidence projections.
//!
//! Canonical writes advance one compact database-wide counter. A global counter
//! also invalidates cached source admission when a foreign or null evidence ID is
//! inserted. Agent conversations and other consumer-owned audit tables do not
//! participate. Tokens identify publications, not acquisition/content hashes.
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{sqlite::SqliteRow, Row, SqliteConnection, SqlitePool, TypeInfo, ValueRef};

const TABLES: &[&str] = &[
    "evidence",
    "partitions",
    "system_files",
    "artifacts",
    "artifact_objects",
    "timeline_events",
    "artifact_attachment_refs",
    "index_runs",
    "index_inventory",
    "index_issues",
];
const OPERATIONS: &[&str] = &["INSERT", "UPDATE", "DELETE"];
const CHUNK_BYTES: i64 = 64 * 1024;
const PAGE_ROWS: i64 = 8;
const SMALL_ROW_BYTES: i64 = 1024 * 1024;

/// A revision usable for stale-result checks. Legacy fingerprints require a full
/// read-only canonical scan; upgrading through `ensure_tables` makes reads O(1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Revision {
    pub token: String,
    pub tracked: bool,
}

fn trigger_name(table: &str, operation: &str) -> String {
    format!(
        "exhume_publication_{table}_{}",
        operation.to_ascii_lowercase()
    )
}

fn trigger_sql(table: &str, operation: &str) -> String {
    format!(
        "CREATE TRIGGER {} AFTER {operation} ON {table} BEGIN \
         UPDATE index_publications SET revision=revision+1 WHERE id=1; END",
        trigger_name(table, operation)
    )
}

fn normalized_sql(sql: &str) -> String {
    sql.trim()
        .trim_end_matches(';')
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

async fn canonical_tables(connection: &mut SqliteConnection) -> Result<Vec<(String, String)>> {
    let rows = sqlx::query_as::<_, (String, String)>(
        "SELECT name,CASE WHEN length(CAST(sql AS BLOB))<=1048576 THEN sql ELSE NULL END \
         FROM sqlite_master WHERE type='table' AND name IN \
         ('evidence','partitions','system_files','artifacts','artifact_objects',\
          'timeline_events','artifact_attachment_refs','index_runs','index_inventory','index_issues') \
         ORDER BY name",
    )
    .fetch_all(connection)
    .await?;
    Ok(rows)
}

/// Install tracking only on a writable indexer connection, atomically with all
/// triggers. Existing content is the initial publication; repaired/missing
/// triggers rotate the epoch because intervening writes might not be tracked.
pub async fn ensure_schema(pool: &SqlitePool) -> std::result::Result<(), sqlx::Error> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS index_publications(\
         id INTEGER PRIMARY KEY CHECK(id=1),version INTEGER NOT NULL CHECK(version=1),\
         epoch TEXT NOT NULL,revision INTEGER NOT NULL DEFAULT 0 \
         CHECK(typeof(revision)='integer' AND revision>=0))",
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query("INSERT OR IGNORE INTO index_publications(id,version,epoch,revision) VALUES(1,1,lower(hex(randomblob(16))),0)")
        .execute(&mut *tx).await?;
    let version: i64 = sqlx::query_scalar("SELECT version FROM index_publications WHERE id=1")
        .fetch_one(&mut *tx)
        .await?;
    if version != 1 {
        return Err(sqlx::Error::Protocol(
            "unsupported publication tracking schema".into(),
        ));
    }
    let mut repaired = false;
    for table in TABLES {
        let exists: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        )
        .bind(table)
        .fetch_one(&mut *tx)
        .await?;
        if !exists {
            continue;
        }
        for operation in OPERATIONS {
            let name = trigger_name(table, operation);
            let expected = trigger_sql(table, operation);
            let actual: Option<String> =
                sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?")
                    .bind(&name)
                    .fetch_optional(&mut *tx)
                    .await?;
            if actual.as_deref().map(normalized_sql) != Some(normalized_sql(&expected)) {
                sqlx::query(&format!("DROP TRIGGER IF EXISTS {name}"))
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(&expected).execute(&mut *tx).await?;
                repaired = true;
            }
        }
    }
    if repaired {
        sqlx::query("UPDATE index_publications SET epoch=lower(hex(randomblob(16))) WHERE id=1")
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

/// Return an opaque content-publication token. No writes or migration are
/// attempted. `legacy-v1:` tokens are full content digests; `tracked-v1:` tokens
/// use transactional tracking. Evidence IDs namespace a global publication.
pub async fn revision(pool: &SqlitePool, evidence_id: i64) -> Result<String> {
    Ok(state(pool, evidence_id).await?.token)
}

/// Inspect tracking and revision in one SQLite read snapshot. Missing/modified
/// triggers fall back to content hashing, never a false tracked cache hit.
pub async fn state(pool: &SqlitePool, evidence_id: i64) -> Result<Revision> {
    let mut tx = pool.begin().await?;
    let tables = canonical_tables(&mut tx).await?;
    let present: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='index_publications')",
    )
    .fetch_one(&mut *tx)
    .await?;
    if present {
        let stored = sqlx::query_as::<_, (i64, String, i64)>(
            "SELECT version,epoch,revision FROM index_publications WHERE id=1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        if let Some((1, epoch, counter)) = stored {
            let mut valid =
                counter >= 0 && epoch.len() == 32 && epoch.bytes().all(|b| b.is_ascii_hexdigit());
            let names = TABLES
                .iter()
                .flat_map(|table| {
                    OPERATIONS
                        .iter()
                        .map(move |operation| format!("'{}'", trigger_name(table, operation)))
                })
                .collect::<Vec<_>>()
                .join(",");
            let triggers = sqlx::query_as::<_, (String, String)>(&format!(
                "SELECT name,CASE WHEN length(CAST(sql AS BLOB))<=4096 THEN sql ELSE '' END \
                 FROM sqlite_master WHERE type='trigger' AND name IN ({names})",
            ))
            .fetch_all(&mut *tx)
            .await?;
            for (table, _) in &tables {
                for operation in OPERATIONS {
                    let name = trigger_name(table, operation);
                    let expected = normalized_sql(&trigger_sql(table, operation));
                    valid &= triggers
                        .iter()
                        .any(|(n, sql)| n == &name && normalized_sql(sql) == expected);
                }
            }
            if valid {
                let mut schema_hash = Sha256::new();
                for (table, schema) in &tables {
                    hash_bytes(&mut schema_hash, table.as_bytes());
                    hash_bytes(&mut schema_hash, schema.as_bytes());
                }
                let schema = hex::encode(schema_hash.finalize());
                tx.commit().await?;
                return Ok(Revision {
                    token: format!("tracked-v1:{epoch}:{counter}:{schema}:{evidence_id}"),
                    tracked: true,
                });
            }
        }
    }
    let digest = legacy_digest(&mut tx, &tables).await?;
    tx.commit().await?;
    Ok(Revision {
        token: format!("legacy-v1:{digest}:{evidence_id}"),
        tracked: false,
    })
}

fn hash_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_le_bytes());
    hash.update(bytes);
}

fn quoted(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn hash_cell(hash: &mut Sha256, row: &SqliteRow, index: usize) -> Result<()> {
    let value = row.try_get_raw(index)?;
    if value.is_null() {
        hash_bytes(hash, b"null");
        return Ok(());
    }
    match value.type_info().name() {
        "INTEGER" | "BOOLEAN" => {
            hash_bytes(hash, b"integer");
            hash_bytes(hash, &row.try_get_unchecked::<i64, _>(index)?.to_le_bytes());
        }
        "REAL" => {
            hash_bytes(hash, b"real");
            hash_bytes(
                hash,
                &row.try_get_unchecked::<f64, _>(index)?
                    .to_bits()
                    .to_le_bytes(),
            );
        }
        "TEXT" => {
            hash_bytes(hash, b"text");
            hash_bytes(hash, row.try_get_unchecked::<&str, _>(index)?.as_bytes());
        }
        "BLOB" => {
            hash_bytes(hash, b"blob");
            hash_bytes(hash, row.try_get_unchecked::<&[u8], _>(index)?);
        }
        kind => bail!("Unsupported SQLite storage type {kind} in legacy publication scan"),
    }
    Ok(())
}

async fn hash_large_row(
    connection: &mut SqliteConnection,
    hash: &mut Sha256,
    table: &str,
    columns: &[String],
    rowid: i64,
) -> Result<()> {
    for column in columns {
        let column = quoted(column);
        let (kind, length): (String, Option<i64>) = sqlx::query_as(&format!(
            "SELECT typeof({column}),length(CAST({column} AS BLOB)) FROM {table} WHERE rowid=?"
        ))
        .bind(rowid)
        .fetch_one(&mut *connection)
        .await?;
        if kind == "text" || kind == "blob" {
            let length = length.context("Missing length in legacy publication scan")?;
            let length = u64::try_from(length).context("Invalid legacy field length")?;
            hash_bytes(hash, kind.as_bytes());
            hash.update(length.to_le_bytes());
            let mut offset = 0i64;
            while u64::try_from(offset)? < length {
                let bytes: Vec<u8> = sqlx::query_scalar(&format!(
                    "SELECT substr(CAST({column} AS BLOB),?,?) FROM {table} WHERE rowid=?"
                ))
                .bind(
                    offset
                        .checked_add(1)
                        .context("Legacy field offset overflow")?,
                )
                .bind(CHUNK_BYTES)
                .bind(rowid)
                .fetch_one(&mut *connection)
                .await?;
                if bytes.is_empty() {
                    bail!("Truncated legacy field during publication scan");
                }
                offset = offset
                    .checked_add(i64::try_from(bytes.len())?)
                    .context("Legacy field offset overflow")?;
                hash.update(&bytes);
            }
        } else {
            let row = sqlx::query(&format!("SELECT {column} FROM {table} WHERE rowid=?"))
                .bind(rowid)
                .fetch_one(&mut *connection)
                .await?;
            hash_cell(hash, &row, 0)?;
        }
    }
    Ok(())
}

async fn legacy_digest(
    connection: &mut SqliteConnection,
    tables: &[(String, String)],
) -> Result<String> {
    let mut hash = Sha256::new();
    hash_bytes(&mut hash, b"exhume-legacy-publication-v1");
    for (table, schema) in tables {
        hash_bytes(&mut hash, table.as_bytes());
        hash_bytes(&mut hash, schema.as_bytes());
        let info = sqlx::query(&format!("PRAGMA table_info({table})"))
            .fetch_all(&mut *connection)
            .await?;
        let columns = info
            .iter()
            .map(|r| r.try_get::<String, _>("name"))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let sizes = columns
            .iter()
            .map(|c| format!("coalesce(length(CAST({} AS BLOB)),0)", quoted(c)))
            .collect::<Vec<_>>()
            .join("+");
        if sizes.is_empty() {
            bail!("Canonical table {table} has no columns");
        }
        let mut next = Some(i64::MIN);
        while let Some(first) = next {
            // Sizes are inspected before loading cells. Large rows are streamed
            // in 64-KiB field slices; ordinary pages consume at most 8 MiB.
            let page: Vec<(i64, i64)> = sqlx::query_as(&format!(
                "SELECT rowid,{sizes} FROM {table} WHERE rowid>=? ORDER BY rowid LIMIT ?"
            ))
            .bind(first)
            .bind(PAGE_ROWS)
            .fetch_all(&mut *connection)
            .await?;
            if page.is_empty() {
                break;
            }
            for (rowid, size) in &page {
                hash_bytes(&mut hash, &rowid.to_le_bytes());
                if *size > SMALL_ROW_BYTES {
                    hash_large_row(connection, &mut hash, table, &columns, *rowid).await?;
                } else {
                    let row = sqlx::query(&format!("SELECT * FROM {table} WHERE rowid=?"))
                        .bind(rowid)
                        .fetch_one(&mut *connection)
                        .await?;
                    for i in 0..row.columns().len() {
                        hash_cell(&mut hash, &row, i)?;
                    }
                }
            }
            next = page.last().and_then(|(id, _)| id.checked_add(1));
        }
    }
    Ok(hex::encode(hash.finalize()))
}

/// Reject output aliases before opening a rebuildable projection for writes.
pub(crate) async fn validate_projection_target(
    source: &SqlitePool,
    path: &std::path::Path,
) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let databases: Vec<(i64, String, String)> = sqlx::query_as("PRAGMA database_list")
        .fetch_all(source)
        .await?;
    if let Some((_, _, name)) = databases.iter().find(|(_, n, _)| n == "main") {
        if !name.is_empty() {
            let original = std::path::Path::new(name);
            let same_path = original.canonicalize()? == path.canonicalize()?;
            let same_file = same_file::is_same_file(original, path)?;
            if same_path || same_file {
                bail!("Derived sidecar must not alias the canonical index");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqlitePoolOptions;

    async fn fixture(tracked: bool) -> Result<SqlitePool> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        for table in [
            "system_files",
            "artifact_objects",
            "timeline_events",
            "artifact_attachment_refs",
        ] {
            sqlx::query(&format!(
                "CREATE TABLE {table}(id INTEGER PRIMARY KEY,evidence_id INTEGER,text TEXT,amount REAL,payload BLOB)"
            )).execute(&pool).await?;
        }
        if tracked {
            ensure_schema(&pool).await?;
        }
        Ok(pool)
    }

    #[tokio::test]
    async fn every_canonical_write_invalidates_the_publication() -> Result<()> {
        let pool = fixture(true).await?;
        let mut previous = state(&pool, 1).await?;
        assert!(previous.tracked);
        for table in [
            "system_files",
            "artifact_objects",
            "timeline_events",
            "artifact_attachment_refs",
        ] {
            for statement in [
                format!("INSERT INTO {table}(id,evidence_id,text) VALUES(1,1,'original')"),
                format!("UPDATE {table} SET text='changed' WHERE id=1"),
                format!("DELETE FROM {table} WHERE id=1"),
            ] {
                sqlx::query(&statement).execute(&pool).await?;
                let current = state(&pool, 1).await?;
                assert!(current.tracked);
                assert_ne!(previous.token, current.token, "{statement}");
                previous = current;
            }
        }
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM index_publications")
            .fetch_one(&pool)
            .await?;
        assert_eq!(rows, 1, "tracking storage must stay compact");
        Ok(())
    }

    #[tokio::test]
    async fn rollback_restores_rows_and_publication_together() -> Result<()> {
        let pool = fixture(true).await?;
        let before = revision(&pool, 1).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("INSERT INTO artifact_objects(id,evidence_id,text) VALUES(1,1,'discarded')")
            .execute(&mut *tx)
            .await?;
        let during: i64 = sqlx::query_scalar("SELECT revision FROM index_publications WHERE id=1")
            .fetch_one(&mut *tx)
            .await?;
        assert_eq!(during, 1);
        tx.rollback().await?;
        assert_eq!(before, revision(&pool, 1).await?);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_objects")
            .fetch_one(&pool)
            .await?;
        assert_eq!(rows, 0);
        Ok(())
    }

    #[tokio::test]
    async fn foreign_and_null_scope_writes_invalidate_cached_admission() -> Result<()> {
        let pool = fixture(true).await?;
        let mut previous = revision(&pool, 1).await?;
        for evidence in [Some(99i64), None] {
            sqlx::query("INSERT INTO artifact_objects(evidence_id,text) VALUES(?,'foreign')")
                .bind(evidence)
                .execute(&pool)
                .await?;
            let current = revision(&pool, 1).await?;
            assert_ne!(previous, current);
            previous = current;
        }
        sqlx::query("UPDATE artifact_objects SET evidence_id=2 WHERE evidence_id=99")
            .execute(&pool)
            .await?;
        assert_ne!(previous, revision(&pool, 1).await?);
        Ok(())
    }

    #[tokio::test]
    async fn initialization_and_agent_audit_writes_do_not_change_tokens() -> Result<()> {
        let pool = fixture(true).await?;
        let before = revision(&pool, 1).await?;
        ensure_schema(&pool).await?;
        sqlx::raw_sql("CREATE TABLE agent_audit(id INTEGER PRIMARY KEY,body TEXT); INSERT INTO agent_audit(body) VALUES('private conversation');")
            .execute(&pool).await?;
        assert_eq!(before, revision(&pool, 1).await?);
        Ok(())
    }

    #[tokio::test]
    async fn missing_tracking_is_detected_and_repaired_with_a_new_epoch() -> Result<()> {
        let pool = fixture(true).await?;
        let before = state(&pool, 1).await?;
        sqlx::query("DROP TRIGGER exhume_publication_artifact_objects_update")
            .execute(&pool)
            .await?;
        assert!(!state(&pool, 1).await?.tracked);
        ensure_schema(&pool).await?;
        let repaired = state(&pool, 1).await?;
        assert!(repaired.tracked);
        assert_ne!(before, repaired);
        sqlx::raw_sql("DROP TRIGGER exhume_publication_artifact_objects_update; CREATE TRIGGER exhume_publication_artifact_objects_update AFTER UPDATE ON artifact_objects BEGIN SELECT 1; END;")
            .execute(&pool).await?;
        assert!(!state(&pool, 1).await?.tracked);
        ensure_schema(&pool).await?;
        assert!(state(&pool, 1).await?.tracked);
        sqlx::query("DROP TABLE timeline_events")
            .execute(&pool)
            .await?;
        assert_ne!(repaired.token, revision(&pool, 1).await?);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_read_only_fingerprint_detects_updates_and_deletes() -> Result<()> {
        let pool = fixture(false).await?;
        sqlx::query("INSERT INTO artifact_objects(id,evidence_id,text,amount,payload) VALUES(1,1,'before',?,?)")
            .bind(1.234567890123456_f64).bind(vec![0u8, 255, 17]).execute(&pool).await?;
        sqlx::query("PRAGMA query_only=ON").execute(&pool).await?;
        let before = state(&pool, 1).await?;
        assert!(!before.tracked);
        assert_eq!(before, state(&pool, 1).await?);
        let tracking_tables: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sqlite_master WHERE name='index_publications'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(tracking_tables, 0);
        sqlx::query("PRAGMA query_only=OFF").execute(&pool).await?;
        sqlx::query("UPDATE artifact_objects SET amount=? WHERE id=1")
            .bind(1.2345678901234562_f64)
            .execute(&pool)
            .await?;
        let changed = revision(&pool, 1).await?;
        assert_ne!(
            before.token, changed,
            "preserve precise floating-point differences"
        );
        sqlx::query("DELETE FROM artifact_objects WHERE id=1")
            .execute(&pool)
            .await?;
        assert_ne!(changed, revision(&pool, 1).await?);
        ensure_schema(&pool).await?;
        assert!(state(&pool, 1).await?.tracked);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_large_fields_are_hashed_beyond_the_first_chunk() -> Result<()> {
        let pool = fixture(false).await?;
        let text = "a".repeat(usize::try_from(SMALL_ROW_BYTES)? + 100);
        sqlx::query("INSERT INTO artifact_objects(id,evidence_id,text) VALUES(1,1,?)")
            .bind(&text)
            .execute(&pool)
            .await?;
        let before = revision(&pool, 1).await?;
        sqlx::query("UPDATE artifact_objects SET text=? WHERE id=1")
            .bind(format!("{}b", &text[..text.len() - 1]))
            .execute(&pool)
            .await?;
        assert_ne!(before, revision(&pool, 1).await?);
        Ok(())
    }

    #[tokio::test]
    async fn counter_exhaustion_aborts_the_canonical_write() -> Result<()> {
        let pool = fixture(true).await?;
        sqlx::query("UPDATE index_publications SET revision=? WHERE id=1")
            .bind(i64::MAX)
            .execute(&pool)
            .await?;
        let before = revision(&pool, 1).await?;
        let result =
            sqlx::query("INSERT INTO artifact_objects(id,evidence_id,text) VALUES(1,1,'overflow')")
                .execute(&pool)
                .await;
        assert!(result.is_err());
        assert_eq!(before, revision(&pool, 1).await?);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM artifact_objects")
            .fetch_one(&pool)
            .await?;
        assert_eq!(rows, 0);
        Ok(())
    }
}
