//! Synthetic lexical-retrieval measurement, with no case data or model calls.
//!
//! Run from the Exhume workspace:
//! `cargo run --release -p exhume_indexer --example retrieval_benchmark -- 50000`
//! Native timings include revision checks, sidecar access, canonical hydration
//! and provenance checks. Bare SQL timings do not include agent/model overhead.
use anyhow::{bail, ensure, Context, Result};
use exhume_indexer::retrieval::{
    self, BuildOptions, Filters, RecordTable, RetrievalPacket, RetrievalRequest, SearchMode,
};
use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};
use std::{
    collections::BTreeSet,
    path::Path,
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};

const NEEDLE: &str = "forensicbenchneedleqxz";
const REPEATS: usize = 5;
const EVIDENCE: i64 = 1;
const PARTITION: i64 = 1;
const PARSER: &str = "synthetic_benchmark_chat";
const KIND: &str = "mobile.communication.message";

fn live() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

fn in_scope(id: i64) -> i64 {
    if id % 5 == 0 {
        id + 1
    } else {
        id
    }
}

async fn populate(
    source: &SqlitePool,
    evidence_directory: &Path,
    records: i64,
) -> Result<BTreeSet<String>> {
    exhume_indexer::ensure_tables(source).await?;
    let path = evidence_directory
        .to_str()
        .context("Synthetic temporary directory is not Unicode")?;
    exhume_indexer::ensure_evidence_row(source, EVIDENCE, path, true).await?;
    for partition in [1i64, 2] {
        sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(?,1,'folder')")
            .bind(partition)
            .execute(source)
            .await?;
        let name = format!("synthetic-store-{partition}.sqlite");
        let file_path = format!("/synthetic/{name}");
        sqlx::query("INSERT INTO system_files(id,evidence_id,partition_id,identifier,absolute_path,name,ftype,size,path_key,metadata) VALUES(?,1,?,?,?,?,'file',0,?,'{}')")
            .bind(partition).bind(partition).bind(partition * 100)
            .bind(&file_path).bind(&name).bind(&file_path)
            .execute(source).await?;
        sqlx::query("INSERT INTO artifacts(id,evidence_id,file_id,partition_id,name,description,parser,tag,category) VALUES(?,1,?,?,'Synthetic chat','Benchmark fixture',?,'benchmark','Other')")
            .bind(partition).bind(partition).bind(partition).bind(PARSER)
            .execute(source).await?;
    }
    let wanted = [17i64, in_scope(records / 2), in_scope(records - 2)];
    let hits = wanted
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    ensure!(hits.len() == 3, "Synthetic hit IDs must be distinct");
    // Two additional matches lie in partition 2, testing filtering as well as
    // citation correctness. All identifiers and content are generated here.
    let ids = format!(
        "{},{},{},100,{}",
        wanted[0],
        wanted[1],
        wanted[2],
        records / 5 * 5
    );
    let sql = format!(
        "WITH RECURSIVE seq(id) AS (SELECT 1 UNION ALL SELECT id+1 FROM seq WHERE id<?1), \
         fixture AS (SELECT id,CASE WHEN id%5=0 THEN 2 ELSE 1 END AS part, \
         CASE WHEN id IN ({ids}) THEN 'Synthetic benchmark record '||id||' contains '||?2||' for citation checks.' \
         ELSE 'Routine generated conversation record '||id||' with no rare search word.' END AS body FROM seq) \
         INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json) \
         SELECT id,1,part,part,part,?3,?4,body,json_object(\
         'schema','chat.v1','platform','synthetic','record_type','message','app',json_object('bundle_id','example.benchmark','label','Synthetic benchmark'),\
         'direction','unknown','state',json_object('read',NULL,'delivered',NULL,'deleted',NULL),'details',json_object(),\
         'body',body,'conversation',json_object('id','benchmark-thread','participants',json_array()),\
         'sender',json_object('id','synthetic-account'),'timestamps',json_object('message',json_object('unix_ms',1700000000000+id)),\
         'attachments',json_array(),'source',json_object('path','/synthetic/messages.sqlite','table','messages','rowid',id)) FROM fixture"
    );
    sqlx::query(&sql)
        .bind(records)
        .bind(NEEDLE)
        .bind(PARSER)
        .bind(KIND)
        .execute(source)
        .await?;
    Ok(hits)
}

async fn sql_count(source: &SqlitePool) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT COUNT(*) FROM artifact_objects WHERE evidence_id=? AND partition_id=? AND parser=? AND kind=? AND text LIKE ?",
    ).bind(EVIDENCE).bind(PARTITION).bind(PARSER).bind(KIND)
        .bind(format!("%{NEEDLE}%")).fetch_one(source).await?)
}

async fn sql_rows(source: &SqlitePool) -> Result<BTreeSet<String>> {
    let rows: Vec<(i64, i64, String)> = sqlx::query_as(
        "SELECT id,partition_id,text FROM artifact_objects WHERE evidence_id=? AND partition_id=? AND parser=? AND kind=? AND text LIKE ? ORDER BY id LIMIT 10",
    ).bind(EVIDENCE).bind(PARTITION).bind(PARSER).bind(KIND)
        .bind(format!("%{NEEDLE}%")).fetch_all(source).await?;
    ensure!(
        rows.iter()
            .all(|(_, partition, text)| *partition == PARTITION && text.contains(NEEDLE)),
        "SQL returned an incorrect synthetic match"
    );
    Ok(rows.into_iter().map(|(id, _, _)| id.to_string()).collect())
}

fn verify_packet(packet: &RetrievalPacket, expected: &BTreeSet<String>) -> Result<()> {
    ensure!(
        packet.evidence_id == EVIDENCE && !packet.truncated,
        "Unexpected retrieval scope or truncation"
    );
    ensure!(
        packet.coverage.tracked_revision && !packet.coverage.stale,
        "Benchmark requires a current tracked publication"
    );
    ensure!(
        packet.passages.iter().all(|p| {
            p.reference.table == RecordTable::ArtifactObjects
                && p.reference.partition_id == PARTITION
                && p.parser == PARSER
                && p.kind == KIND
                && p.text.contains(NEEDLE)
                && p.field == "body"
                && p.file_id.as_deref() == Some("1")
                && p.filesystem_id.as_deref() == Some("100")
        }),
        "Native search returned an incorrect synthetic citation"
    );
    let actual = packet
        .passages
        .iter()
        .map(|p| p.reference.row_id.clone())
        .collect::<BTreeSet<_>>();
    ensure!(
        &actual == expected && packet.passages.len() == expected.len(),
        "Native citations differ from the known synthetic IDs"
    );
    Ok(())
}

fn report(label: &str, samples: &[Duration]) {
    let mut millis = samples
        .iter()
        .map(|d| d.as_secs_f64() * 1000.0)
        .collect::<Vec<_>>();
    millis.sort_by(f64::total_cmp);
    println!(
        "{label}: warm n={}, p50={:.3} ms, range={:.3}–{:.3} ms",
        millis.len(),
        millis[millis.len() / 2],
        millis[0],
        millis[millis.len() - 1]
    );
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<()> {
    let records = std::env::args()
        .nth(1)
        .map(|s| s.parse::<i64>())
        .transpose()?
        .unwrap_or(50_000);
    if !(1_000..=1_999_998).contains(&records) {
        bail!("Record count must be between 1000 and 1999998");
    }
    let directory = tempfile::tempdir()?;
    let evidence_directory = directory.path().join("synthetic-evidence");
    std::fs::create_dir(&evidence_directory)?;
    let source = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(2)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(directory.path().join("synthetic-index.sqlite"))
                .create_if_missing(true),
        )
        .await?;
    let started = Instant::now();
    let expected = populate(&source, &evidence_directory, records).await?;
    println!(
        "Fixture: {records} synthetic artifact records, 2 files, 2 partitions; setup {:.3} ms",
        started.elapsed().as_secs_f64() * 1000.0
    );
    let path = directory.path().join("synthetic-retrieval.sqlite");
    let indexed_records = usize::try_from(records)? + 2;
    let options = BuildOptions {
        max_records: indexed_records,
        max_passages: indexed_records,
        ..Default::default()
    };
    let started = Instant::now();
    let status = retrieval::build(&source, &path, EVIDENCE, &options, live(), None).await?;
    ensure!(
        status.available && !status.partial && !status.stale,
        "Synthetic build did not finish completely"
    );
    println!(
        "Build: {:.3} ms; {} indexed records, {} passages, {} nodes, {} edges",
        started.elapsed().as_secs_f64() * 1000.0,
        status.records,
        status.passages,
        status.nodes,
        status.edges
    );
    let request = RetrievalRequest::Search {
        query: NEEDLE.into(),
        filters: Filters {
            partition_ids: vec![PARTITION],
            parser: Some(PARSER.into()),
            kind: Some(KIND.into()),
            table: Some(RecordTable::ArtifactObjects),
            ..Default::default()
        },
        top_k: 10,
        mode: SearchMode::Keyword,
        embedding: None,
    };
    // Untimed warm-up for each route; every measured route is checked against
    // the same known three matches. FTS and LIKE coincide on this fixture only.
    ensure!(
        sql_count(&source).await? == 3,
        "Scoped LIKE count differs from the fixture"
    );
    ensure!(
        sql_rows(&source).await? == expected,
        "Scoped LIKE rows differ from the fixture"
    );
    verify_packet(
        &retrieval::retrieve(&source, &path, EVIDENCE, &request, live()).await?,
        &expected,
    )?;
    let mut counts = Vec::new();
    let mut rows = Vec::new();
    let mut native = Vec::new();
    for _ in 0..REPEATS {
        let start = Instant::now();
        let count = sql_count(&source).await?;
        counts.push(start.elapsed());
        ensure!(count == 3, "Scoped LIKE count changed");
        let start = Instant::now();
        let actual = sql_rows(&source).await?;
        rows.push(start.elapsed());
        ensure!(actual == expected, "Scoped LIKE rows changed");
        let start = Instant::now();
        let packet = retrieval::retrieve(&source, &path, EVIDENCE, &request, live()).await?;
        native.push(start.elapsed());
        verify_packet(&packet, &expected)?;
    }
    report("Scoped LIKE COUNT(*)", &counts);
    report("Scoped LIKE rows LIMIT 10", &rows);
    report(
        "Native FTS retrieval with canonical/provenance checks",
        &native,
    );
    println!(
        "Build mode: {}",
        if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        }
    );
    println!(
        "Verified citation row IDs: {}",
        expected.into_iter().collect::<Vec<_>>().join(", ")
    );
    println!("These warm lexical measurements exclude model/network latency, embeddings and representative real-case workloads; SQL and native retrieval provide different output guarantees.");
    source.close().await;
    Ok(())
}
