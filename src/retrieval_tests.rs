use super::*;
use serde_json::json;

async fn fixture() -> Result<(SqlitePool, tempfile::TempDir, std::path::PathBuf)> {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    crate::ensure_tables(&pool).await?;
    sqlx::query(
        "INSERT INTO evidence(id,name,type,path) VALUES(7,'Fixture','folder','/synthetic')",
    )
    .execute(&pool)
    .await?;
    for partition in [1i64, 2] {
        sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(?,7,'folder')")
            .bind(partition)
            .execute(&pool)
            .await?;
    }
    sqlx::query("INSERT INTO system_files(id,evidence_id,partition_id,identifier,absolute_path,name,ftype,size,path_key,metadata) VALUES(9007199254740993,7,1,9007199254740995,'/messages.db','messages.db','file',1,'/messages.db','{}')").execute(&pool).await?;
    for (id, partition, body) in [
        (1i64, 1i64, "Discuss the secret meeting at the café"),
        (2, 2, "Another meeting in another partition"),
    ] {
        let value = json!({"schema":"chat.v1","body":body,"conversation":{"id":"3","participants":[{"id":"+123","display_name":"Contact"}]},"sender":{"id":"+123"},"timestamps":{"message":{"unix_ms":123456}},"attachments":[{"filename":"photo.jpg"}],"fvek":"UNINDEXEDCREDENTIALXYZ"});
        sqlx::query("INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,file_id,parser,kind,text,json) VALUES(?,7,?,1,9007199254740993,'test_chat','message',?,?)").bind(id).bind(partition).bind(body).bind(value.to_string()).execute(&pool).await?;
    }
    sqlx::query("INSERT INTO artifact_objects(id,evidence_id,partition_id,artifact_id,parser,kind,text,json) VALUES(3,7,1,1,'ai_specialist','analysis','Fabricated unicorn meeting','{}')").execute(&pool).await?;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("evidence.search.sqlite");
    Ok((pool, dir, path))
}
fn live() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[tokio::test]
async fn untracked_rebuild_requires_upgrade_and_preserves_previous_generation() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let previous = build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    sqlx::query("DROP TRIGGER exhume_publication_artifact_objects_update")
        .execute(&source)
        .await?;
    let error = build(&source, &path, 7, &BuildOptions::default(), live(), None)
        .await
        .unwrap_err();
    assert!(error.to_string().contains("publication tracking"));
    let retained = status(&source, &path, 7).await?;
    assert_eq!(retained.generation, previous.generation);
    assert!(retained.stale);
    crate::publication::ensure_schema(&source).await?;
    assert!(
        build(&source, &path, 7, &BuildOptions::default(), live(), None)
            .await?
            .available
    );
    Ok(())
}
fn search(query: &str, partitions: Vec<i64>) -> RetrievalRequest {
    RetrievalRequest::Search {
        query: query.into(),
        filters: Filters {
            partition_ids: partitions,
            ..Default::default()
        },
        top_k: 20,
        mode: SearchMode::Keyword,
        embedding: None,
    }
}

#[tokio::test]
async fn keyword_search_filters_before_ranking_and_preserves_exact_locators() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let index = build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    assert!(index.available && !index.stale);
    assert_eq!(index.records, 3);
    let packet = retrieve(&source, &path, 7, &search("meeting", vec![1]), live()).await?;
    assert_eq!(packet.passages.len(), 1);
    let hit = &packet.passages[0];
    assert_eq!(hit.reference.row_id, "1");
    assert_eq!(hit.file_id.as_deref(), Some("9007199254740993"));
    assert_eq!(hit.filesystem_id.as_deref(), Some("9007199254740995"));
    assert_eq!(hit.field, "body");
    assert_eq!(packet.nodes[0].id, record_node_id(7, &hit.reference));
    assert!(retrieve(
        &source,
        &path,
        7,
        &search("UNINDEXEDCREDENTIALXYZ", vec![]),
        live()
    )
    .await?
    .passages
    .is_empty());
    assert!(
        retrieve(&source, &path, 7, &search("unicorn", vec![]), live())
            .await?
            .passages
            .is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn graph_is_source_backed_and_partition_scoped() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let packet = retrieve(&source, &path, 7, &search("café", vec![1]), live()).await?;
    let graph = retrieve(
        &source,
        &path,
        7,
        &RetrievalRequest::Traverse {
            seed_ids: vec![packet.nodes[0].id.clone()],
            filters: Filters {
                partition_ids: vec![1],
                ..Default::default()
            },
            hops: 2,
            max_nodes: 100,
        },
        live(),
    )
    .await?;
    assert!(graph.nodes.iter().any(|n| n.kind == "account"));
    assert!(graph.nodes.iter().any(|n| n.kind == "identifier"));
    assert!(graph.nodes.iter().all(|n| n.reference.partition_id == 1));
    assert!(graph
        .edges
        .iter()
        .all(|e| e.reference.partition_id == 1 && e.reference.row_id == "1"));
    assert!(graph.edges.iter().any(|e| e.relation == "recorded_sender"));
    assert!(graph.nodes.iter().all(|n| n.kind != "person"));
    Ok(())
}

#[tokio::test]
async fn cancellation_keeps_previous_generation_and_source_changes_stale_it() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let first = build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let cancelled = Arc::new(AtomicBool::new(true));
    assert!(
        build(&source, &path, 7, &BuildOptions::default(), cancelled, None)
            .await
            .is_err()
    );
    assert_eq!(
        status(&source, &path, 7).await?.generation,
        first.generation
    );
    sqlx::query("UPDATE artifact_objects SET text='changed' WHERE id=1")
        .execute(&source)
        .await?;
    assert!(status(&source, &path, 7).await?.stale);
    assert!(
        retrieve(&source, &path, 7, &search("meeting", vec![]), live())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn vector_profiles_validate_dimensions_and_report_incomplete_coverage() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let batch = embedding_inputs(&source, &path, 7, "local:test:model-v1", 1).await?;
    assert_eq!(batch.inputs.len(), 1);
    store_embeddings(
        &source,
        &path,
        7,
        &batch.generation,
        "local:test:model-v1",
        &[EmbeddingValue {
            passage_id: batch.inputs[0].passage_id.clone(),
            vector: vec![1.0, 0.0],
        }],
    )
    .await?;
    let state = status(&source, &path, 7).await?;
    assert_eq!(state.embedding_coverage[0].embedded, 1);
    assert!(!state.embedding_coverage[0].complete);
    let request = RetrievalRequest::Search {
        query: String::new(),
        filters: Filters::default(),
        top_k: 5,
        mode: SearchMode::Semantic,
        embedding: Some(QueryEmbedding {
            profile: "local:test:model-v1".into(),
            vector: vec![1.0, 0.0],
        }),
    };
    let packet = retrieve(&source, &path, 7, &request, live()).await?;
    assert_eq!(packet.passages.len(), 1);
    assert!(packet.truncated);
    assert!(packet
        .limitations
        .iter()
        .any(|s| s.contains("Semantic profile covers")));
    let wrong = RetrievalRequest::Search {
        query: String::new(),
        filters: Filters::default(),
        top_k: 5,
        mode: SearchMode::Semantic,
        embedding: Some(QueryEmbedding {
            profile: "local:test:model-v1".into(),
            vector: vec![1.0, 0.0, 0.0],
        }),
    };
    assert!(retrieve(&source, &path, 7, &wrong, live()).await.is_err());
    assert!(store_embeddings(
        &source,
        &path,
        7,
        &batch.generation,
        "local:test:model-v1",
        &[EmbeddingValue {
            passage_id: batch.inputs[0].passage_id.clone(),
            vector: vec![f32::NAN, 0.0]
        }]
    )
    .await
    .is_err());
    Ok(())
}

#[tokio::test]
async fn canonical_native_records_and_aggregates_do_not_need_search_index() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let records = retrieve(
        &source,
        &path,
        7,
        &RetrievalRequest::Records {
            references: vec![RecordLocator {
                table: RecordTable::ArtifactObjects,
                row_id: "1".into(),
                partition_id: 1,
            }],
            filters: Filters::default(),
        },
        live(),
    )
    .await?;
    assert_eq!(records.passages.len(), 1);
    assert!(!records.coverage.available);
    let count = retrieve(
        &source,
        &path,
        7,
        &RetrievalRequest::Aggregate {
            filters: Filters {
                partition_ids: vec![1],
                ..Default::default()
            },
            group_by: AggregateBy::Parser,
        },
        live(),
    )
    .await?;
    assert_eq!(count.aggregates.len(), 1);
    assert_eq!(count.aggregates[0].label, "test_chat");
    assert_eq!(count.aggregates[0].count, "1");
    let foreign = RetrievalRequest::Records {
        references: vec![RecordLocator {
            table: RecordTable::ArtifactObjects,
            row_id: "1".into(),
            partition_id: 2,
        }],
        filters: Filters::default(),
    };
    assert!(retrieve(&source, &path, 7, &foreign, live()).await.is_err());
    assert!(!path.exists());
    Ok(())
}

#[tokio::test]
async fn bounded_build_reports_partial_and_utf8_chunks_round_trip() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let partial = build(
        &source,
        &path,
        7,
        &BuildOptions {
            max_records: 1,
            ..Default::default()
        },
        live(),
        None,
    )
    .await?;
    assert!(partial.partial);
    assert_eq!(partial.records, 1);
    let body = "café ".repeat(800);
    let value = json!({"schema":"chat.v1","body":body});
    sqlx::query("UPDATE artifact_objects SET text=?,json=? WHERE id=1")
        .bind(&body)
        .bind(value.to_string())
        .execute(&source)
        .await?;
    build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let packet = retrieve(&source, &path, 7, &search("café", vec![1]), live()).await?;
    let mut passages = packet.passages;
    passages.sort_by_key(|p| p.start_byte);
    assert_eq!(
        passages.into_iter().map(|p| p.text).collect::<String>(),
        body
    );
    Ok(())
}

#[tokio::test]
async fn corrupted_sidecar_cannot_supply_graph_claims_or_embedding_text() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let hit = retrieve(&source, &path, 7, &search("café", vec![1]), live()).await?;
    let derived = sidecar(&path, true).await?;
    sqlx::query("UPDATE search_nodes SET label='Invented person' WHERE kind='account'")
        .execute(&derived)
        .await?;
    let graph = RetrievalRequest::Traverse {
        seed_ids: vec![hit.nodes[0].id.clone()],
        filters: Filters {
            partition_ids: vec![1],
            ..Default::default()
        },
        hops: 2,
        max_nodes: 100,
    };
    assert!(retrieve(&source, &path, 7, &graph, live()).await.is_err());
    sqlx::query("UPDATE search_passages SET text='Forged text for embedding' WHERE record_table='artifact_objects'").execute(&derived).await?;
    assert!(embedding_inputs(&source, &path, 7, "local:test", 20)
        .await
        .is_err());
    derived.close().await;
    Ok(())
}

#[tokio::test]
async fn unchanged_passage_vectors_survive_a_rebuild_and_partial_json_is_reported() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    let batch = embedding_inputs(&source, &path, 7, "local:test", 1).await?;
    store_embeddings(
        &source,
        &path,
        7,
        &batch.generation,
        "local:test",
        &[EmbeddingValue {
            passage_id: batch.inputs[0].passage_id.clone(),
            vector: vec![1.0, 0.0],
        }],
    )
    .await?;
    sqlx::query("UPDATE artifact_objects SET json='malformed' WHERE id=2")
        .execute(&source)
        .await?;
    let state = build(&source, &path, 7, &BuildOptions::default(), live(), None).await?;
    assert!(state.partial);
    assert!(state.limitations.iter().any(|s| s.contains("Malformed")));
    assert_eq!(state.embedding_coverage[0].embedded, 1);
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn hardlinked_sidecar_targets_cannot_modify_canonical_evidence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let original = dir.path().join("evidence.sqlite");
    let alias = dir.path().join("alias.sqlite");
    let source = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&original)
                .create_if_missing(true),
        )
        .await?;
    crate::ensure_tables(&source).await?;
    std::fs::hard_link(&original, &alias)?;
    let result = build(&source, &alias, 7, &BuildOptions::default(), live(), None).await;
    assert!(result.unwrap_err().to_string().contains("alias"));
    let vectors = store_embeddings(
        &source,
        &alias,
        7,
        "generation",
        "profile",
        &[EmbeddingValue {
            passage_id: "0".repeat(64),
            vector: vec![1.0],
        }],
    )
    .await;
    assert!(vectors.unwrap_err().to_string().contains("alias"));
    let wrote: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='search_generations')",
    )
    .fetch_one(&source)
    .await?;
    assert!(!wrote);
    Ok(())
}
