use super::*;
use exhume_artefacts::core::identity::{IdentifierNamespace, NormalizationStatus};
use exhume_artefacts::{parsers::build_registry, run_parser_by_name, ObjectParsed, ParserInput};
use serde_json::json;

fn live() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
fn scope() -> Scope {
    Scope {
        source_id: "lab-source-A".into(),
        evidence_id: 7,
    }
}

async fn fixture() -> Result<(SqlitePool, tempfile::TempDir, std::path::PathBuf)> {
    let source = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await?;
    crate::ensure_tables(&source).await?;
    sqlx::query(
        "INSERT INTO evidence(id,name,type,path) VALUES(7,'Fixture','folder','/synthetic')",
    )
    .execute(&source)
    .await?;
    sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(1,7,'folder')")
        .execute(&source)
        .await?;
    let dir = tempfile::tempdir()?;
    let signal = dir.path().join("db.sqlite");
    let db = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&signal)
                .create_if_missing(true),
        )
        .await?;
    sqlx::raw_sql(include_str!("../recovery/fixtures/schema.sql"))
        .execute(&db)
        .await?;
    sqlx::raw_sql(r#"
INSERT INTO conversations VALUES('no-messages','{"name":"Unmessaged","e164":"+32 475 12 34 56"}','private','cccccccc-0000-4000-8000-000000000003');
INSERT INTO conversations VALUES('group','{"name":"Team","membersV2":[{"aci":"aaaaaaaa-0000-4000-8000-000000000001"},{"aci":"bbbbbbbb-0000-4000-8000-000000000002"}]}','group',NULL);
INSERT INTO messages VALUES('g1','incoming','group','{}','Group message',1700000003000,0,'bbbbbbbb-0000-4000-8000-000000000002');
INSERT INTO messages VALUES('g2','incoming','group','{}','Unknown group author',NULL,0,NULL);
INSERT INTO messages VALUES('out','outgoing','peer','{}','Outgoing',1700000004000,0,NULL);
INSERT INTO messages VALUES('reaction','incoming','peer','{"reaction":{"emoji":"yes"}}',NULL,1700000005000,0,'bbbbbbbb-0000-4000-8000-000000000002');
"#).execute(&db).await?;
    db.close().await;
    let mut objects = Vec::new();
    run_parser_by_name(
        &build_registry(),
        "desktop_signal",
        ParserInput::Path(signal),
        &mut |o| {
            objects.push(o);
            Ok(())
        },
    )?;
    insert(&source, 1, &objects).await?;
    let path = dir.path().join("contacts.sqlite");
    Ok((source, dir, path))
}

async fn insert(source: &SqlitePool, artifact: i64, objects: &[ObjectParsed]) -> Result<()> {
    for object in objects {
        sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,text,json) VALUES(7,1,?,?,?,?,?)")
            .bind(artifact).bind(object.parser).bind(object.kind).bind(&object.text).bind(object.json.to_string()).execute(source).await?;
    }
    Ok(())
}

#[tokio::test]
async fn signal_contacts_counts_and_provenance_survive_rebuild_without_graph_cliques() -> Result<()>
{
    let (source, _dir, path) = fixture().await?;
    let first = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert!(!first.partial, "{first:?}");
    assert_eq!(first.contacts, 3);
    assert_eq!(first.counted_messages, 6);
    let contacts =
        query_contacts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    let unmessaged = contacts
        .rows
        .iter()
        .find(|r| r.observation.names.iter().any(|n| n.value == "Unmessaged"))
        .context("unmessaged contact missing")?;
    assert!(unmessaged
        .observation
        .account
        .identifiers
        .iter()
        .any(|id| id.canonical.as_deref() == Some("+32475123456")));
    assert_eq!(unmessaged.reference.table, "artifact_objects");
    assert_eq!(unmessaged.reference.generation, first.source_revision);
    assert!(unmessaged
        .reference
        .path
        .as_deref()
        .is_some_and(|p| p.ends_with("db.sqlite")));
    let empty = query_messages(
        &source,
        &path,
        &scope(),
        MessageQuery {
            account_id: Some(unmessaged.account_id.clone()),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert!(empty.rows.is_empty());
    let accounts =
        query_accounts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(accounts.rows.len(), 3);
    assert!(accounts.rows.iter().any(|a| a.id == unmessaged.account_id
        && a.messages_sent == 0
        && a.messages_received == 0));
    let counts =
        query_interactions(&source, &path, &scope(), MessageQuery::default(), live()).await?;
    assert_eq!(counts.rows.iter().map(|r| r.messages).sum::<i64>(), 6);
    let group: Vec<_> = counts
        .rows
        .iter()
        .filter(|r| r.conversation_kind == "group")
        .collect();
    assert_eq!(group.iter().map(|r| r.messages).sum::<i64>(), 2);
    assert!(group.iter().all(|r| r.recipient_account.is_none()));
    assert!(group.iter().any(|r| r.sender_account.is_none()));
    let timed = query_messages(
        &source,
        &path,
        &scope(),
        MessageQuery {
            start_ms: Some(1700000000000),
            end_ms: Some(1700000004000),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_eq!(timed.rows.len(), 4);
    let repeated = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert_eq!(first.generation, repeated.generation);
    assert_eq!(repeated.counted_messages, 6);
    let again = query_contacts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(
        contacts.rows.iter().map(|r| &r.id).collect::<Vec<_>>(),
        again.rows.iter().map(|r| &r.id).collect::<Vec<_>>()
    );
    let before_accounts =
        query_accounts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    sqlx::query("UPDATE artifact_objects SET artifact_id=artifact_id+100")
        .execute(&source)
        .await?;
    build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    let after_accounts =
        query_accounts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(
        before_accounts
            .rows
            .iter()
            .map(|r| &r.id)
            .collect::<Vec<_>>(),
        after_accounts
            .rows
            .iter()
            .map(|r| &r.id)
            .collect::<Vec<_>>()
    );
    Ok(())
}

#[tokio::test]
async fn scope_staleness_cancellation_and_page_limits_are_enforced() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let original = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    let page = query_contacts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            limit: 1,
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert!(page.has_more);
    let cancel = Arc::new(AtomicBool::new(true));
    assert!(
        build(&source, &path, &scope(), BuildOptions::default(), cancel)
            .await
            .is_err()
    );
    assert_eq!(
        status(&source, &path, &scope(), live()).await?.generation,
        original.generation
    );
    assert!(query_contacts(
        &source,
        &path,
        &Scope {
            source_id: "other-source".into(),
            ..scope()
        },
        ContactQuery::default(),
        live()
    )
    .await
    .is_err());
    assert!(query_contacts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            limit: 201,
            ..Default::default()
        },
        live()
    )
    .await
    .is_err());
    sqlx::query("UPDATE artifact_objects SET text='changed' WHERE id=1")
        .execute(&source)
        .await?;
    assert!(
        query_contacts(&source, &path, &scope(), ContactQuery::default(), live())
            .await
            .unwrap_err()
            .to_string()
            .contains("stale")
    );
    let rebuilt = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert_ne!(rebuilt.generation, original.generation);
    assert!(query_contacts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            generation: Some(original.generation),
            ..Default::default()
        },
        live()
    )
    .await
    .is_err());
    Ok(())
}

#[tokio::test]
async fn regional_numbers_legacy_messages_and_record_caps_have_explicit_coverage() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    let observation = ContactObservation::new(
        AccountReference {
            local_id: "ABPerson:1".into(),
            provider: "address_book".into(),
            identifiers: vec![Identifier::new(
                IdentifierNamespace::Phone,
                "0475 12 34 56",
                "phone",
            )],
            is_self: None,
        },
        vec![],
    );
    let raw = json!({"contact_observation":observation,"source":{"path":"/AddressBook.sqlitedb"}});
    sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,json) VALUES(7,1,2,'mobile_ios_contacts','mobile.contact.person',?)").bind(raw.to_string()).execute(&source).await?;
    build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    let rows = query_contacts(&source, &path, &scope(), ContactQuery::default(), live())
        .await?
        .rows;
    assert!(rows.iter().any(|r| r
        .observation
        .account
        .identifiers
        .iter()
        .any(|i| i.status == NormalizationStatus::MissingRegion)));
    let with_region = build(
        &source,
        &path,
        &scope(),
        BuildOptions {
            phone_region: Some("BE".into()),
            ..Default::default()
        },
        live(),
    )
    .await?;
    let key = Identifier::new(IdentifierNamespace::Phone, "+32475123456", "phone")
        .association_key()
        .context("missing phone key")?;
    let matched = query_contacts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            identifier_key: Some(key),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_eq!(matched.rows.len(), 2);
    assert!(matched.rows.iter().any(|r| r
        .observation
        .account
        .identifiers
        .iter()
        .any(|i| i.raw == "0475 12 34 56" && i.region_hint.as_deref() == Some("BE"))));
    let capped = build(
        &source,
        &path,
        &scope(),
        BuildOptions {
            max_records: 1,
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert!(capped.partial);
    assert_ne!(with_region.generation, capped.generation);
    sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,json) VALUES(7,1,2,'old','mobile.communication.message','{}')").execute(&source).await?;
    let partial = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert!(partial.partial && partial.issues == 1);
    let issues = query_issues(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert!(issues.rows[0].reason.contains("re-extract"));
    assert!(!issues.rows[0].reference.row_id.is_empty());
    Ok(())
}

#[tokio::test]
async fn unrelated_databases_and_canonical_hardlinks_are_not_modified() -> Result<()> {
    let (source, dir, path) = fixture().await?;
    let foreign = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&path)
                .create_if_missing(true),
        )
        .await?;
    sqlx::raw_sql(
        "CREATE TABLE private_data(value TEXT); INSERT INTO private_data VALUES('preserve');",
    )
    .execute(&foreign)
    .await?;
    foreign.close().await;
    assert!(
        build(&source, &path, &scope(), BuildOptions::default(), live())
            .await
            .unwrap_err()
            .to_string()
            .contains("unrelated")
    );
    let foreign = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(&path).read_only(true))
        .await?;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'contact_%'")
            .fetch_one(&foreign)
            .await?;
    assert_eq!(count, 0);
    let value: String = sqlx::query_scalar("SELECT value FROM private_data")
        .fetch_one(&foreign)
        .await?;
    assert_eq!(value, "preserve");
    foreign.close().await;
    let canonical = dir.path().join("canonical.sqlite");
    let file_source = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&canonical)
                .create_if_missing(true),
        )
        .await?;
    crate::ensure_tables(&file_source).await?;
    sqlx::query(
        "INSERT INTO evidence(id,name,type,path) VALUES(7,'Fixture','folder','/synthetic')",
    )
    .execute(&file_source)
    .await?;
    let alias = dir.path().join("hardlink.sqlite");
    std::fs::hard_link(&canonical, &alias)?;
    let before = publication::revision(&file_source, 7).await?;
    assert!(build(
        &file_source,
        &alias,
        &scope(),
        BuildOptions::default(),
        live()
    )
    .await
    .is_err());
    assert_eq!(before, publication::revision(&file_source, 7).await?);
    file_source.close().await;
    Ok(())
}

#[tokio::test]
async fn source_local_collisions_and_full_batch_record_caps_do_not_hide_data() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,text,json) SELECT evidence_id,partition_id,99,parser,kind,text,json_set(json,'$.source.path','/other/profile/db.sqlite','$.source.files[0].path','/other/profile/db.sqlite') FROM artifact_objects WHERE kind='mobile.communication.chat'").execute(&source).await?;
    let first = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert_eq!(first.contacts, 6);
    let accounts =
        query_accounts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(accounts.rows.len(), 6);
    let mut count:i64=sqlx::query_scalar("SELECT COUNT(*) FROM artifact_objects WHERE kind IN ('mobile.communication.chat','mobile.communication.message','mobile.contact.person')").fetch_one(&source).await?;
    while count < 65 {
        sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,json) VALUES(7,1,1,'other','mobile.communication.chat','{\"contact_observation\":null}')").execute(&source).await?;
        count += 1;
    }
    let capped = build(
        &source,
        &path,
        &scope(),
        BuildOptions {
            max_records: 64,
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert!(capped.partial);
    assert_eq!(capped.records_examined, 64);
    Ok(())
}

#[tokio::test]
async fn conflicting_and_forged_account_identifiers_stay_source_local() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    sqlx::query("DELETE FROM artifact_objects")
        .execute(&source)
        .await?;
    let aci = "aaaaaaaa-0000-4000-8000-000000000001";
    let mut forged = Identifier::new(IdentifierNamespace::SignalAci, "not-an-aci", "serviceId");
    forged.canonical = Some(aci.into());
    forged.status = NormalizationStatus::Valid;
    for (local_id, identifiers) in [
        (
            "conflict",
            vec![
                Identifier::new(IdentifierNamespace::SignalAci, aci, "serviceId"),
                Identifier::new(
                    IdentifierNamespace::SignalAci,
                    "ffffffff-0000-4000-8000-000000000099",
                    "otherId",
                ),
            ],
        ),
        ("forged", vec![forged]),
    ] {
        let observation = ContactObservation::new(
            AccountReference {
                local_id: local_id.into(),
                provider: "signal".into(),
                identifiers,
                is_self: None,
            },
            vec![],
        );
        sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,json) VALUES(7,1,1,'test','mobile.contact.person',?)")
            .bind(json!({"contact_observation":observation,"source":{"path":"/Signal/db.sqlite"}}).to_string())
            .execute(&source).await?;
    }
    let report = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert_eq!(report.contacts, 2);
    assert!(!report.partial);
    let contacts =
        query_contacts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert!(contacts.rows.iter().all(|row| row.account_key.is_none()));
    let forged = contacts
        .rows
        .iter()
        .find(|row| row.observation.account.local_id == "forged")
        .context("forged observation missing")?;
    let id = &forged.observation.account.identifiers[0];
    assert_eq!(id.raw, "not-an-aci");
    assert!(id.canonical.is_none());
    assert_ne!(id.status, NormalizationStatus::Valid);
    let accounts =
        query_accounts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(accounts.rows.len(), 2);
    assert_ne!(accounts.rows[0].id, accounts.rows[1].id);
    assert!(accounts
        .rows
        .iter()
        .all(|row| row.account_key.is_none() && row.contact_observations == 1));
    Ok(())
}

#[test]
fn qualified_and_local_identifier_spaces_cannot_collide() {
    let qualified = AccountReference {
        local_id: "ordinary".into(),
        provider: "signal".into(),
        identifiers: vec![Identifier::new(
            IdentifierNamespace::SignalAci,
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "serviceId",
        )],
        is_self: None,
    };
    let local = AccountReference {
        local_id: "signal:aci:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
        provider: "signal".into(),
        identifiers: vec![],
        is_self: None,
    };
    assert_ne!(
        account_id("same-store", &qualified),
        account_id("same-store", &local)
    );
}

#[tokio::test]
async fn auxiliary_contact_observations_use_the_primary_store_anchor_without_losing_source_paths(
) -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    sqlx::query("DELETE FROM artifact_objects")
        .execute(&source)
        .await?;
    let observation = ContactObservation::new(
        AccountReference {
            local_id: "32475123456@s.whatsapp.net".into(),
            provider: "whatsapp".into(),
            identifiers: vec![],
            is_self: None,
        },
        vec![],
    );
    let mut objects = Vec::new();
    for (table, source_path) in [
        ("ZWACHATSESSION", "/profile/ChatStorage.sqlite"),
        ("ZWAADDRESSBOOKCONTACT", "/profile/ContactsV2.sqlite"),
    ] {
        objects.push(ObjectParsed {parser:"macos_whatsapp",kind:"mobile.contact.person",text:String::new(),json:json!({
            "source":{"table":table,"rowid":1,"path":source_path,"files":[{"role":"primary","path":"/profile/ChatStorage.sqlite"},{"role":"contacts","path":"/profile/ContactsV2.sqlite"}]},
            "contact_observation":observation
        })});
    }
    insert(&source, 1, &objects).await?;
    let report = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    assert!(!report.partial);
    assert_eq!(report.contacts, 2);
    let contacts =
        query_contacts(&source, &path, &scope(), ContactQuery::default(), live()).await?;
    assert_eq!(contacts.rows[0].account_id, contacts.rows[1].account_id);
    assert_ne!(
        contacts.rows[0].reference.path,
        contacts.rows[1].reference.path
    );
    Ok(())
}

#[tokio::test]
async fn browser_filters_counts_and_conversation_links_stay_in_the_selected_partition() -> Result<()>
{
    let (source, _dir, path) = fixture().await?;
    sqlx::query("INSERT INTO partitions(id,evidence_id,kind) VALUES(2,7,'folder')")
        .execute(&source)
        .await?;
    sqlx::query("INSERT INTO artifact_objects(evidence_id,partition_id,artifact_id,parser,kind,json,text) SELECT evidence_id,2,artifact_id,parser,kind,json,text FROM artifact_objects WHERE partition_id=1").execute(&source).await?;
    let report = build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    let filter = ContactQuery {
        partition_id: Some(2),
        search: Some("Unmessaged".into()),
        provider: Some("signal".into()),
        ..Default::default()
    };
    let contacts = query_contacts(&source, &path, &scope(), filter.clone(), live()).await?;
    assert_eq!(contacts.rows.len(), 1);
    assert_eq!(contacts.rows[0].reference.partition_id, Some(2));
    let accounts = query_accounts(&source, &path, &scope(), filter, live()).await?;
    assert_eq!(accounts.rows.len(), 1);
    assert!(accounts.rows[0]
        .observed_names
        .contains(&"Unmessaged".into()));
    assert_eq!(accounts.rows[0].contact_observations, 1);
    assert_eq!(accounts.rows[0].messages_sent, 0);
    let accounts = query_accounts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            partition_id: Some(2),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_eq!(
        accounts.rows.iter().map(|a| a.messages_sent).sum::<i64>(),
        5
    );
    let messages = query_messages(
        &source,
        &path,
        &scope(),
        MessageQuery {
            partition_id: Some(2),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_eq!(messages.rows.len(), 6);
    let links = query_conversations(
        &source,
        &path,
        &scope(),
        MessageQuery {
            partition_id: Some(2),
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_eq!(links.rows.iter().map(|c| c.messages).sum::<i64>(), 6);
    assert!(links
        .rows
        .iter()
        .all(|c| c.reference.partition_id == Some(2)));
    assert_eq!(links.generation, report.generation);
    for search in ["%' OR 1=1 --", "provider", "json", "no such name"] {
        let query = ContactQuery {
            search: Some(search.into()),
            partition_id: Some(2),
            ..Default::default()
        };
        assert!(
            query_contacts(&source, &path, &scope(), query.clone(), live())
                .await?
                .rows
                .is_empty()
        );
        assert!(query_accounts(&source, &path, &scope(), query, live())
            .await?
            .rows
            .is_empty());
    }
    let page = query_accounts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            partition_id: Some(2),
            limit: 1,
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert!(page.has_more);
    let next = query_accounts(
        &source,
        &path,
        &scope(),
        ContactQuery {
            partition_id: Some(2),
            generation: Some(page.generation),
            offset: 1,
            limit: 1,
            ..Default::default()
        },
        live(),
    )
    .await?;
    assert_ne!(page.rows[0].id, next.rows[0].id);
    Ok(())
}

#[tokio::test]
async fn source_drilldown_rejects_stale_foreign_and_cross_partition_references() -> Result<()> {
    let (source, _dir, path) = fixture().await?;
    build(&source, &path, &scope(), BuildOptions::default(), live()).await?;
    let record = query_contacts(&source, &path, &scope(), ContactQuery::default(), live())
        .await?
        .rows
        .remove(0);
    let original = source_record(&source, &scope(), &record.reference, live()).await?;
    assert!(original.json_raw.contains("contact_observation"));
    for (field, value) in [
        ("table", "system_files"),
        ("source_id", "foreign-source"),
        ("generation", "stale-generation"),
    ] {
        let mut reference = serde_json::to_value(&record.reference)?;
        reference[field] = json!(value);
        assert!(source_record(
            &source,
            &scope(),
            &serde_json::from_value(reference)?,
            live()
        )
        .await
        .is_err());
    }
    let mut reference = record.reference.clone();
    reference.partition_id = Some(2);
    assert!(source_record(&source, &scope(), &reference, live())
        .await
        .is_err());
    sqlx::query("UPDATE artifact_objects SET text='republished' WHERE id=?")
        .bind(record.reference.row_id.parse::<i64>()?)
        .execute(&source)
        .await?;
    assert!(source_record(&source, &scope(), &record.reference, live())
        .await
        .is_err());
    Ok(())
}
