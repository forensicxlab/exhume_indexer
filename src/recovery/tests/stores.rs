use super::*;
use crate::recovery::stores::{self, InspectRequest, StoreQuery};

fn live() -> AtomicBool {
    AtomicBool::new(false)
}
async fn store(
    pool: &SqlitePool,
    scope: RecoveryScope,
    parser: &str,
    tag: &str,
) -> Result<(i64, String)> {
    let page = stores::list(
        pool,
        scope,
        StoreQuery {
            parser: parser.into(),
            category: "Users".into(),
            tag: tag.into(),
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(page.rows.len(), 1);
    Ok((page.rows[0].artifact_id.parse()?, page.revision))
}
#[tokio::test]
async fn store_keychain_values_use_acquired_companions_without_publishing_secrets() -> Result<()> {
    let root = tempfile::tempdir()?;
    let target = root
        .path()
        .join("Users/alice/Library/Keychains/login.keychain-db");
    std::fs::create_dir_all(target.parent().unwrap())?;
    let mut bytes = include_bytes!("../fixtures/signal-macos.keychain-db").to_vec();
    let values = vectors();
    let parsed = exhume_artefacts::formats::keychain::LegacyKeychain::parse(&bytes)?;
    let offset = parsed.metadata().database_blob_offset.unwrap();
    let salt = parsed.protected_entropy_identifier().unwrap();
    let blob = hex::decode(values["macos_indirect_blob"].as_str().unwrap())?;
    bytes[offset..offset + blob.len()].copy_from_slice(&blob);
    std::fs::write(&target, &bytes)?;
    let companion = root
        .path()
        .join("private/var/db/SystemKeys")
        .join(salt.to_uppercase());
    std::fs::create_dir_all(companion.parent().unwrap())?;
    let mut entropy = Vec::new();
    plist::Value::Data(hex::decode(values["protected_entropy"].as_str().unwrap())?)
        .to_writer_xml(&mut entropy)?;
    std::fs::write(companion, entropy)?;
    let (pool, scope, mut fs, _) = index(root.path()).await?;
    let (id, revision) = store(&pool, scope, "macos_keychain", "keychain").await?;
    let password = ParserSecret::new(
        values["macos_login_password"]
            .as_str()
            .unwrap()
            .as_bytes()
            .to_vec(),
    );
    let result = stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: None,
        },
        &live(),
    )
    .await?;
    assert!(result
        .sources
        .iter()
        .any(|s| s.role == "protected_entropy" && s.sha256.is_some()));
    assert!(result
        .entries
        .iter()
        .any(|e| e.info.state == "recovered" && e.value().is_some()));
    let metadata =
        serde_json::to_string(&result.entries.iter().map(|e| &e.info).collect::<Vec<_>>())?;
    for row in &result.entries {
        if let Some(value) = row.value() {
            if let Ok(text) = std::str::from_utf8(value) {
                if !text.is_empty() {
                    assert!(!metadata.contains(text));
                }
            }
        }
    }
    assert_eq!(
        revision,
        crate::publication::revision(&pool, scope.evidence_id).await?
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM artifact_objects")
            .fetch_one(&pool)
            .await?,
        0
    );
    let bad = ParserSecret::new(b"wrong password".to_vec());
    assert!(stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &bad,
            blob_file_id: None,
            entropy: None
        },
        &live()
    )
    .await
    .is_err());
    Ok(())
}
#[tokio::test]
async fn store_kwallet_keeps_exact_values_and_explicit_unsupported_entries() -> Result<()> {
    let root = tempfile::tempdir()?;
    let dir = root.path().join("home/alice/.local/share/kwalletd");
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join("kdewallet.kwl"),
        include_bytes!("../fixtures/linux-wallet.kwl"),
    )?;
    std::fs::write(
        dir.join("kdewallet.salt"),
        include_bytes!("../fixtures/linux-wallet.salt"),
    )?;
    let (pool, scope, mut fs, _) = index(root.path()).await?;
    let (id, revision) = store(&pool, scope, "linux_kwallet", "KWallet").await?;
    let v: serde_json::Value = serde_json::from_str(include_str!("../fixtures/linux-values.json"))?;
    let password = ParserSecret::new(v["password"].as_str().unwrap().as_bytes().to_vec());
    let result = stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: None,
        },
        &live(),
    )
    .await?;
    assert!(result
        .entries
        .iter()
        .any(|e| e.value() == Some(v["safe_storage"].as_str().unwrap().as_bytes())));
    assert!(result.partial);
    assert!(result
        .entries
        .iter()
        .any(|e| e.info.class == "stream" && e.value().is_none() && e.info.reason.is_some()));
    assert_eq!(result.sources.len(), 2);
    assert!(stores::inspect(
        &pool,
        &mut fs,
        RecoveryScope {
            partition_id: scope.partition_id + 1,
            ..scope
        },
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: None
        },
        &live()
    )
    .await
    .is_err());
    assert!(stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: None
        },
        &AtomicBool::new(true)
    )
    .await
    .is_err());
    sqlx::query(
        "UPDATE system_files SET size=size+1 WHERE id=(SELECT file_id FROM artifacts WHERE id=?)",
    )
    .bind(id)
    .execute(&pool)
    .await?;
    assert!(stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: None
        },
        &live()
    )
    .await
    .is_err());
    Ok(())
}
#[tokio::test]
async fn store_dpapi_authenticates_keys_and_blobs_and_preserves_a_valid_key_on_bad_blob(
) -> Result<()> {
    let root = tempfile::tempdir()?;
    let v = vectors();
    let dir = root
        .path()
        .join("Users/alice/AppData/Roaming/Microsoft/Protect")
        .join(v["windows_sid"].as_str().unwrap());
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join(v["master_key_guid"].as_str().unwrap()),
        hex::decode(v["master_key_file"].as_str().unwrap())?,
    )?;
    let encoded = hex::decode(v["windows_direct_config"]["encryptedKey"].as_str().unwrap())?;
    std::fs::write(root.path().join("protected.blob"), &encoded)?;
    let (pool, scope, mut fs, _) = index(root.path()).await?;
    let (id, revision) = store(&pool, scope, "windows_dpapi_masterkey", "DPAPI").await?;
    let blob: i64 = sqlx::query_scalar("SELECT id FROM system_files WHERE name='protected.blob'")
        .fetch_one(&pool)
        .await?;
    let password = ParserSecret::new(v["windows_password"].as_str().unwrap().as_bytes().to_vec());
    assert!(stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: None,
            entropy: Some(b"not bound to a blob"),
        },
        &live()
    )
    .await
    .is_err());
    let result = stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: Some(blob),
            entropy: None,
        },
        &live(),
    )
    .await?;
    assert_eq!(result.entries.len(), 2);
    assert_eq!(result.entries[0].value().unwrap().len(), 64);
    assert_eq!(
        result.entries[1].value(),
        Some(v["database_key"].as_str().unwrap().as_bytes())
    );
    assert!(!result.partial);
    let bad = stores::inspect(
        &pool,
        &mut fs,
        scope,
        InspectRequest {
            artifact_id: id,
            revision: &revision,
            password: &password,
            blob_file_id: Some(blob),
            entropy: Some(b"wrong entropy"),
        },
        &live(),
    )
    .await?;
    assert!(bad.partial);
    assert!(bad.entries[0].value().is_some());
    assert!(bad.entries[1].value().is_none());
    assert_eq!(
        revision,
        crate::publication::revision(&pool, scope.evidence_id).await?
    );
    Ok(())
}

#[tokio::test]
async fn persisted_stores_are_paged_exact_scoped_and_keep_last_success() -> Result<()> {
    use crate::recovery::secrets::{self, SecretQuery};
    let root = tempfile::tempdir()?;
    let dir = root.path().join("home/alice/.local/share/keyrings");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("login.keyring");
    std::fs::write(&path, include_bytes!("../fixtures/linux-gnome.keyring"))?;
    let (pool, scope, mut fs, _) = index(root.path()).await?;
    let pending = discover_recovery_jobs(&pool, scope, &build_registry()).await?;
    assert_eq!(pending.jobs.len(), 1);
    let request = pending.requests().remove(0);
    let expected: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/linux-values.json"))?;
    let mut session = RecoverySession::default();
    session.provide_password(
        &request.id,
        ParserSecret::new(expected["password"].as_str().unwrap().as_bytes().to_vec()),
    )?;
    let recovered = process_recovery_jobs(
        scope,
        &pool,
        &mut fs,
        &build_registry(),
        &mut session,
        Some(&request.targets),
        None,
        None,
    )
    .await?;
    assert_eq!(recovered.jobs[0].status, RecoveryStatus::Complete);
    assert!(recovered.requests().is_empty());
    drop(session);
    // Table pages and full values require only SQLite, not a password or image.
    let page = secrets::page(
        &pool,
        scope.evidence_id,
        SecretQuery {
            limit: 1,
            ..Default::default()
        },
    )
    .await?;
    assert_eq!(page.rows.len(), 1);
    assert_eq!(page.total, 2);
    let all = secrets::page(&pool, scope.evidence_id, SecretQuery::default()).await?;
    let selected = all
        .rows
        .iter()
        .find(|row| row.preview.as_deref() == expected["safe_storage"].as_str())
        .unwrap();
    assert_eq!(
        secrets::value(&pool, scope.evidence_id, &selected.info.id)
            .await?
            .unwrap()
            .expose(),
        expected["safe_storage"].as_str().unwrap().as_bytes()
    );
    assert!(
        secrets::value(&pool, scope.evidence_id + 1, &selected.info.id)
            .await
            .is_err()
    );
    assert!(secrets::page(
        &pool,
        scope.evidence_id,
        SecretQuery {
            limit: 201,
            ..Default::default()
        }
    )
    .await
    .is_err());
    let journal:Vec<String>=sqlx::query_scalar("SELECT details_json FROM recovery_attempts UNION ALL SELECT details_json FROM recovery_jobs").fetch_all(&pool).await?;
    for json in journal {
        assert!(!json.contains("SYNTHETIC-GNOME-PASSWORD"));
        assert!(!json.contains("SYNTHETIC+Safe/Storage"));
    }
    let published = recovered.jobs[0].published_attempt_id;
    sqlx::query("CREATE TRIGGER reject_secret_publication BEFORE INSERT ON recovered_secrets BEGIN SELECT RAISE(FAIL,'synthetic persistence failure'); END").execute(&pool).await?;
    let mut same = RecoverySession::default();
    same.provide_password(
        &request.id,
        ParserSecret::new(expected["password"].as_str().unwrap().as_bytes().to_vec()),
    )?;
    assert!(process_recovery_jobs(
        scope,
        &pool,
        &mut fs,
        &build_registry(),
        &mut same,
        Some(&request.targets),
        None,
        None
    )
    .await
    .is_err());
    assert_eq!(
        secrets::page(&pool, scope.evidence_id, SecretQuery::default())
            .await?
            .total,
        2
    );
    assert_eq!(
        load_recovery_jobs(&pool, scope).await?.jobs[0].published_attempt_id,
        published
    );
    sqlx::query("DROP TRIGGER reject_secret_publication")
        .execute(&pool)
        .await?;
    let mut wrong = RecoverySession::default();
    wrong.provide_password(&request.id, ParserSecret::new(b"wrong".to_vec()))?;
    let failed = process_recovery_jobs(
        scope,
        &pool,
        &mut fs,
        &build_registry(),
        &mut wrong,
        Some(&request.targets),
        None,
        None,
    )
    .await?;
    assert_eq!(failed.jobs[0].status, RecoveryStatus::AuthenticationFailed);
    assert_eq!(failed.jobs[0].published_attempt_id, published);
    assert_eq!(
        secrets::page(&pool, scope.evidence_id, SecretQuery::default())
            .await?
            .total,
        2
    );
    let refreshed = process_recovery_jobs(
        scope,
        &pool,
        &mut fs,
        &build_registry(),
        &mut RecoverySession::default(),
        Some(&request.targets),
        None,
        None,
    )
    .await?;
    assert_eq!(refreshed.jobs[0].status, RecoveryStatus::Complete);
    // Same-size source tampering invalidates cryptographic reuse. The last
    // published forensic result stays reviewable until explicit reidentification.
    // SQLite substr(empty_blob,...) is NULL: it must still be displayed as a
    // successfully recovered empty value rather than an unavailable entry.
    sqlx::query("UPDATE recovered_secrets SET value=X'',info_json=json_set(info_json,'$.value_bytes',0) WHERE id=?").bind(&selected.info.id).execute(&pool).await?;
    let empty_page = secrets::page(&pool, scope.evidence_id, SecretQuery::default()).await?;
    let empty = empty_page
        .rows
        .iter()
        .find(|row| row.info.id == selected.info.id)
        .unwrap();
    assert_eq!(empty.preview.as_deref(), Some(""));
    assert_eq!(
        secrets::value(&pool, scope.evidence_id, &selected.info.id)
            .await?
            .unwrap()
            .expose(),
        b""
    );
    let selected_selector: String =
        sqlx::query_scalar("SELECT selector_json FROM recovered_secrets WHERE id=?")
            .bind(&selected.info.id)
            .fetch_one(&pool)
            .await?;
    let selected_selector: serde_json::Value = serde_json::from_str(&selected_selector)?;
    let mut job = refreshed.jobs[0].clone();
    let acquired_path = job.primary_path.clone();
    assert!(secrets::lookup(
        &pool,
        &mut fs,
        &mut job,
        &acquired_path,
        |v| v["item_id"] == selected_selector["item_id"],
        None
    )
    .await?
    .is_some());
    let mut bytes = std::fs::read(&path)?;
    let last = bytes.last_mut().unwrap();
    *last ^= 1;
    std::fs::write(&path, bytes)?;
    assert!(secrets::lookup(
        &pool,
        &mut fs,
        &mut job,
        &acquired_path,
        |v| v["item_id"] == selected_selector["item_id"],
        None
    )
    .await?
    .is_none());
    crate::artifacts::identify_artefacts(scope.evidence_id, scope.partition_id, &pool, None, None)
        .await;
    assert_eq!(
        secrets::page(&pool, scope.evidence_id, SecretQuery::default())
            .await?
            .total,
        0
    );
    assert_eq!(count(&pool, "recovered_secrets").await, 0);
    Ok(())
}

#[tokio::test]
async fn dpapi_blob_reuses_persisted_master_key_without_unlock_password() -> Result<()> {
    use crate::recovery::secrets::{self, SecretQuery};
    let root = tempfile::tempdir()?;
    let v = vectors();
    let dir = root
        .path()
        .join("Users/alice/AppData/Roaming/Microsoft/Protect")
        .join(v["windows_sid"].as_str().unwrap());
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join(v["master_key_guid"].as_str().unwrap()),
        hex::decode(v["master_key_file"].as_str().unwrap())?,
    )?;
    std::fs::write(
        root.path().join("secret.blob"),
        hex::decode(v["windows_direct_config"]["encryptedKey"].as_str().unwrap())?,
    )?;
    let (pool, scope, mut fs, _) = index(root.path()).await?;
    let pending = discover_recovery_jobs(&pool, scope, &build_registry()).await?;
    let request = pending.requests().remove(0);
    let mut session = RecoverySession::default();
    session.provide_password(
        &request.id,
        ParserSecret::new(v["windows_password"].as_str().unwrap().as_bytes().to_vec()),
    )?;
    process_recovery_jobs(
        scope,
        &pool,
        &mut fs,
        &build_registry(),
        &mut session,
        None,
        None,
        None,
    )
    .await?;
    drop(session);
    let page = secrets::page(&pool, scope.evidence_id, SecretQuery::default()).await?;
    let master = &page.rows[0].info.id;
    let blob: i64 = sqlx::query_scalar("SELECT id FROM system_files WHERE name='secret.blob'")
        .fetch_one(&pool)
        .await?;
    let id =
        secrets::recover_dpapi_blob(&pool, &mut fs, scope, master, blob, None, &live()).await?;
    assert_eq!(
        secrets::value(&pool, scope.evidence_id, &id)
            .await?
            .unwrap()
            .expose(),
        v["database_key"].as_str().unwrap().as_bytes()
    );
    assert!(secrets::recover_dpapi_blob(
        &pool,
        &mut fs,
        scope,
        master,
        blob,
        Some(b"wrong"),
        &live()
    )
    .await
    .is_err());
    assert_eq!(
        secrets::page(&pool, scope.evidence_id, SecretQuery::default())
            .await?
            .total,
        2
    );
    let page = secrets::page(&pool, scope.evidence_id, SecretQuery::default()).await?;
    assert_eq!(
        page.rows
            .iter()
            .find(|r| r.info.id == id)
            .unwrap()
            .sources
            .len(),
        2
    );
    Ok(())
}

#[tokio::test]
async fn wallet_jobs_check_required_salt_before_requesting_passwords() -> Result<()> {
    for salt in [None, Some(vec![0; 55])] {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("home/alice/.local/share/kwalletd");
        std::fs::create_dir_all(&dir)?;
        std::fs::write(
            dir.join("kdewallet.kwl"),
            include_bytes!("../fixtures/linux-wallet.kwl"),
        )?;
        if let Some(salt) = &salt {
            std::fs::write(dir.join("kdewallet.salt"), salt)?;
        }
        let (pool, scope, mut fs, _) = index(root.path()).await?;
        let result = process_recovery_jobs(
            scope,
            &pool,
            &mut fs,
            &build_registry(),
            &mut RecoverySession::default(),
            None,
            None,
            None,
        )
        .await?;
        assert_eq!(
            result.jobs[0].status,
            if salt.is_some() {
                RecoveryStatus::Malformed
            } else {
                RecoveryStatus::MissingEvidence
            }
        );
        assert!(result.requests().is_empty());
    }
    Ok(())
}
