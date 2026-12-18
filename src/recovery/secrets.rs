//! Evidence-owned recovered values. Unlock passwords never enter these tables.
//! Values are exact BLOBs, outside artefact JSON/FTS. Reuse requires current source
//! identities and hashes; viewing a published result does not require the image.
use super::*;
use exhume_artefacts::formats::{dpapi, gnome_keyring, keychain, kwallet};
use stores::{EntryInfo, InspectRequest};
use zeroize::Zeroizing;

pub(super) fn describe(parser: &str, source: &RecoverySource) -> Option<TargetDescription> {
    let (application, platform) = match parser {
        "macos_keychain" => ("Keychain", RecoveryPlatform::Macos),
        "linux_gnome_keyring" => ("GNOME Keyring", RecoveryPlatform::Linux),
        "linux_kwallet" => ("KWallet", RecoveryPlatform::Linux),
        "windows_dpapi_masterkey" => ("DPAPI", RecoveryPlatform::Windows),
        _ => return None,
    };
    Some(TargetDescription {
        application: application.into(),
        root_path: source
            .path
            .rsplit_once(['/', '\\'])
            .map_or("", |(p, _)| p)
            .into(),
        platform,
    })
}

/// The same acquired store/account uses the same credential group in every app.
pub(super) fn credential(job: &RecoveryJob) -> (String, String) {
    let path = job.primary_path.replace('\\', "/");
    let identity = if job.parser == "windows_dpapi_masterkey" {
        let home = path
            .to_ascii_lowercase()
            .find("/appdata/roaming/microsoft/protect/")
            .map(|i| &path[..i])
            .unwrap_or(&path);
        let sid = path.rsplit('/').nth(1).unwrap_or("");
        format!("{}:{}", home.to_ascii_lowercase(), sid.to_ascii_uppercase())
    } else {
        job.primary_path.clone()
    };
    (
        scoped_id(
            "recovery-store-",
            job.scope,
            job.inventory_run_id,
            &identity,
        ),
        format!("{} password — {}", job.application, job.root_path),
    )
}

fn map_error(error: anyhow::Error) -> anyhow::Error {
    if error.downcast_ref::<PreparationFailure>().is_some()
        || error.downcast_ref::<sqlx::Error>().is_some()
    {
        return error;
    }
    let limited = matches!(
        error.downcast_ref::<keychain::KeychainError>(),
        Some(keychain::KeychainError::LimitExceeded { .. })
    ) || matches!(
        error.downcast_ref::<gnome_keyring::KeyringError>(),
        Some(gnome_keyring::KeyringError::LimitExceeded { .. })
    ) || matches!(
        error.downcast_ref::<kwallet::WalletError>(),
        Some(kwallet::WalletError::LimitExceeded { .. })
    ) || matches!(
        error.downcast_ref::<dpapi::DpapiError>(),
        Some(dpapi::DpapiError::LimitExceeded { .. })
    );
    if limited {
        return blocked(RecoveryStatus::LimitExceeded, "store_recovery_limit");
    }
    let authentication = matches!(
        error.downcast_ref::<keychain::KeychainError>(),
        Some(keychain::KeychainError::AuthenticationFailed)
    ) || matches!(
        error.downcast_ref::<kwallet::WalletError>(),
        Some(kwallet::WalletError::ChecksumFailed)
    ) || matches!(
        error.downcast_ref::<gnome_keyring::KeyringError>(),
        Some(gnome_keyring::KeyringError::ChecksumFailed)
    ) || matches!(
        error.downcast_ref::<dpapi::DpapiError>(),
        Some(dpapi::DpapiError::AuthenticationFailed)
    );
    if authentication {
        return blocked(
            RecoveryStatus::AuthenticationFailed,
            "store_authentication_failed",
        );
    }
    let unsupported = matches!(
        error.downcast_ref::<keychain::KeychainError>(),
        Some(
            keychain::KeychainError::UnsupportedFormat
                | keychain::KeychainError::UnsupportedProtection
        )
    ) || matches!(
        error.downcast_ref::<kwallet::WalletError>(),
        Some(kwallet::WalletError::UnsupportedFormat | kwallet::WalletError::UnsupportedProtection)
    ) || matches!(
        error.downcast_ref::<gnome_keyring::KeyringError>(),
        Some(
            gnome_keyring::KeyringError::UnsupportedFormat
                | gnome_keyring::KeyringError::UnsupportedProtection
        )
    ) || matches!(
        error.downcast_ref::<dpapi::DpapiError>(),
        Some(
            dpapi::DpapiError::UnsupportedAlgorithms { .. }
                | dpapi::DpapiError::UnsupportedVersion { .. }
        )
    );
    blocked(
        if unsupported {
            RecoveryStatus::Unsupported
        } else {
            RecoveryStatus::Malformed
        },
        if unsupported {
            "store_protection_unsupported"
        } else {
            "store_recovery_failed"
        },
    )
}

pub(super) async fn process<F: Filesystem>(context: PreparationContext<'_, F>) -> Result<()>
where
    F::FileType: FileCommon,
{
    let PreparationContext {
        pool,
        filesystem,
        session,
        job,
        cancel,
    } = context;
    let fallback = AtomicBool::new(false);
    let cancel = cancel.unwrap_or(&fallback);
    let (id, label) = credential(job);
    // A published store can serve applications after restart without re-entering
    // its password. Explicitly supplied credentials always make a fresh attempt.
    if !session.has_password(&id) && validate_cached(pool, filesystem, job, cancel).await? {
        for credential in &mut job.credentials {
            credential.needed = false;
        }
        return Ok(());
    }
    let mut source = job.sources.first().context("Store source missing")?.clone();
    let input = evidence::read_source(filesystem, &mut source, 64 * 1024 * 1024, Some(cancel))?;
    let protection: Result<()> = (|| {
        match job.parser.as_str() {
            "macos_keychain" => {
                keychain::LegacyKeychain::parse(&input)?.check_password_protection()?
            }
            "linux_gnome_keyring" => {
                gnome_keyring::GnomeKeyring::parse(&input)?;
            }
            "linux_kwallet" => {
                kwallet::KWallet::parse(&input)?;
            }
            "windows_dpapi_masterkey" => {
                let sid = job
                    .primary_path
                    .rsplit(['/', '\\'])
                    .nth(1)
                    .context("Missing SID directory")?;
                dpapi::MasterKeyFile::parse(&input)?.check_local_password_protection(sid)?;
            }
            _ => return Err(blocked(RecoveryStatus::Unsupported, "unsupported_store")),
        }
        Ok(())
    })();
    protection.map_err(map_error)?;
    drop(input);
    if job.parser == "linux_kwallet" {
        let salt_path = format!(
            "{}.salt",
            job.primary_path
                .strip_suffix(".kwl")
                .ok_or_else(|| blocked(RecoveryStatus::Malformed, "kwallet_path_invalid"))?
        );
        let mut salt = evidence::find(pool, job, &salt_path, "wallet_salt")
            .await?
            .ok_or_else(|| blocked(RecoveryStatus::MissingEvidence, "kwallet_salt_missing"))?;
        if salt.size_bytes != 56 {
            return Err(blocked(RecoveryStatus::Malformed, "kwallet_salt_invalid"));
        }
        evidence::read_source(filesystem, &mut salt, 56, Some(cancel))?;
        job.sources.push(salt);
    }
    let password = session.password(job, id, label)?;
    let revision = crate::publication::revision(pool, job.scope.evidence_id).await?;
    let contents = stores::inspect(
        pool,
        filesystem,
        job.scope,
        InspectRequest {
            artifact_id: job.artifact_id,
            revision: &revision,
            password,
            blob_file_id: None,
            entropy: None,
        },
        cancel,
    )
    .await
    .map_err(|error| {
        if cancel.load(Ordering::Relaxed) {
            blocked(RecoveryStatus::Cancelled, "cancelled")
        } else {
            map_error(error)
        }
    })?;
    check_cancel(Some(cancel))?;
    publish(pool, job, contents, cancel).await
}

fn fingerprint(sources: &[RecoverySource]) -> Result<String> {
    let identities: Vec<_> = sources
        .iter()
        .map(|s| {
            (
                &s.path,
                s.system_file_id,
                s.fs_identifier,
                s.size_bytes,
                &s.sha256,
            )
        })
        .collect();
    ensure!(
        sources.iter().all(|s| s.sha256.is_some()),
        "Unhashed credential-store source"
    );
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(
        &identities,
    )?)))
}

async fn publish(
    pool: &SqlitePool,
    job: &mut RecoveryJob,
    contents: stores::StoreContents,
    cancel: &AtomicBool,
) -> Result<()> {
    let fingerprint = fingerprint(&contents.sources)?;
    let mut tx = pool.begin().await?;
    let attempt = persistence::begin_attempt(&mut tx, job).await?;
    let old: Option<String> =
        sqlx::query_scalar("SELECT fingerprint FROM recovered_stores WHERE target_id=?")
            .bind(&job.target_id)
            .fetch_optional(&mut *tx)
            .await?;
    if old.as_deref() != Some(&fingerprint) {
        sqlx::query("DELETE FROM recovered_secrets WHERE target_id=?")
            .bind(&job.target_id)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query("DELETE FROM recovered_secrets WHERE target_id=? AND operation='store'")
            .bind(&job.target_id)
            .execute(&mut *tx)
            .await?;
    }
    let sources = serde_json::to_string(&contents.sources)?;
    for (index, entry) in contents.entries.iter().enumerate() {
        check_cancel(Some(cancel))?;
        let mut info = entry.info.clone();
        info.id = scoped_id(
            "recovered-secret-",
            job.scope,
            job.inventory_run_id,
            &format!(
                "{}:{fingerprint}:{index}:{}:{:?}",
                job.target_id, info.class, info.offset
            ),
        );
        let mut lineage = contents.sources.clone();
        if let Some(source) = lineage.first_mut() {
            source.record_offsets = entry.selector["record_offsets"]
                .as_array()
                .map(|values| {
                    values
                        .iter()
                        .filter_map(serde_json::Value::as_u64)
                        .collect()
                })
                .unwrap_or_default();
        }
        sqlx::query("INSERT INTO recovered_secrets(id,target_id,info_json,selector_json,value,sources_json) VALUES(?,?,?,?,?,?)")
            .bind(&info.id).bind(&job.target_id).bind(serde_json::to_string(&info)?).bind(serde_json::to_string(&entry.selector)?).bind(entry.value()).bind(serde_json::to_string(&lineage)?).execute(&mut *tx).await?;
    }
    sqlx::query("INSERT INTO recovered_stores(target_id,evidence_id,partition_id,inventory_run_id,path,fingerprint,sources_json,validation,limitations_json,partial,attempt_id) VALUES(?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(target_id) DO UPDATE SET fingerprint=excluded.fingerprint,sources_json=excluded.sources_json,validation=excluded.validation,limitations_json=excluded.limitations_json,partial=excluded.partial,attempt_id=excluded.attempt_id")
        .bind(&job.target_id).bind(job.scope.evidence_id).bind(job.scope.partition_id).bind(job.inventory_run_id).bind(&job.primary_path).bind(fingerprint).bind(sources).bind(&contents.validation).bind(serde_json::to_string(&contents.limitations)?).bind(contents.partial).bind(attempt).execute(&mut *tx).await?;
    job.status = if contents.partial {
        RecoveryStatus::Partial
    } else {
        RecoveryStatus::Complete
    };
    job.reason = if contents.partial {
        "store_partially_recovered"
    } else {
        "store_recovered"
    }
    .into();
    job.sources = contents.sources;
    job.findings = contents.limitations;
    job.store_validation = Some(contents.validation);
    job.output_validation = Some("exact_recovered_bytes_persisted".into());
    job.method = Some("offline_store_password".into());
    job.object_count = u64::try_from(contents.entries.len())?;
    job.issue_count = u64::try_from(
        contents
            .entries
            .iter()
            .filter(|e| e.value().is_none())
            .count(),
    )?;
    // An entry cap can omit rows without producing an unavailable row. Keep
    // that partial publication visible in the ordinary CLI/index issue count.
    job.issue_count = job.issue_count.max(u64::from(contents.partial));
    for credential in &mut job.credentials {
        credential.needed = false;
    }
    job.published_attempt_id = Some(attempt);
    check_cancel(Some(cancel))?;
    persistence::finish_attempt(&mut tx, job, attempt).await?;
    tx.commit().await?;
    Ok(())
}

async fn verify_sources<F: Filesystem>(
    pool: &SqlitePool,
    fs: &mut F,
    scope: RecoveryScope,
    sources: &[RecoverySource],
    cancel: &AtomicBool,
) -> Result<bool>
where
    F::FileType: FileCommon,
{
    for original in sources {
        check_cancel(Some(cancel))?;
        let row = sqlx::query("SELECT id,identifier,absolute_path,size FROM system_files WHERE id=? AND evidence_id=? AND partition_id=? AND is_dir=0").bind(original.system_file_id).bind(scope.evidence_id).bind(scope.partition_id).fetch_optional(pool).await?;
        let Some(row) = row else {
            return Ok(false);
        };
        let mut current = evidence::source_row(&row, &original.role)?;
        if current.path != original.path
            || current.fs_identifier != original.fs_identifier
            || current.size_bytes != original.size_bytes
        {
            return Ok(false);
        }
        evidence::read_source(fs, &mut current, 64 * 1024 * 1024, Some(cancel))?;
        if current.sha256 != original.sha256 {
            return Ok(false);
        }
    }
    Ok(true)
}
async fn validate_cached<F: Filesystem>(
    pool: &SqlitePool,
    fs: &mut F,
    job: &mut RecoveryJob,
    cancel: &AtomicBool,
) -> Result<bool>
where
    F::FileType: FileCommon,
{
    let row = sqlx::query("SELECT sources_json,attempt_id FROM recovered_stores WHERE target_id=? AND inventory_run_id IS ?").bind(&job.target_id).bind(job.inventory_run_id).fetch_optional(pool).await?;
    let Some(row) = row else {
        return Ok(false);
    };
    let sources: Vec<RecoverySource> = serde_json::from_str(row.try_get("sources_json")?)?;
    if !verify_sources(pool, fs, job.scope, &sources, cancel).await? {
        return Ok(false);
    }
    let json: String = sqlx::query_scalar("SELECT details_json FROM recovery_attempts WHERE id=?")
        .bind(row.try_get::<i64, _>("attempt_id")?)
        .fetch_one(pool)
        .await?;
    *job = serde_json::from_str(&json)?;
    persistence::register_jobs(pool, std::slice::from_mut(job)).await?;
    Ok(true)
}

/// Select exactly one recovered entry by raw format-specific metadata. Display
/// labels are never selectors. Every acquired source is rehashed before use.
pub(super) async fn lookup<F: Filesystem>(
    pool: &SqlitePool,
    fs: &mut F,
    job: &mut RecoveryJob,
    path: &str,
    matches: impl Fn(&serde_json::Value) -> bool,
    cancel: Option<&AtomicBool>,
) -> Result<Option<ParserSecret>>
where
    F::FileType: FileCommon,
{
    ensure_schema(pool).await?;
    let stores = sqlx::query("SELECT target_id,sources_json,validation,fingerprint FROM recovered_stores WHERE evidence_id=? AND partition_id=? AND inventory_run_id IS ? AND path=? ORDER BY target_id LIMIT 2").bind(job.scope.evidence_id).bind(job.scope.partition_id).bind(job.inventory_run_id).bind(path).fetch_all(pool).await?;
    if stores.len() != 1 {
        return Ok(None);
    }
    let store = &stores[0];
    let store_job: String =
        sqlx::query_scalar("SELECT details_json FROM recovery_jobs WHERE target_id=?")
            .bind(store.try_get::<String, _>("target_id")?)
            .fetch_one(pool)
            .await?;
    let store_job: RecoveryJob = serde_json::from_str(&store_job)?;
    if !store_job.status.is_published() {
        return Ok(None);
    }
    let rows = sqlx::query("SELECT id,selector_json FROM recovered_secrets WHERE target_id=? AND operation='store' ORDER BY id LIMIT 2001").bind(store.try_get::<String,_>("target_id")?).fetch_all(pool).await?;
    ensure!(rows.len() <= 2000, "Recovered store entry limit exceeded");
    let matching = rows
        .iter()
        .filter_map(|row| {
            match row
                .try_get::<&str, _>("selector_json")
                .map(serde_json::from_str::<serde_json::Value>)
            {
                Ok(Ok(value)) if matches(&value) => Some(Ok(row)),
                Ok(Ok(_)) => None,
                Ok(Err(e)) => Some(Err(e.into())),
                Err(e) => Some(Err(e.into())),
            }
        })
        .collect::<Result<Vec<_>>>()?;
    if matching.len() != 1 {
        return Ok(None);
    }
    let fallback = AtomicBool::new(false);
    let sources: Vec<RecoverySource> = serde_json::from_str(store.try_get("sources_json")?)?;
    if !verify_sources(pool, fs, job.scope, &sources, cancel.unwrap_or(&fallback)).await? {
        return Ok(None);
    }
    let id: String = matching[0].try_get("id")?;
    let value: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT e.value FROM recovered_secrets e JOIN recovered_stores s ON s.target_id=e.target_id WHERE e.id=? AND s.fingerprint=?")
        .bind(&id).bind(store.try_get::<String,_>("fingerprint")?).fetch_optional(pool).await?;
    let Some(Some(value)) = value else {
        return Ok(None);
    };
    if !job.secret_refs.contains(&id) {
        job.secret_refs.push(id);
    }
    let selector: serde_json::Value = serde_json::from_str(matching[0].try_get("selector_json")?)?;
    let offsets = selector["record_offsets"]
        .as_array()
        .map(|values| {
            values
                .iter()
                .filter_map(serde_json::Value::as_u64)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    for mut source in sources {
        if source.path == path {
            source.record_offsets = offsets.clone();
        }
        if let Some(existing) = job
            .sources
            .iter_mut()
            .find(|s| s.system_file_id == source.system_file_id)
        {
            existing.sha256 = source.sha256;
            existing.record_offsets = source.record_offsets;
        } else {
            job.sources.push(source);
        }
    }
    job.method = Some("persisted_store_entry".into());
    job.store_validation = Some(store.try_get("validation")?);
    for mut credential in store_job.credentials {
        credential.needed = false;
        job.credentials.retain(|c| c.id != credential.id);
        job.credentials.push(credential);
    }
    Ok(Some(ParserSecret::new(value)))
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SecretQuery {
    pub partition_id: Option<i64>,
    pub target_id: Option<String>,
    pub search: String,
    pub offset: u32,
    pub limit: u32,
}
/// String identifiers preserve all 64 bits over JavaScript IPC.
#[derive(Serialize)]
pub struct SecretSource {
    pub role: String,
    pub path: String,
    pub system_file_id: String,
    pub fs_identifier: String,
    pub size_bytes: u64,
    pub sha256: Option<String>,
    pub record_offsets: Vec<u64>,
}
impl From<RecoverySource> for SecretSource {
    fn from(source: RecoverySource) -> Self {
        Self {
            role: source.role,
            path: source.path,
            system_file_id: source.system_file_id.to_string(),
            fs_identifier: source.fs_identifier.to_string(),
            size_bytes: source.size_bytes,
            sha256: source.sha256,
            record_offsets: source.record_offsets,
        }
    }
}
/// Intentionally no Debug: previews contain recovered values.
#[derive(Serialize)]
pub struct SecretRow {
    pub info: EntryInfo,
    pub target_id: String,
    pub partition_id: i64,
    pub path: String,
    pub validation: String,
    pub limitations: Vec<String>,
    pub sources: Vec<SecretSource>,
    pub encoding: Option<String>,
    pub preview: Option<String>,
    pub truncated: bool,
    pub used_by: Vec<String>,
}
#[derive(Serialize)]
pub struct SecretPage {
    pub rows: Vec<SecretRow>,
    pub total: i64,
}
/// Metadata search and bounded previews only. No value searches or FTS copies.
pub async fn page(pool: &SqlitePool, evidence_id: i64, query: SecretQuery) -> Result<SecretPage> {
    ensure!(
        evidence_id > 0
            && query.partition_id.is_none_or(|v| v > 0)
            && query.search.len() <= 512
            && query.offset <= 1_000_000
            && query
                .target_id
                .as_ref()
                .is_none_or(|id| valid_id(id, "recovery-target-")),
        "Invalid recovered-value query"
    );
    let limit = if query.limit == 0 { 50 } else { query.limit };
    ensure!(limit <= 200, "Recovered-value page limit exceeded");
    ensure_schema(pool).await?;
    let clause = " FROM recovered_secrets e JOIN recovered_stores s ON s.target_id=e.target_id JOIN recovery_jobs j ON j.target_id=s.target_id JOIN artifacts a ON a.id=j.artifact_id AND a.evidence_id=j.evidence_id AND a.partition_id=j.partition_id LEFT JOIN index_inventory i ON i.evidence_id=s.evidence_id AND i.partition_id=s.partition_id WHERE i.run_id IS s.inventory_run_id AND s.evidence_id=? AND (? IS NULL OR s.partition_id=?) AND (? IS NULL OR s.target_id=?) AND (?='' OR instr(lower(e.info_json || s.path),lower(?))>0)";
    let total: i64 = sqlx::query_scalar(&format!("SELECT count(*){clause}"))
        .bind(evidence_id)
        .bind(query.partition_id)
        .bind(query.partition_id)
        .bind(&query.target_id)
        .bind(&query.target_id)
        .bind(&query.search)
        .bind(&query.search)
        .fetch_one(pool)
        .await?;
    let rows = sqlx::query(&format!("SELECT e.id,e.info_json,e.sources_json,substr(e.value,1,4096) AS preview,length(e.value) AS value_size,s.target_id,s.partition_id,s.path,CASE WHEN e.operation='store' THEN s.validation ELSE 'DPAPI blob signature verified.' END AS validation,s.limitations_json{clause} ORDER BY s.partition_id,s.path,e.id LIMIT ? OFFSET ?")).bind(evidence_id).bind(query.partition_id).bind(query.partition_id).bind(&query.target_id).bind(&query.target_id).bind(&query.search).bind(&query.search).bind(limit).bind(query.offset).fetch_all(pool).await?;
    let mut output = Vec::new();
    for row in rows {
        let info: EntryInfo = serde_json::from_str(row.try_get("info_json")?)?;
        let bytes: Option<Zeroizing<Vec<u8>>> = row
            .try_get::<Option<Vec<u8>>, _>("preview")?
            .map(Zeroizing::new);
        let size: Option<i64> = row.try_get("value_size")?;
        let (encoding, preview) = match bytes.as_deref() {
            None if size == Some(0) => (Some("utf8".into()), Some(String::new())),
            None => (None, None),
            Some(bytes) if info.class == "master_key" => {
                (Some("hex".into()), Some(hex::encode(bytes)))
            }
            Some(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => (Some("utf8".into()), Some(text.into())),
                Err(e) if size.is_some_and(|s| s > 4096) && e.error_len().is_none() => (
                    Some("utf8".into()),
                    Some(String::from_utf8_lossy(&bytes[..e.valid_up_to()]).into_owned()),
                ),
                Err(_) => (Some("hex".into()), Some(hex::encode(bytes))),
            },
        };
        let id: String = row.try_get("id")?;
        let used_by = sqlx::query_scalar::<_,String>("SELECT DISTINCT json_extract(a.details_json,'$.application') FROM recovery_jobs j JOIN recovery_attempts a ON a.id=json_extract(j.details_json,'$.published_attempt_id'),json_each(a.details_json,'$.secret_refs') r WHERE j.evidence_id=? AND j.partition_id=? AND r.value=? ORDER BY 1 LIMIT 100").bind(evidence_id).bind(row.try_get::<i64,_>("partition_id")?).bind(&id).fetch_all(pool).await?;
        output.push(SecretRow {
            info,
            target_id: row.try_get("target_id")?,
            partition_id: row.try_get("partition_id")?,
            path: row.try_get("path")?,
            validation: row.try_get("validation")?,
            limitations: serde_json::from_str(row.try_get("limitations_json")?)?,
            sources: serde_json::from_str::<Vec<RecoverySource>>(row.try_get("sources_json")?)?
                .into_iter()
                .map(SecretSource::from)
                .collect(),
            encoding,
            preview,
            truncated: size.is_some_and(|s| s > 4096),
            used_by,
        });
    }
    Ok(SecretPage {
        rows: output,
        total,
    })
}

/// Explicit full-value access to a current published entry. Empty is distinct
/// from unavailable. Caller owns/zeroizes the returned bytes.
pub async fn value(pool: &SqlitePool, evidence_id: i64, id: &str) -> Result<Option<ParserSecret>> {
    ensure!(
        evidence_id > 0 && valid_id(id, "recovered-secret-"),
        "Invalid recovered entry selector"
    );
    ensure_schema(pool).await?;
    let value: Option<Option<Vec<u8>>> = sqlx::query_scalar("SELECT e.value FROM recovered_secrets e JOIN recovered_stores s ON s.target_id=e.target_id JOIN recovery_jobs j ON j.target_id=s.target_id JOIN artifacts a ON a.id=j.artifact_id AND a.evidence_id=s.evidence_id AND a.partition_id=s.partition_id LEFT JOIN index_inventory i ON i.evidence_id=s.evidence_id AND i.partition_id=s.partition_id WHERE i.run_id IS s.inventory_run_id AND s.evidence_id=? AND e.id=? AND (e.value IS NULL OR length(e.value)<=1048576)").bind(evidence_id).bind(id).fetch_optional(pool).await?;
    value
        .context("Recovered entry is outside the current inventory scope")
        .map(|v| v.map(ParserSecret::new))
}

/// Decrypt one indexed raw DPAPI blob with a persisted authenticated master key.
/// The exact entropy is operation-local. Publication is atomic and keeps store
/// entries and earlier derived results; changed source bytes are rejected.
pub async fn recover_dpapi_blob<F: Filesystem>(
    pool: &SqlitePool,
    fs: &mut F,
    scope: RecoveryScope,
    master_id: &str,
    blob_file_id: i64,
    entropy: Option<&[u8]>,
    cancel: &AtomicBool,
) -> Result<String>
where
    F::FileType: FileCommon,
{
    ensure!(
        scope.evidence_id > 0
            && scope.partition_id > 0
            && blob_file_id > 0
            && valid_id(master_id, "recovered-secret-")
            && entropy.is_none_or(|v| v.len() <= 65536),
        "Invalid DPAPI blob input"
    );
    let row = sqlx::query("SELECT e.selector_json,s.target_id,s.sources_json,s.fingerprint,j.details_json FROM recovered_secrets e JOIN recovered_stores s ON s.target_id=e.target_id JOIN recovery_jobs j ON j.target_id=s.target_id WHERE e.id=? AND s.evidence_id=? AND s.partition_id=? AND j.parser='windows_dpapi_masterkey'").bind(master_id).bind(scope.evidence_id).bind(scope.partition_id).fetch_optional(pool).await?.context("Select a recovered DPAPI master key in this partition")?;
    let sources: Vec<RecoverySource> = serde_json::from_str(row.try_get("sources_json")?)?;
    ensure!(
        verify_sources(pool, fs, scope, &sources, cancel).await?,
        "DPAPI master-key source changed"
    );
    let selector: serde_json::Value = serde_json::from_str(row.try_get("selector_json")?)?;
    let bytes = value(pool, scope.evidence_id, master_id)
        .await?
        .context("Master key is unavailable")?;
    let master = dpapi::MasterKey::from_bytes(
        selector["guid"]
            .as_str()
            .context("Master-key GUID missing")?,
        bytes
            .expose()
            .try_into()
            .context("Invalid master-key size")?,
    )
    .map_err(providers::dpapi::map_error)?;
    let blob = sqlx::query("SELECT id,identifier,absolute_path,size FROM system_files WHERE id=? AND evidence_id=? AND partition_id=? AND is_dir=0").bind(blob_file_id).bind(scope.evidence_id).bind(scope.partition_id).fetch_optional(pool).await?.context("DPAPI blob file is outside this evidence scope")?;
    let mut source = evidence::source_row(&blob, "dpapi_blob")?;
    let input =
        evidence::read_source(fs, &mut source, dpapi::MAX_INPUT_BYTES as u64, Some(cancel))?;
    let parsed = dpapi::Blob::parse(&input).map_err(providers::dpapi::map_error)?;
    let recovered = blocking(|| parsed.decrypt(&master, entropy, Some(cancel)))
        .map_err(providers::dpapi::map_error)?;
    ensure!(
        recovered.len() <= 1024 * 1024,
        "DPAPI plaintext exceeds value limit"
    );
    let job: RecoveryJob = serde_json::from_str(row.try_get("details_json")?)?;
    let id = scoped_id(
        "recovered-secret-",
        scope,
        job.inventory_run_id,
        &format!("{}:blob:{blob_file_id}", job.target_id),
    );
    let info = EntryInfo {
        id: id.clone(),
        label: source.path.clone(),
        account: None,
        class: "dpapi_blob_plaintext".into(),
        offset: Some(0),
        offset_space: "acquired_file".into(),
        value_bytes: Some(recovered.len()),
        state: "recovered".into(),
        reason: None,
    };
    let mut lineage = sources;
    lineage.push(source);
    let mut tx = pool.begin().await?;
    persistence::guard_inventory(&mut tx, &job).await?;
    let current: String =
        sqlx::query_scalar("SELECT fingerprint FROM recovered_stores WHERE target_id=?")
            .bind(&job.target_id)
            .fetch_one(&mut *tx)
            .await?;
    ensure!(
        current == row.try_get::<String, _>("fingerprint")?,
        "DPAPI store changed during decryption"
    );
    check_cancel(Some(cancel))?;
    sqlx::query("INSERT INTO recovered_secrets(id,target_id,operation,info_json,selector_json,value,sources_json) VALUES(?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET info_json=excluded.info_json,selector_json=excluded.selector_json,value=excluded.value,sources_json=excluded.sources_json")
        .bind(&id).bind(&job.target_id).bind(format!("dpapi-blob:{blob_file_id}")).bind(serde_json::to_string(&info)?).bind(serde_json::json!({"master_entry_id":master_id,"validation":"dpapi_blob_signature"}).to_string()).bind(recovered.as_slice()).bind(serde_json::to_string(&lineage)?).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(id)
}
