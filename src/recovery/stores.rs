//! Read-only, evidence-bound credential-store inspection.
//!
//! This API never publishes artefact objects or recovery jobs. Decrypted values
//! live in zeroizing handles owned by the caller; only entry metadata serializes.
use super::{
    blocked, blocking, check_cancel, evidence, RecoveryScope, RecoverySource, RecoveryStatus,
};
use anyhow::{ensure, Context, Result};
use exhume_artefacts::{
    formats::{dpapi, gnome_keyring, keychain, kwallet},
    ParserSecret,
};
use exhume_filesystem::{
    filesystem::{FileCommon, FileKind},
    Filesystem,
};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::sync::atomic::AtomicBool;
use zeroize::Zeroizing;

const MAX_ENTRIES: usize = 2_000;
const MAX_VALUE: usize = 1024 * 1024;
const MAX_VALUES: usize = 8 * 1024 * 1024;
pub const PARSERS: [&str; 4] = [
    "macos_keychain",
    "linux_kwallet",
    "linux_gnome_keyring",
    "windows_dpapi_masterkey",
];

/// Supported offline credential-store decoders.
pub fn supports(parser: &str) -> bool {
    PARSERS.contains(&parser)
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoreReference {
    pub artifact_id: String,
    pub file_id: String,
    pub parser: String,
    pub path: String,
    pub size_bytes: u64,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreQuery {
    pub parser: String,
    pub category: String,
    pub tag: String,
    pub offset: u32,
    pub limit: u32,
}
#[derive(Serialize)]
pub struct StorePage {
    pub revision: String,
    pub rows: Vec<StoreReference>,
    pub has_more: bool,
}

fn validate(scope: RecoveryScope) -> Result<()> {
    ensure!(
        scope.evidence_id > 0 && scope.partition_id > 0,
        "Invalid credential-store scope"
    );
    Ok(())
}
fn reference(row: &sqlx::sqlite::SqliteRow) -> Result<StoreReference> {
    let path: String = row.try_get("absolute_path")?;
    ensure!(path.len() <= 8192, "Credential-store path exceeds limit");
    Ok(StoreReference {
        artifact_id: row.try_get::<i64, _>("artifact_id")?.to_string(),
        file_id: row.try_get::<i64, _>("id")?.to_string(),
        parser: row.try_get("parser")?,
        path,
        size_bytes: u64::try_from(row.try_get::<i64, _>("size")?)?,
    })
}
pub async fn list(pool: &SqlitePool, scope: RecoveryScope, query: StoreQuery) -> Result<StorePage> {
    validate(scope)?;
    ensure!(
        PARSERS.contains(&query.parser.as_str())
            && query.category.len() <= 64
            && query.tag.len() <= 256
            && query.offset <= 1_000_000,
        "Invalid credential-store query"
    );
    let limit = if query.limit == 0 { 50 } else { query.limit };
    ensure!(limit <= 200, "Credential-store page limit exceeded");
    let revision = crate::publication::revision(pool, scope.evidence_id).await?;
    let rows = sqlx::query("SELECT a.id AS artifact_id,a.parser,s.id,s.absolute_path,s.size FROM artifacts a JOIN system_files s ON s.id=a.file_id AND s.evidence_id=a.evidence_id AND s.partition_id=a.partition_id WHERE a.evidence_id=? AND a.partition_id=? AND a.parser=? AND lower(a.category)=lower(?) AND a.tag=? AND s.is_dir=0 ORDER BY a.id LIMIT ? OFFSET ?")
        .bind(scope.evidence_id).bind(scope.partition_id).bind(query.parser).bind(query.category).bind(query.tag).bind(limit+1).bind(query.offset).fetch_all(pool).await?;
    let has_more = rows.len() > limit as usize;
    let rows = rows
        .iter()
        .take(limit as usize)
        .map(reference)
        .collect::<Result<_>>()?;
    ensure!(
        crate::publication::revision(pool, scope.evidence_id).await? == revision,
        "Credential-store inventory changed; refresh the list"
    );
    Ok(StorePage {
        revision,
        rows,
        has_more,
    })
}

#[derive(Clone, Serialize, Deserialize)]
pub struct EntryInfo {
    pub id: String,
    pub label: String,
    pub account: Option<String>,
    pub class: String,
    pub offset: Option<usize>,
    pub offset_space: String,
    pub value_bytes: Option<usize>,
    pub state: String,
    pub reason: Option<String>,
}
pub struct StoreEntry {
    pub info: EntryInfo,
    pub(crate) selector: serde_json::Value,
    value: Option<ParserSecret>,
}
impl StoreEntry {
    pub fn value(&self) -> Option<&[u8]> {
        self.value.as_ref().map(ParserSecret::expose)
    }
}
/// No Debug/Serialize implementation: values must only be exposed explicitly.
pub struct StoreContents {
    pub store: StoreReference,
    pub revision: String,
    pub sources: Vec<RecoverySource>,
    pub validation: String,
    pub limitations: Vec<String>,
    pub partial: bool,
    pub entries: Vec<StoreEntry>,
    value_bytes: usize,
}
impl StoreContents {
    fn push(
        &mut self,
        label: String,
        account: Option<String>,
        class: &str,
        offset: Option<usize>,
        space: &str,
        value: Result<ParserSecret>,
    ) {
        let (value, reason) = match value {
            Ok(value)
                if value.expose().len() <= MAX_VALUE
                    && self.value_bytes + value.expose().len() <= MAX_VALUES =>
            {
                (Some(value), None)
            }
            Ok(_) => (
                None,
                Some("Recovered value exceeds the bounded store recovery limit.".into()),
            ),
            Err(error) => (None, Some(error.to_string())),
        };
        let size = value.as_ref().map(|value| value.expose().len());
        self.value_bytes += size.unwrap_or(0);
        self.partial |= value.is_none();
        self.entries.push(StoreEntry {
            info: EntryInfo {
                id: self.entries.len().to_string(),
                label,
                account,
                class: class.into(),
                offset,
                offset_space: space.into(),
                value_bytes: size,
                state: if value.is_some() {
                    "recovered"
                } else {
                    "unavailable"
                }
                .into(),
                reason,
            },
            selector: serde_json::Value::Null,
            value,
        });
    }
}

/// Password and entropy are borrowed, operation-local secrets. A blob reference
/// is an indexed system_files row in the same partition, never a host path.
pub struct InspectRequest<'a> {
    pub artifact_id: i64,
    pub revision: &'a str,
    pub password: &'a ParserSecret,
    pub blob_file_id: Option<i64>,
    pub entropy: Option<&'a [u8]>,
}
pub async fn inspect<F: Filesystem>(
    pool: &SqlitePool,
    fs: &mut F,
    scope: RecoveryScope,
    request: InspectRequest<'_>,
    cancel: &AtomicBool,
) -> Result<StoreContents>
where
    F::FileType: FileCommon,
{
    validate(scope)?;
    check_cancel(Some(cancel))?;
    ensure!(
        request.entropy.is_none() || request.blob_file_id.is_some(),
        "DPAPI entropy requires a selected blob file"
    );
    ensure!(
        request.artifact_id > 0
            && request.password.expose().len() <= 65_536
            && request.entropy.is_none_or(|v| v.len() <= 65_536),
        "Invalid store unlock input"
    );
    ensure!(
        crate::publication::revision(pool, scope.evidence_id).await? == request.revision,
        "Credential-store inventory changed; refresh the list"
    );
    let row = sqlx::query("SELECT a.id AS artifact_id,a.parser,s.id,s.identifier,s.absolute_path,s.size FROM artifacts a JOIN system_files s ON s.id=a.file_id AND s.evidence_id=a.evidence_id AND s.partition_id=a.partition_id WHERE a.id=? AND a.evidence_id=? AND a.partition_id=? AND s.is_dir=0")
        .bind(request.artifact_id).bind(scope.evidence_id).bind(scope.partition_id).fetch_optional(pool).await?.context("Credential store is outside this evidence scope")?;
    let store = reference(&row)?;
    ensure!(
        PARSERS.contains(&store.parser.as_str()),
        "Unsupported credential-store parser"
    );
    ensure!(
        store.parser == "windows_dpapi_masterkey"
            || (request.blob_file_id.is_none() && request.entropy.is_none()),
        "Blob options apply only to DPAPI"
    );
    let mut source = evidence::source_row(&row, "credential_store")?;
    let maximum = if store.parser == "windows_dpapi_masterkey" {
        dpapi::MAX_INPUT_BYTES as u64
    } else {
        64 * 1024 * 1024
    };
    let bytes = read(fs, &mut source, maximum, cancel)?;
    let mut output = StoreContents {
        store,
        revision: request.revision.into(),
        sources: vec![source],
        validation: String::new(),
        limitations: Vec::new(),
        partial: false,
        entries: Vec::new(),
        value_bytes: 0,
    };
    match output.store.parser.as_str() {
        "macos_keychain" => {
            let file = keychain::LegacyKeychain::parse(&bytes)?;
            let salt = file.protected_entropy_identifier();
            let unlocked = match blocking(|| {
                file.unlock_password(request.password.expose(), Some(cancel))
            }) {
                Ok(unlocked) => {
                    output.validation = "Keychain database keys authenticated. Successfully recovered entries have authenticated wrapping keys; password payloads have no authentication tag.".into();
                    unlocked
                }
                Err(keychain::KeychainError::AuthenticationFailed) => {
                    let salt = salt.context("Keychain database protection metadata is missing")?;
                    let root = output
                        .store
                        .path
                        .split_once("/Users/")
                        .map_or("", |(root, _)| root);
                    let directory = format!("{root}/private/var/db/SystemKeys/");
                    let row = sqlx::query("SELECT id,identifier,absolute_path,size FROM system_files WHERE evidence_id=? AND partition_id=? AND is_dir=0 AND lower(name)=lower(?) AND absolute_path=?||name ORDER BY id LIMIT 2")
                        .bind(scope.evidence_id).bind(scope.partition_id).bind(salt).bind(directory).fetch_all(pool).await?;
                    ensure!(row.len() <= 1, "Keychain SystemKeys companion is ambiguous");
                    let row = row.first().ok_or_else(|| blocked(RecoveryStatus::AuthenticationFailed, "Keychain password rejected; a required SystemKeys companion may also be missing."))?;
                    let mut source = evidence::source_row(row, "protected_entropy")?;
                    let data = read(fs, &mut source, 1024 * 1024, cancel)?;
                    let plist::Value::Data(entropy) =
                        plist::Value::from_reader(std::io::Cursor::new(data.as_slice()))?
                    else {
                        anyhow::bail!("SystemKeys companion is not CFData");
                    };
                    let entropy = Zeroizing::new(entropy);
                    let entropy: &[u8; 32] = entropy
                        .as_slice()
                        .try_into()
                        .context("SystemKeys companion must contain 32 bytes")?;
                    let file = keychain::LegacyKeychain::parse(&bytes)?;
                    let unlocked = blocking(|| {
                        file.unlock_login_password(request.password.expose(), entropy, Some(cancel))
                    })?;
                    output.sources.push(source);
                    output.validation = "Keychain database keys authenticated using the acquired SystemKeys companion. Successfully recovered entries have authenticated wrapping keys; password payloads have no authentication tag.".into();
                    unlocked
                }
                Err(error) => return Err(error.into()),
            };
            output.limitations.push("Only legacy file-based Keychain generic-password payloads are currently recoverable. Internet passwords, certificates/private keys and modern SQLite/SEP keychains are outside this value viewer.".into());
            output.limitations.push("Searchable service/account attributes and item CBC payloads are not authenticated. Recovered values are candidates until validated by their consuming application.".into());
            let items = unlocked.generic_passwords()?;
            output.partial |= items.len() > MAX_ENTRIES;
            for item in items.iter().take(MAX_ENTRIES) {
                check_cancel(Some(cancel))?;
                let recovered = blocking(|| {
                    unlocked.recover_generic_password_at(item.record_offset(), Some(cancel))
                });
                let offsets = recovered
                    .as_ref()
                    .map(|value| vec![value.record_offset(), value.wrapping_key_record_offset()])
                    .unwrap_or_else(|_| vec![item.record_offset()]);
                let value = recovered
                    .map(|value| ParserSecret::new(value.expose().to_vec()))
                    .map_err(Into::into);
                output.push(
                    display(item.service().unwrap_or_default()),
                    item.account().map(display),
                    "generic_password",
                    Some(item.record_offset()),
                    "acquired_file",
                    value,
                );
                if let Some(entry) = output.entries.last_mut() {
                    entry.selector = serde_json::json!({"service_hex": item.service().map(hex::encode), "account_hex": item.account().map(hex::encode), "record_offsets": offsets});
                }
            }
        }
        "linux_kwallet" => {
            let path = output
                .store
                .path
                .strip_suffix(".kwl")
                .context("KWallet filename has no .kwl extension")?;
            let mut source = dependency(pool, scope, &format!("{path}.salt"), "wallet_salt")
                .await?
                .ok_or_else(|| blocked(RecoveryStatus::MissingEvidence, "kwallet_salt_missing"))?;
            let salt = read(fs, &mut source, kwallet::SALT_BYTES as u64, cancel)?;
            let file = kwallet::KWallet::parse(&bytes)?;
            let unlocked =
                blocking(|| file.unlock_password(request.password.expose(), &salt, Some(cancel)))?;
            output.sources.push(source);
            output.validation = "KWallet encrypted unkeyed SHA-1 checksum and outer-index consistency verified; this is not a MAC.".into();
            output.limitations.push("Only password entries are decoded. Stream and map entries retain their metadata with an explicit unsupported value status.".into());
            output.partial |= unlocked.entries().count() > MAX_ENTRIES;
            for item in unlocked.entries().take(MAX_ENTRIES) {
                check_cancel(Some(cancel))?;
                let value = unlocked
                    .recover_password(&item.folder, &item.name, Some(cancel))
                    .map(|value| ParserSecret::new(value.expose().to_vec()))
                    .map_err(Into::into);
                output.push(
                    format!(
                        "{} / {}",
                        display(item.folder.as_bytes()),
                        display(item.name.as_bytes())
                    ),
                    None,
                    match item.entry_type {
                        1 => "password",
                        2 => "stream",
                        3 => "map",
                        _ => "unknown",
                    },
                    Some(item.decrypted_offset),
                    "decrypted_payload",
                    value,
                );
                if let Some(entry) = output.entries.last_mut() {
                    entry.selector = serde_json::json!({"folder":item.folder,"name":item.name,"record_offsets":[item.index_offset]});
                }
            }
        }
        "linux_gnome_keyring" => {
            let file = gnome_keyring::GnomeKeyring::parse(&bytes)?;
            let unlocked =
                blocking(|| file.unlock_password(request.password.expose(), Some(cancel)))?;
            output.validation = "GNOME Keyring unkeyed payload MD5 verified; the outer index and payload have no cryptographic authentication tag.".into();
            output.partial |= unlocked.items().count() > MAX_ENTRIES;
            for item in unlocked.items().take(MAX_ENTRIES) {
                check_cancel(Some(cancel))?;
                let value = unlocked
                    .recover_item(item.id, Some(cancel))
                    .map(|v| ParserSecret::new(v.expose().to_vec()))
                    .map_err(Into::into);
                let account = item.attributes.get("account").and_then(|v| match v {
                    gnome_keyring::AttributeValue::Text(Some(v)) => Some(display(v.as_bytes())),
                    _ => None,
                });
                output.push(
                    item.display_name
                        .as_ref()
                        .map(|s| display(s.as_bytes()))
                        .unwrap_or_else(|| item.id.to_string()),
                    account,
                    "password",
                    Some(item.decrypted_offset),
                    "decrypted_payload",
                    value,
                );
                if let Some(entry) = output.entries.last_mut() {
                    entry.selector = serde_json::json!({"item_id":item.id,"attributes":item.attributes,"record_offsets":[item.index_offset]});
                }
            }
        }
        "windows_dpapi_masterkey" => {
            let sid = output
                .store
                .path
                .rsplit(['/', '\\'])
                .nth(1)
                .context("Master-key source has no SID directory")?
                .to_string();
            let password = std::str::from_utf8(request.password.expose())
                .context("DPAPI password requires exact UTF-8 bytes")?;
            let file = dpapi::MasterKeyFile::parse(&bytes)?;
            let master = blocking(|| file.unlock_local_password(&sid, password, Some(cancel)))?;
            output.validation = "DPAPI local-account master-key authentication verified. Blob plaintext is returned only after its signature verifies.".into();
            output.limitations.push("Supports AES-256/SHA-512 local-account master keys and matching raw DPAPI blobs. Credential Manager/Vault container decoding, domain/backup-key recovery and DPAPI-NG are outside this viewer.".into());
            output.push(
                master.guid().into(),
                Some(sid.clone()),
                "master_key",
                None,
                "acquired_file",
                Ok(ParserSecret::new(master.expose().to_vec())),
            );
            if let Some(entry) = output.entries.last_mut() {
                entry.selector = serde_json::json!({"guid":master.guid(),"sid":sid});
            }
            if let Some(id) = request.blob_file_id {
                let row = sqlx::query("SELECT id,identifier,absolute_path,size FROM system_files WHERE id=? AND evidence_id=? AND partition_id=? AND is_dir=0")
                    .bind(id).bind(scope.evidence_id).bind(scope.partition_id).fetch_optional(pool).await?.context("DPAPI blob file is outside this evidence scope")?;
                let mut source = evidence::source_row(&row, "dpapi_blob")?;
                let blob_bytes = read(fs, &mut source, dpapi::MAX_INPUT_BYTES as u64, cancel)?;
                let value = dpapi::Blob::parse(&blob_bytes)
                    .and_then(|blob| {
                        blocking(|| blob.decrypt(&master, request.entropy, Some(cancel)))
                    })
                    .map(|value| ParserSecret::new(value.to_vec()))
                    .map_err(Into::into);
                output.push(
                    display(source.path.as_bytes()),
                    None,
                    "dpapi_blob_plaintext",
                    Some(0),
                    "acquired_file",
                    value,
                );
                output.sources.push(source);
            }
        }
        _ => anyhow::bail!("Unsupported credential store"),
    }
    if output.partial {
        output.limitations.push("Some entries are unavailable or a store recovery limit was reached (2,000 entries, 1 MiB per value, 8 MiB total). Inspect each entry's status.".into());
    }
    check_cancel(Some(cancel))?;
    ensure!(
        crate::publication::revision(pool, scope.evidence_id).await? == request.revision,
        "Source changed during credential-store inspection"
    );
    Ok(output)
}
fn read<F: Filesystem>(
    fs: &mut F,
    source: &mut RecoverySource,
    maximum: u64,
    cancel: &AtomicBool,
) -> Result<Zeroizing<Vec<u8>>>
where
    F::FileType: FileCommon,
{
    let file = blocking(|| {
        fs.get_file(source.fs_identifier)
            .or_else(|_| fs.get_file_by_path(&source.path, source.fs_identifier))
    })
    .map_err(|_| {
        blocked(
            RecoveryStatus::FileRead,
            "Credential-store source could not be opened.",
        )
    })?;
    ensure!(
        file.entry_kind() == FileKind::Regular,
        "Credential input must be a regular acquired file"
    );
    evidence::read_source(fs, source, maximum, Some(cancel))
}
async fn dependency(
    pool: &SqlitePool,
    scope: RecoveryScope,
    path: &str,
    role: &str,
) -> Result<Option<RecoverySource>> {
    let rows = sqlx::query("SELECT id,identifier,absolute_path,size FROM system_files WHERE evidence_id=? AND partition_id=? AND is_dir=0 AND absolute_path=? ORDER BY id LIMIT 2")
        .bind(scope.evidence_id).bind(scope.partition_id).bind(path).fetch_all(pool).await?;
    ensure!(rows.len() <= 1, "Ambiguous credential-store companion");
    rows.first()
        .map(|row| evidence::source_row(row, role))
        .transpose()
}
fn display(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) if text.chars().count() <= 512 => text.into(),
        Ok(text) => format!(
            "{} [display truncated]",
            text.chars().take(512).collect::<String>()
        ),
        Err(_) => format!(
            "hex:{}{}",
            hex::encode(&bytes[..bytes.len().min(128)]),
            if bytes.len() > 128 {
                " [display truncated]"
            } else {
                ""
            }
        ),
    }
}
