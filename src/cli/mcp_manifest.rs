//! Opt-in MCP handoff serialization. This adapter does not depend on MCP runtime APIs.
use anyhow::{bail, ensure, Context, Result};
use serde::Serialize;
use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};
use std::{
    io::Write,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

pub struct Request<'a> {
    pub manifest: &'a Path,
    pub workspace: &'a Path,
    pub source: &'a Path,
    pub components: &'a [PathBuf],
    pub index: &'a Path,
    pub search_index: Option<&'a Path>,
    pub evidence_id: i64,
    pub format: &'a str,
    pub is_folder: bool,
    pub retry: bool,
}

pub struct McpHandoff {
    manifest: PathBuf,
    workspace: PathBuf,
    source: PathBuf,
    components: Vec<PathBuf>,
    index: PathBuf,
    search_index: Option<PathBuf>,
    evidence_id: i64,
    format: String,
    is_folder: bool,
}

#[derive(Serialize)]
struct Manifest<'a> {
    workspace: &'a Path,
    allow_derived_writes: bool,
    sources: [Source<'a>; 1],
}
#[derive(Serialize)]
struct Source<'a> {
    id: &'static str,
    name: &'static str,
    path: &'a Path,
    kind: &'static str,
    evidence_id: String,
    format: &'a str,
    index_path: &'a Path,
}

impl McpHandoff {
    /// Validate destinations before indexing opens a writable database.
    pub async fn prepare(request: Request<'_>) -> Result<Self> {
        ensure!(request.evidence_id > 0, "MCP evidence ID must be positive");
        reject_write_alias(request.manifest)?;
        ensure!(
            !request.manifest.try_exists()?,
            "MCP manifest already exists; it was not overwritten"
        );
        let manifest = normalize(request.manifest)?;
        ensure!(
            manifest.parent().is_some_and(Path::is_dir),
            "MCP manifest parent directory must already exist"
        );
        reject_write_alias(request.index)?;
        if let Some(search) = request.search_index {
            reject_write_alias(search)?;
        }
        let this = Self {
            manifest,
            workspace: normalize(request.workspace)?,
            source: request.source.canonicalize()?,
            components: request
                .components
                .iter()
                .map(|p| p.canonicalize())
                .collect::<std::io::Result<_>>()?,
            index: normalize(request.index)?,
            search_index: request.search_index.map(normalize).transpose()?,
            evidence_id: request.evidence_id,
            format: request.format.to_owned(),
            is_folder: request.is_folder,
        };
        this.check_paths()?;
        if this.index.exists() {
            let pool = SqlitePool::connect_with(
                SqliteConnectOptions::new()
                    .filename(&this.index)
                    .read_only(true)
                    .create_if_missing(false),
            )
            .await?;
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='evidence')",
            )
            .fetch_one(&pool)
            .await?;
            let checked = if exists {
                this.check_registration(&pool, request.retry).await
            } else {
                Ok(())
            };
            pool.close().await;
            checked?;
        }
        Ok(this)
    }

    fn check_paths(&self) -> Result<()> {
        ensure!(
            !self.manifest.try_exists()?,
            "MCP manifest already exists; it was not overwritten"
        );
        ensure!(
            !self.workspace.exists() || self.workspace.is_dir(),
            "MCP workspace must be a directory"
        );
        ensure!(
            !overlap(&self.workspace, &self.manifest),
            "MCP manifest must be outside the workspace and must not be its parent"
        );
        let components = self.components.iter().chain(std::iter::once(&self.source));
        for component in components {
            ensure!(
                !overlap(&self.workspace, component),
                "MCP workspace overlaps original evidence"
            );
            ensure!(
                !aliases(&self.manifest, component)?
                    && !(self.is_folder && self.manifest.starts_with(component)),
                "MCP manifest overlaps original evidence"
            );
        }
        let mut protected = sqlite_paths(&self.index);
        if let Some(search) = &self.search_index {
            let search_paths = sqlite_paths(search);
            for path in &search_paths {
                for index in &protected {
                    ensure!(
                        !aliases(path, index)?,
                        "Search index collides with the evidence index or its SQLite sidecars"
                    );
                }
            }
            protected.extend(search_paths);
        }
        for path in protected {
            reject_write_alias(&path)?;
            ensure!(
                !overlap(&self.workspace, &path),
                "MCP workspace overlaps an index or its SQLite sidecars"
            );
            ensure!(
                !aliases(&self.manifest, &path)? && !path.starts_with(&self.manifest),
                "MCP manifest collides with an index or its SQLite sidecars"
            );
            for component in self.components.iter().chain(std::iter::once(&self.source)) {
                ensure!(
                    !aliases(&path, component)? && !(self.is_folder && path.starts_with(component)),
                    "An index or SQLite sidecar overlaps original evidence"
                );
            }
        }
        Ok(())
    }

    async fn check_registration(&self, pool: &SqlitePool, require_absolute: bool) -> Result<()> {
        let rows: Vec<(i64, String, String)> =
            sqlx::query_as("SELECT id,path,type FROM evidence ORDER BY id LIMIT 2")
                .fetch_all(pool)
                .await?;
        ensure!(
            rows.len() == 1,
            "MCP handoff requires an index containing exactly one registered evidence source"
        );
        let (id, path, kind) = &rows[0];
        ensure!(
            *id == self.evidence_id
                && Path::new(path).canonicalize()? == self.source
                && kind.eq_ignore_ascii_case("Folder") == self.is_folder,
            "Index evidence registration does not match the MCP source"
        );
        ensure!(!require_absolute || Path::new(path).is_absolute(), "Existing index stores a relative evidence path; MCP handoff requires an absolute registered path. A fresh indexing run can register the canonical source without rewriting historical metadata solely for export");
        Ok(())
    }

    /// Publish only after the caller has established non-cancelled useful coverage.
    pub async fn write(&self, pool: &SqlitePool, cancel: &AtomicBool) -> Result<Option<PathBuf>> {
        self.check_paths()?;
        self.check_registration(pool, true).await?;
        let manifest = Manifest {
            workspace: &self.workspace,
            allow_derived_writes: true,
            sources: [Source {
                id: "evidence",
                name: "Indexed evidence",
                path: &self.source,
                kind: if self.is_folder { "folder" } else { "disk" },
                evidence_id: self.evidence_id.to_string(),
                format: &self.format,
                index_path: &self.index,
            }],
        };
        let mut output = tempfile::NamedTempFile::new_in(
            self.manifest.parent().context("Manifest has no parent")?,
        )?;
        serde_json::to_writer_pretty(&mut output, &manifest)?;
        output.write_all(b"\n")?;
        output.as_file().sync_all()?;
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        output
            .persist_noclobber(&self.manifest)
            .map_err(|error| error.error)
            .context("Publishing MCP manifest without overwriting an existing file")?;
        Ok(Some(self.manifest.clone()))
    }
}

fn sqlite_paths(path: &Path) -> Vec<PathBuf> {
    let mut paths = vec![path.to_owned()];
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        paths.push(PathBuf::from(name));
    }
    paths
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn reject_write_alias(path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "MCP handoff output paths must not be symlinks"
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                ensure!(
                    !meta.is_file() || meta.nlink() == 1,
                    "MCP handoff output paths must not have hard-link aliases"
                );
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
fn aliases(a: &Path, b: &Path) -> Result<bool> {
    if normalize(a)? == normalize(b)? {
        return Ok(true);
    }
    #[cfg(unix)]
    if a.exists() && b.exists() {
        use std::os::unix::fs::MetadataExt;
        let a = std::fs::metadata(a)?;
        let b = std::fs::metadata(b)?;
        return Ok(a.dev() == b.dev() && a.ino() == b.ino());
    }
    Ok(false)
}
fn normalize(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    ensure!(
        !absolute
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir)),
        "MCP handoff paths must not contain parent traversal"
    );
    let mut existing = absolute.as_path();
    let mut tail = Vec::new();
    while !existing.try_exists()? {
        tail.push(
            existing
                .file_name()
                .context("Invalid MCP handoff path")?
                .to_os_string(),
        );
        existing = existing.parent().context("Invalid MCP handoff parent")?;
    }
    let mut normalized = existing.canonicalize()?;
    for component in tail.into_iter().rev() {
        normalized.push(component);
    }
    if !normalized.is_absolute() {
        bail!("MCP handoff paths must be absolute");
    }
    Ok(normalized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancellation_before_publication_leaves_no_manifest() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("evidence");
        std::fs::create_dir(&source)?;
        let source = source.canonicalize()?;
        let index = temp.path().join("index.sqlite");
        let pool = SqlitePool::connect_with(
            SqliteConnectOptions::new()
                .filename(&index)
                .create_if_missing(true),
        )
        .await?;
        exhume_indexer::ensure_tables(&pool).await?;
        exhume_indexer::ensure_evidence_row(
            &pool,
            1,
            source.to_str().context("UTF-8 source")?,
            true,
        )
        .await?;
        let manifest = temp.path().join("case.json");
        let handoff = McpHandoff::prepare(Request {
            manifest: &manifest,
            workspace: &temp.path().join("derived"),
            source: &source,
            components: std::slice::from_ref(&source),
            index: &index,
            search_index: None,
            evidence_id: 1,
            format: "auto",
            is_folder: true,
            retry: false,
        })
        .await?;
        assert!(handoff
            .write(&pool, &AtomicBool::new(true))
            .await?
            .is_none());
        assert!(!manifest.exists());
        pool.close().await;
        Ok(())
    }
}
