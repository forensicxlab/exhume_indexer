use anyhow::{Context, Result};
use serde_json::Value;
use std::{
    path::Path,
    process::{Command, Output},
};

fn run(root: &Path, args: &[&str]) -> Result<Output> {
    Ok(Command::new(env!("CARGO_BIN_EXE_exhume_indexer"))
        .current_dir(root)
        .args(["--no-progress", "--log-level", "error"])
        .args(args)
        .output()?)
}

#[test]
fn relative_source_exports_portable_absolute_manifest_after_indexing() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let source = temp.path().join("evidence");
    std::fs::create_dir(&source)?;
    std::fs::write(source.join("note.txt"), b"synthetic investigator fixture")?;
    let output = run(
        temp.path(),
        &[
            "--body",
            "evidence",
            "--database",
            "evidence.sqlite",
            "--evidence-id",
            "7",
            "--json-report",
            "--mcp-manifest",
            "case.mcp.json",
            "--mcp-workspace",
            "derived",
        ],
    )?;
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["status"], "complete");
    assert_eq!(
        report["mcp_manifest"],
        temp.path()
            .canonicalize()?
            .join("case.mcp.json")
            .to_str()
            .context("manifest UTF-8")?
    );
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(temp.path().join("case.mcp.json"))?)?;
    assert_eq!(manifest["allow_derived_writes"], true);
    assert_eq!(
        manifest["workspace"],
        temp.path()
            .canonicalize()?
            .join("derived")
            .to_str()
            .context("workspace UTF-8")?
    );
    let registered = &manifest["sources"][0];
    assert_eq!(registered["id"], "evidence");
    assert_eq!(registered["evidence_id"], "7");
    assert_eq!(registered["kind"], "folder");
    assert_eq!(registered["format"], "auto");
    assert_eq!(
        registered["path"],
        source.canonicalize()?.to_str().context("source UTF-8")?
    );
    assert_eq!(
        registered["index_path"],
        temp.path()
            .join("evidence.sqlite")
            .canonicalize()?
            .to_str()
            .context("index UTF-8")?
    );
    assert_eq!(
        std::fs::read(source.join("note.txt"))?,
        b"synthetic investigator fixture"
    );
    assert!(
        !temp.path().join("derived").exists(),
        "Exporting the handoff does not start MCP"
    );
    Ok(())
}

#[test]
fn manifest_and_workspace_flags_require_each_other() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir(temp.path().join("evidence"))?;
    for args in [
        vec!["--body", "evidence", "--mcp-manifest", "case.json"],
        vec!["--body", "evidence", "--mcp-workspace", "derived"],
    ] {
        let output = run(temp.path(), &args)?;
        assert_eq!(output.status.code(), Some(2));
        assert!(!temp.path().join("evidence.sqlite").exists());
    }
    Ok(())
}

#[test]
fn existing_manifest_is_preserved_and_preflight_does_not_create_index() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir(temp.path().join("evidence"))?;
    let manifest = temp.path().join("case.json");
    std::fs::write(&manifest, b"existing investigator configuration")?;
    let output = run(
        temp.path(),
        &[
            "--body",
            "evidence",
            "--database",
            "index.sqlite",
            "--mcp-manifest",
            "case.json",
            "--mcp-workspace",
            "derived",
        ],
    )?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        std::fs::read(manifest)?,
        b"existing investigator configuration"
    );
    assert!(!temp.path().join("index.sqlite").exists());
    Ok(())
}

#[test]
fn manifest_sidecar_and_workspace_source_collisions_fail_before_indexing() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir(temp.path().join("evidence"))?;
    std::fs::create_dir(temp.path().join("workspace"))?;
    for (manifest, workspace) in [
        ("index.sqlite-wal", "derived"),
        ("case.json", "evidence/derived"),
        ("evidence/case.json", "derived"),
        ("index.sqlite", "derived"),
        ("derived", "derived"),
        ("derived", "derived/workspace"),
        ("workspace/exhume-mcp.sqlite", "workspace"),
    ] {
        let output = run(
            temp.path(),
            &[
                "--body",
                "evidence",
                "--database",
                "index.sqlite",
                "--mcp-manifest",
                manifest,
                "--mcp-workspace",
                workspace,
            ],
        )?;
        assert_eq!(
            output.status.code(),
            Some(1),
            "{manifest} {workspace}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!temp.path().join("index.sqlite").exists());
        assert!(!temp.path().join(manifest).exists());
    }
    Ok(())
}

#[test]
fn failed_source_analysis_does_not_publish_manifest() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::write(temp.path().join("corrupt.raw"), vec![0x5a; 512])?;
    let output = run(
        temp.path(),
        &[
            "--body",
            "corrupt.raw",
            "--offset",
            "0",
            "--size",
            "1",
            "--database",
            "index.sqlite",
            "--mcp-manifest",
            "case.json",
            "--mcp-workspace",
            "derived",
        ],
    )?;
    assert_eq!(
        output.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!temp.path().join("case.json").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn writable_index_alias_to_source_is_rejected_without_touching_evidence() -> Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::create_dir(temp.path().join("evidence"))?;
    let source_file = temp.path().join("evidence/original.sqlite");
    std::fs::write(&source_file, b"original bytes are not a database")?;
    std::fs::hard_link(&source_file, temp.path().join("index.sqlite"))?;
    let output = run(
        temp.path(),
        &[
            "--body",
            "evidence",
            "--database",
            "index.sqlite",
            "--mcp-manifest",
            "case.json",
            "--mcp-workspace",
            "derived",
        ],
    )?;
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        std::fs::read(source_file)?,
        b"original bytes are not a database"
    );
    assert!(!temp.path().join("case.json").exists());
    Ok(())
}
