//! Build/query a separate contact projection of an existing Exhume index.
use anyhow::Result;
use clap::{Arg, ArgAction, Command};
use exhume_indexer::contacts::{self, BuildOptions, ContactQuery, MessageQuery, Scope};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::{
    path::PathBuf,
    sync::{atomic::AtomicBool, Arc},
};

#[tokio::main]
async fn main() -> Result<std::process::ExitCode> {
    let args = Command::new("contacts")
        .arg(
            Arg::new("index")
                .long("index")
                .required(true)
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("projection")
                .long("projection")
                .required(true)
                .value_parser(clap::value_parser!(PathBuf)),
        )
        .arg(
            Arg::new("source")
                .long("source-id")
                .required(true)
                .help("Persistent source ID from your case catalog"),
        )
        .arg(
            Arg::new("evidence")
                .long("evidence-id")
                .default_value("1")
                .value_parser(clap::value_parser!(i64)),
        )
        .arg(Arg::new("build").long("build").action(ArgAction::SetTrue))
        .arg(
            Arg::new("region")
                .long("phone-region")
                .requires("build")
                .help("Explicit country assumption for this evidence, e.g. BE"),
        )
        .arg(Arg::new("account").long("account-id"))
        .arg(
            Arg::new("mode")
                .long("mode")
                .default_value("contacts")
                .value_parser(["contacts", "accounts", "messages", "interactions", "issues"]),
        )
        .arg(
            Arg::new("limit")
                .long("limit")
                .default_value("50")
                .value_parser(clap::value_parser!(u32)),
        )
        .arg(
            Arg::new("offset")
                .long("offset")
                .default_value("0")
                .value_parser(clap::value_parser!(u32)),
        )
        .get_matches();
    let index = args
        .get_one::<PathBuf>("index")
        .ok_or_else(|| anyhow::anyhow!("--index required"))?;
    let path = args
        .get_one::<PathBuf>("projection")
        .ok_or_else(|| anyhow::anyhow!("--projection required"))?;
    let scope = Scope {
        source_id: args
            .get_one::<String>("source")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("--source-id required"))?,
        evidence_id: *args
            .get_one::<i64>("evidence")
            .ok_or_else(|| anyhow::anyhow!("--evidence-id required"))?,
    };
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(index).read_only(true))
        .await?;
    let cancel = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGINT, cancel.clone())?;
    #[cfg(unix)]
    signal_hook::flag::register(signal_hook::consts::SIGTERM, cancel.clone())?;
    if args.get_flag("build") {
        let report = contacts::build(
            &pool,
            path,
            &scope,
            BuildOptions {
                phone_region: args.get_one::<String>("region").cloned(),
                ..Default::default()
            },
            cancel.clone(),
        )
        .await?;
        eprintln!("{}", serde_json::to_string(&report)?);
    }
    let limit = *args
        .get_one::<u32>("limit")
        .ok_or_else(|| anyhow::anyhow!("--limit required"))?;
    let offset = *args
        .get_one::<u32>("offset")
        .ok_or_else(|| anyhow::anyhow!("--offset required"))?;
    let cq = ContactQuery {
        account_id: args.get_one::<String>("account").cloned(),
        limit,
        offset,
        ..Default::default()
    };
    let mq = MessageQuery {
        account_id: cq.account_id.clone(),
        limit,
        offset,
        ..Default::default()
    };
    let value = match args.get_one::<String>("mode").map(String::as_str) {
        Some("accounts") => {
            serde_json::to_value(contacts::query_accounts(&pool, path, &scope, cq, cancel).await?)?
        }
        Some("messages") => {
            serde_json::to_value(contacts::query_messages(&pool, path, &scope, mq, cancel).await?)?
        }
        Some("interactions") => serde_json::to_value(
            contacts::query_interactions(&pool, path, &scope, mq, cancel).await?,
        )?,
        Some("issues") => {
            serde_json::to_value(contacts::query_issues(&pool, path, &scope, cq, cancel).await?)?
        }
        _ => {
            serde_json::to_value(contacts::query_contacts(&pool, path, &scope, cq, cancel).await?)?
        }
    };
    println!("{}", serde_json::to_string_pretty(&value)?);
    pool.close().await;
    Ok(std::process::ExitCode::from(
        if value["partial"].as_bool() == Some(true) {
            2
        } else {
            0
        },
    ))
}
