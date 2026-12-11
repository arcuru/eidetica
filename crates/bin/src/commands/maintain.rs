//! Offline SQLite history maintenance.

use eidetica::backend::database::SqlxBackend;

use crate::backend::PRIMARY_WITHOUT_CACHE;
use crate::cli::{Backend, MaintainArgs};
use crate::output::OutputFormat;

pub async fn run(
    args: &MaintainArgs,
    format: OutputFormat,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = &args.backend_config;
    if !matches!(config.backend, Backend::Sqlite) {
        return Err("maintenance requires --backend sqlite".into());
    }
    let dir = config
        .data_dir
        .as_ref()
        .ok_or("Specify --data-dir explicitly")?;
    let path = dir.join("eidetica.db");
    if !path.is_file() {
        return Err(format!("SQLite database file does not exist: {}", path.display()).into());
    }

    let mut backend =
        SqlxBackend::open_sqlite_with_memory_cache(&path, PRIMARY_WITHOUT_CACHE).await?;
    let report = backend.maintain_sqlite_offline(args.vacuum).await?;
    match format {
        OutputFormat::Human => {
            let pages =
                |count: Option<u64>| count.map_or_else(|| "unknown".into(), |n| n.to_string());
            println!("SQLite maintenance: {}", path.display());
            println!("  WAL pages at sample: {}", pages(report.wal_pages));
            println!(
                "  Backfilled at sample: {}",
                pages(report.checkpointed_pages)
            );
            println!("  Checkpoint busy: {}", report.busy);
            println!("  Checkpoint truncated: {}", report.truncated);
            println!("  Vacuumed: {}", args.vacuum);
        }
        OutputFormat::Json => println!(
            "{}",
            serde_json::json!({
                "path": path,
                "checkpoint": report,
                "vacuumed": args.vacuum,
            })
        ),
    }
    if !report.truncated {
        return Err(
            "could not complete the SQLite checkpoint; stop other database users before retrying"
                .into(),
        );
    }
    Ok(())
}
