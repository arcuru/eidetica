use clap::Parser;

use eidetica_bin::{cli, commands, output};

use cli::{Cli, Commands, DaemonCommand, DbCommands};
use output::OutputFormat;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let format = if cli.json {
        OutputFormat::Json
    } else {
        OutputFormat::Human
    };

    match cli.command {
        Some(Commands::Health(ref args)) => commands::health::run(args).await,
        Some(Commands::Serve(ref args)) => commands::serve::run(args).await,
        Some(Commands::Daemon(ref args)) => match &args.command {
            Some(DaemonCommand::Init(init_args)) => {
                #[cfg(feature = "service-read-v1")]
                if args.read_v1 {
                    return Err("--read-v1 is only valid when serving, not with daemon init".into());
                }
                commands::daemon::run_init(init_args, &args.backend_config).await
            }
            None => commands::daemon::run(args).await,
        },
        Some(Commands::Info(ref args)) => commands::info::run(args, format).await,
        Some(Commands::Maintain(ref args)) => commands::maintain::run(args, format).await,
        Some(Commands::Account(ref args)) => commands::account::run(args, format).await,
        Some(Commands::Db {
            command: DbCommands::List(ref args),
        }) => commands::db::list(args, format).await,
        Some(Commands::Db {
            command: DbCommands::ResetLocalVerification(ref args),
        }) => commands::db::reset_local_verification(args).await,
        Some(Commands::Db {
            command: DbCommands::RepairVerification(ref args),
        }) => commands::db::repair_verification(args).await,
        None => {
            // Default to serve with default args for backward compatibility
            let serve_cli = Cli::parse_from(["eidetica", "serve"]);
            if let Some(Commands::Serve(ref args)) = serve_cli.command {
                commands::serve::run(args).await
            } else {
                unreachable!()
            }
        }
    }
}
