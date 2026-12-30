use std::time::Duration;

use clap::{Parser, error::ErrorKind};
use eidetica::{
    Error, Instance, NewAccount,
    backend::database::InMemory,
    sync::{Address, SyncError, transports::http::HttpTransport},
};
use tokio::{net::TcpListener, sync::oneshot, time::timeout};

use super::{daemon, serve};
use crate::cli::{Cli, Commands};

const FLAG: &str = "--http-sync-max-response-bytes";

#[test]
fn http_response_limit_cli_parsing() {
    for command in ["daemon", "serve"] {
        let parse = |options: &[&str]| {
            let cli = Cli::try_parse_from(
                ["eidetica", command]
                    .into_iter()
                    .chain(options.iter().copied()),
            )?;
            Ok::<_, clap::Error>(
                match cli.command.unwrap() {
                    Commands::Daemon(args) => args.http_sync.http_sync_max_response_bytes,
                    Commands::Serve(args) => args.http_sync.http_sync_max_response_bytes,
                    _ => unreachable!(),
                }
                .map(|limit| limit.get()),
            )
        };
        assert_eq!(parse(&[]).unwrap(), None);
        assert_eq!(
            parse(&[FLAG, &usize::MAX.to_string()]).unwrap(),
            Some(usize::MAX)
        );
        let overflow = format!("{}0", usize::MAX);
        for invalid in ["0", "unlimited", &overflow] {
            assert_eq!(
                parse(&[FLAG, invalid]).unwrap_err().kind(),
                ErrorKind::ValueValidation
            );
        }
    }
}

#[tokio::test]
async fn http_response_limit_cli_registration() {
    let peer = instance("peer").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = Address::http(listener.local_addr().unwrap().to_string());
    let (close, closing) = oneshot::channel();
    let wait = Duration::from_secs(5);
    let server = tokio::spawn(HttpTransport::serve_router(
        listener,
        HttpTransport::create_router(serve::http_sync_handler(&peer)),
        closing,
        wait,
    ));

    timeout(wait, async {
        for (options, shared_listener) in [
            (&["daemon"][..], false),
            (&["daemon", "--http-sync-bind", "127.0.0.1:5942", "--dashboard"][..], true),
            (&["serve"][..], false),
        ] {
            let client = instance("client").await;
            let sync = client.sync().unwrap();
            for (bytes, accepted) in [("1", false), ("8192", true)] {
                let cli = Cli::try_parse_from(
                    ["eidetica"]
                        .into_iter()
                        .chain(options.iter().copied())
                        .chain([FLAG, bytes]),
                )
                .unwrap();
                match cli.command.unwrap() {
                    Commands::Daemon(args) => {
                        daemon::register_http_sync(&sync, &args, shared_listener).await.unwrap();
                    }
                    Commands::Serve(args) => serve::register_http_sync(&sync, &args).await.unwrap(),
                    _ => unreachable!(),
                }
                let result = sync.connect_to_peer(&address).await;
                if accepted {
                    assert!(matches!(&result, Ok(key) if *key == peer.id()), "{options:?}: {result:?}");
                } else {
                    assert!(
                        matches!(&result, Err(Error::Sync(error)) if matches!(**error, SyncError::HttpResponseTooLarge { limit: 1 })),
                        "{options:?}: expected 1-byte limit, got {result:?}"
                    );
                }
            }
            sync.shutdown().await.unwrap();
        }
        close.send(()).unwrap();
        server.await.unwrap().unwrap();
    })
    .await
    .expect("loopback HTTP checks must remain bounded");
}

async fn instance(name: &str) -> Instance {
    let (instance, _) =
        Instance::create_backend(Box::new(InMemory::new()), NewAccount::passwordless(name))
            .await
            .unwrap();
    instance.enable_sync().await.unwrap();
    instance
}
