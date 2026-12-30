pub mod daemon;
pub mod db;
pub mod health;
pub mod info;
pub mod maintain;
pub mod serve;

use eidetica::sync::transports::http::{HttpTransport, HttpTransportBuilder};

use crate::cli::HttpSyncArgs;

fn http_sync_builder(args: &HttpSyncArgs) -> HttpTransportBuilder {
    let builder = HttpTransport::builder();
    match args.http_sync_max_response_bytes {
        Some(limit) => builder.max_response_bytes(limit.get()),
        None => builder,
    }
}

#[cfg(test)]
mod http_sync_tests;
