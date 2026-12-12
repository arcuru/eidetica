mod dashboard;
mod forms;
mod templates;

use clap::Parser;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    dashboard::run(dashboard::Args::parse()).await
}
