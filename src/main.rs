mod config;
mod database;
mod server;

use std::{path::Path, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Only static diagnostic codes cross the CLI boundary.
            eprintln!("psina: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), &'static str> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [mode, path] if mode == "migrate" => {
            let config: config::Database = config::read(Path::new(path))?;
            database::migrate(config.connect_as("psina_migrator")?).await
        }
        [mode, path, tail @ ..]
            if mode == "serve"
                && (tail.is_empty() || (tail.len() == 1 && tail[0] == "--supervised")) =>
        {
            let config = config::read(Path::new(path))?;
            server::serve(config, !tail.is_empty()).await
        }
        _ => Err("usage: psina migrate DB.json | psina serve SERVER.json [--supervised]"),
    }
}
