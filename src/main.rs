mod adapter;
mod adapter_tls;
mod auth;
mod cli;
mod clock;
mod config;
mod database;
mod extension_trust;
mod extensions;
mod external;
mod oidc;
mod password;
mod proof;
mod provision;
mod server;
#[cfg(windows)]
mod windows_service;

use std::{path::Path, process::ExitCode};

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(windows)]
    if let Some(code) = windows_service::run(&args) {
        return code;
    }
    if let Some(code) = cli::run(&args).await {
        return code;
    }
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
        [mode, profile, params @ ..]
            if matches!(
                mode.to_str(),
                Some(
                    "extension-admin"
                        | "extension-publisher"
                        | "extension-distrust"
                        | "extension-stage"
                        | "extension-prepare"
                )
            ) =>
        {
            let config: config::Database = config::read(Path::new(profile))?;
            let db = config.connect_as("psina_migrator")?;
            let value = match (mode.to_str(), params) {
                (Some("extension-prepare"), [file]) => {
                    extension_trust::prepare(db, Path::new(file)).await?
                }
                _ => extensions::console(db, mode, params).await?,
            };
            println!("{value}");
            Ok(())
        }
        [mode, file] if mode == "extension-check" => {
            let bytes = config::local_file(Path::new(file), false)?;
            let manifest = extensions::manifest(&bytes)?;
            println!("{manifest}");
            Ok(())
        }
        [mode, root] if mode == "provision-local" => provision::prepare(Path::new(root)).await,
        [mode, name, cert, key, ca] if mode == "check-tls" => server::check_tls(
            name.to_str().ok_or("invalid_name")?,
            Path::new(cert),
            Path::new(key),
            Path::new(ca),
        ),
        [mode, path, tail @ ..]
            if mode == "external"
                || mode == "oidc-client"
                || mode == "oidc-key"
                || mode == "oidc-status" =>
        {
            let config: config::Database = config::read(Path::new(path))?;
            let args = tail
                .iter()
                .map(|s| s.to_str().ok_or("invalid_argument"))
                .collect::<Result<Vec<_>, _>>()?;
            let db = config.connect_as("psina_migrator")?;
            let value = if mode == "external" {
                external::console(&db, &args).await?
            } else {
                oidc::console(&db, mode.to_str().unwrap(), &args).await?
            };
            println!("{value}");
            Ok(())
        }
        [mode, path, studio, login] if mode == "bootstrap" => {
            let config: config::Database = config::read(Path::new(path))?;
            auth::bootstrap(
                config.connect_as("psina_migrator")?,
                studio.to_str().ok_or("invalid_studio")?,
                login.to_str().ok_or("invalid_login")?,
            )
            .await
        }
        [mode, path] if mode == "emergency-setup" => {
            let config: config::Database = config::read(Path::new(path))?;
            auth::recovery::console(config.connect_as("psina_migrator")?, None).await
        }
        [mode, path, login, reason] if mode == "identify" => {
            let config: config::Database = config::read(Path::new(path))?;
            auth::recovery::console(
                config.connect_as("psina_migrator")?,
                Some((
                    login.to_str().ok_or("invalid_login")?,
                    reason.to_str().ok_or("invalid_reason")?,
                )),
            )
            .await
        }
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
        _ => Err(
            "usage: psina migrate DB.json | psina bootstrap DB.json STUDIO LOGIN | psina identify DB.json LOGIN REASON | psina emergency-setup DB.json | psina serve SERVER.json [--supervised] | psina oidc-client DB.json web CALLBACK LOGOUT | psina oidc-client DB.json workspace CALLBACK LOGOUT | psina oidc-client DB.json native LOOPBACK | psina oidc-client DB.json disable CLIENT_ID | psina oidc-key DB.json DIR ACTION [KID] | psina oidc-status DB.json | psina external DB.json ACTION ...",
        ),
    }
}
