//! Offline provisioning of the private, freshly initialized cluster only.
use crate::{config, database};
use std::path::Path;
use zeroize::Zeroizing;

fn password(path: &Path) -> Result<Zeroizing<String>, &'static str> {
    let bytes = config::local_file(path, true)?;
    let value = Zeroizing::new(String::from_utf8(bytes).map_err(|_| "invalid_secret")?);
    let pass = value.trim_end_matches('\n');
    if pass.len() != 64 || !pass.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid_secret");
    }
    Ok(Zeroizing::new(pass.to_owned()))
}

pub async fn prepare(root: &Path) -> Result<(), &'static str> {
    let admin = root.join("admin");
    let local: config::Database = config::read(&admin.join("local.json"))?;
    let db: config::Database = config::read(&admin.join("db.json"))?;
    let app: config::Server = config::read(&root.join("app/server.json"))?;
    if local.name != "postgres"
        || db.name != local.name
        || app.database.name != local.name
        || local.port != db.port
        || local.port != app.database.port
        || local.password_file != root.join("db/initpw")
        || db.password_file != admin.join("migrator")
        || app.database.password_file != root.join("app/runtime")
    {
        return Err("unexpected_cluster_config");
    }
    let mut client = database::open(&local.connect_as("psina_local")?)
        .await
        .map_err(|_| "private_cluster_unavailable")?;
    let actual: String = client
        .query_one("SHOW data_directory", &[])
        .await
        .map_err(|_| "cluster_location_unavailable")?
        .get(0);
    if Path::new(&actual) != root.join("db/data") {
        return Err("wrong_cluster");
    }
    let failure = "provision_failed";
    let tx = client.transaction().await.map_err(|_| failure)?;
    let existing: i64 = tx
        .query_one(
            "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname IN
            ('psina_migrator','psina_app','psina_auditor','psina_dispatch')",
            &[],
        )
        .await
        .map_err(|_| failure)?
        .get(0);
    if existing == 0 {
        // Only locally generated and validated hexadecimal secrets reach DDL.
        let migration = password(&db.password_file)?;
        let runtime = password(&app.database.password_file)?;
        let sql = Zeroizing::new(format!(
            "SET LOCAL log_statement = 'none';
             SET LOCAL log_min_error_statement = 'panic';
             SET LOCAL password_encryption = 'scram-sha-256';
             CREATE ROLE psina_migrator LOGIN PASSWORD '{}';
             CREATE ROLE psina_app LOGIN PASSWORD '{}';
             CREATE ROLE psina_auditor NOLOGIN;
             CREATE ROLE psina_dispatch NOLOGIN;
             REVOKE CREATE ON SCHEMA public FROM PUBLIC;
             CREATE SCHEMA psina AUTHORIZATION psina_migrator;
             GRANT USAGE ON SCHEMA psina TO psina_app;",
            migration.as_str(),
            runtime.as_str()
        ));
        tx.batch_execute(&sql).await.map_err(|_| failure)?;
    } else if existing != 4 {
        return Err("unexpected_roles");
    }
    tx.commit().await.map_err(|_| failure)?;
    for (settings, role) in [(&db, "psina_migrator"), (&app.database, "psina_app")] {
        database::open(&settings.connect_as(role)?)
            .await
            .map_err(|_| failure)?;
    }
    Ok(())
}
