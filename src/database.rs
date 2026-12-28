use sha2::{Digest, Sha256};
use tokio_postgres::{Client, Config, NoTls};

const SCRIPTS: &[&str] = &[
    include_str!("../migrations/001_core.sql"),
    include_str!("../migrations/002_links.sql"),
    include_str!("../migrations/003_audit.sql"),
    include_str!("../migrations/004_policy.sql"),
    include_str!("../migrations/005_receipts.sql"),
    include_str!("../migrations/006_enrollment.sql"),
    include_str!("../migrations/007_attempts.sql"),
    include_str!("../migrations/008_factors.sql"),
    include_str!("../migrations/009_sessions.sql"),
    include_str!("../migrations/010_recovery.sql"),
    include_str!("../migrations/011_emergency.sql"),
    include_str!("../migrations/012_oidc.sql"),
    include_str!("../migrations/013_oidc_keys.sql"),
    include_str!("../migrations/014_directory.sql"),
    include_str!("../migrations/015_external.sql"),
    include_str!("../migrations/016_login_policy.sql"),
    include_str!("../migrations/017_profiles.sql"),
    include_str!("../migrations/018_requests.sql"),
    include_str!("../migrations/019_assignments.sql"),
    include_str!("../migrations/020_matrix.sql"),
    include_str!("../migrations/021_adapters.sql"),
    include_str!("../migrations/022_adapter_streams.sql"),
    include_str!("../migrations/023_delivery.sql"),
    include_str!("../migrations/024_adapter_modes.sql"),
    include_str!("../migrations/025_executors.sql"),
    include_str!("../migrations/026_machine_channels.sql"),
    include_str!("../migrations/027_delegations.sql"),
    include_str!("../migrations/028_machine_decisions.sql"),
    include_str!("../migrations/029_machine_withdrawal.sql"),
    include_str!("../migrations/030_api_policy.sql"),
    include_str!("../migrations/031_api.sql"),
    include_str!("../migrations/032_agent_scope.sql"),
    include_str!("../migrations/033_renew_team.sql"),
    include_str!("../migrations/034_interval_scope.sql"),
    include_str!("../migrations/035_product_scopes.sql"),
    include_str!("../migrations/036_operations.sql"),
    include_str!("../migrations/037_adapter_candidates.sql"),
    include_str!("../migrations/038_service_registry.sql"),
    include_str!("../migrations/039_extension_trust.sql"),
    include_str!("../migrations/040_extension_access.sql"),
    include_str!("../migrations/041_extension_lifecycle.sql"),
    include_str!("../migrations/042_workspace.sql"),
    include_str!("../migrations/043_file_authority.sql"),
    include_str!("../migrations/044_file_planning.sql"),
    include_str!("../migrations/045_parallel_checks.sql"),
    include_str!("../migrations/046_shnir_detail.sql"),
    include_str!("../migrations/047_smelter_m10.sql"),
    include_str!("../migrations/048_stream_lock_order.sql"),
];

pub async fn open(db: &Config) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = db.connect(NoTls).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(client)
}

fn digest(sql: &str) -> String {
    format!("{:x}", Sha256::digest(sql.replace("\r\n", "\n").as_bytes()))
}

const LEDGER: &str = "SELECT version,checksum FROM psina.schema_migrations ORDER BY version";
fn verified(rows: &[tokio_postgres::Row]) -> bool {
    rows.len() <= SCRIPTS.len()
        && rows.iter().enumerate().all(|(index, row)| {
            row.try_get::<_, i32>(0).ok() == Some((index + 1) as i32)
                && row.try_get::<_, String>(1).ok() == Some(digest(SCRIPTS[index]))
        })
}

pub async fn ready(db: &Config) -> Result<bool, tokio_postgres::Error> {
    let client = open(db).await?;
    let rows = client.query(LEDGER, &[]).await?;
    Ok(rows.len() == SCRIPTS.len() && verified(&rows))
}

pub async fn migrate(db: Config) -> Result<(), &'static str> {
    let mut client = open(&db).await.map_err(|_| "migration_connect_failed")?;
    let tx = client
        .transaction()
        .await
        .map_err(|_| "transaction_failed")?;
    tx.batch_execute(
        "
        SET LOCAL lock_timeout='10s';
        SET LOCAL statement_timeout='30s';
        SET LOCAL search_path=pg_catalog,pg_temp;
        SELECT pg_advisory_xact_lock(1347635534,1);
        CREATE TABLE IF NOT EXISTS psina.schema_migrations (
            version integer PRIMARY KEY CHECK(version>0),
            checksum text NOT NULL,
            installed_at timestamptz NOT NULL DEFAULT clock_timestamp()
        );
        REVOKE ALL ON psina.schema_migrations FROM PUBLIC,psina_app;
        GRANT SELECT ON psina.schema_migrations TO psina_app;
        ALTER DEFAULT PRIVILEGES REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
    ",
    )
    .await
    .map_err(|_| "migration_setup_failed")?;
    let rows = tx
        .query(LEDGER, &[])
        .await
        .map_err(|_| "ledger_unavailable")?;
    if !verified(&rows) {
        return Err("schema_history_mismatch");
    }
    for (i, sql) in SCRIPTS.iter().enumerate().skip(rows.len()) {
        let version = (i + 1) as i32;
        tx.batch_execute(sql).await.map_err(|err| {
            eprintln!(
                "migration={version} sqlstate={}",
                err.code().map(|s| s.code()).unwrap_or("unknown")
            );
            "migration_failed"
        })?;
        tx.execute(
            "INSERT INTO psina.schema_migrations(version,checksum) VALUES($1,$2)",
            &[&version, &digest(sql)],
        )
        .await
        .map_err(|_| "ledger_write_failed")?;
    }
    tx.commit().await.map_err(|_| "migration_commit_unknown")?;
    println!(
        "{}",
        serde_json::json!({"schema_version":SCRIPTS.len(),"applied":SCRIPTS.len()-rows.len()})
    );
    Ok(())
}
