//! Operator commands use a separate DB role. Profile bytes and trust roots
//! are pinned. A new endpoint cannot be selected by a browser or by Discovery.
pub(crate) mod client;

use crate::{config, database};
use client::Provider;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;
use tokio_postgres::Config;

pub fn profile(file: &Path) -> Result<(Provider, Vec<u8>), ()> {
    let bytes = config::local_file(file, false).map_err(|_| ())?;
    let p: Provider = serde_json::from_slice(&bytes).map_err(|_| ())?;
    p.validate()?;
    let ca = config::local_file(&p.ca_file, false).map_err(|_| ())?;
    let mut sha = Sha256::new();
    sha.update(Sha256::digest(&bytes));
    sha.update(ca);
    Ok((p, sha.finalize().to_vec()))
}

pub async fn console(db: &Config, args: &[&str]) -> Result<Value, &'static str> {
    execute(db, args).await.map_err(|_| "external_denied")
}
struct Denied;
impl From<tokio_postgres::Error> for Denied {
    fn from(_: tokio_postgres::Error) -> Self {
        Self
    }
}
impl From<()> for Denied {
    fn from(_: ()) -> Self {
        Self
    }
}

async fn execute(db: &Config, args: &[&str]) -> Result<Value, Denied> {
    let mut db = database::open(db).await?;
    let checked = if let ["check", file] = args {
        let (p, hash) = profile(Path::new(file))?;
        p.check().await?;
        Some((p, hash))
    } else {
        None
    };
    let tx = db.transaction().await?;
    tx.batch_execute("SELECT pg_advisory_xact_lock(1347635534,4)")
        .await?;
    let actor: Option<String> = if matches!(args.first(), Some(&("enable" | "disable" | "policy")))
    {
        let row=tx.query_one("WITH approved AS (DELETE FROM psina.external_approvals a USING psina.sessions s
            WHERE s.id=a.session_id AND a.args=$1 AND a.expires_at>clock_timestamp()
            AND s.mfa>clock_timestamp()-interval '5 minutes' AND psina.session_allowed(s.id)
            AND s.created>clock_timestamp()-interval '8 hours' AND s.seen>clock_timestamp()-interval '30 minutes'
            AND psina.is_owner(s.principal_id) AND s.epoch=psina.live_epoch(s.principal_id) RETURNING s.principal_id)
            SELECT principal_id FROM approved ORDER BY principal_id LIMIT 1",&[&args]).await?;
        Some(row.get(0))
    } else {
        None
    };
    let action = match args {
        ["check", _] => {
            let (p, hash) = checked.ok_or(Denied)?;
            tx.query_one("INSERT INTO psina.external_sources(id,issuer,fingerprint) VALUES($1,$2,$3)
                ON CONFLICT(id) DO UPDATE SET fingerprint=$3,status='staged',tested=false
                WHERE external_sources.status<>'enabled' AND external_sources.issuer=$2 RETURNING id",
                &[&p.id,&p.issuer,&hash]).await?;
            tx.execute(
                "DELETE FROM psina.external_attempts WHERE provider=$1",
                &[&p.id],
            )
            .await?;
            "external.stage"
        }
        ["enable", id] => {
            tx.query_one(
                "UPDATE psina.external_sources SET status='enabled'
                WHERE id=$1 AND tested AND status='staged' RETURNING id",
                &[id],
            )
            .await?;
            "external.enable"
        }
        ["report" | "disable", id] => {
            tx.query_one(
                "UPDATE psina.external_sources SET status='disabled',tested=false
                WHERE id=$1 AND status='enabled' RETURNING id",
                &[id],
            )
            .await?;
            tx.execute(
                "DELETE FROM psina.external_attempts WHERE provider=$1",
                &[id],
            )
            .await?;
            "external.disable"
        }
        ["preview" | "policy", scope, level, methods] => {
            let mfa = match *level {
                "mfa" => true,
                "single" => false,
                _ => return Err(Denied),
            };
            let methods: Vec<_> = methods.split(',').collect();
            tx.query_one("INSERT INTO psina.login_rules(scope,methods,require_mfa)
                SELECT $1,$2,$3 WHERE ($1='*' OR EXISTS(SELECT FROM psina.teams WHERE id=$1 AND status='active'))
                AND NOT EXISTS (SELECT FROM unnest($2::text[]) m WHERE m<>'local'
                    AND NOT EXISTS(SELECT FROM psina.external_sources WHERE id=m AND status='enabled'))
                ON CONFLICT(scope) DO UPDATE SET methods=$2,require_mfa=$3 RETURNING scope",
                &[scope,&methods,&mfa]).await?;
            "external.policy"
        }
        _ => return Err(Denied),
    };
    // Even an empty team must have a possible method in common with the studio.
    let conflicting: Vec<String> = tx.query("SELECT t.id FROM psina.teams t JOIN psina.login_rules r ON r.scope=t.id
        CROSS JOIN psina.login_rules base WHERE base.scope='*' AND t.status='active'
        AND NOT EXISTS (SELECT FROM unnest(r.methods) m WHERE m=ANY(base.methods)
            AND (m='local' OR EXISTS(SELECT FROM psina.external_sources WHERE id=m AND status='enabled')))
        ORDER BY t.id",&[]).await?.iter().map(|r|r.get(0)).collect();
    let stranded: Vec<String> = tx
        .query("SELECT psina.stranded()", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    let preview = matches!(args[0], "preview" | "report");
    if preview || !stranded.is_empty() || !conflicting.is_empty() {
        tx.rollback().await?;
        if !preview {
            return Err(Denied);
        }
        return Ok(json!({"applied":false,"stranded":stranded,"conflicting_teams":conflicting}));
    }
    tx.query_one("SELECT psina.prune_logins()", &[]).await?;
    tx.execute(
        "INSERT INTO psina.auth_events(action,actor_id) VALUES($1,$2)",
        &[&action, &actor],
    )
    .await?;
    tx.commit().await?;
    Ok(json!({"applied":true,"stranded":[]}))
}
