//! Same-origin M05 commands. The session supplies the actor. Adapter receipts
//! are deliberately not part of this interface.
use super::*;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Decision {
    id: String,
    expected: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scope {
    project: Option<String>,
    subject: Option<String>,
    search: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Command {
    Catalog {
        project: String,
    },
    Publish {
        project: String,
        profile: String,
        expected: i64,
        rules: Vec<Value>,
    },
    Preview {
        project: String,
        profile: String,
        old: i64,
        version: i64,
    },
    Draft {
        project: String,
        profile: String,
        version: i64,
        subject: String,
        teams: Vec<String>,
        expires: String,
    },
    Submit(Decision),
    Lead(Decision),
    Owner(Decision),
    Deny(Decision),
    Cancel(Decision),
    Revoke(Decision),
    Inbox,
    Exclude {
        project: String,
        subject: String,
    },
    Matrix(Scope),
    Export(Scope),
}

pub(super) async fn execute(
    tx: &Transaction<'_>,
    actor: &str,
    r: &Request,
    fresh: bool,
) -> Result<Value> {
    use Command::*;
    let command: Command = serde_json::from_value(r.fields.clone()).map_err(|_| Denied)?;
    require(fresh || matches!(command, Catalog { .. } | Preview { .. } | Matrix(_) | Inbox))?;
    const DRAFT_SQL: &str =
        "SELECT psina.draft_access($1,$2,$3,$4,$5,$6,$7::text::timestamptz)::text
         WHERE $7::text ~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{1,6})?Z$'";
    let row = match command {
        Catalog { project } => {
            tx.query_one(
                "SELECT psina.profile_catalog($1,$2)::text",
                &[&actor, &project],
            )
            .await?
        }
        Publish {
            project,
            profile,
            expected,
            rules,
        } => {
            let rules = serde_json::to_string(&rules).map_err(|_| Denied)?;
            let version = tx
                .query_one(
                    "SELECT psina.publish_profile($1,$2,$3,$4,$5::text::jsonb)",
                    &[&actor, &project, &profile, &expected, &rules],
                )
                .await?
                .get::<_, Option<i64>>(0)
                .ok_or(Denied)?;
            return Ok(json!({"version":version}));
        }
        Preview {
            project,
            profile,
            old,
            version,
        } => {
            tx.query_one(
                "SELECT psina.preview_profile($1,$2,$3,$4,$5)::text",
                &[&actor, &project, &profile, &old, &version],
            )
            .await?
        }
        Draft {
            project,
            profile,
            version,
            subject,
            teams,
            expires,
        } => {
            tx.query_one(
                DRAFT_SQL,
                &[
                    &actor, &subject, &project, &profile, &version, &teams, &expires,
                ],
            )
            .await?
        }
        Submit(d) | Lead(d) | Owner(d) | Deny(d) | Cancel(d) | Revoke(d) => {
            tx.query_one(
                "SELECT psina.decide_access($1,$2,$3,$4)::text",
                &[&actor, &d.id, &d.expected, &r.field("action")?],
            )
            .await?
        }
        Inbox => {
            tx.query_one("SELECT psina.access_inbox($1)::text", &[&actor])
                .await?
        }
        Exclude { project, subject } => {
            require(
                tx.query_one(
                    "SELECT psina.exclude_access($1,$2,$3)",
                    &[&actor, &project, &subject],
                )
                .await?
                .get(0),
            )?;
            return Ok(json!({"ok":true}));
        }
        Matrix(ref scope) | Export(ref scope) => {
            let sql = if matches!(command, Export(_)) {
                "SELECT psina.access_export($1,$2,$3,$4)::text"
            } else {
                "SELECT psina.access_matrix($1,$2,$3,$4)::text"
            };
            tx.query_one(
                sql,
                &[&actor, &scope.project, &scope.subject, &scope.search],
            )
            .await?
        }
    };
    serde_json::from_str(row.get::<_, Option<&str>>(0).ok_or(Denied)?).map_err(|_| Denied)
}
