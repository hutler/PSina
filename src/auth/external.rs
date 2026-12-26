use super::*;
use crate::external::{client::Provider, profile};
use axum::{extract::RawQuery, response::Redirect};

pub(super) async fn providers(tx: &Transaction<'_>, status: &str) -> Result<Vec<Value>> {
    Ok(tx
        .query(
            "SELECT id,issuer FROM psina.external_sources WHERE status=$1 ORDER BY id",
            &[&status],
        )
        .await?
        .iter()
        .map(|r| json!({"id":r.get::<_,&str>(0),"issuer":r.get::<_,&str>(1)}))
        .collect())
}

fn proof(headers: &HeaderMap) -> Result<&str> {
    headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.split(';')
                .find_map(|s| s.trim().strip_prefix("__Host-psina-flow="))
        })
        .filter(|s| s.len() == 43)
        .ok_or(Denied)
}
async fn current(tx: &Transaction<'_>, r: &Request, purpose: &str) -> Result<Option<String>> {
    if purpose == "login" {
        return Ok(None);
    }
    require(matches!(purpose, "test" | "link"))?;
    let row=tx.query_one("SELECT id::text,psina.is_owner(principal_id) FROM psina.sessions
        WHERE verifier=$1 AND csrf=$2 AND epoch=psina.live_epoch(principal_id)
        AND created>clock_timestamp()-interval '8 hours' AND seen>clock_timestamp()-interval '30 minutes'
        AND mfa>clock_timestamp()-interval '5 minutes' AND psina.session_allowed(id) FOR SHARE",
        &[&digest(r.cookie().ok_or(Denied)?),&digest(r.header("x-csrf"))]).await?;
    require(purpose != "test" || row.get(1))?;
    Ok(Some(row.get(0)))
}

struct Callback {
    state: String,
    iss: String,
    code: String,
    error: Option<String>,
}
pub(super) async fn callback(
    State(service): State<Arc<Service>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let mut fields = std::collections::HashMap::new();
    for (name, value) in url::form_urlencoded::parse(query.as_deref().unwrap_or("").as_bytes()) {
        if fields
            .insert(name.into_owned(), value.into_owned())
            .is_some()
        {
            return StatusCode::BAD_REQUEST.into_response();
        }
    }
    let params = Callback {
        state: fields.remove("state").unwrap_or_default(),
        iss: fields.remove("iss").unwrap_or_default(),
        code: fields.remove("code").unwrap_or_default(),
        error: fields.remove("error"),
    };
    let path = match tokio::time::timeout(
        Duration::from_secs(30),
        service.receive(&id, &headers, &params),
    )
    .await
    {
        Ok(Ok(())) => format!("/account?external={}", params.state),
        _ => "/account?external=denied".to_string(),
    };
    (
        [
            ("referrer-policy", "no-referrer"),
            ("cache-control", "no-store"),
        ],
        Redirect::to(&path),
    )
        .into_response()
}
impl Service {
    fn callback_uri(&self, id: &str) -> String {
        format!("{}/external/callback/{id}", self.origin)
    }
    // id comes from the DB, never a request path or field.
    fn pinned(&self, id: &str, hash: &[u8]) -> Result<Provider> {
        let file = self
            .external_dir
            .as_ref()
            .ok_or(Denied)?
            .join(format!("{id}.json"));
        let (p, actual) = profile(&file)?;
        require(p.id == id && actual == hash)?;
        Ok(p)
    }
    async fn receive(&self, id: &str, headers: &HeaderMap, params: &Callback) -> Result<()> {
        let _slot = self.slots.try_acquire().map_err(|_| Denied)?;
        require(params.error.is_none() && params.state.len() == 43)?;
        let verifier = proof(headers)?;
        let state = digest(&params.state);
        let db = database::open(&self.db).await?;
        // Consume before contacting the IdP, without holding locks over HTTPS.
        let row = db
            .query_one(
                "UPDATE psina.external_attempts a SET phase='exchange'
            FROM psina.external_sources s WHERE a.state_hash=$1 AND a.proof=$2 AND a.provider=$3
            AND a.phase='start' AND a.expires_at>clock_timestamp() AND s.id=a.provider
            AND s.fingerprint=a.fingerprint AND s.issuer=$4
            AND s.status=CASE WHEN a.purpose='test' THEN 'staged' ELSE 'enabled' END
            RETURNING s.id,s.fingerprint,a.nonce",
                &[&state, &digest(verifier), &id, &params.iss],
            )
            .await?;
        let p = self.pinned(row.get(0), row.get(1))?;
        let verified = p
            .exchange(&self.callback_uri(id), &params.code, row.get(2), verifier)
            .await?;
        db.query_one("UPDATE psina.external_attempts SET phase='verified',subject=$2,auth_time=$3,mfa=$4
            WHERE state_hash=$1 AND phase='exchange' AND expires_at>clock_timestamp() RETURNING provider",
            &[&state,&verified.subject,&verified.auth_time,&verified.mfa]).await?;
        Ok(())
    }
    pub(super) async fn external(
        &self,
        db: &mut Client,
        r: &Request,
        action: &str,
    ) -> Result<Reply> {
        if self.external_dir.is_none() && action == "external-list" {
            return Ok(json!({"providers":[]}).into());
        }
        require(self.external_dir.is_some())?;
        let tx = db.transaction().await?;
        if action == "external-list" {
            return Ok(json!({"providers":providers(&tx,"enabled").await?}).into());
        }
        if action == "external-start" {
            let purpose = r.field("purpose")?;
            let sid = current(&tx, r, purpose).await?;
            let status = if purpose == "test" {
                "staged"
            } else {
                "enabled"
            };
            let row=tx.query_one("SELECT id,fingerprint FROM psina.external_sources WHERE id=$1 AND status=$2 FOR SHARE",
                &[&r.field("provider")?,&status]).await?;
            let hash: &[u8] = row.get(1);
            let p = self.pinned(row.get(0), hash)?;
            let (state, nonce, verifier) = (token()?, token()?, token()?);
            let url = p.authorize(&self.callback_uri(&p.id), &state, &nonce, &verifier)?;
            tx.execute(
                "DELETE FROM psina.external_attempts WHERE expires_at<=clock_timestamp()",
                &[],
            )
            .await?;
            tx.query_one("INSERT INTO psina.external_attempts(state_hash,proof,provider,fingerprint,purpose,session_id,nonce)
                SELECT $1,$2,$3,$4,$5,$6::text::uuid,$7 WHERE (SELECT count(*) FROM psina.external_attempts)<4096
                RETURNING provider",&[&digest(&state),&digest(&verifier),&p.id,&hash,&purpose,&sid,&nonce]).await?;
            tx.commit().await?;
            return Ok(Reply(json!({"url":url,"state":state}), Some(verifier)));
        }
        let state = digest(r.field("state")?);
        let review = action == "external-review";
        let phase = if review { "verified" } else { "review" };
        if !review {
            tx.batch_execute("SELECT pg_advisory_xact_lock(1347635534,4)")
                .await?;
        }
        let row=tx.query_one("SELECT a.provider,s.issuer,a.subject,a.purpose,a.session_id::text,a.auth_time,a.mfa,s.fingerprint
            FROM psina.external_attempts a JOIN psina.external_sources s ON s.id=a.provider
            WHERE a.state_hash=$1 AND a.proof=$2 AND a.phase=$3 AND a.expires_at>clock_timestamp()
            AND to_timestamp(a.auth_time)>clock_timestamp()-interval '5 minutes'
            AND s.fingerprint=a.fingerprint AND s.status=CASE WHEN a.purpose='test' THEN 'staged' ELSE 'enabled' END
            FOR UPDATE OF a",&[&state,&digest(proof(&r.headers)?),&phase]).await?;
        let provider: &str = row.get(0);
        let issuer: &str = row.get(1);
        let subject: &str = row.get(2);
        let purpose: &str = row.get(3);
        let sid: Option<String> = row.get(4);
        require(current(&tx, r, purpose).await? == sid)?;
        self.pinned(provider, row.get(7))?;
        if !review {
            tx.execute(
                "DELETE FROM psina.external_attempts WHERE state_hash=$1",
                &[&state],
            )
            .await?;
            if !r.fields["confirm"].as_bool().ok_or(Denied)? {
                tx.commit().await?;
                return Ok(json!({"ok":true}).into());
            }
        }
        let account = tx
            .query_one(
                "SELECT login,principal_id,psina.live_epoch(principal_id) FROM psina.local_accounts
            WHERE principal_id=CASE WHEN $1::text IS NULL THEN
                (SELECT principal_id FROM psina.external_links WHERE id=$2 AND subject=$3)
                ELSE (SELECT principal_id FROM psina.sessions WHERE id=$1::text::uuid) END",
                &[&sid, &provider, &subject],
            )
            .await?;
        let who: &str = account.get(1);
        let epoch = account.get::<_, Option<i64>>(2).ok_or(Denied)?;
        let mut reply = Reply(json!({"ok":true}), None);
        if review {
            tx.execute(
                "UPDATE psina.external_attempts SET phase='review' WHERE state_hash=$1",
                &[&state],
            )
            .await?;
            reply.0 = json!({"purpose":purpose,"provider":provider,"issuer":issuer,"subject":subject,"login":account.get::<_,&str>(0)});
        } else {
            match purpose {
                "test" => {
                    tx.query_one("UPDATE psina.external_sources SET tested=true WHERE id=$1 AND status='staged' RETURNING id",&[&provider]).await?;
                }
                "link" => {
                    tx.query_one(
                        "SELECT psina.link_external($1,$2,$3)",
                        &[&who, &provider, &subject],
                    )
                    .await?;
                }
                "login" => {
                    reply = sessions::issue(
                        &tx,
                        r,
                        who,
                        epoch,
                        Some((provider, row.get(5), row.get(6))),
                    )
                    .await?;
                }
                _ => return Err(Denied),
            }
            event(&tx, who, &format!("external.{purpose}")).await?;
        }
        tx.commit().await?;
        Ok(reply)
    }
}
