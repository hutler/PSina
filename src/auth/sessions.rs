use super::*;

pub(super) async fn issue(
    tx: &Transaction<'_>,
    r: &Request,
    id: &str,
    epoch: i64,
    upstream: Option<(&str, i64, bool)>,
) -> Result<Reply> {
    let secret = token()?;
    let csrf = token()?;
    let browser: String = r.header("user-agent").chars().take(180).collect();
    if let Some(old) = r.cookie() {
        tx.execute(
            "DELETE FROM psina.sessions WHERE verifier=$1",
            &[&digest(old)],
        )
        .await?;
    }
    tx.execute(
        "DELETE FROM psina.sessions WHERE principal_id=$1 AND
        (epoch<>$2 OR created<=now()-interval '8 hours' OR seen<=now()-interval '30 minutes')",
        &[&id, &epoch],
    )
    .await?;
    let (source, auth, strong) =
        upstream.map_or((None, None, false), |(s, t, m)| (Some(s), Some(t), m));
    let factor = if source.is_some() {
        "unknown"
    } else if r.field("code")?.len() == 26 {
        "recovery"
    } else {
        "otp"
    };
    tx.execute(
        "INSERT INTO psina.sessions(verifier,csrf,principal_id,epoch,browser,source,login_factor,external_source,external_auth,external_mfa,mfa)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,to_timestamp($9::bigint),$10,
            CASE WHEN $8::text IS NULL THEN clock_timestamp() WHEN $10 THEN to_timestamp($9::bigint) ELSE '-infinity' END)",
        &[
            &digest(&secret),
            &digest(&csrf),
            &id,
            &epoch,
            &browser,
            &r.peer,
            &factor,&source,&auth,&strong,
        ],
    )
    .await?;
    Ok(Reply(json!({"csrf":csrf}), Some(secret)))
}
async fn devices(tx: &Transaction<'_>, id: &str, login: &str, sid: &str) -> Result<Value> {
    let owner: bool = tx
        .query_one("SELECT psina.is_owner($1)", &[&id])
        .await?
        .get(0);
    let list=tx.query("SELECT id::text,browser,source,created::text,seen::text,coalesce(external_source,'local') FROM psina.sessions
        WHERE principal_id=$1 AND epoch=psina.live_epoch($1) AND psina.session_allowed(id)
        AND created>clock_timestamp()-interval '8 hours' AND seen>clock_timestamp()-interval '30 minutes'
        ORDER BY seen DESC",&[&id]).await?.iter().map(|row|{
            let device:&str=row.get(0);
            json!({"id":device,"browser":row.get::<_,&str>(1),"source":row.get::<_,&str>(2),
                "created":row.get::<_,&str>(3),"last":row.get::<_,&str>(4),"current":device==sid,"method":row.get::<_,&str>(5)})
        }).collect::<Vec<_>>();
    let linked=tx.query("SELECT id,issuer,subject FROM psina.external_links WHERE principal_id=$1 ORDER BY id",&[&id]).await?.iter()
        .map(|r|json!({"id":r.get::<_,&str>(0),"issuer":r.get::<_,&str>(1),"subject":r.get::<_,&str>(2)})).collect::<Vec<_>>();
    let staged = if owner {
        external::providers(tx, "staged").await?
    } else {
        vec![]
    };
    Ok(json!({"login":login,"owner":owner,"devices":list,"linked":linked,"staged":staged}))
}
async fn revoke_all(tx: &Transaction<'_>, id: &str) -> Result<()> {
    tx.query_one("SELECT psina.bump_epoch($1)", &[&id])
        .await?
        .get::<_, Option<i64>>(0)
        .ok_or(Denied)?;
    tx.execute("DELETE FROM psina.sessions WHERE principal_id=$1", &[&id])
        .await?;
    Ok(())
}
impl Service {
    pub(super) async fn authenticated(
        &self,
        db: &mut Client,
        r: &Request,
        action: &str,
    ) -> Result<Reply> {
        let cookie = digest(r.cookie().ok_or(Denied)?);
        let csrf = digest(r.header("x-csrf"));
        let account = db
            .query_one(
                "SELECT a.login,a.principal_id FROM psina.local_accounts a
            JOIN psina.sessions s USING(principal_id) WHERE s.verifier=$1 AND s.csrf=$2",
                &[&cookie, &csrf],
            )
            .await?;
        let login: &str = account.get(0);
        let id: &str = account.get(1);
        let limited = matches!(action, "reauth" | "password" | "rotate");
        if limited {
            reserve(db, login, r).await?;
        }
        let tx = db.transaction().await?;
        if action == "unlink" || (action == "access" && r.fields["action"] == "exclude") {
            tx.batch_execute("SELECT pg_advisory_xact_lock(1347635534,4)")
                .await?;
        } else {
            tx.batch_execute("SELECT pg_advisory_xact_lock_shared(1347635534,4)")
                .await?;
        }
        // Serialize account changes before touching individual devices.
        let row = tx
            .query_one(
                "SELECT password_hash FROM psina.local_accounts WHERE principal_id=$1 FOR UPDATE",
                &[&id],
            )
            .await?;
        let session=tx.query_one("UPDATE psina.sessions SET seen=clock_timestamp()
            WHERE verifier=$1 AND csrf=$2 AND principal_id=$3 AND psina.session_allowed(id) AND epoch=psina.live_epoch($3)
            AND created>clock_timestamp()-interval '8 hours' AND seen>clock_timestamp()-interval '30 minutes'
            RETURNING id::text,mfa>clock_timestamp()-interval '5 minutes'",&[&cookie,&csrf,&id]).await?;
        let sid: &str = session.get(0);
        if !matches!(
            action,
            "sessions" | "logout" | "revoke" | "logout-all" | "reauth" | "access"
        ) {
            require(session.get(1))?;
        }
        let mut reply = Reply(json!({"ok":true}), None);
        match action {
            "adapter" | "machine" => {
                let body = r.fields.to_string();
                let query = if action == "machine" {
                    "SELECT psina.machine_command($1,$2,$3::text::jsonb)::text"
                } else {
                    "SELECT psina.adapter_command($1,$2,$3::text::jsonb)::text"
                };
                let row = tx.query_one(query, &[&id, &sid, &body]).await?;
                reply.0 = serde_json::from_str(row.get::<_, Option<&str>>(0).ok_or(Denied)?)
                    .map_err(|_| Denied)?;
            }
            "access" => reply.0 = access::execute(&tx, id, r, session.get(1)).await?,
            "external-approve" => {
                let args: Vec<String> =
                    serde_json::from_value(r.fields["args"].clone()).map_err(|_| Denied)?;
                require(
                    self.external_dir.is_some()
                        && matches!(
                            args.first().map(String::as_str),
                            Some("enable" | "disable" | "policy")
                        ),
                )?;
                tx.execute(
                    "DELETE FROM psina.external_approvals WHERE session_id=$1::text::uuid",
                    &[&sid],
                )
                .await?;
                tx.query_one(
                    "INSERT INTO psina.external_approvals(session_id,args,expires_at)
                    SELECT id,$2,mfa+interval '5 minutes' FROM psina.sessions
                    WHERE id=$1::text::uuid AND psina.is_owner(principal_id) RETURNING session_id",
                    &[&sid, &args],
                )
                .await?;
            }
            "unlink" => {
                tx.query_one(
                    "SELECT psina.unlink_external($1,$2)",
                    &[&id, &r.field("provider")?],
                )
                .await?;
            }
            "sessions" => {
                reply.0 = devices(&tx, id, login, sid).await?;
                reply.0["external"] = json!(self.external_dir.is_some());
            }
            "logout" | "revoke" => {
                let target = if action == "logout" {
                    sid
                } else {
                    r.field("id")?
                };
                require(
                    tx.execute(
                        "DELETE FROM psina.sessions WHERE id::text=$1 AND principal_id=$2",
                        &[&target, &id],
                    )
                    .await?
                        == 1,
                )?;
                if target == sid {
                    reply.1 = Some(String::new())
                }
            }
            "logout-all" => {
                revoke_all(&tx, id).await?;
                let pending = tx
                    .query(
                        "SELECT DISTINCT c.redirect_uri FROM psina.logout_queue q
                     JOIN psina.oidc_grants g USING(sid) JOIN psina.oidc_clients c USING(client_id)
                     WHERE g.principal_id=$1 AND q.ack_at IS NULL ORDER BY c.redirect_uri",
                        &[&id],
                    )
                    .await?;
                reply.0["pending"] = json!(
                    pending
                        .iter()
                        .filter_map(|row| url::Url::parse(row.get(0))
                            .ok()
                            .map(|u| u.origin().ascii_serialization()))
                        .collect::<Vec<_>>()
                );
                reply.1 = Some(String::new())
            }
            "reauth" => {
                self.consume(&tx, id, r.field("code")?, false).await?;
                tx.execute(
                    "UPDATE psina.sessions SET mfa=clock_timestamp(),login_factor='otp' WHERE id::text=$1",
                    &[&sid],
                )
                .await?;
            }
            "password" | "rotate" => {
                password::verify(r.field("password")?.into(), Some(row.get(0))).await?;
                if action == "password" {
                    let phc = password::hash(r.field("new_password")?.into()).await?;
                    tx.execute(
                        "UPDATE psina.local_accounts SET password_hash=$2 WHERE principal_id=$1",
                        &[&id, &phc],
                    )
                    .await?;
                } else {
                    require(r.field("login")? == login && r.field("token")? == r.header("x-csrf"))?;
                    let (seed, step) = self.confirm_seed(r)?;
                    reply.0 = json!({"codes":self.replace_factor(&tx,id,seed,step).await?});
                }
                revoke_all(&tx, id).await?;
                reply.1 = Some(String::new());
            }
            "codes" => reply.0 = json!({"codes":factor::reissue(&tx,id).await?}),
            "invite" | "approve" => {
                let ticket = token()?;
                let sql = if action == "invite" {
                    "SELECT psina.invite($1,$2,$3)"
                } else {
                    "SELECT psina.approve_reset($1,$2,$3)"
                };
                require(
                    tx.query_one(sql, &[&id, &r.field("login")?, &digest(&ticket)])
                        .await?
                        .get(0),
                )?;
                reply.0 = json!({"token":ticket});
            }
            "cancel" | "confirm" => {
                let sql = if action == "cancel" {
                    "SELECT psina.cancel_invite($1,$2)"
                } else {
                    "SELECT psina.confirm_account($1,$2)"
                };
                require(tx.query_one(sql, &[&id, &r.field("login")?]).await?.get(0))?;
            }
            _ => return Err(Denied),
        }
        if limited {
            success(&tx, login, r).await?
        }
        if !matches!(
            action,
            "sessions" | "invite" | "approve" | "cancel" | "confirm" | "codes"
        ) {
            event(&tx, id, action).await?
        }
        tx.commit().await?;
        Ok(reply)
    }
}
