use super::*;

pub(super) async fn status(db: &Client) -> Outcome<Value> {
    let rows = db
        .query(
            "SELECT c.client_id,c.enabled,c.logout_uri IS NOT NULL,
        count(q.sid) FILTER (WHERE q.ack_at IS NULL),count(q.ack_at),
        coalesce(max(q.attempts),0),max(extract(epoch FROM q.ack_at-q.created_at)*1000)::bigint
        FROM psina.oidc_clients c LEFT JOIN psina.oidc_grants g USING(client_id)
        LEFT JOIN psina.logout_queue q USING(sid) GROUP BY c.client_id ORDER BY c.client_id",
            &[],
        )
        .await?;
    Ok(json!({"clients":rows.iter().map(|r|json!({
        "client_id":r.get::<_,&str>(0),"enabled":r.get::<_,bool>(1),"backchannel":r.get::<_,bool>(2),
        "pending":r.get::<_,i64>(3),"confirmed":r.get::<_,i64>(4),
        "max_attempts":r.get::<_,i32>(5),"max_delivery_ms":r.get::<_,Option<i64>>(6)
    })).collect::<Vec<_>>()}))
}

pub(super) async fn deliver(op: Arc<Issuer>) {
    loop {
        if let Ok(mut db) = database::open(&op.db).await {
            while !db.is_closed() {
                match send_one(&op, &mut db).await {
                    Ok(true) => continue,
                    Ok(false) => tokio::time::sleep(Duration::from_millis(500)).await,
                    Err(_) => break,
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
async fn send_one(op: &Issuer, db: &mut Client) -> Outcome<bool> {
    let tx = db.transaction().await?;
    // Authorization is denied at the deadline independently of this worker.
    // Reap the parent so that every product also receives its logout event.
    tx.execute(
        "DELETE FROM psina.sessions WHERE external_auth<=clock_timestamp()-interval '8 hours'",
        &[],
    )
    .await?;
    // A committed lease allows another worker to recover from a crash. Never
    // hold database locks across an HTTPS request to a product.
    let row=tx.query_opt("WITH due AS (
        SELECT sid FROM psina.logout_queue WHERE ack_at IS NULL AND next_at<=clock_timestamp()
        ORDER BY next_at LIMIT 1 FOR UPDATE SKIP LOCKED
    ), claimed AS (
        UPDATE psina.logout_queue q SET attempts=attempts+1,
            next_at=clock_timestamp()+make_interval(secs=>least(300,4*(1<<least(attempts,7))))
        FROM due WHERE q.sid=due.sid RETURNING q.sid,q.jti
    ) SELECT g.sid::text,q.jti::text,g.principal_id,g.client_id,c.logout_uri,
        t.origin,t.ip,t.tls_fingerprint,t.ca_pem
        FROM claimed q JOIN psina.oidc_grants g USING(sid) JOIN psina.oidc_clients c USING(client_id)
        LEFT JOIN psina.extension_trust t ON t.client_id=g.client_id",&[]).await?;
    let Some(row) = row else {
        tx.commit().await?;
        return Ok(false);
    };
    let time = now()?;
    let sid: &str = row.get(0);
    let claims = json!({"iss":op.origin,"aud":row.get::<_,&str>(3),"sub":row.get::<_,&str>(2),"sid":sid,
        "iat":time,"exp":time+300,"jti":row.get::<_,&str>(1),
        "events":{"http://schemas.openid.net/event/backchannel-logout":{}}});
    let (_, jwt) = keys::sign(&tx, &op.dir, claims, "logout+jwt").await?;
    tx.commit().await?;
    let endpoint: &str = row.get(4);
    // A pin or trust failure leaves this delivery pending. Only legacy
    // clients without an extension registration use the issuer's client.
    let pinned;
    let http = if let Some(origin) = row.get::<_, Option<&str>>(5) {
        let Ok(client) = crate::extension_trust::pinned_client(
            origin,
            endpoint,
            row.get(6),
            row.get(7),
            row.get(8),
        ) else {
            return Ok(true);
        };
        pinned = client;
        &pinned
    } else {
        &op.http
    };
    let response = http
        .post(endpoint)
        .form(&[("logout_token", jwt)])
        .send()
        .await;
    if matches!(response,Ok(r) if matches!(r.status().as_u16(),200|204)) {
        db.execute(
            "UPDATE psina.logout_queue SET ack_at=clock_timestamp()
            WHERE sid=$1::text::uuid AND ack_at IS NULL",
            &[&sid],
        )
        .await?;
    }
    Ok(true)
}
