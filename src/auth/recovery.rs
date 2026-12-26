use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

const PROFILE: &str = "!recovery-only";

pub(crate) async fn console(
    config: Config,
    identity: Option<(&str, &str)>,
) -> std::result::Result<(), &'static str> {
    let mut db = database::open(&config)
        .await
        .map_err(|_| "console_unavailable")?;
    let tx = db.transaction().await.map_err(|_| "console_failed")?;
    let response = if let Some((login, reason)) = identity {
        let ok: bool = tx
            .query_one("SELECT psina.identify($1,$2)", &[&login, &reason])
            .await
            .map_err(|_| "verification_failed")?
            .get(0);
        if !ok {
            tx.commit().await.map_err(|_| "console_failed")?;
            return Err("verification_denied");
        }
        json!({"verified":true})
    } else {
        let secret = token().map_err(|_| "entropy_unavailable")?;
        let n=tx.execute("INSERT INTO psina.emergency(ticket,expires) VALUES($1,clock_timestamp()+interval '15 minutes')
            ON CONFLICT(singleton) DO UPDATE SET ticket=excluded.ticket,expires=excluded.expires
            WHERE psina.emergency.phc IS NULL",&[&digest(&secret)]).await.map_err(|_|"console_failed")?;
        if n != 1 {
            return Err("already_enrolled");
        }
        tx.execute(
            "INSERT INTO psina.auth_events(action) VALUES('emergency_setup')",
            &[],
        )
        .await
        .map_err(|_| "console_failed")?;
        json!({"token":secret})
    };
    tx.commit().await.map_err(|_| "console_failed")?;
    println!("{response}");
    Ok(())
}
impl Service {
    pub(super) async fn enroll_emergency(
        &self,
        tx: &Transaction<'_>,
        proof: &[u8],
        phc: &str,
        seed: Vec<u8>,
        step: i64,
    ) -> Result<()> {
        let sealed = self.seal(PROFILE.as_bytes(), seed)?;
        require(
            tx.execute(
                "UPDATE psina.emergency SET phc=$2,sealed=$3,last_step=$4,ticket=NULL,expires=NULL
            WHERE ticket=$1 AND expires>clock_timestamp() AND phc IS NULL",
                &[&proof, &phc, &sealed, &step],
            )
            .await?
                == 1,
        )?;
        tx.execute(
            "INSERT INTO psina.auth_events(action) VALUES ('emergency_enroll')",
            &[],
        )
        .await?;
        Ok(())
    }
    pub(super) async fn emergency(&self, db: &mut Client, r: &Request) -> Result<Reply> {
        let key = "!node";
        reserve(db, key, r).await?;
        let tx = db.transaction().await?;
        let row = tx
            .query_one(
                "SELECT phc,sealed FROM psina.emergency WHERE phc IS NOT NULL FOR UPDATE",
                &[],
            )
            .await?;
        password::verify(r.field("password")?.into(), Some(row.get(0))).await?;
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Denied)?
            .as_secs() as i64;
        let step = factor::check(
            &self.unseal(PROFILE.as_bytes(), row.get(1))?,
            r.field("code")?,
            time,
        )?;
        require(
            tx.execute(
                "UPDATE psina.emergency SET last_step=$1 WHERE last_step<$1",
                &[&step],
            )
            .await?
                == 1,
        )?;
        let ticket = token()?;
        let issued: bool = tx
            .query_one(
                "SELECT psina.rescue_owner($1,$2)",
                &[&r.field("login")?, &digest(&ticket)],
            )
            .await?
            .get(0);
        tx.execute(
            "INSERT INTO psina.auth_events(action,reason) VALUES ('emergency_login',$1)",
            &[&if issued { "owner_rescue" } else { "denied" }],
        )
        .await?;
        success(&tx, key, r).await?;
        tx.commit().await?;
        require(issued)?;
        Ok(json!({"token":ticket}).into())
    }
}
