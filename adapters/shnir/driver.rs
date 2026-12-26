// Private test subprocess. Commands and credentials travel only over the caller's
// anonymous pipes. Never expose this driver over a network.
use serde_json::{Value as V, json};
use shnir_ops::{App, BAD, DENY, Result, instant, req};
use shnir_store::{Store, hash, now, uid};
use sqlx::{query as q, query_scalar as scalar};
use std::io::{BufRead, Write};
use std::sync::Arc;

async fn command(app: &App, v: &V) -> Result<V> {
    let op = req(v, "op")?;
    let input = &v["input"];
    if v["bridge"] == true {
        return managed(app, op, input).await;
    }
    if op == "version" {
        return Ok(json!(
            scalar::<_, i64>("PRAGMA user_version")
                .fetch_one(app.db())
                .await?
        ));
    }
    let key = req(v, "token")?;
    if op == "init" {
        app.store.bootstrap(key).await.map_err(|_| DENY)?;
        q("INSERT INTO projects(id,name) VALUES ('tide','Tide'),('north','North')")
            .execute(app.db())
            .await?;
        return Ok(json!(true));
    }
    let a = app.auth(key, v["cookie"] == true, "lab").await?;
    let p = v["project"].as_str().ok_or(BAD)?;
    match op {
        "who" => Ok(json!({"actor":a.actor,"role":a.role,"project":a.project})),
        "session" => {
            if !a.allow("read") || a.role == "agent" {
                return Err(DENY);
            }
            let sid = uid();
            q("INSERT INTO sessions(digest,key_hash,csrf,expires) VALUES(?,?,?,?)")
                .bind(hash(&sid))
                .bind(hash(key))
                .bind(uid())
                .bind(now() + 3600)
                .execute(app.db())
                .await?;
            Ok(json!(sid))
        }
        "issue" => app.issue_key(&a, p, input).await,
        "change" => {
            app.change(
                &a,
                p,
                req(input, "issue")?,
                1,
                &json!({"status":"Investigating"}),
            )
            .await
        }
        "ingest" => {
            let event = req(input, "event")?;
            let mut payload = json!({"schema_version":1,"event_id":event,"kind":"error",
                "severity":"error","environment":"qa","occurred_at":instant(),
                "exception":{"type":req(input,"marker")?},"build_id":"next"});
            if input["files"] == true {
                let mut files = vec![];
                for (id, kind) in [("private-dump", "minidump"), ("private-log", "log")] {
                    let bytes = req(input, id)?;
                    files.push(
                        json!({"file_id":id,"kind":kind,"size":bytes.len(),"sha256":hash(bytes)}),
                    );
                }
                payload["attachments"] = V::Array(files);
            }
            let (code, _) = app.receive(&a, p, payload).await?;
            if !app.work(now()).await? {
                return Err(BAD);
            }
            let issue: String =
                scalar("SELECT issue FROM events WHERE project=? AND id=? AND issue IS NOT NULL")
                    .bind(p)
                    .bind(event)
                    .fetch_one(app.db())
                    .await?;
            if input["files"] == true {
                for file in ["private-dump", "private-log"] {
                    app.check(&a, p, "ingest").await?;
                    let bytes = req(input, file)?;
                    if app.file_meta(p, event, file).await? != (bytes.len() as u64, hash(bytes)) {
                        return Err(BAD);
                    }
                    let tmp = app.store.root.join("staging").join(uid());
                    tokio::fs::write(&tmp, bytes).await?;
                    app.put(p, event, file, &tmp).await?;
                }
                app.work(now()).await?;
            }
            Ok(json!({"status":code,"issue":issue}))
        }
        "publish" => app.register(&a, p, input.clone()).await,
        "download" => {
            let path = app
                .download(&a, p, req(input, "event")?, req(input, "file")?)
                .await?;
            Ok(json!({"digest":hash(tokio::fs::read(path).await?)}))
        }
        _ => Err(DENY),
    }
}

#[tokio::main]
async fn main() {
    let root = std::env::args_os().nth(1).unwrap();
    let store = Store::open(std::path::Path::new(&root))
        .await
        .expect("open disposable Shnir");
    let app = App {
        store: Arc::new(store),
        uploads: Arc::new(tokio::sync::Semaphore::new(4)),
        quota: 64 * 1024 * 1024,
        max_events: 1024,
    };
    let mut lines = std::io::stdin().lock().lines();
    while let Some(Ok(line)) = lines.next() {
        let reply = match serde_json::from_str::<V>(&line) {
            Ok(msg) => match command(&app, &msg).await {
                Ok(data) => json!({"data":data}),
                Err(_) => json!({"error":"denied"}),
            },
            Err(_) => json!({"error":"denied"}),
        };
        println!("{reply}");
        std::io::stdout().flush().unwrap();
    }
    app.db().close().await;
}
