//! Deterministic M00 fixtures. No network, real credentials or process-global mutable state.
mod common;
use common::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Default)]
struct Clock(u64);

impl Clock {
    fn advance_to(&mut self, second: u64) {
        assert!(second >= self.0);
        self.0 = second;
    }
}

struct Provider {
    issuer: &'static str,
    subject: &'static str,
    expires: u64,
}

impl Provider {
    // The test double represents already verified identity claims.
    fn local_id(&self, now: &Clock) -> Option<&'static str> {
        (self.issuer == "https://id.example.test"
            && self.subject == "Artist"
            && now.0 < self.expires)
            .then_some("artist-1")
    }
}

fn provider() -> Provider {
    Provider {
        issuer: "https://id.example.test",
        subject: "Artist",
        expires: 300,
    }
}

struct Adapter {
    product: &'static str,
    installation: &'static str,
    project: &'static str,
    supports: &'static [&'static str],
    version: u64,
    generation: u64,
    // State is private to this installation. Store payload + receipt atomically in the model.
    receipts: BTreeMap<(String, String), (Value, Value)>,
}

impl Adapter {
    fn lode() -> Self {
        Self {
            product: "lode",
            installation: "lode-a",
            project: "tide",
            supports: &["path.read", "path.write"],
            version: 4,
            generation: 3,
            receipts: BTreeMap::new(),
        }
    }

    fn reply(&mut self, req: &Value, linked: bool) -> Value {
        let response = |result: &str, reason: &str| {
            json!({
                "schema_version":1,"kind":"response","request_id":req["request_id"],
                "decision_id":"fixture-decision","result":result,"reason":reason
            })
        };
        let target = &req["target"];
        if !linked {
            return response("denied", "identity_unconfirmed");
        }
        if target["installation_id"] != self.installation
            || target["project_id"] != self.project
            || target["product"] != self.product
            || req["subject_id"] != "artist-1"
            || req["actor_id"] != "lead-1"
            || !matches!(
                req["operation"].as_str(),
                Some("access.apply" | "access.preview")
            )
        {
            return response("denied", "forbidden");
        }
        if req["generation"] != self.generation {
            return response("denied", "revoked");
        }
        if !self
            .supports
            .contains(&req["scope"]["permission"].as_str().unwrap())
        {
            return response("unsupported", "scope_unsupported");
        }
        let mut ok = json!({"schema_version":1,"kind":"response","request_id":req["request_id"],
            "decision_id":"fixture-decision","target":target,"result":"ok",
            "generation":self.generation,"version":self.version});
        if req["operation"] == "access.preview" {
            return ok;
        }
        let key = (
            req["actor_id"].as_str().unwrap().to_owned(),
            req["idempotency_key"].as_str().unwrap().to_owned(),
        );
        if let Some((original, receipt)) = self.receipts.get(&key) {
            if req != original {
                return response("conflict", "idempotency_mismatch");
            }
            return receipt.clone();
        }
        if req["expected_version"] != self.version {
            return response("conflict", "stale_version");
        }
        self.version += 1;
        ok["version"] = json!(self.version);
        ok["receipt_id"] = json!(format!("receipt-{}", self.version));
        self.receipts.insert(key, (req.clone(), ok.clone()));
        ok
    }
}

#[derive(Clone, Copy)]
enum Delivery {
    Normal,
    Lost,
    Delay(u64),
    UnknownVersion,
}

fn exchange(
    adapter: &mut Adapter,
    req: &Value,
    linked: bool,
    delivery: Delivery,
    clock: &mut Clock,
) -> Result<Value, &'static str> {
    validate_request(req)?;
    let mut reply = adapter.reply(req, linked);
    match delivery {
        Delivery::Normal => {}
        Delivery::Lost => return Err("delivery_unknown"),
        Delivery::Delay(seconds) => clock.advance_to(clock.0 + seconds),
        Delivery::UnknownVersion => reply["schema_version"] = json!(2),
    }
    outcome(req, &reply)?;
    Ok(reply)
}

#[test]
fn idp_distinguishes_issuer_case_and_deadline() {
    let now = Clock(0);
    assert_eq!(provider().local_id(&now), Some("artist-1"));
    for identity in [
        Provider {
            issuer: "https://other.example.test",
            ..provider()
        },
        Provider {
            subject: "artist",
            ..provider()
        },
        Provider {
            expires: 0,
            ..provider()
        },
    ] {
        assert_eq!(identity.local_id(&now), None);
    }
}

#[test]
fn artist_profile_previews_do_not_grant_or_substitute_roles() {
    // Expressibility mirrors T001, with synthetic confirmed links only.
    for (product, ty, resource, op, expressible) in [
        ("lode", "path", "environment", "path.write", true),
        ("lode", "path", "environment", "path.read", true),
        ("potaskuha", "team", "environment", "team.tasks", false),
        ("shnir", "summary", "crash-summary", "summary.read", true),
        ("smelter", "channel", "qa", "channel.package", false),
    ] {
        let mut a = Adapter {
            product,
            installation: product,
            supports: match product {
                "lode" => &["path.read", "path.write"],
                "shnir" => &["summary.read"],
                "potaskuha" => &["project.member"],
                "smelter" => &["reader"],
                _ => unreachable!(),
            },
            ..Adapter::lode()
        };
        let mut req = read_request();
        req["target"]["product"] = json!(product);
        req["target"]["installation_id"] = json!(product);
        req["target"]["object_type"] = json!(ty);
        req["target"]["object_id"] = json!(resource);
        req["scope"]["resource_id"] = json!(resource);
        req["scope"]["permission"] = json!(op);
        let mut clock = Clock::default();
        for linked in [false, true] {
            let r = exchange(&mut a, &req, linked, Delivery::Normal, &mut clock).unwrap();
            let expected = if !linked {
                "denied"
            } else if expressible {
                "ok"
            } else {
                "unsupported"
            };
            assert_eq!(r["result"], expected);
            if expected == "unsupported" {
                assert_eq!(r["reason"], "scope_unsupported");
            }
        }
        assert!(a.receipts.is_empty());
        assert_eq!(a.version, 4);
        println!(
            "{}",
            json!({"scenario":"artist-preview","product":product,"permission":op,"expressible":expressible,"grants":0})
        );
    }
}

#[test]
fn projects_installations_and_late_replies_are_isolated() {
    let mut a = Adapter::lode();
    let mut clock = Clock::default();
    let req = read_request();
    let late = exchange(&mut a, &req, true, Delivery::Delay(7), &mut clock).unwrap();
    assert_eq!(clock.0, 7);
    for (key, value) in [("project_id", "north"), ("installation_id", "lode-b")] {
        let mut other = req.clone();
        other["target"][key] = json!(value);
        assert_eq!(outcome(&other, &late), Err("wrong_context"));
        let r = exchange(&mut a, &other, true, Delivery::Normal, &mut clock).unwrap();
        assert_eq!(r["result"], "denied");
    }
    let mut newer = req.clone();
    newer["generation"] = json!(4);
    assert_eq!(outcome(&newer, &late), Err("wrong_context"));
    assert_eq!(
        exchange(&mut a, &req, true, Delivery::UnknownVersion, &mut clock),
        Err("version_unsupported")
    );
    println!(
        "{}",
        json!({"scenario":"unknown-response","schema_version":2,"result":"version_unsupported","delay_s":clock.0})
    );
}

fn lost_reply_run() -> Value {
    let mut a = Adapter::lode();
    let req = &EXAMPLES["request"];
    let mut clock = Clock::default();
    let linked = provider().local_id(&clock).is_some();
    assert_eq!(
        exchange(&mut a, req, linked, Delivery::Lost, &mut clock),
        Err("delivery_unknown")
    );
    let first = exchange(&mut a, req, linked, Delivery::Normal, &mut clock).unwrap();
    assert_eq!(first["result"], "ok");
    let repeated = exchange(&mut a, req, linked, Delivery::Delay(2), &mut clock).unwrap();
    assert_eq!(repeated, first);
    let mut other = req.clone();
    other["scope"]["permission"] = json!("path.read");
    let conflict = exchange(&mut a, &other, linked, Delivery::Normal, &mut clock).unwrap();
    assert_eq!(conflict["reason"], "idempotency_mismatch");
    other["idempotency_key"] = json!("different-key");
    assert_eq!(
        exchange(&mut a, &other, linked, Delivery::Normal, &mut clock).unwrap()["reason"],
        "stale_version"
    );
    a.generation += 1;
    assert_eq!(
        exchange(&mut a, req, linked, Delivery::Normal, &mut clock).unwrap()["reason"],
        "revoked"
    );
    assert_eq!(a.version, 5);
    assert_eq!(a.receipts.len(), 1);
    json!({"scenario":"lost-response","receipt":first["receipt_id"],"effects":a.receipts.len(),"conflict":conflict["reason"]})
}

#[test]
fn lost_response_does_not_duplicate_a_write() {
    let evidence = lost_reply_run();
    assert_eq!(evidence, lost_reply_run());
    println!("{evidence}");
}

// Model a single cached, confirmed human read. An outage never authorizes a
// new machine operation or write. Match the complete identity and object.
struct CachedRead {
    request: Value,
    session: &'static str,
    verified: u64,
    deadline: u64,
    generation: u64,
}

impl CachedRead {
    fn allows(&self, clock: &Clock, req: &Value, session: &str, human: bool) -> bool {
        human
            && session == self.session
            && req == &self.request
            && req["generation"] == self.generation
            && req["scope"]["permission"] == "path.read"
            && clock.0 < self.deadline.min(self.verified + 60)
    }
}

struct AgentStream {
    next_check: u64,
    stopped_at: Option<u64>,
}

impl AgentStream {
    fn tick(&mut self, clock: &Clock, authorized_online: bool) {
        if self.stopped_at.is_some() || clock.0 < self.next_check {
            return;
        }
        if authorized_online {
            self.next_check = clock.0 + 5;
        } else {
            self.stopped_at = Some(clock.0);
        }
    }
}

#[test]
fn ongoing_agent_stream_cannot_resume_after_an_outage() {
    let mut clock = Clock::default();
    let mut stream = AgentStream {
        next_check: 0,
        stopped_at: None,
    };
    for t in 0..=20 {
        clock.advance_to(t);
        stream.tick(&clock, !(6..=11).contains(&t));
        assert_eq!(stream.stopped_at, (t >= 10).then_some(10));
    }
}

#[test]
fn disconnected_read_is_bounded_and_revocation_wins() {
    for (deadline, delivery, cutoff) in [(300, None, 60), (300, Some(7), 7), (4, None, 4)] {
        let mut clock = Clock::default();
        let req = read_request();
        let mut cache = CachedRead {
            request: req.clone(),
            session: "session-a",
            verified: clock.0,
            deadline,
            generation: 3,
        };
        let mut write = req.clone();
        write["scope"]["permission"] = json!("path.write");
        let mut other = req.clone();
        other["target"]["project_id"] = json!("north");
        let mut first_alarm = None;
        let mut first_denial = None;
        let mut sent_at = None;
        for second in 0..=61 {
            clock.advance_to(second);
            if second == 3 {
                sent_at = Some(clock.0);
            }
            if Some(second) == delivery {
                cache.generation += 1;
                sent_at = None;
            }
            if sent_at.is_some_and(|start| clock.0 - start >= 10) {
                first_alarm.get_or_insert(second);
            }
            if !cache.allows(&clock, &req, "session-a", true) {
                first_denial.get_or_insert(second);
            }
            assert_eq!(
                cache.allows(&clock, &req, "session-a", true),
                second < cutoff
            );
            assert!(!cache.allows(&clock, &req, "session-a", false));
            assert!(!cache.allows(&clock, &write, "session-a", true));
            assert!(!cache.allows(&clock, &other, "session-a", true));
            assert!(!cache.allows(&clock, &req, "other", true));
        }
        assert_eq!(first_denial, Some(cutoff));
        assert_eq!(
            first_alarm,
            if delivery.is_none() { Some(13) } else { None }
        );
        println!(
            "{}",
            json!({"scenario":"cache","read_stops_s":first_denial,"alarm_s":first_alarm})
        );
    }
}
