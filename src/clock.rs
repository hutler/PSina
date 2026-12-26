//! Optional local sample from an independent trusted clock. Recheck on each
//! request, including established HTTP connections and the adapter listener.
use axum::{
    Json, Router,
    extract::{Request, State},
    http::{StatusCode, header},
    middleware::{Next, from_fn_with_state},
    response::{IntoResponse, Response},
};
use serde::Deserialize;
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Sample {
    trusted: bool,
    observed_ms: u64,
    reference_ms: u64,
}

fn trusted(file: &Path) -> Option<bool> {
    let bytes = crate::config::local_file(file, false).ok()?;
    let sample: Sample = serde_json::from_slice(&bytes).ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis();
    let age = now.checked_sub(u128::from(sample.observed_ms))?;
    Some(
        sample.trusted
            && age <= 90_000
            && sample.observed_ms.abs_diff(sample.reference_ms) <= 60_000,
    )
}

async fn gate(State(file): State<PathBuf>, req: Request, next: Next) -> Response {
    if req.uri().path() == "/livez" || trusted(&file) == Some(true) {
        return next.run(req).await;
    }
    (
        StatusCode::SERVICE_UNAVAILABLE,
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({"error":"time_untrusted","ready":false})),
    )
        .into_response()
}

pub fn guard(app: Router, file: Option<PathBuf>) -> Router {
    match file {
        Some(file) => app.layer(from_fn_with_state(file, gate)),
        None => app,
    }
}
