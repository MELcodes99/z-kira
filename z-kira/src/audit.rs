//! Screening records — the compliance artifact.
//!
//! A regulated firm does not just need the verdict, it needs to show an
//! examiner that the screening happened, what was screened, which policy
//! version was in force, and what was decided. That record is written here,
//! keyed by the caller's own case reference so it can be pulled back later.

use crate::host::{interfaces::kv_store, tenant::tenant_context};
use crate::screen::ScreenResponse;
use serde::Deserialize;

const AUDIT_MAP: &str = "kira-audit";

fn map_path(tail: &str) -> String {
    let tid = tenant_context::tenant_did();
    format!("z:{}:{}", hex::encode(&tid), tail)
}

/// Persist the screening outcome. Called at the end of every screen-entity run.
pub fn record(screening_ref: &str, resp: &ScreenResponse) -> Result<(), String> {
    let bytes = serde_json::to_vec(resp).map_err(|e| format!("audit encode: {e}"))?;
    kv_store::put(&map_path(AUDIT_MAP), screening_ref.as_bytes(), &bytes)
        .map_err(|e| format!("audit write: {e}"))
}

#[derive(Debug, Deserialize)]
struct GetRequest {
    screening_ref: String,
}

/// Read a stored screening record back by its reference.
pub fn get_screening(input: &[u8]) -> Result<Vec<u8>, String> {
    let req: GetRequest =
        serde_json::from_slice(input).map_err(|e| format!("bad get-screening input: {e}"))?;

    if req.screening_ref.trim().is_empty() {
        return Err("screening_ref must not be empty".into());
    }

    kv_store::get(&map_path(AUDIT_MAP), req.screening_ref.as_bytes())
        .map_err(|e| format!("audit read: {e}"))?
        .ok_or_else(|| format!("no screening record found for ref {}", req.screening_ref))
}
