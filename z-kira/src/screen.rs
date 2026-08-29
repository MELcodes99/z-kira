//! screen-entity: the outward-facing half of Kira.
//!
//! Reads the API key and the active risk policy from tenant KV maps, calls the
//! OpenSanctions /match endpoint, hands the scored candidates to `policy::decide`,
//! and writes an audit record before returning.

use crate::host::{
    interfaces::{http as http_iface, kv_store, logging},
    tenant::tenant_context,
};
use crate::policy::{decide, Candidate, Policy, DEFAULT_POLICY_JSON};
use serde::{Deserialize, Serialize};
use serde_json::json;

const OS_BASE: &str = "https://api.opensanctions.org";

#[derive(Debug, Deserialize)]
pub struct ScreenRequest {
    /// Caller-supplied case reference. Becomes the audit record key.
    pub screening_ref: String,
    pub name: String,
    /// "Person", "Company", "Organization" or "LegalEntity".
    #[serde(default = "default_schema")]
    pub schema: String,
    pub birth_date: Option<String>,
    pub country: Option<String>,
}

fn default_schema() -> String {
    "Person".to_string()
}

#[derive(Debug, Serialize)]
pub struct ScreenResponse {
    /// Host clock, milliseconds since epoch. Without this the record is not
    /// a usable compliance artifact — an examiner needs to know when.
    pub screened_at_ms: u64,
    pub screening_ref: String,
    pub query_name: String,
    pub schema: String,
    pub verdict: String,
    pub reason: String,
    pub top_score: f64,
    pub matched_id: Option<String>,
    pub policy_version: String,
    pub dataset: String,
    pub candidates: Vec<Candidate>,
}

/// kv-store takes the full canonical map name; the host enforces the prefix.
fn map_path(tail: &str) -> String {
    let tid = tenant_context::tenant_did();
    format!("z:{}:{}", hex::encode(&tid), tail)
}

fn get_api_key() -> Result<String, String> {
    let bytes = kv_store::get(&map_path("kira-secrets"), b"opensanctions_api_key")
        .map_err(|e| format!("kv read (secrets): {e}"))?
        .ok_or("opensanctions_api_key not found in z:<tid>:secrets — seed it before invoking")?;
    String::from_utf8(bytes).map_err(|e| e.to_string())
}

/// The policy lives in its own map so a compliance officer can retune
/// thresholds without a rebuild or a re-registration.
fn load_policy() -> Result<Policy, String> {
    match kv_store::get(&map_path("kira-policy"), b"active") {
        Ok(Some(bytes)) => {
            let raw = String::from_utf8(bytes).map_err(|e| e.to_string())?;
            Policy::parse(&raw)
        }
        Ok(None) => {
            let _ = logging::info("no active policy in kira-policy — using built-in default");
            Policy::parse(DEFAULT_POLICY_JSON)
        }
        Err(e) => Err(format!("kv read (kira-policy): {e}")),
    }
}

fn build_query(req: &ScreenRequest) -> serde_json::Value {
    let mut props = serde_json::Map::new();
    props.insert("name".into(), json!([req.name]));
    if let Some(bd) = &req.birth_date {
        props.insert("birthDate".into(), json!([bd]));
    }
    if let Some(cc) = &req.country {
        props.insert("country".into(), json!([cc]));
    }
    json!({ "schema": req.schema, "properties": props })
}

/// Pull the fields we need out of the /match response.
pub fn parse_candidates(body: &[u8]) -> Result<Vec<Candidate>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("watchlist response parse: {e}"))?;

    let results = v
        .pointer("/responses/q/results")
        .and_then(|r| r.as_array())
        .ok_or("watchlist response missing responses.q.results")?;

    let mut out = Vec::new();
    for r in results {
        let topics = r
            .pointer("/properties/topics")
            .and_then(|t| t.as_array())
            .map(|a| a.iter().filter_map(|t| t.as_str().map(String::from)).collect())
            .unwrap_or_default();

        out.push(Candidate {
            id: r.get("id").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            caption: r.get("caption").and_then(|x| x.as_str()).unwrap_or("").to_string(),
            score: r.get("score").and_then(|x| x.as_f64()).unwrap_or(0.0),
            topics,
        });
    }
    Ok(out)
}

pub fn screen_entity(input: &[u8]) -> Result<Vec<u8>, String> {
    let req: ScreenRequest =
        serde_json::from_slice(input).map_err(|e| format!("bad screen-entity input: {e}"))?;

    if req.screening_ref.trim().is_empty() {
        return Err("screening_ref must not be empty".into());
    }
    if req.name.trim().is_empty() {
        return Err("name must not be empty".into());
    }

    let policy = load_policy()?;
    let api_key = get_api_key()?;

    let body = json!({ "queries": { "q": build_query(&req) } });

    let resp = http_iface::call(&http_iface::Request {
        method: http_iface::Verb::Post,
        url: format!("{OS_BASE}/match/{}", policy.dataset),
        headers: Some(vec![
            ("Authorization".to_string(), format!("ApiKey {api_key}")),
        ]),
        payload: Some(serde_json::to_vec(&body).map_err(|e| e.to_string())?),
    })
    .map_err(|e| format!("opensanctions match call: {e}"))?;

    if resp.code != 200 {
        let text = String::from_utf8_lossy(&resp.payload);
        return Err(format!("OpenSanctions /match failed: HTTP {} — {text}", resp.code));
    }

    let candidates = parse_candidates(&resp.payload)?;
    let decision = decide(&policy, &candidates);

    let verdict = match decision.verdict {
        crate::policy::Verdict::Clear => "clear",
        crate::policy::Verdict::Review => "review",
        crate::policy::Verdict::Hit => "hit",
    };

    let screened_at_ms = crate::host::interfaces::clock::now_ms()
        .map_err(|e| format!("clock: {e:?}"))?;

    let out = ScreenResponse {
        screened_at_ms,
        screening_ref: req.screening_ref.clone(),
        query_name: req.name.clone(),
        schema: req.schema.clone(),
        verdict: verdict.to_string(),
        reason: decision.reason.clone(),
        top_score: decision.top_score,
        matched_id: decision.matched_id.clone(),
        policy_version: policy.policy_version.clone(),
        dataset: policy.dataset.clone(),
        candidates,
    };

    crate::audit::record(&req.screening_ref, &out)?;
    let _ = logging::info(&format!("screened {} -> {verdict}", req.screening_ref));

    serde_json::to_vec(&out).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_results_and_topics() {
        let body = br#"{"responses":{"q":{"results":[
            {"id":"NK-abc","caption":"Test Person","score":0.91,
             "properties":{"topics":["sanction","role.pep"]}}
        ]}}}"#;
        let c = parse_candidates(body).unwrap();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].id, "NK-abc");
        assert!((c[0].score - 0.91).abs() < f64::EPSILON);
        assert_eq!(c[0].topics.len(), 2);
    }

    #[test]
    fn tolerates_results_without_topics() {
        let body = br#"{"responses":{"q":{"results":[
            {"id":"NK-xyz","caption":"No Topics","score":0.4}
        ]}}}"#;
        let c = parse_candidates(body).unwrap();
        assert!(c[0].topics.is_empty());
    }

    #[test]
    fn empty_results_is_empty_vec() {
        let body = br#"{"responses":{"q":{"results":[]}}}"#;
        assert!(parse_candidates(body).unwrap().is_empty());
    }

    #[test]
    fn malformed_response_errors() {
        assert!(parse_candidates(br#"{"nope":true}"#).is_err());
    }
}
