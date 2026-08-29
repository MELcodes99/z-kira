//! Risk policy: turns scored watchlist candidates into a verdict.
//!
//! No host calls here on purpose — this is the part that decides what a
//! match *means*, and it stays natively unit-testable.

use serde::{Deserialize, Serialize};

/// Used when the `kira-policy` map has no active entry. Writing a policy into
/// that map overrides this without rebuilding or re-registering the contract.
pub const DEFAULT_POLICY_JSON: &str = r#"{
  "policy_version": "1.0.0",
  "dataset": "default",
  "hit_threshold": 0.85,
  "review_threshold": 0.60,
  "sanction_topics": ["sanction", "sanction.linked"],
  "pep_topics": ["role.pep", "role.rca"],
  "cap_pep_at_review": true
}"#;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub policy_version: String,
    pub dataset: String,
    pub hit_threshold: f64,
    pub review_threshold: f64,
    pub sanction_topics: Vec<String>,
    pub pep_topics: Vec<String>,
    pub cap_pep_at_review: bool,
}

impl Policy {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let p: Policy = serde_json::from_str(raw).map_err(|e| format!("policy parse: {e}"))?;
        p.validate()?;
        Ok(p)
    }

    /// Refuse an unusable policy loudly rather than screening against nonsense.
    pub fn validate(&self) -> Result<(), String> {
        if !(0.0..=1.0).contains(&self.hit_threshold) {
            return Err("policy: hit_threshold must be between 0 and 1".into());
        }
        if !(0.0..=1.0).contains(&self.review_threshold) {
            return Err("policy: review_threshold must be between 0 and 1".into());
        }
        if self.review_threshold > self.hit_threshold {
            return Err("policy: review_threshold must not exceed hit_threshold".into());
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Policy::parse(DEFAULT_POLICY_JSON).expect("built-in policy must be valid")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Clear,
    Review,
    Hit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Candidate {
    pub id: String,
    pub caption: String,
    pub score: f64,
    pub topics: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Decision {
    pub verdict: Verdict,
    pub reason: String,
    pub top_score: f64,
    pub matched_id: Option<String>,
}

fn has_any(topics: &[String], wanted: &[String]) -> bool {
    topics.iter().any(|t| wanted.iter().any(|w| w == t))
}

/// Map scored candidates to a verdict.
///
/// The rule that matters: a sanctions match above the hit threshold is a
/// prohibition, but a PEP match is not. Being politically exposed triggers
/// enhanced due diligence — a human looks at it — rather than a block. That
/// asymmetry is what `cap_pep_at_review` encodes, and it is the single most
/// important line of domain logic in this contract.
pub fn decide(policy: &Policy, candidates: &[Candidate]) -> Decision {
    let top = candidates
        .iter()
        .max_by(|a, b| a.score.partial_cmp(&b.score).unwrap_or(core::cmp::Ordering::Equal));

    let Some(top) = top else {
        return Decision {
            verdict: Verdict::Clear,
            reason: "no candidates returned by the watchlist".into(),
            top_score: 0.0,
            matched_id: None,
        };
    };

    if top.score < policy.review_threshold {
        return Decision {
            verdict: Verdict::Clear,
            reason: format!(
                "best score {:.3} below review threshold {:.3}",
                top.score, policy.review_threshold
            ),
            top_score: top.score,
            matched_id: None,
        };
    }

    if top.score < policy.hit_threshold {
        return Decision {
            verdict: Verdict::Review,
            reason: format!(
                "score {:.3} sits between review {:.3} and hit {:.3} — manual review required",
                top.score, policy.review_threshold, policy.hit_threshold
            ),
            top_score: top.score,
            matched_id: Some(top.id.clone()),
        };
    }

    let sanctioned = has_any(&top.topics, &policy.sanction_topics);
    let pep_only = !sanctioned && has_any(&top.topics, &policy.pep_topics);

    if pep_only && policy.cap_pep_at_review {
        return Decision {
            verdict: Verdict::Review,
            reason: format!(
                "strong match {:.3} on a politically exposed person, not a sanctions listing — enhanced due diligence, not a block",
                top.score
            ),
            top_score: top.score,
            matched_id: Some(top.id.clone()),
        };
    }

    Decision {
        verdict: Verdict::Hit,
        reason: if sanctioned {
            format!("sanctions listing matched at {:.3}", top.score)
        } else {
            format!("strong match at {:.3}", top.score)
        },
        top_score: top.score,
        matched_id: Some(top.id.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(score: f64, topics: &[&str]) -> Candidate {
        Candidate {
            id: "NK-test".into(),
            caption: "Test Subject".into(),
            score,
            topics: topics.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn default_policy_is_valid() {
        assert!(Policy::parse(DEFAULT_POLICY_JSON).is_ok());
    }

    #[test]
    fn no_candidates_is_clear() {
        assert_eq!(decide(&Policy::default(), &[]).verdict, Verdict::Clear);
    }

    #[test]
    fn low_score_is_clear() {
        let d = decide(&Policy::default(), &[c(0.31, &["sanction"])]);
        assert_eq!(d.verdict, Verdict::Clear);
        assert!(d.matched_id.is_none());
    }

    #[test]
    fn middle_band_is_review() {
        let d = decide(&Policy::default(), &[c(0.72, &["sanction"])]);
        assert_eq!(d.verdict, Verdict::Review);
        assert!(d.matched_id.is_some());
    }

    #[test]
    fn sanctioned_high_score_is_hit() {
        let d = decide(&Policy::default(), &[c(0.94, &["sanction"])]);
        assert_eq!(d.verdict, Verdict::Hit);
    }

    #[test]
    fn pep_high_score_is_capped_at_review() {
        let d = decide(&Policy::default(), &[c(0.94, &["role.pep"])]);
        assert_eq!(d.verdict, Verdict::Review);
    }

    #[test]
    fn sanctioned_pep_is_still_a_hit() {
        let d = decide(&Policy::default(), &[c(0.94, &["role.pep", "sanction"])]);
        assert_eq!(d.verdict, Verdict::Hit);
    }

    #[test]
    fn pep_cap_can_be_disabled_by_policy() {
        let mut p = Policy::default();
        p.cap_pep_at_review = false;
        assert_eq!(decide(&p, &[c(0.94, &["role.pep"])]).verdict, Verdict::Hit);
    }

    #[test]
    fn highest_scoring_candidate_decides() {
        let d = decide(&Policy::default(), &[c(0.40, &["sanction"]), c(0.91, &["sanction"])]);
        assert_eq!(d.verdict, Verdict::Hit);
        assert!((d.top_score - 0.91).abs() < f64::EPSILON);
    }

    #[test]
    fn inverted_thresholds_are_rejected() {
        let mut p = Policy::default();
        p.review_threshold = 0.95;
        assert!(p.validate().is_err());
    }

    #[test]
    fn out_of_range_threshold_is_rejected() {
        let mut p = Policy::default();
        p.hit_threshold = 1.4;
        assert!(p.validate().is_err());
    }
}
