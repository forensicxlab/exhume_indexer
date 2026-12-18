//! Repeatable, bounded cross-source comparisons. No model or desktop dependency.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const RULE_VERSION: &str = "case-correlation-v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RecordReference {
    pub source_id: String,
    pub evidence_id: i64,
    pub generation: String,
    pub table: String,
    pub row_id: String,
    pub partition_id: Option<i64>,
    pub file_id: Option<String>,
    pub path: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Observation {
    pub id: String,
    pub reference: RecordReference,
    pub kind: String,
    pub namespace: String,
    pub value: String,
    pub raw: Value,
    /// Serialized natively so UI runtimes cannot round large JSON integers.
    #[serde(default)]
    pub raw_json: String,
    pub utc_ms: Option<i64>,
    pub raw_timestamp: Value,
    pub time_precision_ms: Option<u64>,
    pub origin_group: Option<String>,
    pub limitations: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Correlation {
    pub id: String,
    pub rule: String,
    pub rule_version: String,
    pub left: String,
    pub right: String,
    pub explanation: String,
    pub delta_ms: Option<u64>,
    pub independent_sources: Option<bool>,
    pub limitations: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchResult {
    pub matches: Vec<Correlation>,
    pub comparisons: usize,
    pub truncated: bool,
}
pub fn digest(value: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(value.as_ref()))
}

/// Canonical parsed records only. Input IDs are provided by the caller's validated
/// catalog; row IDs and filesystem IDs remain distinct. All original JSON survives.
pub fn message_observations(
    reference: RecordReference,
    raw: Value,
    origin_group: Option<String>,
) -> Result<Vec<Observation>> {
    if raw.get("schema").and_then(Value::as_str) != Some("chat.v1") {
        bail!("Unsupported message envelope; expected chat.v1");
    }
    let raw_json = serde_json::to_string_pretty(&raw)?;
    if raw_json.len() > 128 * 1024 {
        bail!("Message exceeds correlation record limit");
    }
    let timestamp = raw
        .pointer("/timestamps/message")
        .cloned()
        .unwrap_or(Value::Null);
    let utc_ms = timestamp.get("unix_ms").and_then(Value::as_i64);
    let app = raw
        .pointer("/app/bundle_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown-app");
    let mut values = BTreeSet::<(String, String, String)>::new();
    let sender = raw
        .pointer("/sender/id")
        .and_then(Value::as_str)
        .unwrap_or("");
    if let Some(body) = raw
        .get("body")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !sender.is_empty() && app != "unknown-app")
    {
        // Body equality is a candidate relationship; no trimming, case-folding,
        // fuzzy identity, or local database row ID is treated as a global ID.
        values.insert((
            "message".into(),
            format!("{app}:sender:{sender}"),
            digest(body),
        ));
    }
    let typed = raw
        .get("communication_identity")
        .map(|value| {
            serde_json::from_value::<exhume_artefacts::core::identity::MessageIdentity>(
                value.clone(),
            )
        })
        .transpose()?;
    if let Some(identity) = typed {
        if identity.schema != exhume_artefacts::core::identity::MESSAGE_IDENTITY_SCHEMA {
            bail!("Unsupported communication identity schema");
        }
        if identity.recipients.len() > 64 {
            bail!("Too many recorded recipients");
        }
        for account in identity.sender.into_iter().chain(identity.recipients) {
            let account = account.normalize(None)?;
            for key in account
                .identifiers
                .iter()
                .filter_map(exhume_artefacts::core::identity::Identifier::association_key)
            {
                values.insert(("identifier".into(), "typed-identifier-v1".into(), key));
            }
        }
    } else {
        let parties = raw
            .pointer("/conversation/participants")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .chain(raw.get("sender"));
        for party in parties.take(32) {
            if let Some(id) = party
                .get("id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty() && s.len() <= 1024)
            {
                values.insert(("identifier".into(), format!("{app}:party"), id.into()));
            }
        }
    }
    Ok(values.into_iter().map(|(kind,namespace,value)|{
        let id=digest(format!("{}:{}:{}:{}:{kind}:{namespace}:{value}",reference.source_id,reference.generation,reference.table,reference.row_id));
        Observation{id,reference:reference.clone(),kind,namespace,value,raw:raw.clone(),raw_json:raw_json.clone(),utc_ms,raw_timestamp:timestamp.clone(),time_precision_ms:None,origin_group:origin_group.clone(),limitations:vec!["Parsed record; review against its original source. Timestamp precision and source independence are not established by matching.".into()]}
    }).collect())
}

/// Match across source IDs with explicit CPU/result caps and cooperative cancellation.
/// Equal values establish a relationship to review, never identity or causation.
pub fn correlate(
    observations: &[Observation],
    window_ms: u64,
    max_matches: usize,
    mut cancelled: impl FnMut() -> bool,
) -> Result<MatchResult> {
    if observations.len() > 20_000
        || window_ms > 86_400_000
        || max_matches == 0
        || max_matches > 2000
    {
        bail!("Correlation limits exceeded");
    }
    let mut groups = BTreeMap::<(u8, &str, &str, &str), Vec<&Observation>>::new();
    for o in observations {
        groups
            .entry((
                match o.kind.as_str() {
                    "file_hash" => 0,
                    "message" => 1,
                    "identifier" => 2,
                    _ => 3,
                },
                &o.kind,
                &o.namespace,
                &o.value,
            ))
            .or_default()
            .push(o);
    }
    let mut result = MatchResult {
        matches: vec![],
        comparisons: 0,
        truncated: false,
    };
    for ((_, kind, _, _), mut group) in groups {
        group.sort_by(|a, b| a.id.cmp(&b.id));
        if kind == "identifier" {
            // One representative occurrence per source avoids a quadratic number
            // of duplicate contact links obscuring message/content comparisons.
            let mut seen = BTreeSet::new();
            group.retain(|o| seen.insert(o.reference.source_id.as_str()));
        }
        for (i, left) in group.iter().enumerate() {
            for right in group.iter().skip(i + 1) {
                if cancelled() {
                    bail!("Correlation cancelled");
                }
                result.comparisons += 1;
                if result.comparisons > 250_000 || result.matches.len() == max_matches {
                    result.truncated = true;
                    return Ok(result);
                }
                if left.reference.source_id == right.reference.source_id {
                    continue;
                }
                let delta = left.utc_ms.zip(right.utc_ms).map(|(a, b)| a.abs_diff(b));
                if kind == "message" && !delta.is_some_and(|d| d <= window_ms) {
                    continue;
                }
                let rule = match kind {
                    "message" => "same-message-body-and-sender-window",
                    "identifier" => "same-namespaced-identifier",
                    "file_hash" => "identical-file-content",
                    "attachment" => "same-attachment-name",
                    _ => continue,
                };
                let independent = match (&left.origin_group, &right.origin_group) {
                    (Some(a), Some(b)) if a == b => Some(false),
                    _ => None,
                };
                result.matches.push(Correlation{id:digest(format!("{RULE_VERSION}:{rule}:{}:{}:{window_ms}",left.id,right.id)),rule:rule.into(),rule_version:RULE_VERSION.into(),left:left.id.clone(),right:right.id.clone(),explanation:match kind{"message"=>format!("Equal message body and sender namespace, timestamps within {window_ms} ms."),"identifier"=>"The same identifier occurs in both sources (one representative record per source); this does not establish a person's identity.".into(),"attachment"=>"Equal attachment names are a weak metadata candidate; file content has not been compared.".into(),_=>"Verified digests identify equal examined bytes; transfer direction is not established.".into()},delta_ms:delta,independent_sources:independent,limitations:vec!["A match is provisional. Different evidence items may contain copies of the same original record.".into()]});
            }
        }
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn obs(source: &str, time: i64) -> Vec<Observation> {
        message_observations(RecordReference{source_id:source.into(),evidence_id:1,generation:"run1".into(),table:"artifact_objects".into(),row_id:"42".into(),partition_id:Some(1),file_id:Some("9007199254740993".into()),path:None},json!({"schema":"chat.v1","app":{"bundle_id":"app"},"body":"Delivery at Dock C","sender":{"id":"sender"},"timestamps":{"message":{"unix_ms":time}},"conversation":{"participants":[]}}),Some("same-backup".into())).unwrap()
    }
    #[test]
    fn matches_are_namespaced_reproducible_and_do_not_claim_independence() {
        let mut all = obs("phone", 1000);
        all.extend(obs("laptop", 2000));
        let r = correlate(&all, 5000, 100, || false).unwrap();
        assert_eq!(r.matches.len(), 2);
        assert!(r
            .matches
            .iter()
            .all(|m| m.independent_sources == Some(false)));
        all.reverse();
        assert_eq!(
            serde_json::to_value(r).unwrap(),
            serde_json::to_value(correlate(&all, 5000, 100, || false).unwrap()).unwrap()
        );
    }
    #[test]
    fn repeated_identifiers_do_not_obscure_stronger_message_matches() {
        let mut all = Vec::new();
        for source in ["phone", "laptop"] {
            for row in 0..50 {
                let mut reference = obs(source, 1000)[0].reference.clone();
                reference.row_id = row.to_string();
                all.extend(message_observations(reference,json!({"schema":"chat.v1","app":{"bundle_id":"app"},"body":format!("message-{row}"),"sender":{"id":"sender"},"timestamps":{"message":{"unix_ms":1000}},"conversation":{"participants":[]}}),None).unwrap());
            }
        }
        let bounded = correlate(&all, 5000, 10, || false).unwrap();
        assert!(bounded.truncated);
        assert!(bounded
            .matches
            .iter()
            .all(|m| m.rule == "same-message-body-and-sender-window"));
        let complete = correlate(&all, 5000, 100, || false).unwrap();
        assert_eq!(
            complete
                .matches
                .iter()
                .filter(|m| m.rule == "same-namespaced-identifier")
                .count(),
            1
        );
    }
    #[test]
    fn same_source_unknown_time_and_work_limits_remain_explicit() {
        let mut all = obs("phone", 1000);
        all.extend(obs("phone", 2000));
        assert!(correlate(&all, 5000, 100, || false)
            .unwrap()
            .matches
            .is_empty());
        all.extend(obs("laptop", 2000));
        assert!(correlate(&all, 5000, 1, || false).unwrap().truncated);
        assert!(correlate(&all, 5000, 100, || true).is_err());
        for o in &mut all {
            o.utc_ms = None;
        }
        assert!(correlate(&all, 5000, 100, || false)
            .unwrap()
            .matches
            .iter()
            .all(|m| m.rule != "same-message-body-and-sender-window"));
    }
}
