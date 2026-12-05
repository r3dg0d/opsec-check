//! Generic import of sibling `privsec.report/v1` documents.
//!
//! Each sibling finding becomes an opsec-check finding with a namespaced id
//! (`<tool>.<id>`), keeping severity, status, confidence, evidence,
//! limitation and remediation hints. Anything that does not match the
//! envelope exactly is rejected as a whole (the caller turns that into an
//! `unverified` finding) — sibling output is never partially trusted.

use crate::finding::{Confidence, Evidence, Finding, FindingStatus, Severity, REPORT_SCHEMA};
use serde_json::Value;

pub fn is_v1(v: &Value) -> bool {
    v.get("schema").and_then(Value::as_str) == Some(REPORT_SCHEMA)
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

/// Import a v1 report produced by `tool`, filing findings under `check`.
pub fn import(v: &Value, tool: &str, check: &str) -> Result<Vec<Finding>, String> {
    if !is_v1(v) {
        return Err(format!("{tool} did not return a {REPORT_SCHEMA} document"));
    }
    if s(v, "tool") != Some(tool) {
        return Err(format!(
            "report identifies a different tool ({:?})",
            s(v, "tool")
        ));
    }
    let version = s(v, "version").unwrap_or("?");
    let findings = v
        .get("findings")
        .and_then(Value::as_array)
        .ok_or("report has no findings array")?;
    let mut out = Vec::with_capacity(findings.len() + 1);
    for f in findings {
        let id = s(f, "id")
            .filter(|x| !x.trim().is_empty())
            .ok_or("finding without id")?;
        let title = s(f, "title")
            .filter(|x| !x.trim().is_empty())
            .ok_or("finding without title")?;
        let severity = match s(f, "severity") {
            Some("informational") => Severity::Informational,
            Some("attention_recommended") => Severity::AttentionRecommended,
            Some("configuration_issue") => Severity::ConfigurationIssue,
            other => return Err(format!("unsupported severity {other:?}")),
        };
        let status = match s(f, "status") {
            Some("observed") => FindingStatus::Observed,
            Some("unavailable") => FindingStatus::Unavailable,
            Some("unverified") => FindingStatus::Unverified,
            other => return Err(format!("unsupported status {other:?}")),
        };
        let confidence = match s(f, "confidence") {
            Some("high") => Confidence::High,
            Some("medium") => Confidence::Medium,
            Some("low") => Confidence::Low,
            other => return Err(format!("unsupported confidence {other:?}")),
        };
        // Unknown evidence is never a pass: an unavailable finding is at
        // least "attention recommended" in the umbrella audit.
        let severity = if status != FindingStatus::Observed && severity == Severity::Informational {
            Severity::AttentionRecommended
        } else {
            severity
        };
        let evidence: Vec<Evidence> = f
            .get("evidence")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| {
                        Some(Evidence {
                            source: format!("{tool}: {}", s(e, "source")?),
                            observation: s(e, "observation")?.chars().take(500).collect(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let detail = evidence
            .iter()
            .map(|e| e.observation.clone())
            .collect::<Vec<_>>()
            .join("\n");
        let mut nf = Finding::new(
            format!("{tool}.{id}"),
            check,
            severity,
            title,
            format!("Reported by {tool} {version}; see its documentation for this check."),
            detail,
        )
        .with_tool(tool)
        .with_status(status)
        .with_confidence(confidence)
        .with_hints(
            f.get("remediation_hints")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|h| h.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default(),
        );
        nf.evidence = evidence;
        if let Some(l) = s(f, "limitation") {
            nf = nf.with_limitation(l);
        }
        out.push(nf);
    }
    match s(v, "state") {
        Some("succeeded") => {}
        Some(state @ ("partial" | "failed" | "unavailable" | "unverified" | "cancelled")) => out
            .push(
                Finding::unavailable(
                    format!("{tool}.report_{state}"),
                    check,
                    format!("{tool} reported its own run as {state}"),
                    "Some of its checks could not run; their absence is not a pass.",
                )
                .with_tool(tool),
            ),
        other => return Err(format!("unsupported report state {other:?}")),
    }
    Ok(out)
}

/// Run `query` and import a v1 report. Anything else — an older (non-v1)
/// JSON shape or a failure — goes to `fallback`, the check's existing
/// importer, so failure finding ids stay stable across versions.
pub fn findings(
    tool: &str,
    check: &str,
    query: impl FnOnce() -> Result<Value, String>,
    fallback: impl FnOnce(Result<Value, String>) -> Vec<Finding>,
) -> Vec<Finding> {
    match query() {
        Ok(v) if is_v1(&v) => import(&v, tool, check).unwrap_or_else(|e| {
            vec![Finding::unavailable(
                format!("{check}.{tool}_unverified"),
                check,
                format!("{tool} report could not be imported"),
                e,
            )
            .with_status(FindingStatus::Unverified)
            .with_tool(tool)]
        }),
        other => fallback(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(state: &str, findings: Value) -> Value {
        json!({"schema": REPORT_SCHEMA, "tool": "dnscheck", "version": "0.2.0", "state": state,
               "operation": {"id": "x", "kind": "report", "started_at": "t", "finished_at": "t"},
               "findings": findings, "limitations": []})
    }

    #[test]
    fn imports_all_fields_with_namespaced_ids() {
        let v = report(
            "succeeded",
            json!([{"id": "dns.vpn.non_vpn_default_route", "title": "LAN link is a DNS default route",
            "severity": "configuration_issue", "status": "observed", "confidence": "high",
            "evidence": [{"source": "resolvectl", "observation": "eth0 DefaultRoute=yes"}],
            "limitation": "config only", "remediation_hints": ["set DNSDefaultRoute=false"]}]),
        );
        let f = import(&v, "dnscheck", "dns").unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "dnscheck.dns.vpn.non_vpn_default_route");
        assert_eq!(f[0].severity, Severity::ConfigurationIssue);
        assert_eq!(f[0].confidence, Confidence::High);
        assert_eq!(f[0].evidence[0].source, "dnscheck: resolvectl");
        assert_eq!(f[0].remediation_hints, vec!["set DNSDefaultRoute=false"]);
        assert_eq!(f[0].related_tool.as_deref(), Some("dnscheck"));
    }

    #[test]
    fn unavailable_informational_is_raised_and_partial_state_flagged() {
        let v = report(
            "partial",
            json!([{"id": "a", "title": "t", "severity": "informational", "status": "unavailable", "confidence": "high"}]),
        );
        let f = import(&v, "dnscheck", "dns").unwrap();
        assert_eq!(f[0].severity, Severity::AttentionRecommended);
        assert!(f.iter().any(|x| x.id == "dnscheck.report_partial"));
    }

    #[test]
    fn anything_unexpected_rejects_the_whole_report() {
        let bad = [
            report(
                "succeeded",
                json!([{"id": "a", "title": "t", "severity": "critical", "status": "observed", "confidence": "high"}]),
            ),
            report(
                "succeeded",
                json!([{"id": "", "title": "t", "severity": "informational", "status": "observed", "confidence": "high"}]),
            ),
            report("weird", json!([])),
            json!({"schema": REPORT_SCHEMA, "tool": "other", "state": "succeeded", "findings": []}),
            json!({"schema": REPORT_SCHEMA, "tool": "dnscheck", "state": "succeeded"}),
        ];
        for v in bad {
            assert!(import(&v, "dnscheck", "dns").is_err(), "{v}");
        }
    }

    #[test]
    fn findings_wrapper_routes_v1_legacy_and_errors() {
        let ok = findings(
            "dnscheck",
            "dns",
            || Ok(report("succeeded", json!([]))),
            |_| panic!("not legacy"),
        );
        assert!(ok.is_empty());
        let legacy = findings(
            "dnscheck",
            "dns",
            || Ok(json!({"tool": "dnscheck"})),
            |_| {
                vec![Finding::new(
                    "l",
                    "dns",
                    Severity::Informational,
                    "t",
                    "w",
                    "d",
                )]
            },
        );
        assert_eq!(legacy[0].id, "l");
        // Failures go to the check's own fallback (keeps stable ids).
        let err = findings(
            "dnscheck",
            "dns",
            || Err("exit 1".into()),
            |r| {
                assert!(r.is_err());
                vec![]
            },
        );
        assert!(err.is_empty());
        let bad = findings(
            "dnscheck",
            "dns",
            || Ok(json!({"schema": REPORT_SCHEMA, "tool": "dnscheck"})),
            |_| vec![],
        );
        assert_eq!(bad[0].status, FindingStatus::Unverified);
    }
}
