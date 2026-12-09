//! Finding model and severity (no numeric "privacy scores").

use serde::{Deserialize, Serialize};

/// Honest severity labels only — never mapped to a fake 0–100 score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Context that is useful but does not imply a problem by itself.
    Informational,
    /// Worth reviewing; may or may not be wrong depending on threat model.
    AttentionRecommended,
    /// Something looks misconfigured or unexpectedly exposed for privacy.
    ConfigurationIssue,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::AttentionRecommended => "attention recommended",
            Self::ConfigurationIssue => "configuration issue",
        }
    }

    pub fn rank(self) -> u8 {
        match self {
            Self::Informational => 0,
            Self::AttentionRecommended => 1,
            Self::ConfigurationIssue => 2,
        }
    }
}

/// How strongly the evidence supports the finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Read directly from an authoritative source (kernel, daemon, config file).
    High,
    /// Inferred from configuration or naming conventions.
    #[default]
    Medium,
    /// Weak heuristic; treat as a prompt to look, not as a fact.
    Low,
}

/// Whether the finding reflects something observed, or the absence of evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Based on evidence that was actually collected.
    #[default]
    Observed,
    /// The evidence could not be collected (tool missing, command failed,
    /// permission denied, timed out). Never equivalent to "passed".
    Unavailable,
    /// Evidence was collected but could not be confirmed (e.g. unknown
    /// sibling schema version).
    Unverified,
}

/// One piece of evidence: where it came from and what was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: String,
    pub observation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub check: String,
    pub severity: Severity,
    pub title: String,
    /// Plain-language explanation of why this matters for privacy/OPSEC.
    pub why_it_matters: String,
    pub detail: String,
    /// Honest caveat about what this check cannot prove.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limitation: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remediation_hints: Vec<String>,
    /// Sibling tool that could dig deeper, if installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub related_tool: Option<String>,
    #[serde(default)]
    pub status: FindingStatus,
    #[serde(default)]
    pub confidence: Confidence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<Evidence>,
    /// Set when the user acknowledged this finding (see `opsec-check ack`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledgement: Option<crate::state::AckStatus>,
}

impl Finding {
    pub fn new(
        id: impl Into<String>,
        check: impl Into<String>,
        severity: Severity,
        title: impl Into<String>,
        why: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            check: check.into(),
            severity,
            title: title.into(),
            why_it_matters: why.into(),
            detail: detail.into(),
            limitation: None,
            remediation_hints: Vec::new(),
            related_tool: None,
            status: FindingStatus::Observed,
            confidence: Confidence::Medium,
            evidence: Vec::new(),
            acknowledgement: None,
        }
    }

    pub fn with_confidence(mut self, c: Confidence) -> Self {
        self.confidence = c;
        self
    }

    pub fn with_status(mut self, s: FindingStatus) -> Self {
        self.status = s;
        self
    }

    pub fn with_evidence(
        mut self,
        source: impl Into<String>,
        observation: impl Into<String>,
    ) -> Self {
        self.evidence.push(Evidence {
            source: source.into(),
            observation: observation.into(),
        });
        self
    }

    /// A finding stating that a check's evidence could not be collected.
    /// Severity is "attention recommended": unknown is not a pass.
    pub fn unavailable(
        id: impl Into<String>,
        check: impl Into<String>,
        title: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self::new(
            id,
            check,
            Severity::AttentionRecommended,
            title,
            "This check could not collect its evidence, so the result is unknown — not passed.",
            reason,
        )
        .with_status(FindingStatus::Unavailable)
        .with_confidence(Confidence::High)
    }

    pub fn with_limitation(mut self, lim: impl Into<String>) -> Self {
        self.limitation = Some(lim.into());
        self
    }

    pub fn with_hints(mut self, hints: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.remediation_hints = hints.into_iter().map(Into::into).collect();
        self
    }

    pub fn with_tool(mut self, tool: impl Into<String>) -> Self {
        self.related_tool = Some(tool.into());
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolPresence {
    pub name: String,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Identifier of the shared report envelope (see privsec-tools docs/schema).
pub const REPORT_SCHEMA: &str = "privsec.report/v1";

/// How one check ran — separate from what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunState {
    Completed,
    /// The check panicked or returned an internal error.
    Failed,
    /// Still running when the global deadline passed.
    TimedOut,
    /// Disabled by configuration or not applicable (e.g. dry-run).
    Skipped,
    /// Interrupted by the user.
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRun {
    pub name: String,
    pub state: RunState,
    pub duration_ms: u64,
    pub findings: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Overall state of the audit operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    /// Every enabled check completed.
    Succeeded,
    /// Some checks failed, timed out or were cancelled; results are partial.
    Partial,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub deadline_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditReport {
    pub schema: String,
    pub operation: Operation,
    pub state: OperationState,
    pub checks: Vec<CheckRun>,
    pub tool: String,
    pub version: String,
    pub generated_at: String,
    pub hostname: String,
    pub findings: Vec<Finding>,
    pub sibling_tools: Vec<ToolPresence>,
    pub limitations: Vec<String>,
    /// Differences from the baseline (or the previous saved report).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<crate::state::Comparison>,
}

impl AuditReport {
    pub fn worst_severity(&self) -> Option<Severity> {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max_by_key(|s| s.rank())
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let mut info = 0;
        let mut attn = 0;
        let mut cfg = 0;
        for f in &self.findings {
            match f.severity {
                Severity::Informational => info += 1,
                Severity::AttentionRecommended => attn += 1,
                Severity::ConfigurationIssue => cfg += 1,
            }
        }
        (info, attn, cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_labels_are_honest() {
        assert_eq!(Severity::Informational.as_str(), "informational");
        assert_eq!(
            Severity::AttentionRecommended.as_str(),
            "attention recommended"
        );
        assert_eq!(Severity::ConfigurationIssue.as_str(), "configuration issue");
    }

    #[test]
    fn worst_severity_picks_config() {
        let mut r = AuditReport {
            schema: REPORT_SCHEMA.into(),
            operation: Operation {
                id: "t".into(),
                kind: "audit".into(),
                started_at: "now".into(),
                finished_at: "now".into(),
                duration_ms: 0,
                deadline_secs: 60,
            },
            state: OperationState::Succeeded,
            checks: vec![],
            tool: "opsec-check".into(),
            version: "0.1.0".into(),
            generated_at: "now".into(),
            hostname: "box".into(),
            findings: vec![
                Finding::new("a", "t", Severity::Informational, "t", "w", "d"),
                Finding::new("b", "t", Severity::ConfigurationIssue, "t", "w", "d"),
            ],
            sibling_tools: vec![],
            limitations: vec![],
            comparison: None,
        };
        assert_eq!(r.worst_severity(), Some(Severity::ConfigurationIssue));
        r.findings.pop();
        assert_eq!(r.worst_severity(), Some(Severity::Informational));
    }
}
