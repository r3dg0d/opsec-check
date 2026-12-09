//! Orchestrate built-in checks into an AuditReport.

use crate::checks::{self, CheckCtx};
use crate::config::Config;
use crate::finding::{AuditReport, Operation, OperationState, RunState, REPORT_SCHEMA};
use crate::tools;
use chrono::Utc;
use std::time::{Duration, Instant};

pub fn run(
    cfg: &Config,
    dry_run: bool,
    no_metadata_sample: bool,
    deadline_secs: u64,
) -> AuditReport {
    let started_at = Utc::now();
    let t = Instant::now();
    let ctx = CheckCtx {
        cfg: cfg.clone(),
        dry_run: dry_run || cfg.skip_sibling_tools,
        no_metadata_sample,
    };
    let (mut findings, checks) = checks::run_checks(ctx, Duration::from_secs(deadline_secs));

    // Stable order: most severe first, then by check and ID.
    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.check.cmp(&b.check))
            .then_with(|| a.id.cmp(&b.id))
    });

    let state =
        if crate::process::interrupted() || checks.iter().any(|c| c.state == RunState::Cancelled) {
            OperationState::Cancelled
        } else if checks
            .iter()
            .any(|c| matches!(c.state, RunState::Failed | RunState::TimedOut))
        {
            OperationState::Partial
        } else {
            OperationState::Succeeded
        };

    let hostname = std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".into());

    AuditReport {
        schema: REPORT_SCHEMA.into(),
        operation: Operation {
            id: format!("{}-{}", started_at.format("%Y%m%dT%H%M%S%.3fZ"), std::process::id()),
            kind: "audit".into(),
            started_at: started_at.to_rfc3339(),
            finished_at: Utc::now().to_rfc3339(),
            duration_ms: t.elapsed().as_millis() as u64,
            deadline_secs,
        },
        state,
        checks,
        tool: "opsec-check".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_at: started_at.to_rfc3339(),
        hostname,
        findings,
        sibling_tools: tools::detect_siblings(),
        limitations: vec![
            "Read-only local heuristics; not a penetration test or anonymity guarantee.".into(),
            "Findings with status \"unavailable\" mean the evidence could not be collected; they are never a pass.".into(),
            "Sibling tools are only trusted through structured JSON with a known schema; unknown versions are reported as unverified.".into(),
            "No fake 0–100 privacy score is computed or implied.".into(),
            "Cloud metadata, corporate MDM, and browser WebRTC leaks need separate tooling.".into(),
            "Metadata sampling is shallow by design to avoid scanning huge home trees.".into(),
        ],
        comparison: None,
    }
}
