//! Local, opt-in audit state: saved reports (history), a baseline, and
//! acknowledgements. Everything lives under the XDG data directory
//! (`~/.local/share/opsec-check/`), directories 0700, files 0600, written
//! atomically. Nothing is stored unless the user runs `audit --save`,
//! `baseline set` or `ack add`.

use crate::finding::{AuditReport, Finding, FindingStatus, Severity};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

pub const HISTORY_SCHEMA: u32 = 1;
pub const DEFAULT_HISTORY_KEEP: usize = 50;

/// Handle on the state directory.
pub struct Store {
    dir: PathBuf,
}

/// One saved audit in `history list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub id: String,
    pub started_at: String,
    pub state: crate::finding::OperationState,
    pub version: String,
    pub counts: Counts,
    pub baseline: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub informational: usize,
    pub attention_recommended: usize,
    pub configuration_issue: usize,
    pub unavailable: usize,
    pub acknowledged: usize,
}

/// A user's decision that an observed finding is accepted for now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Acknowledgement {
    pub finding_id: String,
    /// Severity when acknowledged; a higher severity later voids the ack.
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub acknowledged_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct AckFile {
    schema_version: u32,
    acknowledgements: Vec<Acknowledgement>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BaselineFile {
    schema_version: u32,
    report_id: String,
    set_at: String,
}

/// How an acknowledgement applies to a finding in this report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckStatus {
    /// True only when the acknowledgement currently covers this finding.
    pub active: bool,
    /// Why an existing acknowledgement does not apply (`expired`,
    /// `severity_increased`, `evidence_not_observed`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inactive_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub acknowledged_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
}

/// Differences between this report and a reference report.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    /// `baseline` or `previous`.
    pub against: String,
    pub reference_id: String,
    pub reference_started_at: String,
    /// Finding ids present now but not in the reference.
    pub new: Vec<String>,
    /// Finding ids in the reference that are gone now. Gone is not proof of a
    /// fix: a check that did not run also produces no finding.
    pub resolved: Vec<String>,
    pub changed: Vec<Change>,
    pub unchanged: usize,
    /// Checks that completed in the reference but not now; their
    /// "resolved" findings may only be missing evidence.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checks_not_completed: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Change {
    pub id: String,
    pub from_severity: Severity,
    pub to_severity: Severity,
    pub from_status: FindingStatus,
    pub to_status: FindingStatus,
}

pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("state path has no parent")?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("state"),
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)
        .with_context(|| format!("creating {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

fn severity_rank(s: Severity) -> u8 {
    s.rank()
}

impl Store {
    /// The default store under the XDG data directory.
    pub fn open_default() -> Result<Self> {
        let dir = crate::config::Config::data_dir().context("no XDG data directory")?;
        Ok(Self::at(dir))
    }

    pub fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn history_dir(&self) -> PathBuf {
        self.dir.join("history")
    }

    fn ensure(&self, dir: &Path) -> Result<()> {
        if let Ok(m) = fs::symlink_metadata(dir) {
            if m.file_type().is_symlink() || !m.is_dir() {
                bail!("{} is not a directory (refusing to follow)", dir.display());
            }
            return Ok(());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .with_context(|| format!("creating {}", dir.display()))
    }

    // ---- history ----

    pub fn save_report(&self, report: &AuditReport, keep: usize) -> Result<PathBuf> {
        if !valid_id(&report.operation.id) {
            bail!("report id {:?} is not storable", report.operation.id);
        }
        self.ensure(&self.dir)?;
        let hd = self.history_dir();
        self.ensure(&hd)?;
        let path = hd.join(format!("{}.json", report.operation.id));
        write_atomic(&path, serde_json::to_string_pretty(report)?.as_bytes())?;
        self.prune(keep.max(1))?;
        Ok(path)
    }

    /// Saved report ids, newest first (ids start with a UTC timestamp).
    pub fn report_ids(&self) -> Result<Vec<String>> {
        let hd = self.history_dir();
        let rd = match fs::read_dir(&hd) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e).with_context(|| format!("reading {}", hd.display())),
        };
        let mut ids: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                let id = name.strip_suffix(".json")?.to_string();
                valid_id(&id).then_some(id)
            })
            .collect();
        ids.sort();
        ids.reverse();
        Ok(ids)
    }

    pub fn load_report(&self, id: &str) -> Result<AuditReport> {
        if !valid_id(id) {
            bail!("invalid report id {id:?}");
        }
        let path = self.history_dir().join(format!("{id}.json"));
        let text = fs::read_to_string(&path).with_context(|| format!("no saved report {id}"))?;
        let r: AuditReport =
            serde_json::from_str(&text).with_context(|| format!("parsing saved report {id}"))?;
        if r.schema != crate::finding::REPORT_SCHEMA {
            bail!("saved report {id} has unknown schema {:?}", r.schema);
        }
        Ok(r)
    }

    /// `latest` resolves to the newest saved report.
    pub fn resolve(&self, id: &str) -> Result<String> {
        if id == "latest" {
            return self
                .report_ids()?
                .into_iter()
                .next()
                .context("no saved reports (run `opsec-check audit --save`)");
        }
        Ok(id.to_string())
    }

    fn prune(&self, keep: usize) -> Result<()> {
        let baseline = self.baseline_id()?;
        for id in self.report_ids()?.into_iter().skip(keep) {
            if Some(&id) == baseline.as_ref() {
                continue; // the baseline is never pruned
            }
            let _ = fs::remove_file(self.history_dir().join(format!("{id}.json")));
        }
        Ok(())
    }

    pub fn history(&self) -> Result<Vec<HistoryEntry>> {
        let baseline = self.baseline_id()?;
        let mut out = Vec::new();
        for id in self.report_ids()? {
            // An unreadable file is skipped here; `history show` reports why.
            let Ok(r) = self.load_report(&id) else {
                continue;
            };
            out.push(HistoryEntry {
                baseline: Some(&id) == baseline.as_ref(),
                started_at: r.operation.started_at.clone(),
                state: r.state,
                version: r.version.clone(),
                counts: counts(&r),
                id,
            });
        }
        Ok(out)
    }

    // ---- baseline ----

    pub fn baseline_id(&self) -> Result<Option<String>> {
        let p = self.dir.join("baseline.json");
        match fs::read_to_string(&p) {
            Ok(t) => {
                let b: BaselineFile =
                    serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display()))?;
                Ok(Some(b.report_id).filter(|id| valid_id(id)))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    pub fn set_baseline(&self, id: &str) -> Result<String> {
        let id = self.resolve(id)?;
        self.load_report(&id)?; // must exist and parse
        self.ensure(&self.dir)?;
        let b = BaselineFile {
            schema_version: HISTORY_SCHEMA,
            report_id: id.clone(),
            set_at: Utc::now().to_rfc3339(),
        };
        write_atomic(
            &self.dir.join("baseline.json"),
            serde_json::to_string_pretty(&b)?.as_bytes(),
        )?;
        Ok(id)
    }

    pub fn clear_baseline(&self) -> Result<bool> {
        match fs::remove_file(self.dir.join("baseline.json")) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    // ---- acknowledgements ----

    pub fn acks(&self) -> Result<Vec<Acknowledgement>> {
        let p = self.dir.join("acknowledgements.json");
        match fs::read_to_string(&p) {
            Ok(t) => {
                let f: AckFile =
                    serde_json::from_str(&t).with_context(|| format!("parsing {}", p.display()))?;
                if f.schema_version > HISTORY_SCHEMA {
                    bail!(
                        "{} was written by a newer opsec-check (schema {})",
                        p.display(),
                        f.schema_version
                    );
                }
                Ok(f.acknowledgements)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e).with_context(|| format!("reading {}", p.display())),
        }
    }

    fn save_acks(&self, acks: Vec<Acknowledgement>) -> Result<()> {
        self.ensure(&self.dir)?;
        let f = AckFile {
            schema_version: HISTORY_SCHEMA,
            acknowledgements: acks,
        };
        write_atomic(
            &self.dir.join("acknowledgements.json"),
            serde_json::to_string_pretty(&f)?.as_bytes(),
        )
    }

    /// Acknowledge a finding as it appears in the newest saved report. Only
    /// observed findings can be acknowledged: missing or unverified evidence
    /// is never accepted away.
    pub fn add_ack(
        &self,
        finding_id: &str,
        note: Option<String>,
        days: Option<u32>,
    ) -> Result<Acknowledgement> {
        let latest = self.resolve("latest").context(
            "acknowledge needs a saved report to check the finding against; run `opsec-check audit --save` first",
        )?;
        let report = self.load_report(&latest)?;
        let Some(f) = report.findings.iter().find(|f| f.id == finding_id) else {
            bail!("finding {finding_id:?} is not in the newest saved report ({latest})");
        };
        if f.status != FindingStatus::Observed {
            bail!(
                "finding {finding_id:?} is {:?}: its evidence was not observed, so it cannot be acknowledged",
                f.status
            );
        }
        let now = Utc::now();
        let ack = Acknowledgement {
            finding_id: finding_id.to_string(),
            severity: f.severity,
            note: note.filter(|n| !n.trim().is_empty()),
            acknowledged_at: now.to_rfc3339(),
            expires_at: days.map(|d| (now + Duration::days(d as i64)).to_rfc3339()),
        };
        let mut acks = self.acks()?;
        acks.retain(|a| a.finding_id != finding_id);
        acks.push(ack.clone());
        self.save_acks(acks)?;
        Ok(ack)
    }

    pub fn remove_ack(&self, finding_id: &str) -> Result<bool> {
        let mut acks = self.acks()?;
        let before = acks.len();
        acks.retain(|a| a.finding_id != finding_id);
        if acks.len() == before {
            return Ok(false);
        }
        self.save_acks(acks)?;
        Ok(true)
    }
}

/// Annotate findings with acknowledgement status.
pub fn apply_acks(report: &mut AuditReport, acks: &[Acknowledgement], now: DateTime<Utc>) {
    for f in &mut report.findings {
        let Some(a) = acks.iter().find(|a| a.finding_id == f.id) else {
            continue;
        };
        let expired = a
            .expires_at
            .as_deref()
            .and_then(|e| DateTime::parse_from_rfc3339(e).ok())
            .is_some_and(|e| e.with_timezone(&Utc) <= now);
        let reason = if f.status != FindingStatus::Observed {
            Some("evidence_not_observed")
        } else if severity_rank(f.severity) > severity_rank(a.severity) {
            Some("severity_increased")
        } else if expired {
            Some("expired")
        } else {
            None
        };
        f.acknowledgement = Some(AckStatus {
            active: reason.is_none(),
            inactive_reason: reason.map(str::to_string),
            note: a.note.clone(),
            acknowledged_at: a.acknowledged_at.clone(),
            expires_at: a.expires_at.clone(),
        });
    }
}

fn acked(f: &Finding) -> bool {
    f.acknowledgement.as_ref().is_some_and(|a| a.active)
}

/// Worst severity among findings not covered by an active acknowledgement.
pub fn worst_unacknowledged(report: &AuditReport) -> Option<Severity> {
    report
        .findings
        .iter()
        .filter(|f| !acked(f))
        .map(|f| f.severity)
        .max_by_key(|s| s.rank())
}

pub fn counts(report: &AuditReport) -> Counts {
    let mut c = Counts::default();
    for f in &report.findings {
        if acked(f) {
            c.acknowledged += 1;
            continue;
        }
        if f.status != FindingStatus::Observed {
            c.unavailable += 1;
        }
        match f.severity {
            Severity::Informational => c.informational += 1,
            Severity::AttentionRecommended => c.attention_recommended += 1,
            Severity::ConfigurationIssue => c.configuration_issue += 1,
        }
    }
    c
}

pub fn compare(current: &AuditReport, reference: &AuditReport, against: &str) -> Comparison {
    use std::collections::BTreeMap;
    let cur: BTreeMap<&str, &Finding> = current
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f))
        .collect();
    let refm: BTreeMap<&str, &Finding> = reference
        .findings
        .iter()
        .map(|f| (f.id.as_str(), f))
        .collect();
    let mut c = Comparison {
        against: against.to_string(),
        reference_id: reference.operation.id.clone(),
        reference_started_at: reference.operation.started_at.clone(),
        ..Default::default()
    };
    for (id, f) in &cur {
        match refm.get(id) {
            None => c.new.push(id.to_string()),
            Some(r) if r.severity != f.severity || r.status != f.status => c.changed.push(Change {
                id: id.to_string(),
                from_severity: r.severity,
                to_severity: f.severity,
                from_status: r.status,
                to_status: f.status,
            }),
            Some(_) => c.unchanged += 1,
        }
    }
    c.resolved = refm
        .keys()
        .filter(|id| !cur.contains_key(*id))
        .map(|s| s.to_string())
        .collect();
    use crate::finding::RunState;
    let completed_now: Vec<&str> = current
        .checks
        .iter()
        .filter(|r| r.state == RunState::Completed)
        .map(|r| r.name.as_str())
        .collect();
    c.checks_not_completed = reference
        .checks
        .iter()
        .filter(|r| r.state == RunState::Completed && !completed_now.contains(&r.name.as_str()))
        .map(|r| r.name.clone())
        .collect();
    c
}

/// Compare with the baseline if one is set, else with the newest saved report.
pub fn comparison_for(store: &Store, current: &AuditReport) -> Result<Option<Comparison>> {
    if let Some(id) = store.baseline_id()? {
        if id != current.operation.id {
            if let Ok(r) = store.load_report(&id) {
                return Ok(Some(compare(current, &r, "baseline")));
            }
        }
    }
    for id in store.report_ids()? {
        if id == current.operation.id {
            continue;
        }
        if let Ok(r) = store.load_report(&id) {
            return Ok(Some(compare(current, &r, "previous")));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{CheckRun, Operation, OperationState, RunState, REPORT_SCHEMA};

    fn report(id: &str, findings: Vec<Finding>) -> AuditReport {
        AuditReport {
            schema: REPORT_SCHEMA.into(),
            operation: Operation {
                id: id.into(),
                kind: "audit".into(),
                started_at: format!("{id}-start"),
                finished_at: "f".into(),
                duration_ms: 1,
                deadline_secs: 60,
            },
            state: OperationState::Succeeded,
            checks: vec![CheckRun {
                name: "dns".into(),
                state: RunState::Completed,
                duration_ms: 1,
                findings: 1,
                error: None,
            }],
            tool: "opsec-check".into(),
            version: "0.3.0".into(),
            generated_at: "g".into(),
            hostname: "box".into(),
            findings,
            sibling_tools: vec![],
            limitations: vec![],
            comparison: None,
        }
    }
    fn f(id: &str, s: Severity) -> Finding {
        Finding::new(id, "dns", s, "t", "w", "d")
    }

    #[test]
    fn ids_are_validated() {
        assert!(valid_id("20261208T100000.123Z-42"));
        for bad in ["", "../x", "a/b", ".hidden", "a b"] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn save_list_prune_keeps_baseline_and_modes() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::at(d.path().join("state"));
        for i in 0..5 {
            s.save_report(&report(&format!("2026120{i}T000000Z-1"), vec![]), 10)
                .unwrap();
        }
        s.set_baseline("20261200T000000Z-1").unwrap();
        s.save_report(&report("20261209T000000Z-1", vec![]), 2)
            .unwrap();
        let ids = s.report_ids().unwrap();
        assert_eq!(
            ids,
            vec![
                "20261209T000000Z-1",
                "20261204T000000Z-1",
                "20261200T000000Z-1"
            ]
        );
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(s.dir().join("history")), 0o700);
        assert_eq!(mode(s.dir().join("history/20261209T000000Z-1.json")), 0o600);
        assert!(s.history().unwrap()[2].baseline);
    }

    #[test]
    fn refuses_symlinked_history_dir() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::at(d.path().join("state"));
        fs::create_dir_all(s.dir()).unwrap();
        std::os::unix::fs::symlink(d.path(), s.dir().join("history")).unwrap();
        assert!(s.save_report(&report("1-1", vec![]), 5).is_err());
    }

    #[test]
    fn compare_reports_new_resolved_changed() {
        let old = report(
            "1-1",
            vec![
                f("a", Severity::Informational),
                f("b", Severity::AttentionRecommended),
                f("c", Severity::Informational),
            ],
        );
        let mut now = report(
            "2-1",
            vec![
                f("a", Severity::Informational),
                f("b", Severity::ConfigurationIssue),
                f("d", Severity::AttentionRecommended),
            ],
        );
        now.checks[0].state = RunState::TimedOut;
        let c = compare(&now, &old, "baseline");
        assert_eq!(c.new, vec!["d"]);
        assert_eq!(c.resolved, vec!["c"]);
        assert_eq!(c.changed.len(), 1);
        assert_eq!(c.changed[0].to_severity, Severity::ConfigurationIssue);
        assert_eq!(c.unchanged, 1);
        assert_eq!(c.checks_not_completed, vec!["dns"]);
    }

    #[test]
    fn acks_only_for_observed_and_voided_honestly() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::at(d.path().to_path_buf());
        assert!(s.add_ack("a", None, None).is_err(), "needs a saved report");
        let unavailable = Finding::unavailable("u", "dns", "t", "r");
        s.save_report(
            &report(
                "1-1",
                vec![f("a", Severity::AttentionRecommended), unavailable],
            ),
            5,
        )
        .unwrap();
        assert!(s.add_ack("u", None, None).is_err());
        assert!(s.add_ack("missing", None, None).is_err());
        s.add_ack("a", Some("known".into()), Some(1)).unwrap();

        let acks = s.acks().unwrap();
        let mut r = report("2-1", vec![f("a", Severity::AttentionRecommended)]);
        apply_acks(&mut r, &acks, Utc::now());
        assert!(r.findings[0].acknowledgement.as_ref().unwrap().active);
        assert_eq!(worst_unacknowledged(&r), None);
        assert_eq!(counts(&r).acknowledged, 1);

        let mut later = report("3-1", vec![f("a", Severity::AttentionRecommended)]);
        apply_acks(&mut later, &acks, Utc::now() + Duration::days(2));
        let a = later.findings[0].acknowledgement.as_ref().unwrap();
        assert!(!a.active);
        assert_eq!(a.inactive_reason.as_deref(), Some("expired"));
        assert_eq!(
            worst_unacknowledged(&later),
            Some(Severity::AttentionRecommended)
        );

        let mut worse = report("4-1", vec![f("a", Severity::ConfigurationIssue)]);
        apply_acks(&mut worse, &acks, Utc::now());
        assert_eq!(
            worse.findings[0]
                .acknowledgement
                .as_ref()
                .unwrap()
                .inactive_reason
                .as_deref(),
            Some("severity_increased")
        );

        let mut gone = report(
            "5-1",
            vec![f("a", Severity::AttentionRecommended).with_status(FindingStatus::Unavailable)],
        );
        apply_acks(&mut gone, &acks, Utc::now());
        assert!(!gone.findings[0].acknowledgement.as_ref().unwrap().active);

        assert!(s.remove_ack("a").unwrap());
        assert!(!s.remove_ack("a").unwrap());
    }

    #[test]
    fn comparison_prefers_baseline_then_previous() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::at(d.path().to_path_buf());
        let cur = report("3-1", vec![]);
        assert!(comparison_for(&s, &cur).unwrap().is_none());
        s.save_report(&report("1-1", vec![]), 5).unwrap();
        s.save_report(&report("2-1", vec![]), 5).unwrap();
        assert_eq!(
            comparison_for(&s, &cur).unwrap().unwrap().reference_id,
            "2-1"
        );
        s.set_baseline("1-1").unwrap();
        let c = comparison_for(&s, &cur).unwrap().unwrap();
        assert_eq!(
            (c.against.as_str(), c.reference_id.as_str()),
            ("baseline", "1-1")
        );
    }
}
