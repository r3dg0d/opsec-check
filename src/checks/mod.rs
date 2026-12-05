//! Built-in OPSEC checks. Each returns zero or more Findings.
//! Checks are read-only and best-effort; missing tools become informational.

mod bluetooth;
mod browser;
mod camera_mic;
mod disk;
mod dns;
mod firewall;
mod hostname;
mod ipv6_mdns;
mod listening;
mod mac;
mod metadata;
mod network;
mod nixos;
mod removable;
pub(crate) mod v1;
mod vpn;
mod wifi;

use crate::config::Config;
use crate::finding::{CheckRun, Finding, RunState};
use std::panic::{self, AssertUnwindSafe};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone)]
pub struct CheckCtx {
    pub cfg: Config,
    pub dry_run: bool,
    pub no_metadata_sample: bool,
}

pub type CheckFn = fn(&CheckCtx) -> Vec<Finding>;

/// Every check, in report order. Names are stable identifiers usable in
/// `disabled_checks`.
pub const REGISTRY: &[(&str, CheckFn)] = &[
    ("hostname", |_| hostname::check()),
    ("network", network::check),
    ("vpn", vpn::check),
    ("dns", dns::check),
    ("mac", mac::check),
    ("firewall", |_| firewall::check()),
    ("listening", |_| listening::check()),
    ("ipv6_mdns", |_| ipv6_mdns::check()),
    ("wifi", |_| wifi::check()),
    ("bluetooth", |_| bluetooth::check()),
    ("camera_mic", |_| camera_mic::check()),
    ("disk", |_| disk::check()),
    ("removable", |_| removable::check()),
    ("browser", browser::check),
    ("metadata", metadata::check),
    ("nixos", |_| nixos::check()),
];

/// Grace period after the deadline for checks whose commands were stopped.
const GRACE: Duration = Duration::from_secs(2);

type Outcome = (usize, thread::Result<Vec<Finding>>, Duration);

/// Run all enabled checks concurrently under one global deadline.
///
/// - A panicking check is recorded as `failed` with an "unavailable" finding.
/// - Checks still running at the deadline are recorded as `timed_out`; their
///   in-flight commands are stopped and whatever they return during a short
///   grace period is kept.
/// - Findings from every completed check are always kept (partial results).
pub fn run_checks(ctx: CheckCtx, deadline: Duration) -> (Vec<Finding>, Vec<CheckRun>) {
    run_registry(ctx, deadline, REGISTRY)
}

pub(crate) fn run_registry(
    ctx: CheckCtx,
    deadline: Duration,
    registry: &[(&'static str, CheckFn)],
) -> (Vec<Finding>, Vec<CheckRun>) {
    let ctx = Arc::new(ctx);
    let (tx, rx) = mpsc::channel::<Outcome>();
    let mut runs: Vec<Option<CheckRun>> = vec![None; registry.len()];
    let mut pending = 0usize;
    let started = Instant::now();
    for (i, (name, f)) in registry.iter().enumerate() {
        let skip = if ctx.cfg.disabled_checks.iter().any(|d| d == name) {
            Some("disabled in configuration")
        } else if *name == "metadata" && ctx.no_metadata_sample {
            Some("--no-metadata-sample")
        } else {
            None
        };
        if let Some(why) = skip {
            runs[i] = Some(CheckRun {
                name: (*name).into(),
                state: RunState::Skipped,
                duration_ms: 0,
                findings: 0,
                error: Some(why.into()),
            });
            continue;
        }
        let (tx, ctx, f) = (tx.clone(), ctx.clone(), *f);
        pending += 1;
        thread::Builder::new()
            .name(format!("check-{name}"))
            .spawn(move || {
                let t = Instant::now();
                let r = panic::catch_unwind(AssertUnwindSafe(|| f(&ctx)));
                let _ = tx.send((i, r, t.elapsed()));
            })
            .expect("spawn check thread");
    }
    drop(tx);

    let mut findings: Vec<(usize, Finding)> = Vec::new();
    let mut after_deadline = false;
    while pending > 0 {
        let limit = if after_deadline {
            deadline + GRACE
        } else {
            deadline
        };
        let Some(wait) = limit.checked_sub(started.elapsed()) else {
            if after_deadline {
                break;
            }
            crate::process::expire_deadline();
            after_deadline = true;
            continue;
        };
        match rx.recv_timeout(wait) {
            Ok((i, result, took)) => {
                pending -= 1;
                let name = registry[i].0;
                let late = after_deadline || took > deadline;
                let (state, error, found) = match result {
                    Ok(f) if crate::process::interrupted() => (RunState::Cancelled, None, f),
                    Ok(f) if late => (
                        RunState::TimedOut,
                        Some(
                            "finished after the audit deadline; commands were stopped".to_string(),
                        ),
                        f,
                    ),
                    Ok(f) => (RunState::Completed, None, f),
                    Err(p) => {
                        let msg = p
                            .downcast_ref::<&str>()
                            .map(|s| s.to_string())
                            .or_else(|| p.downcast_ref::<String>().cloned())
                            .unwrap_or_else(|| "panic".into());
                        let f = Finding::unavailable(
                            format!("{name}.check_failed"),
                            name,
                            format!("The {name} check failed"),
                            format!("Internal error: {msg}"),
                        );
                        (RunState::Failed, Some(msg), vec![f])
                    }
                };
                runs[i] = Some(CheckRun {
                    name: name.into(),
                    state,
                    duration_ms: took.as_millis() as u64,
                    findings: found.len(),
                    error,
                });
                findings.extend(found.into_iter().map(|f| (i, f)));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    let cancelled = crate::process::interrupted();
    for (i, slot) in runs.iter_mut().enumerate() {
        if slot.is_none() {
            let name = registry[i].0;
            let state = if cancelled {
                RunState::Cancelled
            } else {
                RunState::TimedOut
            };
            if !cancelled {
                findings.push((
                    i,
                    Finding::unavailable(
                        format!("{name}.timed_out"),
                        name,
                        format!("The {name} check did not finish in time"),
                        format!(
                            "Still running after the {}s audit deadline.",
                            deadline.as_secs()
                        ),
                    ),
                ));
            }
            *slot = Some(CheckRun {
                name: name.into(),
                state,
                duration_ms: started.elapsed().as_millis() as u64,
                findings: usize::from(!cancelled),
                error: Some(
                    if cancelled {
                        "interrupted"
                    } else {
                        "did not finish before the deadline"
                    }
                    .into(),
                ),
            });
        }
    }
    findings.sort_by_key(|(i, _)| *i);
    (
        findings.into_iter().map(|(_, f)| f).collect(),
        runs.into_iter()
            .map(|r| r.expect("every check recorded"))
            .collect(),
    )
}

pub(crate) fn read_trimmed(path: &str) -> Option<String> {
    std::fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

pub(crate) fn cmd_out(bin: &str, args: &[&str]) -> Option<String> {
    if !crate::tools::command_exists(bin) {
        return None;
    }
    let out = crate::process::output(bin, args).ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        let e = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if e.is_empty() {
            None
        } else {
            Some(e.chars().take(2000).collect())
        }
    } else {
        Some(s.chars().take(2000).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Severity;

    fn ctx() -> CheckCtx {
        CheckCtx {
            cfg: Config::default(),
            dry_run: true,
            no_metadata_sample: true,
        }
    }

    fn ok(_: &CheckCtx) -> Vec<Finding> {
        vec![Finding::new(
            "ok.1",
            "ok",
            Severity::Informational,
            "t",
            "w",
            "d",
        )]
    }
    fn boom(_: &CheckCtx) -> Vec<Finding> {
        panic!("simulated bug")
    }
    fn slow(_: &CheckCtx) -> Vec<Finding> {
        std::thread::sleep(Duration::from_secs(30));
        vec![]
    }

    #[test]
    fn panics_and_timeouts_keep_partial_results() {
        let reg: &[(&'static str, CheckFn)] = &[("ok", ok), ("boom", boom), ("slow", slow)];
        let t = Instant::now();
        let (findings, runs) = run_registry(ctx(), Duration::from_millis(300), reg);
        assert!(t.elapsed() < Duration::from_secs(5), "deadline enforced");
        let state = |n: &str| runs.iter().find(|r| r.name == n).unwrap().state;
        assert_eq!(state("ok"), RunState::Completed);
        assert_eq!(state("boom"), RunState::Failed);
        assert_eq!(state("slow"), RunState::TimedOut);
        assert!(findings.iter().any(|f| f.id == "ok.1"));
        let failed = findings
            .iter()
            .find(|f| f.id == "boom.check_failed")
            .unwrap();
        assert_eq!(failed.status, crate::finding::FindingStatus::Unavailable);
        assert!(failed.detail.contains("simulated bug"));
        assert!(findings.iter().any(|f| f.id == "slow.timed_out"));
    }

    #[test]
    fn disabled_checks_are_skipped() {
        let mut c = ctx();
        c.cfg.disabled_checks = vec!["ok".into()];
        let reg: &[(&'static str, CheckFn)] = &[("ok", ok)];
        let (findings, runs) = run_registry(c, Duration::from_secs(5), reg);
        assert!(findings.is_empty());
        assert_eq!(runs[0].state, RunState::Skipped);
    }

    #[test]
    fn registry_names_are_unique() {
        let mut names: Vec<_> = REGISTRY.iter().map(|(n, _)| *n).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), REGISTRY.len());
    }
}
