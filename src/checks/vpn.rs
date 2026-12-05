use crate::checks::CheckCtx;
use crate::finding::{Confidence, Finding, FindingStatus, Severity};
use crate::tools;

pub fn check(ctx: &CheckCtx) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut active = Vec::new();

    // Prefer mullvadctl's privsec.report/v1 (daemon state + Mullvad security
    // settings); fall back to the official CLI's JSON status.
    let mut via_mullvadctl = false;
    if !ctx.dry_run && tools::command_exists("mullvadctl") {
        if let Ok(v) = tools::run_sibling_json("mullvadctl", &["--json", "status"]) {
            if crate::checks::v1::is_v1(&v) {
                if let Ok(f) = crate::checks::v1::import(&v, "mullvadctl", "vpn") {
                    if v.pointer("/details/tunnel/state").and_then(|s| s.as_str())
                        == Some("connected")
                    {
                        active.push("mullvadctl:connected".into());
                    }
                    findings.extend(f);
                    via_mullvadctl = true;
                }
            }
        }
    }
    if !via_mullvadctl && tools::command_exists("mullvad") {
        findings.push(mullvad_finding(ctx.dry_run, &mut active, || {
            tools::run_sibling_json("mullvad", &["status", "--json"])
        }));
    }

    // WireGuard interfaces
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with("wg") || name.starts_with("mullvad") || name.contains("wireguard") {
                let state =
                    crate::checks::read_trimmed(&e.path().join("operstate").to_string_lossy())
                        .unwrap_or_else(|| "?".into());
                if state == "up" {
                    active.push(format!("{name}:up"));
                }
            }
        }
    }

    if tools::command_exists("wg") {
        if let Some(ifaces) = crate::checks::cmd_out("wg", &["show", "interfaces"]) {
            for iface in ifaces.split_whitespace() {
                active.push(format!("wg-tool:{iface}"));
            }
        }
    }

    if active.is_empty() {
        findings.push(
            Finding::new(
                "vpn.none_detected",
                "vpn",
                Severity::AttentionRecommended,
                "No active VPN/WireGuard hints detected",
                "Without a tunnel, your ISP (and often the destination) sees your real \
egress IP. That may be fine for your threat model — flagging absence is not a judgment.",
                "Checked mullvad(ctl), wg interfaces, and common WireGuard NIC names.",
            )
            .with_limitation(
                "OpenVPN/custom tunnels may use arbitrary interface names and be missed.",
            )
            .with_hints([
                "If you use Mullvad, install mullvadctl or ensure `mullvad status` works.",
            ]),
        );
    } else {
        findings.push(
            Finding::new(
                "vpn.active",
                "vpn",
                Severity::Informational,
                "VPN/tunnel hints present",
                "An up tunnel changes egress IP but does not hide all leaks (DNS, WebRTC, IPv6).",
                active.join(", "),
            )
            .with_limitation("Does not verify kill-switch, DNS leak protection, or multi-hop."),
        );
    }

    findings
}

/// Build the Mullvad finding from the official CLI's JSON status. Public IP
/// addresses in the status are deliberately not copied into the report.
fn mullvad_finding(
    dry_run: bool,
    active: &mut Vec<String>,
    query: impl FnOnce() -> Result<serde_json::Value, String>,
) -> Finding {
    if dry_run {
        return Finding::new(
            "vpn.mullvad",
            "vpn",
            Severity::Informational,
            "Mullvad status not queried",
            "Dry-run or sibling-tool configuration prevents invoking the Mullvad CLI.",
            "Would invoke: mullvad status --json",
        )
        .with_status(FindingStatus::Unavailable);
    }
    let v = match query() {
        Ok(v) => v,
        Err(e) => {
            return Finding::unavailable(
                "vpn.mullvad_unavailable",
                "vpn",
                "Mullvad tunnel state could not be read",
                format!("`mullvad status --json` failed: {e}. Older Mullvad versions lack --json."),
            )
        }
    };
    let Some(state) = v.get("state").and_then(|s| s.as_str()) else {
        return Finding::unavailable(
            "vpn.mullvad_unavailable",
            "vpn",
            "Mullvad status had an unexpected structure",
            "The JSON had no \"state\" field; this Mullvad version's format is not understood.",
        )
        .with_status(FindingStatus::Unverified);
    };
    let loc = v.get("details").and_then(|d| d.get("location"));
    let exit = loc
        .and_then(|l| l.get("mullvad_exit_ip"))
        .and_then(|x| x.as_bool());
    let relay = loc.and_then(|l| l.get("hostname")).and_then(|x| x.as_str());
    let lockdown = v
        .get("details")
        .and_then(|d| d.get("locked_down"))
        .and_then(|x| x.as_bool());
    let observation = format!(
        "state={state}; relay={}; daemon reports Mullvad exit IP: {}; traffic blocked (lockdown/kill switch active now): {}",
        relay.unwrap_or("none"),
        exit.map_or("unknown".into(), |b| b.to_string()),
        lockdown.map_or("unknown".into(), |b| b.to_string()),
    );
    let (severity, title) = match state {
        "connected" => {
            active.push("mullvad:connected".into());
            match exit {
                Some(false) => (
                    Severity::ConfigurationIssue,
                    "Mullvad reports connected but the visible IP is not a Mullvad exit",
                ),
                _ => (Severity::Informational, "Mullvad tunnel connected"),
            }
        }
        "connecting" | "disconnecting" => (
            Severity::AttentionRecommended,
            "Mullvad tunnel is changing state",
        ),
        "error" => (
            Severity::AttentionRecommended,
            "Mullvad is in an error state",
        ),
        "disconnected" => (
            Severity::Informational,
            "Mullvad is installed but disconnected",
        ),
        _ => (
            Severity::AttentionRecommended,
            "Mullvad reported an unknown state",
        ),
    };
    Finding::new(
        "vpn.mullvad",
        "vpn",
        severity,
        title,
        "VPN state changes your egress identity. Knowing whether a trusted tunnel is up is basic \
OPSEC hygiene — it is not proof of anonymity.",
        observation.clone(),
    )
    .with_confidence(Confidence::High)
    .with_evidence("mullvad status --json", observation)
    .with_tool("mullvadctl")
    .with_limitation("Tunnel state alone does not verify DNS, IPv6 or WebRTC behaviour.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn run(v: Result<serde_json::Value, String>) -> (Finding, Vec<String>) {
        let mut active = vec![];
        let f = mullvad_finding(false, &mut active, || v);
        (f, active)
    }

    #[test]
    fn connected_with_verified_exit() {
        let (f, active) = run(Ok(json!({"state":"connected","details":{"location":{
            "hostname":"se-got-wg-001","mullvad_exit_ip":true,"ipv4":"198.51.100.9"}}})));
        assert_eq!(f.severity, Severity::Informational);
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(active, vec!["mullvad:connected"]);
        assert!(
            !f.detail.contains("198.51.100.9"),
            "public IP must not be copied"
        );
    }

    #[test]
    fn connected_without_mullvad_exit_is_an_issue() {
        let (f, _) = run(Ok(
            json!({"state":"connected","details":{"location":{"mullvad_exit_ip":false}}}),
        ));
        assert_eq!(f.severity, Severity::ConfigurationIssue);
    }

    #[test]
    fn non_connected_states_never_count_as_active() {
        for st in [
            "disconnected",
            "connecting",
            "disconnecting",
            "error",
            "weird",
        ] {
            let (_, active) = run(Ok(json!({ "state": st })));
            assert!(active.is_empty(), "{st}");
        }
    }

    #[test]
    fn failures_are_unavailable_not_pass() {
        let (f, active) = run(Err("command failed (exit status: 1)".into()));
        assert_eq!(f.status, FindingStatus::Unavailable);
        assert_eq!(f.severity, Severity::AttentionRecommended);
        assert!(active.is_empty());
        let (f, _) = run(Ok(json!({"no_state": true})));
        assert_eq!(f.status, FindingStatus::Unverified);
        let (f, _) = run(Ok(json!("Connected")));
        assert_ne!(f.status, FindingStatus::Observed);
    }

    #[test]
    fn dry_run_does_not_query() {
        let mut a = vec![];
        let f = mullvad_finding(true, &mut a, || panic!("must not run"));
        assert_eq!(f.status, FindingStatus::Unavailable);
    }
}
