use crate::checks::CheckCtx;
use crate::finding::{Confidence, Finding, FindingStatus, Severity};
use crate::tools;

pub fn check(ctx: &CheckCtx) -> Vec<Finding> {
    let mut findings = Vec::new();

    // Prefer netidentity sibling
    if tools::command_exists("netidentity") {
        // --offline: an audit must never make netidentity contact public-IP
        // echo services on the user's behalf.
        if ctx.dry_run {
            findings.push(netidentity_finding(true, || unreachable!()));
        } else {
            findings.extend(crate::checks::v1::findings(
                "netidentity",
                "network_identity",
                || tools::run_sibling_json("netidentity", &["--json", "--offline", "report"]),
                |r| vec![netidentity_finding(false, || r)],
            ));
        }
    } else {
        findings.push(
            Finding::new(
                "network.no_sibling",
                "network_identity",
                Severity::Informational,
                "netidentity not on PATH",
                "Without a network identity helper, only coarse local interface state is shown.",
                "Install netidentity for public IP / DNS / VPN correlation snapshots.",
            )
            .with_tool("netidentity"),
        );
    }

    // Local interfaces snapshot
    let mut ifaces = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let state = crate::checks::read_trimmed(&format!("/sys/class/net/{name}/operstate"))
                .unwrap_or_else(|| "?".into());
            ifaces.push(format!("{name}:{state}"));
        }
    }
    findings.push(
        Finding::new(
            "network.ifaces",
            "network_identity",
            Severity::Informational,
            format!("{} non-loopback interface(s)", ifaces.len()),
            "Interface names and state are local context for VPN/MAC checks.",
            if ifaces.is_empty() {
                "No interfaces found under /sys/class/net".into()
            } else {
                ifaces.join(", ")
            },
        )
        .with_limitation("Does not enumerate IPv4/IPv6 addresses by default (reduces log noise)."),
    );

    findings
}

/// Import `netidentity --json --offline report` as a summary. Addresses,
/// MACs and ports are not copied into the umbrella report.
fn netidentity_finding(
    dry_run: bool,
    query: impl FnOnce() -> Result<serde_json::Value, String>,
) -> Finding {
    if dry_run {
        return Finding::new(
            "network.sibling",
            "network_identity",
            Severity::Informational,
            "netidentity not invoked",
            "Dry-run or sibling-tool configuration prevents invoking netidentity.",
            "Would invoke: netidentity --json --offline report",
        )
        .with_status(FindingStatus::Unavailable)
        .with_tool("netidentity");
    }
    let v = match query() {
        Ok(v) => v,
        Err(e) => {
            return Finding::unavailable(
                "network.sibling_failed",
                "network_identity",
                "netidentity report unavailable",
                e,
            )
            .with_tool("netidentity")
        }
    };
    let snap = v.get("snapshot");
    let ok = v.get("tool").and_then(|t| t.as_str()) == Some("netidentity")
        && snap
            .and_then(|s| s.get("interfaces"))
            .is_some_and(|i| i.is_array());
    if !ok {
        return Finding::unavailable(
            "network.sibling_failed",
            "network_identity",
            "netidentity report had an unexpected structure",
            "Expected {tool: netidentity, snapshot: {interfaces: [...]}}; this version's format is not understood.",
        )
        .with_status(FindingStatus::Unverified)
        .with_tool("netidentity");
    }
    let snap = snap.expect("checked above");
    let count = |k: &str| {
        snap.get(k)
            .and_then(|x| x.as_array())
            .map_or(0, |a| a.len())
    };
    let hints = snap
        .get("vpn")
        .and_then(|x| x.get("active_hints"))
        .and_then(|x| x.as_array())
        .map_or(0, |a| a.len());
    let obs = format!(
        "{} interface(s), {} listening socket(s), {} VPN hint(s), IPv6 enabled: {}",
        count("interfaces"),
        count("listening_ports"),
        hints,
        snap.get("ipv6_enabled")
            .and_then(|x| x.as_bool())
            .map_or("unknown".into(), |b| b.to_string())
    );
    Finding::new(
        "network.sibling",
        "network_identity",
        Severity::Informational,
        "netidentity snapshot (offline)",
        "Interfaces, listeners and tunnels shape what the network can learn about this machine.",
        obs.clone(),
    )
    .with_confidence(Confidence::High)
    .with_evidence("netidentity --json --offline report", obs)
    .with_tool("netidentity")
    .with_limitation("Collected offline: the public IP is not checked by this audit.")
}

#[cfg(test)]
mod sibling_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn imports_offline_summary() {
        let f = netidentity_finding(false, || {
            Ok(
                json!({"tool":"netidentity","snapshot":{"interfaces":[{},{}],"listening_ports":[{}],
                "vpn":{"active_hints":["wg0"]},"ipv6_enabled":true,"public_ip":"198.51.100.4"}}),
            )
        });
        assert_eq!(f.status, FindingStatus::Observed);
        assert!(f.detail.contains("2 interface(s)"));
        assert!(!f.detail.contains("198.51.100.4"));
    }

    #[test]
    fn wrong_tool_or_shape_is_unverified() {
        let f = netidentity_finding(false, || {
            Ok(json!({"tool":"other","snapshot":{"interfaces":[]}}))
        });
        assert_eq!(f.status, FindingStatus::Unverified);
    }
}
