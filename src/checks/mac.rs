use crate::checks::CheckCtx;
use crate::finding::{Confidence, Finding, FindingStatus, Severity};
use crate::tools;

pub fn check(ctx: &CheckCtx) -> Vec<Finding> {
    let mut findings = Vec::new();

    if tools::command_exists("macrandom") {
        if ctx.dry_run {
            findings.push(macrandom_finding(true, || unreachable!()));
        } else {
            findings.extend(crate::checks::v1::findings(
                "macrandom",
                "mac",
                || tools::run_sibling_json("macrandom", &["--json", "status"]),
                |r| vec![macrandom_finding(false, || r)],
            ));
        }
    }

    let mut rows = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if name == "lo" {
                continue;
            }
            let addr = crate::checks::read_trimmed(&e.path().join("address").to_string_lossy())
                .unwrap_or_else(|| "?".into());
            if !has_hardware_address(&addr) {
                rows.push(format!("{name}: no hardware address"));
                continue;
            }
            // Locally administered bit: second hex nibble's 2s bit
            let laa = is_locally_administered(&addr);
            rows.push(format!(
                "{name}={addr} ({})",
                if laa { "LAA?" } else { "UAA/vendor?" }
            ));
            if !laa && !addr.starts_with("00:00:00") {
                findings.push(
                    Finding::new(
                        format!("mac.stable.{name}"),
                        "mac",
                        Severity::AttentionRecommended,
                        format!("Interface {name} may use a vendor (stable) MAC"),
                        "A burned-in OUI helps venues and APs recognize the same device \
across time. Randomize when moving between untrusted networks.",
                        format!("address={addr}"),
                    )
                    .with_tool("macrandom")
                    .with_limitation(
                        "Sysfs address is current, not necessarily permanent (ethtool -P).",
                    )
                    .with_hints([format!("macrandom status / macrandom randomize {name}")]),
                );
            }
        }
    }

    if findings.iter().all(|f| f.id != "mac.sibling") && !rows.is_empty() {
        findings.insert(
            0,
            Finding::new(
                "mac.summary",
                "mac",
                Severity::Informational,
                "MAC addresses observed via sysfs",
                "Useful baseline when macrandom is not installed.",
                rows.join("; "),
            ),
        );
    }

    findings
}

/// Tunnels (WireGuard, tun) have no link-layer address: sysfs gives an empty
/// one, or an IPv4/IPv6 tunnel endpoint of another length.
fn has_hardware_address(addr: &str) -> bool {
    addr.split(':').count() == 6
        && addr
            .split(':')
            .all(|p| p.len() == 2 && u8::from_str_radix(p, 16).is_ok())
}

fn is_locally_administered(mac: &str) -> bool {
    let parts: Vec<&str> = mac.split(':').collect();
    if parts.is_empty() {
        return false;
    }
    let Ok(b) = u8::from_str_radix(parts[0], 16) else {
        return false;
    };
    b & 0x02 != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn laa_bit_detection() {
        assert!(is_locally_administered("02:11:22:33:44:55"));
        assert!(!is_locally_administered("00:11:22:33:44:55"));
    }

    #[test]
    fn tunnels_have_no_hardware_address() {
        assert!(has_hardware_address("00:11:22:33:44:55"));
        for a in ["?", "", "0a:8d:f0:01", "00:11:22:33:44:zz"] {
            assert!(!has_hardware_address(a), "{a}");
        }
    }
}

/// Import `macrandom --json status`: backend and whether originals are saved.
/// MAC addresses themselves are not copied into the report.
fn macrandom_finding(
    dry_run: bool,
    query: impl FnOnce() -> Result<serde_json::Value, String>,
) -> Finding {
    if dry_run {
        return Finding::new(
            "mac.sibling",
            "mac",
            Severity::Informational,
            "macrandom not invoked",
            "Dry-run or sibling-tool configuration prevents invoking macrandom.",
            "Would invoke: macrandom --json status",
        )
        .with_status(FindingStatus::Unavailable)
        .with_tool("macrandom");
    }
    let v = match query() {
        Ok(v) => v,
        Err(e) => {
            return Finding::unavailable(
                "mac.sibling_failed",
                "mac",
                "macrandom status unavailable",
                e,
            )
            .with_tool("macrandom")
        }
    };
    let backend = v.get("backend").and_then(|b| {
        b.as_str()
            .map(str::to_string)
            .or_else(|| b.as_object().map(|_| b.to_string()))
    });
    let saved = v
        .get("saved_originals")
        .and_then(|x| x.as_array())
        .map(|a| a.len());
    let (Some(backend), Some(saved)) = (backend, saved) else {
        return Finding::unavailable(
            "mac.sibling_failed",
            "mac",
            "macrandom status had an unexpected structure",
            "Expected `backend` and `saved_originals`; this macrandom version's format is not understood.",
        )
        .with_status(FindingStatus::Unverified)
        .with_tool("macrandom");
    };
    let obs = format!("network backend: {backend}; interfaces with a saved original MAC: {saved}");
    Finding::new(
        "mac.sibling",
        "mac",
        Severity::Informational,
        "macrandom status",
        "Stable MACs link visits across Wi-Fi networks. Randomization is L2 hygiene, not anonymity.",
        obs.clone(),
    )
    .with_confidence(Confidence::High)
    .with_evidence("macrandom --json status", obs)
    .with_tool("macrandom")
}

#[cfg(test)]
mod sibling_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn imports_status_without_addresses() {
        let f = macrandom_finding(false, || {
            Ok(
                json!({"backend":"network_manager","saved_originals":[{"interface":"wlan0","original_mac":"02:00:00:00:00:01"}]}),
            )
        });
        assert_eq!(f.status, FindingStatus::Observed);
        assert!(f.detail.contains("saved original MAC: 1"));
        assert!(!f.detail.contains("02:00"));
    }

    #[test]
    fn bad_output_is_not_a_pass() {
        assert_eq!(
            macrandom_finding(false, || Ok(json!({}))).status,
            FindingStatus::Unverified
        );
        assert_eq!(
            macrandom_finding(false, || Err("x".into())).status,
            FindingStatus::Unavailable
        );
    }
}
