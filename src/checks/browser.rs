use crate::checks::CheckCtx;
use crate::finding::{Confidence, Finding, FindingStatus, Severity};
use crate::tools;
use std::path::PathBuf;

pub fn check(ctx: &CheckCtx) -> Vec<Finding> {
    let mut findings = Vec::new();

    if tools::command_exists("browserprivacy") {
        if ctx.dry_run {
            findings.extend(browserprivacy_findings(true, || unreachable!()));
        } else {
            // browserprivacy >= 0.2 emits privsec.report/v1 from `report`;
            // older versions fall back to the per-profile `audit` array.
            findings.extend(crate::checks::v1::findings(
                "browserprivacy",
                "browser_privacy",
                || tools::run_sibling_json("browserprivacy", &["--json", "report"]),
                // Older browserprivacy (no v1 `report`): use the `audit` array.
                |_| {
                    browserprivacy_findings(false, || {
                        tools::run_sibling_json("browserprivacy", &["--json", "audit"])
                    })
                },
            ));
        }
    }

    let home = std::env::var_os("HOME").map(PathBuf::from);
    let Some(home) = home else {
        findings.push(Finding::new(
            "browser.no_home",
            "browser_privacy",
            Severity::Informational,
            "HOME unset — skipping browser profile hints",
            "Cannot locate user browser profiles without HOME.",
            "",
        ));
        return findings;
    };

    let candidates = [
        home.join(".mozilla/firefox"),
        home.join(".config/chromium"),
        home.join(".config/google-chrome"),
        home.join(".config/BraveSoftware/Brave-Browser"),
        home.join(".librewolf"),
        home.join(".config/firefox"),
    ];

    let mut found = Vec::new();
    for p in &candidates {
        if p.exists() {
            found.push(p.display().to_string());
        }
    }

    if found.is_empty() {
        findings.push(Finding::new(
            "browser.no_profiles",
            "browser_privacy",
            Severity::Informational,
            "No common browser profile directories found",
            "Headless/server accounts often have none; flatpak paths may be missed.",
            "Checked Firefox/Chromium/Brave/LibreWolf XDG-ish locations.",
        ));
    } else {
        findings.push(
            Finding::new(
                "browser.profiles",
                "browser_privacy",
                Severity::AttentionRecommended,
                format!("{} browser profile path(s) detected", found.len()),
                "Local profiles hold cookies, history, and fingerprinting entropy. Harden \
settings (HTTPS-Only, resistFingerprinting, disable unnecessary WebRTC) and review extensions.",
                found.join("\n"),
            )
            .with_tool("browserprivacy")
            .with_limitation(
                "Does not parse prefs.js or policies; install browserprivacy for real audits.",
            )
            .with_hints([
                "Use browserprivacy audit when available.",
                "Prefer hardened browsers (LibreWolf, Mullvad Browser) for sensitive work.",
            ]),
        );
    }

    findings
}

/// Supported `ProfileAudit.schema_version` values from browserprivacy.
const BROWSERPRIVACY_SCHEMAS: &[u64] = &[2];

/// Import browserprivacy's structured per-profile audit. Only setting
/// states and suggestions are carried over; site names are never requested.
fn browserprivacy_findings(
    dry_run: bool,
    query: impl FnOnce() -> Result<serde_json::Value, String>,
) -> Vec<Finding> {
    if dry_run {
        return vec![Finding::new(
            "browser.sibling",
            "browser_privacy",
            Severity::Informational,
            "browserprivacy not invoked",
            "Dry-run or sibling-tool configuration prevents invoking browserprivacy.",
            "Would invoke: browserprivacy --json audit",
        )
        .with_status(FindingStatus::Unavailable)
        .with_tool("browserprivacy")];
    }
    let unavailable = |why: String, status: FindingStatus| {
        vec![Finding::unavailable(
            "browser.sibling_failed",
            "browser_privacy",
            "browserprivacy audit unavailable",
            why,
        )
        .with_status(status)
        .with_tool("browserprivacy")]
    };
    let v = match query() {
        Ok(v) => v,
        Err(e) => return unavailable(e, FindingStatus::Unavailable),
    };
    let Some(profiles) = v.as_array() else {
        return unavailable(
            "browserprivacy output is not a list of profile audits".into(),
            FindingStatus::Unverified,
        );
    };
    let mut out = Vec::new();
    for (i, p) in profiles.iter().enumerate() {
        let version = p.get("schema_version").and_then(|x| x.as_u64());
        if !version.is_some_and(|v| BROWSERPRIVACY_SCHEMAS.contains(&v)) {
            return unavailable(
                format!(
                    "browserprivacy reported schema_version {} which this opsec-check does not understand; upgrade one of the tools",
                    version.map_or("(none)".into(), |v| v.to_string())
                ),
                FindingStatus::Unverified,
            );
        }
        let profile = p.get("profile");
        let s = |k: &str| {
            profile
                .and_then(|x| x.get(k))
                .and_then(|x| x.as_str())
                .unwrap_or("?")
        };
        let label = format!("{} / {}", s("browser"), s("name"));
        let mut evidence = Vec::new();
        let mut unknown = 0;
        for key in [
            "webrtc",
            "doh",
            "proxy",
            "cookie_policy",
            "third_party_cookies",
        ] {
            let st = p.get(key);
            let state = st
                .and_then(|x| x.get("state"))
                .and_then(|x| x.as_str())
                .unwrap_or("?");
            if state == "unavailable" {
                unknown += 1;
            }
            let value = st
                .and_then(|x| {
                    x.get("meaning")
                        .or_else(|| x.get("value"))
                        .or_else(|| x.get("default"))
                })
                .and_then(|x| x.as_str())
                .unwrap_or("");
            evidence.push((key, format!("{state} {value}").trim().to_string()));
        }
        let suggestions: Vec<String> = p
            .get("suggestions")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let severity = if unknown > 0 || !suggestions.is_empty() {
            Severity::AttentionRecommended
        } else {
            Severity::Informational
        };
        let mut f = Finding::new(
            format!("browser.profile.{i}"),
            "browser_privacy",
            severity,
            format!(
                "{label}: {} suggestion(s), {unknown} setting(s) unknown",
                suggestions.len()
            ),
            "Browser settings decide WebRTC address exposure, DNS privacy and cookie tracking.",
            evidence
                .iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("\n"),
        )
        .with_tool("browserprivacy")
        .with_confidence(Confidence::High)
        .with_hints(suggestions);
        for (k, v) in evidence {
            f = f.with_evidence(format!("browserprivacy --json audit ({k})"), v);
        }
        if unknown > 0 {
            f = f.with_limitation(
                "Some settings could not be read; see browserprivacy for the source file status.",
            );
        }
        out.push(f);
    }
    if out.is_empty() {
        out.push(
            Finding::new(
                "browser.sibling",
                "browser_privacy",
                Severity::Informational,
                "browserprivacy found no profiles",
                "No supported browser profiles were discovered.",
                "",
            )
            .with_tool("browserprivacy"),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn audit(v: u64) -> serde_json::Value {
        json!([{"schema_version": v, "profile": {"browser":"Helium","name":"Default"},
            "webrtc": {"state":"not_set","key":"webrtc.ip_handling_policy","default":"default"},
            "doh": {"state":"set","key":"dns_over_https.mode","value":"secure","source":"Local State","meaning":"always DoH"},
            "proxy": {"state":"unavailable","reason":"x"},
            "cookie_policy": {"state":"not_set","key":"k","default":"allow"},
            "third_party_cookies": {"state":"not_set","key":"k","default":"allow"},
            "suggestions": ["Block third-party cookies"]}])
    }

    #[test]
    fn imports_supported_schema() {
        let f = &browserprivacy_findings(false, || Ok(audit(2)))[0];
        assert_eq!(f.severity, Severity::AttentionRecommended);
        assert!(f.title.contains("Helium / Default"));
        assert!(f.title.contains("1 setting(s) unknown"));
        assert_eq!(f.remediation_hints, vec!["Block third-party cookies"]);
        assert!(f.evidence.iter().any(|e| e.observation == "set always DoH"));
    }

    #[test]
    fn unknown_schema_is_unverified_not_imported() {
        for v in [
            json!([{"schema_version": 1}]),
            json!([{"profile": {}}]),
            json!({"x": 1}),
        ] {
            let f = &browserprivacy_findings(false, || Ok(v))[0];
            assert_eq!(f.id, "browser.sibling_failed");
            assert_eq!(f.status, FindingStatus::Unverified);
        }
        let f = &browserprivacy_findings(false, || Err("exit 2".into()))[0];
        assert_eq!(f.status, FindingStatus::Unavailable);
    }
}
