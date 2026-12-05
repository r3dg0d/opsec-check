//! Sibling tool discovery (PATH only — no downloads).

use crate::finding::ToolPresence;

pub const SIBLINGS: &[&str] = &[
    "macrandom",
    "mullvadctl",
    "dnscheck",
    "netidentity",
    "metaclean",
    "browserprivacy",
    "fileshred",
];

pub fn detect_siblings() -> Vec<ToolPresence> {
    SIBLINGS
        .iter()
        .map(|name| match which::which(name) {
            Ok(p) => ToolPresence {
                name: (*name).to_string(),
                available: true,
                path: Some(p.display().to_string()),
                note: None,
            },
            Err(_) => ToolPresence {
                name: (*name).to_string(),
                available: false,
                path: None,
                note: Some("not on PATH — install sibling for deeper checks".into()),
            },
        })
        .collect()
}

/// Structured reports must complete successfully and contain whole JSON.
/// Unlike legacy text sampling, diagnostics and truncated data are not evidence.
pub(crate) fn run_sibling_json(name: &str, args: &[&str]) -> Result<serde_json::Value, String> {
    let bin = which::which(name).map_err(|_| format!("{name} is no longer on PATH"))?;
    let output = crate::process::output(bin, args)?;
    decode_json_output(&output)
}

fn decode_json_output(output: &std::process::Output) -> Result<serde_json::Value, String> {
    let parsed: Result<serde_json::Value, String> = serde_json::from_slice(&output.stdout)
        .map_err(|_| "command did not return valid JSON".into());
    if output.status.success() {
        return parsed;
    }
    // Suite convention: exit 3 means "finished, something needs attention".
    // Accept it only together with a complete privsec.report/v1 document.
    if output.status.code() == Some(3) {
        if let Ok(v) = &parsed {
            if v.get("schema").and_then(|s| s.as_str()) == Some(crate::finding::REPORT_SCHEMA) {
                return parsed;
            }
        }
    }
    Err(format!("command failed ({})", output.status))
}

pub fn command_exists(name: &str) -> bool {
    which::which(name).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn siblings_list_complete() {
        assert!(SIBLINGS.contains(&"dnscheck"));
        assert!(SIBLINGS.contains(&"macrandom"));
        assert_eq!(SIBLINGS.len(), 7);
    }
}
