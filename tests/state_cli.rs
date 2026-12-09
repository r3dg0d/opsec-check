//! history / baseline / ack subcommands against seeded reports in a
//! temporary XDG_DATA_HOME. Never runs the live audit.

use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

fn report(id: &str, findings: Value) -> Value {
    json!({
        "schema": "privsec.report/v1",
        "operation": {"id": id, "kind": "audit", "started_at": format!("{id}-start"),
                      "finished_at": "f", "duration_ms": 1, "deadline_secs": 60},
        "state": "succeeded",
        "checks": [{"name": "dns", "state": "completed", "duration_ms": 1, "findings": 1}],
        "tool": "opsec-check", "version": "0.3.0", "generated_at": "g", "hostname": "box",
        "findings": findings, "sibling_tools": [], "limitations": []
    })
}

fn finding(id: &str, sev: &str, status: &str) -> Value {
    json!({"id": id, "check": "dns", "severity": sev, "title": "t",
           "why_it_matters": "w", "detail": "d", "status": status, "confidence": "high"})
}

fn seed(data: &Path) {
    let h = data.join("opsec-check/history");
    fs::create_dir_all(&h).unwrap();
    let r1 = report(
        "20261201T000000Z-1",
        json!([
            finding("dns.a", "attention_recommended", "observed"),
            finding("dns.b", "informational", "observed")
        ]),
    );
    let r2 = report(
        "20261202T000000Z-1",
        json!([
            finding("dns.a", "attention_recommended", "observed"),
            finding("dns.c", "configuration_issue", "observed"),
            finding("dns.u", "attention_recommended", "unavailable")
        ]),
    );
    for r in [r1, r2] {
        let id = r["operation"]["id"].as_str().unwrap().to_string();
        fs::write(h.join(format!("{id}.json")), r.to_string()).unwrap();
    }
}

fn run(data: &Path, args: &[&str]) -> (i32, Value, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_opsec-check"))
        .args(args)
        .env("XDG_DATA_HOME", data)
        .env("XDG_CONFIG_HOME", data.join("cfg"))
        .env("HOME", data)
        .env("RUST_LOG", "error")
        .output()
        .unwrap();
    let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (
        out.status.code().unwrap_or(-1),
        v,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn history_baseline_diff_and_acks() {
    let d = tempfile::tempdir().unwrap();
    seed(d.path());

    let (code, v, _) = run(d.path(), &["--json", "history", "list"]);
    assert_eq!(code, 0);
    assert_eq!(v["kind"], "opsec-check.history");
    assert_eq!(v["entries"][0]["id"], "20261202T000000Z-1");
    assert_eq!(v["entries"][0]["counts"]["configuration_issue"], 1);
    assert_eq!(v["entries"][0]["counts"]["unavailable"], 1);
    assert_eq!(v["baseline_id"], Value::Null);

    let (_, v, _) = run(
        d.path(),
        &["--json", "history", "diff", "20261201T000000Z-1"],
    );
    let c = &v["comparison"];
    assert_eq!(c["new"], json!(["dns.c", "dns.u"]));
    assert_eq!(c["resolved"], json!(["dns.b"]));
    assert_eq!(c["unchanged"], 1);

    let (code, v, _) = run(
        d.path(),
        &["--json", "baseline", "set", "20261201T000000Z-1"],
    );
    assert_eq!(code, 0);
    assert_eq!(v["baseline_id"], "20261201T000000Z-1");
    let (_, v, _) = run(d.path(), &["--json", "history", "list"]);
    assert_eq!(v["entries"][1]["baseline"], true);

    // Unavailable evidence can never be acknowledged; unknown ids are refused.
    let (code, _, err) = run(d.path(), &["ack", "add", "dns.u"]);
    assert_ne!(code, 0);
    assert!(err.contains("cannot be acknowledged"), "{err}");
    let (code, _, _) = run(d.path(), &["ack", "add", "nope"]);
    assert_ne!(code, 0);

    let (code, v, _) = run(
        d.path(),
        &[
            "--json",
            "ack",
            "add",
            "dns.c",
            "--note",
            "known lab box",
            "--days",
            "30",
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(v["added"]["severity"], "configuration_issue");
    assert!(v["added"]["expires_at"].is_string());
    let (_, v, _) = run(d.path(), &["--json", "ack", "list"]);
    assert_eq!(v["acknowledgements"][0]["note"], "known lab box");

    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(d.path().join("opsec-check/acknowledgements.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);

    let (_, v, _) = run(d.path(), &["--json", "ack", "remove", "dns.c"]);
    assert_eq!(v["removed"], true);
    let (_, v, _) = run(d.path(), &["--json", "baseline", "clear"]);
    assert_eq!(v["baseline_id"], Value::Null);
}

#[test]
fn history_show_rejects_traversal_and_empty_state_is_clean() {
    let d = tempfile::tempdir().unwrap();
    let (code, v, _) = run(d.path(), &["--json", "history", "list"]);
    assert_eq!(code, 0);
    assert_eq!(v["entries"], json!([]));
    let (code, _, err) = run(d.path(), &["history", "show", "../../etc/passwd"]);
    assert_ne!(code, 0);
    assert!(err.contains("invalid report id"), "{err}");
    let (code, _, err) = run(d.path(), &["baseline", "set"]);
    assert_ne!(code, 0);
    assert!(err.contains("no saved reports"), "{err}");
}
