# Changelog

## Unreleased

## 0.2.0 — 2026-12-04

- Import `privsec.report/v1` from mullvadctl, dnscheck, browserprivacy, netidentity and macrandom (≥ 0.2) through one generic importer: namespaced ids, severity/status/confidence/evidence/hints preserved, any envelope deviation rejects the whole report. Older sibling versions still use their legacy importers; failure finding ids are unchanged.
- Accept sibling exit code 3 ("needs attention") when it comes with a complete v1 document; dnscheck 0.2 would otherwise have been reported as failed.
- VPN state comes from `mullvadctl --json status` when available (adds lockdown/auto-connect findings), else from `mullvad status --json`.

- Fix: opsec-check ran `netidentity report`, which by default fetched the public IP from external echo services; netidentity is now always invoked with `--offline`.
- Replace raw-text sampling of mullvadctl, browserprivacy, netidentity and macrandom with structured JSON imports (`mullvad status --json`, browserprivacy schema 2, `netidentity --json --offline report`, `macrandom --json status`), each shape- and version-checked. Failed or unknown output becomes an `unavailable` / `unverified` attention finding, never a pass. Public IPs, MACs and site names are not copied.
- Run checks concurrently under one global deadline (`--deadline`, `audit_deadline_secs`, default 60 s) with panic isolation; completed results are always kept and each check's run state (`completed`/`failed`/`timed_out`/`skipped`/`cancelled`) is recorded.
- Add the `privsec.report/v1` envelope (`schema`, `operation`, `state`, `checks`) and finding `status`, `confidence`, `evidence`.
- Add `disabled_checks`; make the dnscheck import version-aware and map its confidence; show audit state and finding status in text/Markdown/HTML.
- Mullvad connected without a Mullvad exit IP (daemon verdict) is a configuration issue.

- Bound Unix audit commands to 10 seconds and 1 MiB combined captured output, using nonblocking pipes and dedicated process groups. Timeout/output/read failures kill the group and reap the child.
- Close command stdin; handle Ctrl+C through probe cleanup before returning exit 130. Preserve command exit statuses and existing text/JSON interpretation.
- Cover floods on both streams, exact combined limits, hung descendants, inherited pipes after leader exit, and real CLI interruption with isolated fake commands.

- Import passive dnscheck JSON findings with original evidence, confidence, limitations, and mapped severity; DNS warnings now affect umbrella audit exit codes.
- Report failed, malformed, oversized, or unsupported DNS reports as attention findings instead of treating diagnostic text as evidence.
- Add fake-sibling CLI regressions for severity propagation, report arguments, failure handling, complete JSON, and dry-run.

- Require explicit Mullvad connected status instead of matching incidental text or `Disconnected`.
- Add fixture coverage for official and companion status, transitional states, errors, and malformed output.

## 0.1.0 — 2026-09-22

- Initial release: built-in OPSEC checks + optional sibling tool invocation.
- Output formats: text, JSON, Markdown, HTML.
- Severity labels only (informational / attention recommended / configuration issue).
- Completions, XDG config, flake.nix, CI.
