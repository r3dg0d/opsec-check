# Changelog

## 0.3.1 — 2026-12-22

- MAC check: tunnel interfaces such as `wg0-mullvad` have no MAC address and are no longer reported as using a "vendor MAC".
- Firewall check: an active `firewall.service` (NixOS) or `nftables.service` is recognised without root, instead of reporting that no firewall status was obtained. The finding says the rules themselves were not read.

## 0.3.0 — 2026-12-09

- Hostname check: replace a hard-coded name with a general heuristic — the
  hostname contains the current user's login or full-name words (read locally
  from the passwd database, never stored), a device-owner pattern
  (`sams-laptop`, `Sam's MacBook`), spaces, or mixed case with dashes. Tests added.
- Add opt-in local history: `audit --save` stores the report under `~/.local/share/opsec-check/history/` (directory 0700, files 0600, atomic writes, symlinked directories refused; keeps `history_keep`, default 50; the baseline is never pruned). `history list | show ID | diff A [B]`.
- Add a baseline (`baseline set [ID] | show | clear`). Every audit now carries a `comparison` with the baseline, or with the newest saved report: new, gone and changed finding ids, and the checks that did not complete this time (their "gone" findings may only be missing evidence).
- Add acknowledgements (`ack add ID [--note] [--days N] | remove | list`). Only findings observed in the newest saved report can be acknowledged; unavailable or unverified evidence never can. An acknowledgement stops applying when it expires, when the severity rises, or when the evidence is no longer observed, and the finding says why. The exit code reflects unacknowledged findings; JSON still lists every finding with its `acknowledgement`.
- Update serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0659) and serde to 1.0.230.

## 0.2.0 — 2026-12-04 (not published separately; included in 0.3.0)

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
