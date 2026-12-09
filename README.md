# opsec-check

Umbrella **privacy / OPSEC audit** CLI for Linux. It runs built-in, read-only checks and optionally shells out to sibling tools when they are on `PATH`:

`macrandom` · `mullvadctl` · `dnscheck` · `netidentity` · `metaclean` · `browserprivacy` · `fileshred`

## Honesty first

- Findings are classified only as **informational**, **attention recommended**, or **configuration issue**.
- There is **no** fake 0–100 “privacy score.”
- Every finding includes *why it matters* and, where relevant, *limitations*.
- Passing checks does **not** mean you are anonymous.

## Install

```bash
cargo install --path .
# or: nix build .#opsec-check
```

XDG paths: config `~/.config/opsec-check/config.json`, data `~/.local/share/opsec-check/`.

## Usage

```bash
opsec-check                  # default audit (text)
opsec-check --json
opsec-check --markdown
opsec-check --html
opsec-check --dry-run        # do not invoke sibling binaries
opsec-check --no-metadata-sample
opsec-check tools
opsec-check completions bash
```

### History, baseline and acknowledgements (opt-in, local only)

```bash
opsec-check audit --save                 # also store this report (0600) in ~/.local/share/opsec-check/history
opsec-check history list                 # saved reports, newest first
opsec-check history diff 20261201T…      # what changed since that report
opsec-check baseline set                 # compare future audits with the newest saved report
opsec-check ack add dns.links_default_route --note "LAN resolver by design" --days 90
opsec-check ack list | ack remove ID
```

Every audit includes a `comparison` with the baseline (or the previous saved
report): new, gone and changed findings. A gone finding is not proof of a
fix — if its check did not complete, the comparison says so.

Acknowledgements only cover findings whose evidence was observed. They stop
applying when they expire, when the severity rises, or when the evidence is
no longer observed; the finding then shows why. Acknowledged findings no
longer raise the exit code, but stay in every report. Nothing is stored
unless you run `--save`, `baseline set` or `ack add`.

Global flags: `--help` `--version` `--json` `--markdown` `--html` `--verbose` `--quiet` `--config` `--dry-run`.

Exit codes: `0` success / only informational · `2` attention recommended · `3` configuration issue · `130` interrupted.

## What it checks

| Area | Notes |
|------|--------|
| Network identity | Sibling `netidentity` when present; local iface inventory |
| VPN | Explicit Mullvad connected status / WireGuard hints |
| DNS | `/etc/resolv.conf` + structured sibling `dnscheck` findings |
| MAC | Sysfs LAA bit + sibling `macrandom` |
| Firewall | nft / ufw / firewalld best-effort |
| Listening services | `ss -tuln` heuristic |
| Browser privacy | Profile path hints + sibling `browserprivacy` |
| File metadata | Shallow sample of Pictures/Downloads/Documents |
| Hostname | Leak-style uniqueness hints |
| IPv6 / mDNS | Dual-stack & Avahi/resolved hints |
| Bluetooth | `bluetoothctl show` when available |
| Wi-Fi | sysfs wireless + nmcli/iw |
| Camera / mic | `/dev/video*`, wpctl/pactl |
| Disk / swap encryption | lsblk / cryptsetup / `/proc/swaps` |
| Removable storage | `/sys/block/*/removable`, media mounts |
| NixOS | `/etc/nixos`, flakes, `/nix/store` |

Mullvad CLI hints require an explicit connected state on the first nonempty status line. Disconnected, transitional, error, and unrecognized output do not count as connected. Interface hints remain best-effort and do not verify traffic routing or leak protection.

`dnscheck report --json` findings are imported with namespaced IDs, evidence, confidence, and limitations. Severity maps `info` to informational, `warning` to attention recommended, and `critical` to configuration issue, contributing to opsec-check exit codes. The current dnscheck report command returns exit 0 even when it reports warnings; nonzero exit statuses are command failures, not imported findings. Invalid, oversized (over 1 MiB), or unsupported reports produce an attention finding while local checks continue. No active probes are requested. Dry-run and `skip_sibling_tools` prevent this invocation.

Every sibling is read through structured JSON only — no text sampling:

| Source | Command | Imported |
|---|---|---|
| mullvadctl ≥ 0.2 | `mullvadctl --json status` (`privsec.report/v1`) | all findings (tunnel state, daemon exit verdict, lockdown, …); falls back to the official `mullvad status --json` when mullvadctl is missing or older |
| dnscheck | `dnscheck --json report` | ≥ 0.2: `privsec.report/v1` findings; 0.1.x: legacy importer (version-aware) |
| browserprivacy | `browserprivacy --json report` | ≥ 0.2: `privsec.report/v1`; older: per-profile `audit` array (`schema_version` 2) |
| netidentity | `netidentity --json --offline report` | ≥ 0.2: `privsec.report/v1`; older: interface/listener/VPN-hint counts. **Always `--offline`**. |
| macrandom | `macrandom --json status` | ≥ 0.2: `privsec.report/v1`; older: backend and saved-original count |

`privsec.report/v1` findings are imported as-is with namespaced ids
(`<tool>.<id>`), keeping severity, status, confidence, evidence (prefixed
with the tool name), limitation and hints. A sibling finding that is
`unavailable`/`unverified` is raised to at least "attention recommended",
and a sibling report whose own `state` is not `succeeded` adds an
unavailable finding. Exit code 3 from a sibling ("needs attention") is
accepted only together with a complete v1 document. Any deviation from the
envelope rejects the whole report (an `unverified` finding) — sibling output
is never partially trusted.

A sibling whose output has an unknown schema version or an unexpected shape
produces an `unverified` finding, and a sibling that fails produces an
`unavailable` finding. Both are "attention recommended": unknown evidence is
never treated as a pass. dnscheck reports are imported as `observed` for
versions 0.1.x (or no version field) and as `unverified` for other versions
whose shape still parses.

### Audit reliability

- Each check runs in its own thread under one **global deadline**
  (`--deadline SECS`, default 60, range 5–600, or `audit_deadline_secs`).
  At the deadline, commands still running are stopped, a 2-second grace
  period collects what they return, and anything left is recorded as
  `timed_out` with an "unavailable" finding.
- A check that panics is recorded as `failed`; all other checks' findings
  are kept (partial results).
- The JSON report follows the shared `privsec.report/v1` envelope:
  `schema`, `operation` (id, timestamps, duration, deadline), `state`
  (`succeeded` / `partial` / `cancelled`), and `checks` (per-check
  `completed` / `failed` / `timed_out` / `skipped` / `cancelled`, duration,
  error). Each finding has `status` (`observed` / `unavailable` /
  `unverified`), `confidence` (`high` / `medium` / `low`) and `evidence`.
- Checks can be turned off with `disabled_checks` (names listed by
  `opsec-check tools`).

Audit commands on Unix run with closed stdin, a 10-second deadline per invocation, and a combined 1 MiB stdout/stderr capture limit. Timeout, overflow, read errors, and Ctrl+C terminate the command's dedicated process group and reap its direct child. Sibling command failures become `unavailable` attention findings. Commands retain their actual exit status. Ctrl+C returns exit 130 after probe cleanup. Non-Unix command probes are unavailable.

These limits apply per command, not to the whole audit. Process-group cleanup cannot contain descendants that deliberately create another session or group, and does not undo external side effects. This is a read-only probe runner, not a process sandbox. See [Rust process groups](https://doc.rust-lang.org/std/os/unix/process/trait.CommandExt.html#tymethod.process_group).

## Config example

`~/.config/opsec-check/config.json`:

```json
{
  "metadata_sample_dirs": ["Desktop"],
  "metadata_max_files": 24,
  "skip_sibling_tools": false,
  "disabled_checks": ["bluetooth"],
  "audit_deadline_secs": 60
}
```

## License

MIT — see [LICENSE](LICENSE).
