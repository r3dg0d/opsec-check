//! opsec-check — umbrella privacy/security audit CLI

use clap::{CommandFactory, Parser};
use opsec_check::audit;
use opsec_check::cli::{AckCmd, BaselineCmd, Cli, Commands, HistoryCmd};
use opsec_check::config::Config;
use opsec_check::exit_codes;
use opsec_check::finding::Severity;
use opsec_check::output::{self, Format};
use opsec_check::state::{self, Store};
use opsec_check::tools;
use serde_json::json;
use tracing_subscriber::EnvFilter;

fn main() {
    let code = match real_main() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e:#}");
            exit_codes::GENERAL_ERROR
        }
    };
    std::process::exit(if opsec_check::process::interrupted() {
        exit_codes::INTERRUPTED
    } else {
        code
    });
}

fn real_main() -> anyhow::Result<i32> {
    let cli = Cli::parse();

    let filter = match (cli.quiet, cli.verbose) {
        (true, _) => "error",
        (false, 0) => "warn",
        (false, 1) => "info",
        (false, _) => "debug",
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(filter));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();

    ctrlc::set_handler(|| {
        opsec_check::process::request_interrupt();
        eprintln!("\ninterrupted");
    })?;

    let (cfg, cfg_path) = Config::load(cli.config.as_deref())?;
    if cli.verbose > 0 {
        if let Some(p) = &cfg_path {
            tracing::info!(path = %p.display(), "loaded config");
        }
    }

    let fmt = if cli.json {
        Format::Json
    } else if cli.markdown {
        Format::Markdown
    } else if cli.html {
        Format::Html
    } else {
        Format::Text
    };

    match cli.command.unwrap_or(Commands::Audit { save: false }) {
        Commands::Audit { save } => {
            let mut report = audit::run(
                &cfg,
                cli.dry_run,
                cli.no_metadata_sample,
                cfg.deadline_secs(cli.deadline),
            );
            // History is optional: a broken state dir must not hide the audit.
            match Store::open_default() {
                Ok(store) => {
                    match store.acks() {
                        Ok(acks) => state::apply_acks(&mut report, &acks, chrono::Utc::now()),
                        Err(e) => tracing::warn!("acknowledgements not applied: {e:#}"),
                    }
                    match state::comparison_for(&store, &report) {
                        Ok(c) => report.comparison = c,
                        Err(e) => tracing::warn!("no comparison: {e:#}"),
                    }
                    if save {
                        let keep = cfg.history_keep.unwrap_or(state::DEFAULT_HISTORY_KEEP);
                        match store.save_report(&report, keep) {
                            Ok(p) => tracing::info!(path = %p.display(), "report saved"),
                            Err(e) => {
                                eprintln!("error: could not save report: {e:#}");
                                if !matches!(fmt, Format::Json) {
                                    output::render(&report, fmt)?;
                                }
                                return Ok(exit_codes::GENERAL_ERROR);
                            }
                        }
                    }
                }
                Err(e) if save => anyhow::bail!("cannot save: {e:#}"),
                Err(e) => tracing::warn!("no state directory: {e:#}"),
            }
            if !cli.quiet || matches!(fmt, Format::Json | Format::Markdown | Format::Html) {
                output::render(&report, fmt)?;
            }
            Ok(match state::worst_unacknowledged(&report) {
                Some(Severity::ConfigurationIssue) => exit_codes::CONFIG_ISSUE,
                Some(Severity::AttentionRecommended) => exit_codes::ATTENTION,
                _ => exit_codes::SUCCESS,
            })
        }
        Commands::History { cmd } => {
            let store = Store::open_default()?;
            match cmd {
                HistoryCmd::List => {
                    let entries = store.history()?;
                    if cli.json {
                        print_json(&json!({
                            "schema_version": state::HISTORY_SCHEMA,
                            "kind": "opsec-check.history",
                            "baseline_id": store.baseline_id()?,
                            "entries": entries,
                        }))?;
                    } else if entries.is_empty() {
                        println!("No saved reports. Run `opsec-check audit --save`.");
                    } else {
                        for e in entries {
                            let c = &e.counts;
                            println!(
                                "{}{}  {} config · {} attention · {} info · {} acknowledged",
                                e.id,
                                if e.baseline { " (baseline)" } else { "" },
                                c.configuration_issue,
                                c.attention_recommended,
                                c.informational,
                                c.acknowledged
                            );
                        }
                    }
                }
                HistoryCmd::Show { id } => {
                    let r = store.load_report(&store.resolve(&id)?)?;
                    output::render(&r, if cli.json { Format::Json } else { fmt })?;
                }
                HistoryCmd::Diff { a, b } => {
                    let ra = store.load_report(&store.resolve(&a)?)?;
                    let rb =
                        store.load_report(&store.resolve(b.as_deref().unwrap_or("latest"))?)?;
                    let c = state::compare(&rb, &ra, "report");
                    if cli.json {
                        print_json(&json!({
                            "schema_version": state::HISTORY_SCHEMA,
                            "kind": "opsec-check.diff",
                            "from": ra.operation.id,
                            "to": rb.operation.id,
                            "comparison": c,
                        }))?;
                    } else {
                        output::print_comparison(&c)?;
                    }
                }
            }
            Ok(exit_codes::SUCCESS)
        }
        Commands::Baseline { cmd } => {
            let store = Store::open_default()?;
            let id = match cmd {
                BaselineCmd::Set { id } => {
                    Some(store.set_baseline(id.as_deref().unwrap_or("latest"))?)
                }
                BaselineCmd::Show => store.baseline_id()?,
                BaselineCmd::Clear => {
                    store.clear_baseline()?;
                    None
                }
            };
            if cli.json {
                print_json(
                    &json!({"schema_version": state::HISTORY_SCHEMA, "kind": "opsec-check.baseline", "baseline_id": id}),
                )?;
            } else {
                println!("baseline: {}", id.as_deref().unwrap_or("none"));
            }
            Ok(exit_codes::SUCCESS)
        }
        Commands::Ack { cmd } => {
            let store = Store::open_default()?;
            match cmd {
                AckCmd::Add { id, note, days } => {
                    let a = store.add_ack(&id, note, days)?;
                    if cli.json {
                        print_json(
                            &json!({"schema_version": state::HISTORY_SCHEMA, "kind": "opsec-check.ack", "added": a}),
                        )?;
                    } else {
                        println!(
                            "acknowledged {}{}",
                            a.finding_id,
                            a.expires_at
                                .map(|e| format!(" until {e}"))
                                .unwrap_or_default()
                        );
                    }
                }
                AckCmd::Remove { id } => {
                    let removed = store.remove_ack(&id)?;
                    if cli.json {
                        print_json(
                            &json!({"schema_version": state::HISTORY_SCHEMA, "kind": "opsec-check.ack", "removed": removed, "finding_id": id}),
                        )?;
                    } else if removed {
                        println!("removed acknowledgement for {id}");
                    } else {
                        println!("{id} was not acknowledged");
                    }
                }
                AckCmd::List => {
                    let acks = store.acks()?;
                    if cli.json {
                        print_json(
                            &json!({"schema_version": state::HISTORY_SCHEMA, "kind": "opsec-check.acks", "acknowledgements": acks}),
                        )?;
                    } else {
                        for a in acks {
                            println!(
                                "{}  {}{}",
                                a.finding_id,
                                a.note.unwrap_or_default(),
                                a.expires_at
                                    .map(|e| format!(" (until {e})"))
                                    .unwrap_or_default()
                            );
                        }
                    }
                }
            }
            Ok(exit_codes::SUCCESS)
        }
        Commands::Tools => {
            let siblings = tools::detect_siblings();
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&siblings)?);
            } else {
                println!("Sibling tools:");
                for t in &siblings {
                    if t.available {
                        println!("  [ok] {} ({})", t.name, t.path.as_deref().unwrap_or("?"));
                    } else {
                        println!("  [--] {} — not on PATH", t.name);
                    }
                }
                println!();
                println!("Built-in checks (names usable in `disabled_checks`):");
                for (name, _) in opsec_check::checks::REGISTRY {
                    let off = cfg.disabled_checks.iter().any(|d| d == name);
                    println!("  - {name}{}", if off { " (disabled)" } else { "" });
                }
            }
            Ok(exit_codes::SUCCESS)
        }
        Commands::Completions { shell } => {
            let mut cmd = Cli::command();
            let name = cmd.get_name().to_string();
            clap_complete::generate(
                clap_complete::Shell::from(shell),
                &mut cmd,
                name,
                &mut std::io::stdout(),
            );
            Ok(exit_codes::SUCCESS)
        }
    }
}

fn print_json(v: &serde_json::Value) -> anyhow::Result<()> {
    println!("{}", serde_json::to_string_pretty(v)?);
    Ok(())
}
