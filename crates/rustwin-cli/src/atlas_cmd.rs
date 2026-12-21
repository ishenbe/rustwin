//! `rustwin atlas` — Native Zero-Crate CLI for Doctrine Ishen 3.0 Cross-Vendor & Formal Verification.
//!
//! Subcommands:
//!   rustwin atlas status [dir] [--json]
//!   rustwin atlas check-family --author <lane> --critic <lane> [--json]
//!   rustwin atlas oracle [dir] [--kind <lean4|z3|pytest|rust-check|rust-test|python-script>] [--target <rel>] [--timeout <5..600>] [--json]
//!   rustwin atlas audit --project <dir> --claim <text> --author <lane> --critic <lane> [--artifact <rel>] [--oracle-kind <k>] [--oracle-target <rel>] [--local-port <1024..65535>] [--dry-run] [--json]
//!   rustwin atlas record --project <dir> --claim <text> --status <STATUS> --author <lane> [--critic <lane>] [--reason <text>] [--repro <cmd>] [--oracle-kind <k>] [--oracle-passed <true|false>] [--oracle-sha256 <hex>] [--cheat-count <n>] [--dry-run] [--json]
//!   rustwin atlas verify-chain [dir] [--json]
//!   rustwin atlas export [dir] [--json]

use std::path::{Path, PathBuf};

use rustwin_vram::atlas::{
    ATLAS_PROTOCOL, AtlasStatus, OracleKind, RecordInput, ToolchainProbe, build_oracle_plan,
    check_cross_family_lanes, export_atlas_markdown, is_valid_oracle_digest, load_atlas_entries,
    record_atlas_entry, resolve_family_checked, run_cross_audit, run_oracle_plan,
    validate_transition, verify_atlas_chain,
};
use rustwin_vram::json_escape;

const VALUE_FLAGS: &[&str] = &[
    "--project",
    "--claim",
    "--author",
    "--critic",
    "--artifact",
    "--kind",
    "--oracle-kind",
    "--target",
    "--oracle-target",
    "--status",
    "--reason",
    "--repro",
    "--oracle-passed",
    "--oracle-sha256",
    "--cheat-count",
    "--timeout",
    "--local-port",
];

fn is_known_flag(s: &str) -> bool {
    matches!(
        s,
        "--json" | "--dry-run" | "--help" | "-h"
    ) || VALUE_FLAGS.iter().any(|f| *f == s || s.starts_with(&format!("{f}=")))
}

/// Parses `--flag <value>` or `--flag=<value>`. Rejects missing values or next known flag eaten as value.
fn arg_value_checked(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag {
            let Some(val) = args.get(i + 1) else {
                return Err(format!("missing value for '{flag}'"));
            };
            if is_known_flag(val) {
                return Err(format!("missing value for '{flag}' before '{val}'"));
            }
            return Ok(Some(val.clone()));
        }
        if let Some(rest) = args[i].strip_prefix(&format!("{flag}=")) {
            return Ok(Some(rest.to_string()));
        }
        i += 1;
    }
    Ok(None)
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn first_positional(args: &[String]) -> Option<&str> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with('-') {
            if VALUE_FLAGS.contains(&a) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        return Some(a);
    }
    None
}

fn resolve_dir(args: &[String]) -> Result<PathBuf, String> {
    let raw = if let Some(p) = arg_value_checked(args, "--project")? {
        Some(p)
    } else {
        first_positional(args).map(String::from)
    };
    if let Some(p) = raw {
        let trimmed = p.trim();
        if trimmed == "." || trimmed == "./" || trimmed == ".\\" {
            return Ok(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        }
        return Ok(PathBuf::from(p));
    }
    Ok(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")))
}

fn emit_err(want_json: bool, code: &str, msg: &str, exit_code: i32) -> i32 {
    if want_json {
        println!(
            "{{\"ok\":false,\"code\":\"{}\",\"error\":\"{}\"}}",
            json_escape(code),
            json_escape(msg)
        );
    } else {
        eprintln!("ERROR ({code}): {msg}");
    }
    exit_code
}

pub fn cmd_atlas(args: &[String]) -> i32 {
    let want_json = has_flag(args, "--json");
    let sub = args.first().map(String::as_str).unwrap_or("status");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };

    if matches!(sub, "help" | "-h" | "--help") || has_flag(rest, "--help") || has_flag(rest, "-h") {
        println!(
            "Usage:\n  \
             rustwin atlas status [dir] [--json]\n  \
             rustwin atlas check-family --author <lane> --critic <lane> [--json]\n  \
             rustwin atlas oracle [dir] [--kind lean4|z3|pytest|rust-check|rust-test|python-script] [--target <rel>] [--timeout <5..600>] [--json]\n  \
             rustwin atlas audit --project <dir> --claim <text> --author <lane> --critic <lane> [--artifact <rel>] [--oracle-kind <k>] [--oracle-target <rel>] [--local-port <1024..65535>] [--dry-run] [--json]\n  \
             rustwin atlas record --project <dir> --claim <text> --status <STATUS> --author <lane> [--critic <lane>] [--reason <text>] [--repro <cmd>] [--oracle-kind <k>] [--oracle-passed true|false] [--oracle-sha256 <hex>] [--cheat-count <n>] [--dry-run] [--json]\n  \
             rustwin atlas verify-chain [dir] [--json]\n  \
             rustwin atlas export [dir] [--json]"
        );
        return 0;
    }

    match sub {
        "status" => match resolve_dir(rest) {
            Ok(dir) => cmd_status(&dir, want_json),
            Err(msg) => emit_err(want_json, "INVALID_ARGS", &msg, 2),
        },
        "check-family" => cmd_check_family(rest, want_json),
        "oracle" => cmd_oracle(rest, want_json),
        "audit" => cmd_audit(rest, want_json),
        "record" => cmd_record(rest, want_json),
        "verify-chain" => match resolve_dir(rest) {
            Ok(dir) => cmd_verify_chain(&dir, want_json),
            Err(msg) => emit_err(want_json, "INVALID_ARGS", &msg, 2),
        },
        "export" => match resolve_dir(rest) {
            Ok(dir) => cmd_export(&dir, want_json),
            Err(msg) => emit_err(want_json, "INVALID_ARGS", &msg, 2),
        },
        other => emit_err(
            want_json,
            "UNKNOWN_SUBCOMMAND",
            &format!("Unknown `rustwin atlas` subcommand '{other}'. Run `rustwin atlas help`."),
            2,
        ),
    }
}

fn cmd_status(dir: &Path, want_json: bool) -> i32 {
    let entries = match load_atlas_entries(dir) {
        Ok(v) => v,
        Err(e) => return emit_err(want_json, e.code(), &e.to_string(), 1),
    };
    let chain_res = verify_atlas_chain(&entries);
    let chain_intact = chain_res.is_ok();
    let probe = ToolchainProbe::detect();
    let mut verified = 0usize;
    let mut audited = 0usize;
    let mut dead_or_refuted = 0usize;
    for e in &entries {
        match e.status {
            AtlasStatus::MechanicallyVerified => verified += 1,
            AtlasStatus::CrossFamilyAudited => audited += 1,
            AtlasStatus::DeadEnd | AtlasStatus::Refuted => dead_or_refuted += 1,
            _ => {}
        }
    }
    if want_json {
        let chain_err = chain_res.as_ref().err().cloned().unwrap_or_default();
        println!(
            "{{\"ok\":{},\"protocol\":\"{}\",\"project\":\"{}\",\"total\":{},\"mechanically_verified\":{},\"cross_family_audited\":{},\"dead_ends_and_refuted\":{},\"chain_intact\":{},\"chain_error\":\"{}\",\"toolchains\":{}}}",
            chain_intact,
            ATLAS_PROTOCOL,
            json_escape(&dir.to_string_lossy()),
            entries.len(),
            verified,
            audited,
            dead_or_refuted,
            chain_intact,
            json_escape(&chain_err),
            probe.to_json(),
        );
    } else {
        println!("=== RustWin Native Verification Atlas ({ATLAS_PROTOCOL}) ===");
        println!("  Project: {}", dir.display());
        println!(
            "  Entries: {} total | MECHANICALLY_VERIFIED={} | CROSS_FAMILY_AUDITED={} | REFUTED/DEAD_END={}",
            entries.len(),
            verified,
            audited,
            dead_or_refuted
        );
        match chain_res {
            Ok(()) => println!("  SHA-256 chain: INTACT"),
            Err(err) => println!("  SHA-256 chain: BROKEN ({err})"),
        }
        println!(
            "  Toolchains: lean={} lake={} cargo={} python={} claude={} codex={} agy={}",
            probe.lean_exe.is_some(),
            probe.lake_exe.is_some(),
            probe.cargo_exe.is_some(),
            probe.verify_python.is_some(),
            probe.claude_exe.is_some(),
            probe.codex_exe.is_some(),
            probe.agy_exe.is_some(),
        );
    }
    if chain_intact { 0 } else { 1 }
}

fn cmd_check_family(args: &[String], want_json: bool) -> i32 {
    let author = match arg_value_checked(args, "--author") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let critic = match arg_value_checked(args, "--critic") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    match check_cross_family_lanes(&author, &critic) {
        Ok((af, cf)) => {
            if want_json {
                println!(
                    "{{\"ok\":true,\"cross_family\":true,\"author_family\":\"{}\",\"critic_family\":\"{}\"}}",
                    af.as_str(),
                    cf.as_str()
                );
            } else {
                println!(
                    "PASS: cross-family verified ('{}' [{}] != '{}' [{}])",
                    author,
                    af.as_str(),
                    critic,
                    cf.as_str()
                );
            }
            0
        }
        Err(e) => {
            if want_json {
                println!(
                    "{{\"ok\":false,\"cross_family\":false,\"code\":\"{}\",\"error\":\"{}\"}}",
                    e.code(),
                    json_escape(&e.to_string())
                );
            } else {
                eprintln!("BLOCKED: {e}");
            }
            2
        }
    }
}

fn cmd_oracle(args: &[String], want_json: bool) -> i32 {
    let dir = match resolve_dir(args) {
        Ok(d) => d,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let kind_raw = match arg_value_checked(args, "--kind")
        .and_then(|v| if v.is_some() { Ok(v) } else { arg_value_checked(args, "--oracle-kind") })
    {
        Ok(v) => v,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let kind_opt = match kind_raw {
        Some(k) => match OracleKind::parse(&k) {
            Some(parsed) => Some(parsed),
            None => {
                return emit_err(
                    want_json,
                    "INVALID_ORACLE_KIND",
                    &format!("unknown oracle kind '{k}'"),
                    2,
                );
            }
        },
        None => None,
    };
    let target = match arg_value_checked(args, "--target")
        .and_then(|v| if v.is_some() { Ok(v) } else { arg_value_checked(args, "--oracle-target") })
    {
        Ok(v) => v,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let timeout = match arg_value_checked(args, "--timeout") {
        Ok(Some(raw)) => match raw.parse::<u64>() {
            Ok(v) if (5..=600).contains(&v) => v,
            _ => {
                return emit_err(
                    want_json,
                    "INVALID_TIMEOUT",
                    &format!("invalid --timeout '{raw}' (expected integer 5..=600)"),
                    2,
                );
            }
        },
        Ok(None) => 180,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };

    let plan = match build_oracle_plan(&dir, kind_opt, target.as_deref()) {
        Ok(Some(p)) => p,
        Ok(None) => {
            return emit_err(
                want_json,
                "NO_ORACLE",
                &format!(
                    "No mechanical oracle detected in {} (add .verify-oracle.toml or pass --kind).",
                    dir.display()
                ),
                1,
            );
        }
        Err(e) => return emit_err(want_json, e.code(), &e.to_string(), 2),
    };

    match run_oracle_plan(&plan, timeout) {
        Ok(rep) => {
            if want_json {
                println!("{}", rep.to_json());
            } else {
                println!(
                    "[{}] {} ({} ms, exit={}, cheats={}, sha256={})",
                    if rep.passed { "PASS" } else { "FAIL" },
                    plan.label,
                    rep.elapsed_ms,
                    rep.exit_code,
                    rep.cheat_flags.len(),
                    rep.output_sha256
                );
                if !rep.cheat_flags.is_empty() {
                    println!("  Cheats: {:?}", rep.cheat_flags);
                }
                if !rep.stdout_tail.is_empty() {
                    println!("--- stdout ---\n{}", rep.stdout_tail);
                }
                if !rep.stderr_tail.is_empty() {
                    println!("--- stderr ---\n{}", rep.stderr_tail);
                }
            }
            if rep.passed { 0 } else { 1 }
        }
        Err(e) => emit_err(want_json, e.code(), &e.to_string(), 1),
    }
}

fn cmd_audit(args: &[String], want_json: bool) -> i32 {
    let dir = match resolve_dir(args) {
        Ok(d) => d,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let claim = match arg_value_checked(args, "--claim") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let author = match arg_value_checked(args, "--author") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let critic = match arg_value_checked(args, "--critic") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let artifact = match arg_value_checked(args, "--artifact") {
        Ok(v) => v,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let oracle_kind = match arg_value_checked(args, "--oracle-kind") {
        Ok(Some(k)) => match OracleKind::parse(&k) {
            Some(v) => Some(v),
            None => {
                return emit_err(
                    want_json,
                    "INVALID_ORACLE_KIND",
                    &format!("unknown --oracle-kind '{k}'"),
                    2,
                );
            }
        },
        Ok(None) => None,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let oracle_target = match arg_value_checked(args, "--oracle-target") {
        Ok(v) => v,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let dry_run = has_flag(args, "--dry-run");
    let local_port = match arg_value_checked(args, "--local-port") {
        Ok(Some(raw)) => match raw.parse::<u16>() {
            Ok(p) if p >= 1024 => p,
            _ => {
                return emit_err(
                    want_json,
                    "INVALID_PORT",
                    &format!("invalid --local-port '{raw}' (expected 1024..=65535)"),
                    2,
                );
            }
        },
        Ok(None) => 11434,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };

    match run_cross_audit(
        &dir,
        &claim,
        &author,
        &critic,
        artifact.as_deref(),
        oracle_kind,
        oracle_target.as_deref(),
        dry_run,
        local_port,
    ) {
        Ok(res) => {
            if want_json {
                let oracle_j = res
                    .oracle
                    .as_ref()
                    .map_or_else(|| "null".into(), |o| o.to_json());
                let entry_j = res
                    .entry
                    .as_ref()
                    .map_or_else(|| "null".into(), |e| e.to_json_line());
                println!(
                    "{{\"ok\":true,\"dry_run\":{},\"author_family\":\"{}\",\"critic_family\":\"{}\",\"verdict\":\"{}\",\"spec_match\":\"{}\",\"final_status\":\"{}\",\"oracle\":{},\"entry\":{}}}",
                    dry_run,
                    res.author_family.as_str(),
                    res.critic_family.as_str(),
                    json_escape(&res.critic_verdict),
                    json_escape(&res.spec_match),
                    res.final_status.as_str(),
                    oracle_j,
                    entry_j,
                );
            } else {
                println!(
                    "Atlas Audit [{}]: author={} critic={} verdict={} spec_match={}",
                    res.final_status.as_str(),
                    res.author_family.as_str(),
                    res.critic_family.as_str(),
                    res.critic_verdict,
                    res.spec_match
                );
                if let Some(o) = &res.oracle {
                    println!(
                        "  Oracle ({}): passed={} cheats={} sha256={}",
                        o.kind.as_str(),
                        o.passed,
                        o.cheat_flags.len(),
                        o.output_sha256
                    );
                }
                if let Some(md) = &res.atlas_md {
                    println!("  Atlas exported: {}", md.display());
                }
            }
            if dry_run
                || matches!(
                    res.final_status,
                    AtlasStatus::MechanicallyVerified | AtlasStatus::CrossFamilyAudited
                )
            {
                0
            } else {
                1
            }
        }
        Err(e) => {
            let exit = if matches!(
                e,
                rustwin_vram::atlas::AtlasError::SameVendorForbidden { .. }
                    | rustwin_vram::atlas::AtlasError::FamilyMismatch(_)
            ) {
                2
            } else {
                1
            };
            emit_err(want_json, e.code(), &e.to_string(), exit)
        }
    }
}

fn cmd_record(args: &[String], want_json: bool) -> i32 {
    let dir = match resolve_dir(args) {
        Ok(d) => d,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let claim = match arg_value_checked(args, "--claim") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let status_raw = match arg_value_checked(args, "--status") {
        Ok(v) => v.unwrap_or_else(|| "OPEN".into()),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let Some(status) = AtlasStatus::parse(&status_raw) else {
        return emit_err(
            want_json,
            "INVALID_STATUS",
            &format!("invalid --status '{status_raw}'"),
            2,
        );
    };
    let oracle_kind = match arg_value_checked(args, "--oracle-kind") {
        Ok(Some(raw)) => match OracleKind::parse(&raw) {
            Some(k) => k,
            None => {
                return emit_err(
                    want_json,
                    "INVALID_ORACLE_KIND",
                    &format!("invalid --oracle-kind '{raw}'"),
                    2,
                );
            }
        },
        Ok(None) => OracleKind::None,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let oracle_passed = match arg_value_checked(args, "--oracle-passed") {
        Ok(Some(raw)) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => {
                return emit_err(
                    want_json,
                    "INVALID_ORACLE_PASSED",
                    &format!("invalid --oracle-passed '{raw}' (expected true|false)"),
                    2,
                );
            }
        },
        Ok(None) => None,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let cheat_count = match arg_value_checked(args, "--cheat-count") {
        Ok(Some(raw)) => match raw.trim().parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                return emit_err(
                    want_json,
                    "INVALID_CHEAT_COUNT",
                    &format!("invalid --cheat-count '{raw}' (expected non-negative integer)"),
                    2,
                );
            }
        },
        Ok(None) => 0,
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let author_lane = match arg_value_checked(args, "--author") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let critic_lane = match arg_value_checked(args, "--critic") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let oracle_sha256 = match arg_value_checked(args, "--oracle-sha256") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let dead_end_reason = match arg_value_checked(args, "--reason") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };
    let repro_cmd = match arg_value_checked(args, "--repro") {
        Ok(v) => v.unwrap_or_default(),
        Err(msg) => return emit_err(want_json, "INVALID_ARGS", &msg, 2),
    };

    if has_flag(args, "--dry-run") {
        if claim.trim().is_empty() {
            return emit_err(want_json, "INVALID_INPUT", "claim must not be empty", 2);
        }
        let af = match resolve_family_checked("", &author_lane) {
            Ok(v) => v,
            Err(e) => return emit_err(want_json, e.code(), &e.to_string(), 2),
        };
        let cf = match resolve_family_checked("", &critic_lane) {
            Ok(v) => v,
            Err(e) => return emit_err(want_json, e.code(), &e.to_string(), 2),
        };
        if let Err(e) = validate_transition(
            status,
            af,
            cf,
            oracle_kind,
            oracle_passed,
            is_valid_oracle_digest(oracle_sha256.trim().as_bytes()),
            cheat_count,
        ) {
            return emit_err(want_json, e.code(), &e.to_string(), 2);
        }
        if want_json {
            println!(
                "{{\"ok\":true,\"dry_run\":true,\"status\":\"{}\"}}",
                status.as_str()
            );
        } else {
            println!("[dry-run] Validated atlas/1 record [{}].", status.as_str());
        }
        return 0;
    }

    match record_atlas_entry(
        &dir,
        RecordInput {
            claim,
            status,
            author_lane,
            author_family_override: String::new(),
            critic_lane,
            critic_family_override: String::new(),
            reverse_spec_check: String::new(),
            oracle_kind,
            oracle_passed,
            oracle_sha256,
            cheat_count,
            dead_end_reason,
            repro_cmd,
        },
    ) {
        Ok((entry, md)) => {
            if want_json {
                println!(
                    "{{\"ok\":true,\"atlas_md\":\"{}\",\"entry\":{}}}",
                    json_escape(&md.to_string_lossy()),
                    entry.to_json_line()
                );
            } else {
                println!(
                    "Recorded {} [{}] -> {}",
                    entry.id,
                    entry.status.as_str(),
                    md.display()
                );
            }
            0
        }
        Err(e) => emit_err(want_json, e.code(), &e.to_string(), 2),
    }
}

fn cmd_verify_chain(dir: &Path, want_json: bool) -> i32 {
    let entries = match load_atlas_entries(dir) {
        Ok(v) => v,
        Err(e) => return emit_err(want_json, e.code(), &e.to_string(), 1),
    };
    match verify_atlas_chain(&entries) {
        Ok(()) => {
            if want_json {
                println!("{{\"ok\":true,\"entries\":{},\"chain_intact\":true}}", entries.len());
            } else {
                println!("OK: SHA-256 atlas chain intact ({} entries).", entries.len());
            }
            0
        }
        Err(err) => {
            if want_json {
                println!(
                    "{{\"ok\":false,\"entries\":{},\"chain_intact\":false,\"error\":\"{}\"}}",
                    entries.len(),
                    json_escape(&err)
                );
            } else {
                eprintln!("FAIL: {err}");
            }
            1
        }
    }
}

fn cmd_export(dir: &Path, want_json: bool) -> i32 {
    match export_atlas_markdown(dir) {
        Ok(path) => {
            if want_json {
                println!(
                    "{{\"ok\":true,\"path\":\"{}\"}}",
                    json_escape(&path.to_string_lossy())
                );
            } else {
                println!("Exported Verification Atlas -> {}", path.display());
            }
            0
        }
        Err(e) => emit_err(want_json, e.code(), &e.to_string(), 1),
    }
}
