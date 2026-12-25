//! Human-readable output. Never prints values (none are present in these structures).

use aegis_core::ops::{Check, Finding, ProjectDetail, ScanOutcome, Validation};
use aegis_core::registry::model::{ProjectSummary, SecretView};
use aegis_core::registry::search::SearchHit;
use serde::Serialize;

pub fn pretty<T: Serialize>(v: &T) {
    match serde_norway::to_string(v) {
        Ok(s) => print!("{s}"),
        Err(_) => println!("{}", serde_json::to_string_pretty(v).unwrap_or_default()),
    }
}

pub fn run_plan(p: &aegis_core::runtime::RunPlan) {
    println!("project {} / {}", p.project, p.environment);
    println!("would inject: {}", p.injected.join(", "));
    if !p.skipped_brokered.is_empty() {
        println!("brokered (not injected): {}", p.skipped_brokered.join(", "));
    }
    if !p.skipped_optional_missing.is_empty() {
        println!(
            "optional, missing: {}",
            p.skipped_optional_missing.join(", ")
        );
    }
    if !p.as_files.is_empty() {
        println!("as files: {}", p.as_files.join(", "));
    }
    println!("inherited: {}", p.inherited.join(", "));
}

pub fn scan(o: &ScanOutcome) {
    let r = &o.report;
    println!(
        "scanned {} roots: {} files ({} new, {} updated, {} unchanged, {} deleted)",
        r.roots, r.files_seen, r.new, r.updated, r.unchanged, r.deleted
    );
    println!(
        "{} repositories, {} worktrees, {} projects, {} occurrences",
        r.repositories, r.worktrees, r.projects, r.occurrences
    );
    if !o.fingerprints {
        println!("note: vault locked — duplicate detection by value was skipped");
    }
}

pub fn search(hits: &Vec<SearchHit>) {
    if hits.is_empty() {
        println!("no results");
    }
    for h in hits {
        println!(
            "{:<9} {:<40} {:<20} {:<14} {}",
            h.kind,
            if h.kind == "secret" { &h.id } else { &h.name },
            h.project.as_deref().unwrap_or("-"),
            h.environment
                .as_deref()
                .filter(|e| !e.is_empty())
                .unwrap_or("-"),
            h.provider.as_deref().unwrap_or("")
        );
    }
}

pub fn projects(ps: &Vec<ProjectSummary>) {
    println!(
        "{:<28} {:<10} {:>5} {:>5} {:>5}  {:<9} ENVIRONMENTS",
        "PROJECT", "KIND", "VARS", "CREDS", "MISS", "WORKTREES"
    );
    for p in ps {
        println!(
            "{:<28} {:<10} {:>5} {:>5} {:>5}  {:<9} {}",
            p.name,
            p.kind,
            p.variables,
            p.credentials,
            p.missing,
            p.worktrees.len(),
            p.environments.join(",")
        );
    }
}

pub fn project_detail(d: &ProjectDetail) {
    println!(
        "{} ({}) — {}",
        d.project.name, d.project.kind, d.project.repository
    );
    for w in &d.project.worktrees {
        println!(
            "  worktree {} {}",
            w.path,
            if w.is_main { "(main)" } else { "" }
        );
    }
    println!("requirements:");
    for r in &d.requirements {
        println!(
            "  {:<32} {:<10} {:<9} {}",
            r.name,
            r.status,
            r.confidence,
            r.bound.as_deref().unwrap_or("")
        );
    }
}

pub fn findings(fs: &Vec<Finding>) {
    if fs.is_empty() {
        println!("no open findings");
    }
    for f in fs {
        println!(
            "[{}] {:<28} {}:{} {}",
            f.severity,
            f.kind,
            f.file.as_deref().unwrap_or("-"),
            f.line.map(|l| l.to_string()).unwrap_or_default(),
            f.name.as_deref().unwrap_or("")
        );
    }
}

pub fn validation(v: &Validation) {
    let r = &v.resolved;
    println!(
        "{} / {}: {}",
        r.project,
        r.environment,
        if v.ok { "OK" } else { "INVALID" }
    );
    for e in &r.entries {
        println!(
            "  {:<32} {}",
            e.key,
            serde_json::to_string(&e.resolution).unwrap_or_default()
        );
    }
    for i in &r.issues {
        println!(
            "  [{}] {} {}",
            i.severity,
            i.key.as_deref().unwrap_or(""),
            i.message
        );
    }
}

pub fn secrets(l: &Vec<SecretView>) {
    for s in l {
        println!(
            "{:<56} {:<14} {:<12} v{}",
            s.reference,
            s.provider,
            s.classification,
            s.current_version.unwrap_or(0)
        );
    }
}

pub fn providers(l: &Vec<aegis_core::providers::ProviderInfo>) {
    for p in l {
        println!(
            "{:<20} {:<20} {:<8} items={} {}",
            p.name,
            p.kind,
            p.status,
            p.items,
            p.last_error.as_deref().unwrap_or("")
        );
    }
}

pub fn doctor(cs: &Vec<Check>) {
    for c in cs {
        println!("[{:<4}] {:<24} {}", c.status, c.name, c.detail);
    }
}

pub fn impact(i: &aegis_core::graph::Impact) {
    println!("{} ({})", i.reference, i.provider);
    for c in &i.consumers {
        println!(
            "  {} {} [{}] {}",
            c.relation,
            c.project,
            c.confidence,
            c.evidence.as_deref().unwrap_or("")
        );
    }
    if !i.services.is_empty() {
        println!("  services: {}", i.services.join(", "));
    }
    if !i.copies.is_empty() {
        println!("  {} plaintext copies elsewhere", i.copies.len());
    }
    println!("  {}", i.note);
}

pub fn sessions(l: &Vec<aegis_core::session::Session>) {
    for s in l {
        println!(
            "{} {:<6} {:<24} {:<8} expires {}",
            s.id,
            s.kind.as_str(),
            s.principal,
            s.status,
            s.expires_at
        );
    }
}

pub fn requests(l: &Vec<aegis_core::session::AccessRequest>) {
    for r in l {
        let target = match (&r.service_operation, &r.method) {
            (Some(o), Some(m)) => format!("{}.{o} ({m})", r.target),
            _ => format!("{} {}", r.target_kind, r.target),
        };
        let until = r
            .expires_at
            .as_deref()
            .filter(|_| r.status == "approved")
            .map(|e| format!(" until {e}"))
            .unwrap_or_default();
        println!(
            "{} {:<9} {:<16} {} by {}{} — {}",
            r.id,
            r.status,
            r.operation,
            target,
            r.principal,
            until,
            printable(r.reason.as_deref().unwrap_or(""))
        );
    }
}

/// Text an agent wrote, for the owner's terminal: no control characters, not endless.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(200)
        .collect()
}

pub fn audit(l: &Vec<aegis_core::audit::AuditEvent>) {
    for e in l {
        println!(
            "{:>6} {} {:<7} {:<20} {:<22} {:<8} {}",
            e.id,
            e.ts,
            e.actor_kind,
            e.actor,
            e.action,
            e.outcome,
            e.target.as_deref().unwrap_or("")
        );
    }
}
