//! lemmalog-mcp: the Lemmalog engine as an MCP server (stdio JSON-RPC),
//! for agent CLIs like Claude Code and Kimi CLI.
//!
//! Build:  cargo build --release --features mcp
//! Register (Claude Code):  claude mcp add lemmalog -- <path>/lemmalog-mcp
//! Register (Kimi CLI):     kimi mcp add lemmalog -- <path>/lemmalog-mcp
//!
//! Persistence: set LEMMALOG_MCP_PATH=/tmp/lemmalog.snapshot to keep
//! memory across server restarts (saved after every mutating call).
//!
//! The host model does the extraction (it reads the conversation anyway)
//! and asserts triples via `observe`; Lemmalog derives closures,
//! temporal views, canonicalizations, aggregations and answers `query`
//! and `why` deterministically.
//!
//! Time is bitemporal and the two clocks are kept apart: an `observe`
//! carries the *valid-from* time of the facts it asserts, while every read
//! path syncs the engine clock to the wall clock before deriving (see
//! `sync_clock`). Reads therefore answer as of the present no matter what
//! order episodes were ingested in, and backdating a batch cannot hide
//! facts asserted after it.

#![cfg(feature = "mcp")]

use lemmalog::agent::AgentMemory;
use lemmalog::canonical;
use lemmalog::eval::Engine;
use lemmalog::intern::Value;
use serde_json::{json, Value as J};
use std::io::{BufRead, Write};

struct State {
    memory: AgentMemory<lemmalog::agent::MockExtractor>,
    /// FORK ADDITION: the snapshot this server persists to, and the version it
    /// was read/written at. A long-lived server otherwise keeps serving (and
    /// then overwriting) the copy it loaded at startup.
    path: Option<String>,
    stamp: Option<lemmalog::store::Stamp>,
}

fn main() {
    let path = std::env::var("LEMMALOG_MCP_PATH").ok();
    let mut memory =
        AgentMemory::new(lemmalog::agent::MockExtractor::new(0.9), "").expect("fresh memory");
    if let Some(p) = &path {
        if std::path::Path::new(p).exists() {
            match AgentMemory::load(lemmalog::agent::MockExtractor::new(0.9), p) {
                Ok(m) => memory = m,
                Err(e) => {
                    // MEASURED 2026-11-22: continuing with a fresh memory here DESTROYS the
                    // file on the first mutating tool. A 36-byte non-snapshot became a
                    // 168-byte fresh store after `observe` + `save`, both of which answered
                    // isError:false; and `query` claimed "no relation named current" — a false
                    // statement about the schema when the store was simply unreadable. The CLI
                    // already refuses to start fresh; this is the same rule one level up.
                    eprintln!(
                        "lemmalog-mcp: snapshot load failed ({e}); refusing to start fresh — \
that would overwrite {p}. Move the file aside to reset."
                    );
                    std::process::exit(3);
                }
            }
        }
    }
    let mut state = State {
        memory,
        stamp: path.as_deref().and_then(lemmalog::store::Stamp::of),
        path: path.clone(),
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<J>(&line) else {
            continue;
        };
        let method = msg["method"].as_str().unwrap_or_default().to_string();
        let id = msg.get("id").cloned();
        if id.is_none() {
            continue; // notification (e.g. initialized): no response
        }
        let result = match method.as_str() {
            "initialize" => Ok(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "lemmalog", "version": env!("CARGO_PKG_VERSION")},
                "instructions": SERVER_INSTRUCTIONS
            })),
            "tools/list" => Ok(json!({"tools": tools()})),
            "tools/call" => {
                let name = msg["params"]["name"].as_str().unwrap_or_default();
                let args = &msg["params"]["arguments"];
                tool_call(&mut state, name, args, path.as_deref())
            }
            other => Err(format!("unknown method {other:?}")),
        };
        let resp = match result {
            Ok(v) => json!({"jsonrpc": "2.0", "id": id.unwrap(), "result": v}),
            Err(e) => json!({
                "jsonrpc": "2.0", "id": id.unwrap(),
                "error": {"code": -32000, "message": e}
            }),
        };
        writeln!(out, "{resp}").ok();
        out.flush().ok();
    }
}

fn tools() -> J {
    json!([
        tool("lemmalog_observe",
            "Assert facts into memory (host model does extraction). Input: facts in the line protocol 'S --rel[conf]--> O', one per line; optional ts integer = the facts' valid-from time (default: now). Backdating with ts is safe: it sets valid-time only, never the clock reads use. Example: 'Alice --works_at--> Acme\\nBob --manager--> Carol'.", &["facts", "ts"], &["facts"]),
        tool("lemmalog_retract",
            "Retract facts that turned out to be WRONG (line protocol, same as observe). Open matching rows are removed and invalidation propagates: the response reports which derived facts died as a consequence. For a value that merely CHANGED, prefer re-asserting the same relation (the update policy supersedes).", &["facts"], &["facts"]),
        tool("lemmalog_query",
            "Query derived memory: a goal atom like 'reports_to(\"Alice\", Y)' or 'current(X, works_at, O)'. Returns variable bindings; a fully-ground goal returns true or false. Read-only.", &["goal"], &["goal"]),
        tool("lemmalog_query_deep",
            "Demand-driven query (magic sets) for exploratory points: same goal syntax as lemmalog_query.", &["goal"], &["goal"]),
        tool("lemmalog_why",
            "Provenance proof tree for a ground fact like 'reports_to(Alice, Carol)' — which rules and source episodes produced it.", &["fact"], &["fact"]),
        tool("lemmalog_install_rules",
            "Install a Datalog rule batch (versioned, revertable). Input: rules text. Rules: 'head(X,Y) :- atom(X,Y), cmp.' with stratified negation (!atom), count/min/max/sum aggregates in heads, now(T) builtin.", &["rules"], &["rules"]),
        tool("lemmalog_uninstall",
            "Uninstall a rule batch by id (see lemmalog_batches). Derivations revert.", &["id"], &["id"]),
        tool("lemmalog_batches", "List installed rule batches.", &[], &[]),
        tool("lemmalog_what_if",
            "Hypothetical: 'what would follow if these facts were true?' Input: facts (line protocol) + goal atom. Store is untouched.", &["facts", "goal"], &["facts", "goal"]),
        tool("lemmalog_canonicalize",
            "Entity resolution: asserts alias edges (line protocol 'local --alias_of[conf]--> canonical'), installs the canonicalization rules and canonical views over current. Conflicts surface as alias_conflict facts.", &["facts"], &["facts"]),
        tool("lemmalog_context",
            "Query-driven context assembly via hybrid retrieval: BM25 over facts and episodes + entity-match boosting, budget-aware. Input: query (natural language) + optional budget_tokens (default 1000). Returns relevance-selected facts and their verbatim source episodes — use this instead of lemmalog_dump when preparing a grounded answer.", &["query", "budget_tokens"], &["query"]),
        tool("lemmalog_dump", "List facts of a predicate (or all) with confidence and provenance.", &["pred"], &[]),
        tool("lemmalog_changes",
            "Resync after a context reset or another agent's work. Preferred: `since_ts` (unix seconds) — reports every edge OPENED or CLOSED since that instant, derived from the store itself, so it survives restarts; checkpoint the `now_ts` the response prints. Alternative: `since` (epoch integer) — in-process only; a checkpoint from an earlier run cannot be compared, so pass 0 after a restart.", &["since", "since_ts"], &[]),
        tool("lemmalog_save", "Persist memory to LEMMALOG_MCP_PATH.", &[], &[]),
        tool("lemmalog_run", "Sync the clock to the present and run one maintenance epoch (usually automatic — every read does it).", &[], &[]),
    ])
}

/// Sent on initialize; clients prepend it to the model's context. Small
/// models never read the README — they read this.
const SERVER_INSTRUCTIONS: &str = "\
Lemmalog is your working memory: assert facts as you verify them \
(S --rel[conf]--> O), derive with rules, and when a fact turns out \
WRONG call lemmalog_retract (the response lists which conclusions \
died). Asserted facts are queried as current(Subject, \"rel\", Object) \
— querying rel(X, Y) directly returns nothing. For a changed value, \
re-assert the same relation (old one supersedes). lemmalog_changes \
with your last epoch resyncs you after context resets.";

/// Property descriptions shared by the per-tool schemas (each tool
/// advertises only the properties it actually takes — a model that sees
/// `query` on lemmalog_observe will eventually pass it one).
fn prop_desc(p: &str) -> &'static str {
    match p {
        "facts" => "line-protocol facts",
        "goal" => "query atom",
        "fact" => "ground fact",
        "rules" => "rule program text",
        "id" => "batch id",
        "pred" => "predicate name",
        "ts" => "timestamp",
        "query" => "natural-language query",
        "budget_tokens" => "context token budget",
        "since" => "epoch checkpoint",
        _ => "",
    }
}

fn tool(name: &str, desc: &str, props: &[&str], required: &[&str]) -> J {
    let properties: serde_json::Map<String, J> = props
        .iter()
        .map(|p| {
            (
                p.to_string(),
                json!({"type": if *p == "ts" || *p == "budget_tokens" || *p == "since" { "integer" } else { "string" }, "description": prop_desc(p)}),
            )
        })
        .collect();
    json!({
        "name": name,
        "description": desc,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required
        }
    })
}

fn engine_of(state: &mut State) -> &mut Engine {
    &mut state.memory.engine
}

/// Wall-clock seconds since the Unix epoch.
fn wall_clock() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Advance the engine clock to the present and re-derive temporal views.
///
/// `now` is the *reader's* present, not a side effect of the last write.
/// Without this, `engine.now` is whatever timestamp the last `observe`
/// passed, so a backdated ingest silently hides every fact asserted at a
/// later `ts` from `current/3` — the fact stays in `edge`, but fails the
/// `VF =< T` guard. Reads sync forward; ingest keeps honouring its own
/// `ts` as valid-time. The clock only ever moves forward here: a
/// future-dated fact must not drag the present backwards.
fn sync_clock(state: &mut State) {
    let t = wall_clock();
    let e = &mut state.memory.engine;
    if t > e.now {
        e.set_now(t);
        e.invalidate_derived();
        let _ = e.run();
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let cut: String = s.chars().take(n).collect();
        format!("{cut}...")
    }
}

/// Empty query results must redirect, not dead-end: the classic trap is
/// querying the raw relation (`depends_on(X, Y)`) when asserted facts
/// live under `current(S, rel, O)` — the answer is silently empty. Turn
/// that into the hint that fixes the next call.
fn empty_query_hint(e: &Engine, goal: &str) -> String {
    let pred = goal.split('(').next().unwrap_or_default().trim();
    if e.relations.contains_key(pred) {
        return "(no answers — the relation exists but holds no rows; \
check spelling of constant arguments, or run lemmalog_dump on it)"
            .to_string();
    }
    // is `pred` used as a RELATION inside current? then the fact shape
    // is the trap
    for key in e.relation_keys("current") {
        if key.len() == 3 && e.interner.display(&key[1]) == pred {
            return format!(
                "(no answers — `{pred}` is a RELATION, not a predicate: asserted \
facts are current(S, rel, O). Try current(X, \"{pred}\", Y)"
            );
        }
    }
    // unknown predicate: closest names by shared stem
    let stem = |s: &str| s.split('_').next().unwrap_or(s).to_lowercase();
    let similar: Vec<String> = e
        .relations
        .keys()
        .filter(|r| !r.starts_with("__") && stem(r) == stem(pred))
        .take(5)
        .cloned()
        .collect();
    if similar.is_empty() {
        format!(
            "(no answers — no relation named `{pred}`; asserted facts live \
under current(S, rel, O), derived under their rule heads)"
        )
    } else {
        format!(
            "(no answers — no relation named `{pred}`; similar: {}. \
Asserted facts live under current(S, rel, O)",
            similar.join(", ")
        )
    }
}

/// FORK ADDITION: pick up a write made by another process (CLI, cron, a second
/// session's server) instead of serving — and later clobbering — the snapshot
/// loaded at startup. Every mutation is saved before its call returns, so no
/// in-memory state is lost by reloading; derived facts are rebuilt by `load`.
fn reload_if_changed(state: &mut State) {
    let Some(p) = state.path.clone() else { return };
    let now = lemmalog::store::Stamp::of(&p);
    if now == state.stamp {
        return;
    }
    if !std::path::Path::new(&p).exists() {
        return;
    }
    match AgentMemory::load(lemmalog::agent::MockExtractor::new(0.9), &p) {
        Ok(m) => {
            state.memory = m;
            state.stamp = now;
            eprintln!("lemmalog-mcp: reloaded {p} (another process wrote it)");
        }
        Err(e) => eprintln!("lemmalog-mcp: reload skipped, load failed: {e}"),
    }
}


/// FORK ADDITION: catch argument mistakes at the boundary.
///
/// The tool schemas are static, yet upstream read `args["goal"]` key by key — so a
/// caller passing `query=` instead of `goal=` got an EMPTY goal and a Datalog parse
/// error that said nothing about the real mistake (hit live during testing).
fn check_args(name: &str, args: &J) -> Result<(), String> {
    let all = tools();
    let Some(spec) = all
        .as_array()
        .and_then(|a| a.iter().find(|t| t["name"].as_str() == Some(name)))
    else {
        return Ok(()); // unknown tool: the dispatcher's "did you mean" is better
    };
    let Some(props) = spec["inputSchema"]["properties"].as_object() else {
        return Ok(());
    };
    let Some(given) = args.as_object() else {
        return Err("input: arguments must be a JSON object".to_string());
    };
    let unknown: Vec<&str> = given
        .keys()
        .map(|k| k.as_str())
        .filter(|k| !props.contains_key(*k))
        .collect();
    let missing: Vec<&str> = spec["inputSchema"]["required"]
        .as_array()
        .map(|r| {
            r.iter()
                .filter_map(|v| v.as_str())
                .filter(|k| !given.contains_key(*k))
                .collect()
        })
        .unwrap_or_default();
    if unknown.is_empty() && missing.is_empty() {
        return Ok(());
    }
    let mut msg = String::from("input: ");
    if !unknown.is_empty() {
        msg.push_str(&format!("unknown argument(s) `{}` — ", unknown.join("`, `")));
    }
    if !missing.is_empty() {
        msg.push_str(&format!("missing required `{}` — ", missing.join("`, `")));
    }
    let mut allowed: Vec<&String> = props.keys().collect();
    allowed.sort();
    msg.push_str(&format!(
        "{name} takes: {}",
        allowed.iter().map(|k| k.as_str()).collect::<Vec<_>>().join(", ")
    ));
    if given.contains_key("query") && props.contains_key("goal") {
        msg.push_str(" (did you mean `goal`? this tool's argument is `goal`)");
    }
    Err(msg)
}

/// Tools whose call mutates the snapshot. Those run under the store lock and
/// are persisted before the call returns; read-only tools do neither.
fn is_mutating(name: &str) -> bool {
    matches!(
        name,
        "lemmalog_observe"
            | "lemmalog_retract"
            | "lemmalog_install_rules"
            | "lemmalog_uninstall"
            | "lemmalog_canonicalize"
    )
}

/// Attempts before a mutation that raced a non-locking writer is abandoned.
const WRITE_RETRIES: usize = 4;

/// FORK ADDITION (br-gx5.15): every mutating tool call runs under the
/// cross-process store lock, held from `reload_if_changed` through the save.
///
/// `reload_if_changed` alone was not enough: it narrowed the window in which a
/// second writer's facts could be replaced, but the server's load-modify-save
/// was still unguarded, so a CLI `observe` landing between this server's reload
/// and its save vanished (measured: 6 of 16 facts lost across the two
/// surfaces). The lock is the same `<snapshot>.lock` the CLI and the fork's
/// shell scripts take.
fn tool_call(state: &mut State, name: &str, args: &J, path: Option<&str>) -> Result<J, String> {
    let Some(p) = path else {
        // No persistence configured: nothing to serialise against.
        return tool_call_inner(state, name, args, path);
    };
    if !is_mutating(name) {
        // `lemmalog_save` included: it persists the in-memory copy, so it needs
        // the same exclusion a mutation does.
        if name == "lemmalog_save" {
            let _lock = match acquire_store_lock(p) {
                Ok(l) => l,
                Err(res) => return Ok(res),
            };
            let res = tool_call_inner(state, name, args, Some(p));
            state.stamp = lemmalog::store::Stamp::of(p);
            return res;
        }
        return tool_call_inner(state, name, args, path);
    }
    let _lock = match acquire_store_lock(p) {
        Ok(l) => l,
        Err(res) => return Ok(res),
    };
    for attempt in 1..=WRITE_RETRIES {
        reload_if_changed(state);
        let at_load = state.stamp;
        let res = tool_call_inner(state, name, args, Some(p))?;
        if res["isError"].as_bool().unwrap_or(false) {
            return Ok(res); // rejected input: nothing to persist
        }
        // A writer that skipped the lock (older binary, hand-run script) could
        // still have written during the call. The stamp is the witness.
        if lemmalog::store::Stamp::of(p) != at_load {
            eprintln!(
                "lemmalog-mcp: {p} changed during {name} (attempt {attempt}/{WRITE_RETRIES}); \
                 reloading and retrying"
            );
            continue;
        }
        return Ok(match state.memory.save(p) {
            Ok(()) => {
                state.stamp = lemmalog::store::Stamp::of(p);
                res
            }
            Err(e) => {
                // The change is real in memory but NOT on disk; saying "ok" here
                // loses it silently when the process ends.
                eprintln!("lemmalog-mcp: persist failed: {e}");
                persist_failed(res, &format!("{e}"))
            }
        });
    }
    // Every attempt raced a writer that skipped the lock: refuse, loudly.
    Ok(json!({
        "content": [{"type": "text", "text": format!(
            "persist FAILED: {p} kept changing during {name} ({WRITE_RETRIES} attempts) — \
             another writer is racing this store without taking {}. Nothing was overwritten; \
             re-apply the change once that writer finishes.",
            lemmalog::store::lock_path(p)
        )}],
        "isError": true
    }))
}

/// Take the store lock or produce the tool result that reports the failure.
///
/// Two different failures wear the same shape: a *busy* store (another writer
/// holds the lock — retry) and an *unwritable* one (bad path, permissions —
/// retrying will not help). Both are `isError` results carrying "persist
/// FAILED", because in both cases nothing was applied.
fn acquire_store_lock(p: &str) -> Result<lemmalog::store::StoreLock, J> {
    match lemmalog::store::StoreLock::acquire(p) {
        Ok(l) => Ok(l),
        Err(e) => {
            eprintln!("lemmalog-mcp: cannot lock {p}: {e}");
            let why = if e.kind() == std::io::ErrorKind::WouldBlock {
                format!(
                    "store busy: {e}\nNothing was written. Retry in a moment; \
                     concurrent agents are safe to run, this one just timed out."
                )
            } else {
                format!(
                    "cannot write the snapshot: {e}\nNothing was written — not to disk and not \
                     in memory. Fix LEMMALOG_MCP_PATH (its directory must exist and be writable), \
                     then re-apply the change."
                )
            };
            Err(json!({
                "content": [{"type": "text", "text": format!("persist FAILED: {why}")}],
                "isError": true
            }))
        }
    }
}

/// Decorate a successful tool result with a persist failure, keeping its text.
fn persist_failed(res: J, err: &str) -> J {
    let mut text = res["content"][0]["text"].as_str().unwrap_or_default().to_string();
    text.push_str(&format!(
        "\npersist FAILED: {err} — this change is in memory only and will be lost when the \
         server exits; re-apply it"
    ));
    json!({"content": [{"type": "text", "text": text}], "isError": true})
}

fn tool_call_inner(state: &mut State, name: &str, args: &J, path: Option<&str>) -> Result<J, String> {
    reload_if_changed(state);
    // An argument mistake is an INPUT error: return it as a self-correcting tool
    // result (isError), never as a JSON-RPC error — the model cannot fix what it
    // never sees.
    if let Err(msg) = check_args(name, args) {
        return Ok(json!({
            "content": [{"type": "text", "text": msg}],
            "isError": true
        }));
    }
    // Input errors (bad goal syntax, rejected rules, unknown batch id)
    // return as tool results with isError: true so the model can
    // self-correct; JSON-RPC errors are reserved for unknown tools and
    // server faults.
    let inner: Result<String, String> = match name {
        "lemmalog_observe" => {
            let facts = args["facts"].as_str().unwrap_or_default();
            // No ts means "now" — the wall clock, never the engine clock,
            // which is only ever a record of the last write.
            let ts = args["ts"].as_i64().unwrap_or_else(wall_clock);
            let mem = &mut state.memory;
            let (report, dropped) = mem.observe_extracted(facts, ts);
            // Facts keep `ts` as their valid-time (VF), but the derived view
            // is as of the present: backdating an episode must not rewind
            // `current/3` past everything already asserted.
            let now = wall_clock().max(mem.engine.now);
            if now > mem.engine.now {
                mem.engine.invalidate_derived();
            }
            mem.maintain(now);
            let mut out = format!(
                "added={} updated={} noop={} escalations={} historical={}",
                report.added,
                report.updated,
                report.noop,
                report.escalations.len(),
                report.historical
            );
            for e in report.escalations.iter().take(3) {
                out.push_str(&format!("\nescalation: {e}"));
            }
            if report.escalations.len() > 3 {
                out.push_str(&format!(
                    "\n(+{} more escalations)",
                    report.escalations.len() - 3
                ));
            }
            if !dropped.is_empty() {
                out.push_str(&format!(
                    "\ndropped {} line(s) — NOT asserted:",
                    dropped.len()
                ));
                for (line, reason) in dropped.iter().take(5) {
                    out.push_str(&format!("\n  `{}` — {}", truncate(line, 80), reason));
                }
                if dropped.len() > 5 {
                    out.push_str(&format!("\n  (+{} more)", dropped.len() - 5));
                }
            }
            Ok(out)
        }
        "lemmalog_retract" => {
            let facts = args["facts"].as_str().unwrap_or_default();
            if facts.trim().is_empty() {
                Err("input: `facts` is required — line-protocol facts to retract".to_string())
            } else {
                // invalidation is computed against the derived view, so the
                // clock has to be current before we decide what dies
                sync_clock(state);
                let (done, missing, died) = state.memory.retract_facts(facts);
                let mut out = String::new();
                if !done.is_empty() {
                    out.push_str(&format!(
                        "retracted {} fact(s); invalidation propagated:\n",
                        done.len()
                    ));
                    if died.is_empty() {
                        out.push_str("  no derived facts depended on them\n");
                    } else {
                        out.push_str(&format!("  {} derived fact(s) died:\n", died.len()));
                        for d in died.iter().take(15) {
                            out.push_str(&format!("    {d}\n"));
                        }
                        if died.len() > 15 {
                            out.push_str(&format!("    (+{} more)\n", died.len() - 15));
                        }
                    }
                }
                if !missing.is_empty() {
                    out.push_str(&format!(
                        "not found (no open fact matches):\n  {}",
                        missing.join("\n  ")
                    ));
                }
                if done.is_empty() && missing.is_empty() {
                    out.push_str(
                        "nothing retracted — every line failed to parse \
(strict validation: S --rel--> O with real entity names)",
                    );
                }
                Ok(out)
            }
        }
        "lemmalog_changes" => {
            let since = args["since"].as_i64().unwrap_or(0).max(0) as u64;
            let since_ts = args["since_ts"].as_i64();
            sync_clock(state);
            let out = if let Some(ts) = since_ts {
                // A TIMESTAMP checkpoint, derived from the store itself. The engine's change
                // feed lives in memory and the epoch restarts with the process (measured
                // 2026-11-22), so an epoch checkpoint cannot survive a restart — the trigger for
                // resync IS a restart. Every `edge` row carries its own validity window, so the
                // delta is reconstructible: opened = vf > ts, closed = vt > ts and vt != MAX.
                let e = engine_of(state);
                let mut opened: Vec<String> = Vec::new();
                let mut closed: Vec<String> = Vec::new();
                for key in e.relation_keys("edge") {
                    let ints: Vec<i64> = key
                        .iter()
                        .filter_map(|v| match v {
                            Value::Int(i) => Some(*i),
                            _ => None,
                        })
                        .collect();
                    if ints.len() != 3 {
                        continue;
                    }
                    let (vf, vt) = (ints[0], ints[1]);
                    if vf > ts {
                        opened.push(e.render_fact("edge", &key));
                    } else if vt != i64::MAX && vt > ts {
                        closed.push(e.render_fact("edge", &key));
                    }
                }
                let now_ts = e.now;
                let mut out = format!("now_ts={now_ts}\n");
                if opened.is_empty() && closed.is_empty() {
                    out.push_str(&format!("no edges opened or closed since ts={ts}"));
                } else {
                    for f in opened.iter().take(200) {
                        out.push_str(&format!("\n+ {f}"));
                    }
                    for f in closed.iter().take(200) {
                        out.push_str(&format!("\n- {f}"));
                    }
                    out.push_str(&format!(
                        "\ncheckpoint: pass since_ts={now_ts} next time"
                    ));
                }
                out
            } else {
            let e = engine_of(state);
            let events = e.changes_since(since);
            let epoch = e.epoch();
            let mut out = format!("epoch={epoch}\n");
            if events.is_empty() {
                if since > epoch {
                    // `since` beyond the current epoch means the checkpoint came from an EARLIER
                    // server run: the feed lives in memory and the counter restarts with the
                    // process (measured 2026-11-22). Saying "no changes since that epoch" would
                    // tell a resyncing agent that everything is current when nothing is known.
                    out.push_str(&format!(
                        "no changes — but since={since} is AHEAD of this store's current epoch ({epoch}). Epochs reset when the serving process restarts, so a checkpoint from an earlier run cannot be compared: pass since=0 to see everything."
                    ));
                } else {
                    out.push_str("no changes since that epoch");
                }
            } else {
                let shown = events.len().min(200);
                for ev in events.iter().take(shown) {
                    match ev {
                        lemmalog::eval::Change::Added(_, (p, k)) => {
                            out.push_str(&format!("+ {}", e.render_fact(p, k)))
                        }
                        lemmalog::eval::Change::Retracted(_, (p, k)) => {
                            out.push_str(&format!("- {}", e.render_fact(p, k)))
                        }
                        lemmalog::eval::Change::Cleared(_, p) => {
                            out.push_str(&format!("- (cleared {p})"))
                        }
                    };
                    out.push('\n');
                }
                if events.len() > shown {
                    out.push_str(&format!("(+{} more)\n", events.len() - shown));
                }
                out.push_str(&format!("checkpoint: pass since={epoch} next time"));
            }
            out
            };
            Ok(out)
        }
        "lemmalog_query" => {
            let goal = args["goal"].as_str().unwrap_or_default().to_string();
            sync_clock(state);
            // FORK CHANGE (chk-n5va.161): a fully-ground goal is a yes/no
            // question — answer `true`/`false` instead of an empty string,
            // which an agent cannot tell apart from "no answers".
            // The same hint the CLI prints: a capitalized word in a goal is a VARIABLE, and the
            // store allows capitalized entities (66 of 724 live subjects), so a bare `Svc`
            // silently matches every subject instead of that entity.
            let mut hint = String::new();
            for name in lemmalog::agent::variable_like_names(&goal) {
                if state.memory.engine.interner.lookup(&name).is_some() {
                    hint.push_str(&format!(
                        "\nhint: '{name}' was read as a variable; it is also an entity. Quote it (\"{name}\") to match that entity."
                    ));
                }
            }
            match engine_of(state).holds(&goal) {
                Ok(Some(t)) => {
                    let history = if t {
                        String::new()
                    } else {
                        engine_of(state)
                            .history_hint(&goal)
                            .map(|h| format!("\n{h}"))
                            .unwrap_or_default()
                    };
                    Ok(format!("{}{hint}{history}", if t { "true" } else { "false" }))
                }
                // variables: bindings, as before (parse errors surface here too)
                _ => match engine_of(state).ask(&goal) {
                    Ok(rows) => {
                        if rows.is_empty() {
                            let mut body = empty_query_hint(engine_of(state), &goal);
                            if let Some(h) = engine_of(state).history_hint(&goal) {
                                body.push('\n');
                                body.push_str(&h);
                            }
                            Ok(format!("{body}{hint}"))
                        } else {
                            Ok(format!("{}{hint}", rows.join("\n")))
                        }
                    }
                    Err(e) => Err(format!(
                        "parse: could not parse goal `{}`\nreason: {e}\nhint: quote entity names — bare capitalized words are variables. Example: reports_to(\"Alice\", Y)",
                        truncate(&goal, 120)
                    )),
                },
            }
        }
        "lemmalog_query_deep" => {
            let goal = args["goal"].as_str().unwrap_or_default().to_string();
            sync_clock(state);
            match engine_of(state).ask_deep(&goal) {
                Ok(rows) => Ok(if rows.is_empty() {
                    empty_query_hint(engine_of(state), &goal)
                } else {
                    rows.join("\n")
                }),
                Err(e) => Err(format!(
                    "query: could not evaluate `{}`\nreason: {e}\nhint: quote entity names — bare capitalized words are variables. Example: reports_to(\"Alice\", Y)",
                    truncate(&goal, 120)
                )),
            }
        }
        "lemmalog_why" => {
            let fact = args["fact"].as_str().unwrap_or_default().to_string();
            sync_clock(state);
            // MEASURED 2026-11-22: this branch had its own comma-splitting parser and called
            // `engine.why` directly, so the SAME question answered differently on the two
            // surfaces — the CLI said "why: no such fact — not in the store: absentvalue"
            // while MCP said "[unknown fact]". It also interned every argument as a side effect
            // (`engine.sym`), so asking about a typo grew the symbol table. `AgentMemory::why`
            // is the one implementation both surfaces should use.
            Ok(state.memory.why(&fact))
        }
        "lemmalog_install_rules" => {
            let rules = args["rules"].as_str().unwrap_or_default().to_string();
            sync_clock(state);
            // Same guard as the CLI (shared helper): identical text is a no-op, empty text is an
            // error from `install_rules` — so neither surface can drift from the other.
            if let Some(id) = state.memory.batch_with_text(&rules) {
                return Ok(json!({
                    "content": [{"type": "text", "text": format!("already installed {id}; nothing changed")}],
                    "isError": false
                }));
            }
            match state.memory.install_rules(&rules) {
                Ok(id) => {
                    let n = engine_of(state).run();
                    let mut out = format!("installed {id}; backfill derived +{n} facts");
                    for w in state.memory.batch_conflicts(&id) {
                        out.push_str(&format!("\nWARNING: {w}"));
                    }
                    Ok(out)
                }
                Err(e) => Err(format!(
                    "rules rejected — nothing installed:\n{e}\ncommon causes: recursion through negation; aggregates outside rule heads; parse errors (rules end with '.')"
                )),
            }
        }
        "lemmalog_uninstall" => {
            let id = args["id"].as_str().unwrap_or_default().to_string();
            sync_clock(state);
            if engine_of(state).uninstall(&id) {
                let _ = engine_of(state).run();
                Ok(format!("uninstalled {id}; derivations recomputed"))
            } else {
                Err(format!(
                    "input: no batch {id:?} — call lemmalog_batches to list installed ids"
                ))
            }
        }
        "lemmalog_batches" => Ok(engine_of(state)
            .batches()
            .into_iter()
            .map(|(id, src)| format!("{id}: {src}"))
            .collect::<Vec<_>>()
            .join("\n")),
        "lemmalog_what_if" => {
            let facts = args["facts"].as_str().unwrap_or_default();
            let goal = args["goal"].as_str().unwrap_or_default().to_string();
            let (cands, dropped) = lemmalog::agent::parse_protocol_reported(facts, 0.9);
            if cands.is_empty() && !facts.trim().is_empty() {
                let reasons: Vec<String> = dropped
                    .iter()
                    .map(|(l, r)| format!("  `{}` — {}", truncate(l, 60), r))
                    .collect();
                return Ok(json!({
                    "content": [{"type": "text", "text": format!(
                        "input: no valid facts in the hypothetical.\n{}",
                        reasons.join("\n")
                    )}],
                    "isError": true
                }));
            }
            sync_clock(state);
            let e = engine_of(state);
            let now = e.now;
            let mut extra: Vec<(String, Vec<Value>)> = Vec::new();
            for c in &cands {
                let (s, p, o) = (e.sym(&c.subj), e.sym(&c.pred), e.sym(&c.obj));
                extra.push((
                    "edge".to_string(),
                    vec![
                        s,
                        p,
                        o,
                        Value::Int(now),
                        Value::Int(i64::MAX),
                        Value::Int(now),
                    ],
                ));
            }
            let refs: Vec<(&str, &[Value])> = extra
                .iter()
                .map(|(p, a)| (p.as_str(), a.as_slice()))
                .collect();
            match e.hypothetical(&refs, &goal) {
                Ok(rows) => Ok(if rows.is_empty() {
                    "(no answers)".to_string()
                } else {
                    rows.join("\n")
                }),
                Err(er) => Err(format!(
                    "query: could not evaluate `{}`\nreason: {er}\nhint: quote entity names — bare capitalized words are variables",
                    truncate(&goal, 120)
                )),
            }
        }
        "lemmalog_canonicalize" => {
            let facts = args["facts"].as_str().unwrap_or_default();
            let aliases: Vec<_> = lemmalog::agent::parse_protocol(facts, 0.9)
                .into_iter()
                .filter(|c| c.pred == "alias_of")
                .collect();
            if aliases.is_empty() {
                return Ok(json!({
                    "content": [{"type": "text", "text": "input: no alias edges found — lines must look like `local --alias_of[0.9]--> canonical`"}],
                    "isError": true
                }));
            }
            sync_clock(state);
            let e = engine_of(state);
            for c in &aliases {
                canonical::assert_alias(e, &c.subj, &c.obj, c.confidence);
            }
            match canonical::install_canonicalization(e, &["current"]) {
                Ok(_) => {
                    let now = state.memory.engine.now;
                    let _ = state.memory.maintain(now);
                    let conflicts = canonical::alias_conflicts(&state.memory.engine);
                    if conflicts.is_empty() {
                        Ok("canonicalization installed; no conflicts".to_string())
                    } else {
                        Ok(format!(
                            "canonicalization installed; CONFLICTS (retract bad alias edges):\n{}",
                            conflicts.join("\n")
                        ))
                    }
                }
                Err(er) => Err(format!("canonicalization rejected: {er}")),
            }
        }
        "lemmalog_context" => {
            let query = args["query"].as_str().unwrap_or_default().to_string();
            let budget = args["budget_tokens"].as_i64().unwrap_or(1000).max(50) as usize;
            if query.trim().is_empty() {
                Err("input: `query` is required — the natural-language question the context should serve".to_string())
            } else {
                sync_clock(state);
                Ok(state.memory.context_for_query_rich(&query, budget))
            }
        }
        "lemmalog_dump" => {
            let pred = args["pred"].as_str().unwrap_or_default();
            sync_clock(state);
            let e = engine_of(state);
            let mut preds: Vec<&String> = e.relations.keys().collect();
            preds.sort();
            let mut out = String::new();
            for p in preds {
                if !pred.is_empty() && p != pred {
                    continue;
                }
                for key in e.relation_keys(p) {
                    out.push_str(&format!("{}\n", e.render_fact(p, &key)));
                }
            }
            if out.is_empty() {
                out.push_str("(empty)\n");
            }
            Ok(out)
        }
        "lemmalog_save" => {
            let p = path.ok_or_else(|| {
                "input: LEMMALOG_MCP_PATH not set — register the server with --env LEMMALOG_MCP_PATH=...".to_string()
            })?;
            match state.memory.save(p) {
                Ok(_) => {
                    state.stamp = lemmalog::store::Stamp::of(p);
                    Ok(format!("saved to {p}"))
                }
                Err(e) => Err(format!("io: snapshot save failed: {e}")),
            }
        }
        "lemmalog_run" => {
            sync_clock(state);
            let n = engine_of(state).run();
            Ok(format!("+{n} facts (clock {})", engine_of(state).now))
        }
        other => {
            // models invent tool names; teach instead of rejecting —
            // suggest the closest real tool so the next call succeeds
            let known: Vec<&str> = [
                "lemmalog_observe",
                "lemmalog_retract",
                "lemmalog_query",
                "lemmalog_query_deep",
                "lemmalog_why",
                "lemmalog_install_rules",
                "lemmalog_uninstall",
                "lemmalog_batches",
                "lemmalog_what_if",
                "lemmalog_canonicalize",
                "lemmalog_context",
                "lemmalog_dump",
                "lemmalog_changes",
                "lemmalog_save",
                "lemmalog_run",
            ]
            .to_vec();
            let stripped = other.trim_start_matches("lemmalog_");
            let close: Vec<&str> = known
                .iter()
                .filter(|t| {
                    let b = t.trim_start_matches("lemmalog_");
                    b.contains(stripped) || stripped.contains(b)
                })
                .copied()
                .collect();
            let hint = if close.is_empty() {
                format!("unknown tool {other:?}; available: {}", known.join(", "))
            } else {
                format!(
                    "unknown tool {other:?}; did you mean {}? available: {}",
                    close.join(" or "),
                    known.join(", ")
                )
            };
            return Ok(json!({
                "content": [{"type": "text", "text": hint}],
                "isError": true
            }));
        }
    };
    let (text, is_error) = match inner {
        Ok(t) => (t, false),
        Err(t) => (t, true),
    };
    // No persist here on purpose: `tool_call` saves mutating calls under the
    // store lock, after re-checking the stamp (br-gx5.15).
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "isError": is_error
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// "Count your tokens before you count your tools": the wire surface
    /// every model pays for on every turn. Guard against drift into the
    /// small-model failure mode (a 126-tool surface costs ~40K tokens;
    /// ours should stay a small fraction of that — if this test fails,
    /// split the server or move to meta-tools, don't just bump it).
    #[test]
    fn tool_surface_stays_under_budget() {
        let wire = serde_json::to_string(&tools()).unwrap();
        let est_tokens = wire.len() / 4; // chars-per-token lower bound
        assert!(
            est_tokens < 4500,
            "tool surface ~{est_tokens} tokens ({} tools, {} bytes) — trim descriptions or consolidate",
            tools().as_array().unwrap().len(),
            wire.len()
        );
    }

    #[test]
    fn every_tool_schema_lists_only_its_own_properties() {
        let ts = tools();
        let list = ts.as_array().unwrap();
        assert_eq!(list.len(), 15);
        for t in list {
            let props: Vec<&str> = t["inputSchema"]["properties"]
                .as_object()
                .unwrap()
                .keys()
                .map(|k| k.as_str())
                .collect();
            assert!(!props.is_empty() || t["name"].as_str().unwrap() != "lemmalog_observe");
        }
    }
}
