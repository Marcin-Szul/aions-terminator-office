//! Tool revolver: one tool an LLM agent calls with one sentence of what it needs. Deterministic rules (no model)
//! pick the chambers; their steps (agent tools via a callback, native Linux commands, scripts from one directory)
//! run in parallel without a shell, and the agent gets one fresh, timestamped report: what ran, in which order, how
//! long, with what result, and a run id. Chambers live in a JSON file (AIONS_REVOLVER_CONFIG, re-read on every
//! call), so new commands and scripts are added without a rebuild and without retraining the model.
//!
//! State in git: a snapshotter writes slow-to-ask state into files of a git repo (AIONS_STATE_GIT_DIR) and commits
//! only when something changed. `state` steps read those files (microseconds) and get "what changed since this
//! chamber last fired" from git; a stale or missing snapshot falls back to the live tool.
//! Auto: chamber `auto_triggers` let the host fire the revolver itself before the model answers.
//!
//! Why: with ~110 tools offered, a local 35B MoE model often answered status questions from its own chat history
//! instead of calling a tool. One tool plus a deterministic gate fixed it in our measurements.
//!
//! Safety: a step is "read" (default) or "write". The revolver runs ONLY read steps; write steps are reported as
//! "needs approval" and never run. Commands run without a shell, with a minimal environment, a timeout and capped
//! output. Scripts must be plain file names inside AIONS_REVOLVER_SCRIPTS (no paths, no dot files).

use serde::Deserialize;
use serde_json::{json, Value};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const REVOLVER_TOOL: &str = "revolver";
pub const ENV_CONFIG: &str = "AIONS_REVOLVER_CONFIG";
pub const ENV_SCRIPTS: &str = "AIONS_REVOLVER_SCRIPTS";
pub const ENV_LOG: &str = "AIONS_REVOLVER_LOG";
pub const ENV_AUTO: &str = "AIONS_REVOLVER_AUTO";
pub const ENV_STATE_DIR: &str = "AIONS_STATE_GIT_DIR";
pub const ENV_STATE_INTERVAL: &str = "AIONS_STATE_GIT_INTERVAL_S";
pub const ENV_STATE_MAX_AGE: &str = "AIONS_STATE_GIT_MAX_AGE_S";
const OUT_CAP: usize = 8 * 1024;
const PACK_CAP: usize = 48 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub chambers: Vec<Chamber>,
    /// What the state snapshotter writes into the git repo, one file each.
    #[serde(default)]
    pub snapshot: Vec<SnapItem>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SnapItem {
    pub file: String,
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub args: Option<Value>,
    #[serde(default)]
    pub exec: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Chamber {
    pub name: String,
    #[serde(default)]
    pub triggers: Vec<String>,
    /// Loaded on every call (e.g. TIME).
    #[serde(default)]
    pub always: bool,
    /// Other chambers this one loads (e.g. BRIEFING -> STATUS, MAIL, CALENDAR, TASKS).
    #[serde(default)]
    pub expands: Vec<String>,
    /// Stricter words: the host fires this chamber by itself, before the model answers. Empty = never automatic.
    #[serde(default)]
    pub auto_triggers: Vec<String>,
    #[serde(default)]
    pub steps: Vec<Step>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Step {
    /// An agent tool by its offered name, with `args` (string values may use {today} {today_plus_7d} {date_minus_42d}).
    #[serde(default)]
    pub tool: Option<String>,
    #[serde(default)]
    pub args: Option<Value>,
    /// A native command: argv, no shell. argv[0] absolute or a bare name looked up in PATH.
    #[serde(default)]
    pub exec: Option<Vec<String>>,
    /// A script file name inside AIONS_REVOLVER_SCRIPTS, with `script_args`.
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub script_args: Vec<String>,
    /// A file of the state git repo (plain name), with the live tool to use when the snapshot is missing or stale.
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub fallback_tool: Option<String>,
    /// "read" (default, the revolver may run it) or "write" (needs approval, never run here).
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub timeout_s: Option<u64>,
    #[serde(default)]
    pub label: Option<String>,
}

/// What one planned step will do.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Tool { name: String, args: Value },
    Exec { argv: Vec<String> },
    Script { name: String, args: Vec<String> },
    State { file: String, fallback_tool: Option<String> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Planned {
    pub chamber: String,
    pub label: String,
    pub action: Action,
    pub write: bool,
    pub timeout: Duration,
}

/// One step after it ran (or was held back).
#[derive(Debug, Clone)]
pub struct Fired {
    pub chamber: String,
    pub label: String,
    pub kind: &'static str,
    pub ok: bool,
    pub output: String,
    pub ms: u128,
}

/// Built-in chambers, used when AIONS_REVOLVER_CONFIG is unset or unreadable. The same JSON format as the file.
pub const DEFAULT_CONFIG: &str = r#"{
  "chambers": [
    { "name": "TIME", "always": true, "steps": [ { "tool": "now" } ] },
    { "name": "STATUS",
      "triggers": ["status", "stan ", "stanu", "kontekst", "context", "cbms", "archiw", "checkpoint", " l2", " l3", "pamiec", "memory", "kompakc"],
      "auto_triggers": ["status", "stan systemu", "cbms", "archiw", "kontekst", "checkpoint"],
      "steps": [ { "state": "cbms.json", "fallback_tool": "aions-cbms-context_cbms_ctx_status", "label": "CBMS status" },
                 { "state": "tle.txt", "fallback_tool": "tle_status", "label": "TLE tasks" } ] },
    { "name": "TEAM",
      "triggers": ["zespol", "team", "agent", "fleet", "flot", "deleg", "gravi", "codex", "kodeks", "konsil", "consigliere", "kto jest", "online"],
      "auto_triggers": ["zespol", "agenci", "agentow", "kto jest online", "fleet", "flota", "delegac"],
      "steps": [ { "state": "fleet.txt", "fallback_tool": "get_fleet_status", "label": "fleet" },
                 { "state": "tle.txt", "fallback_tool": "tle_status", "label": "TLE tasks" } ] },
    { "name": "MAIL",
      "triggers": ["mail", "poczt", "skrzynk", "outlook", "gmail", "inbox", "flag", "wiadomosc", "wiadomosci"],
      "auto_triggers": ["mail", "poczt", "skrzynk", "outlook", "gmail", "inbox", "flagow"],
      "steps": [
        { "tool": "m365-office_list-mail-messages", "label": "Outlook flagged (6 weeks)",
          "args": { "filter": "receivedDateTime ge {date_minus_42d}T00:00:00Z and flag/flagStatus eq 'flagged'",
                    "select": "id,subject,from,receivedDateTime,flag,bodyPreview", "orderby": "receivedDateTime desc", "top": 15 } },
        { "tool": "aions-connectors_gmail_list", "args": { "limit": 10 } } ] },
    { "name": "CALENDAR",
      "triggers": ["kalendarz", "calendar", "spotkan", "meeting", "termin", "wizyt", "appointment", "plan dnia", "dzis", "jutro", "tydzien", "tygodni", "zajecia", "lekcj", "wyklad"],
      "auto_triggers": ["kalendarz", "calendar", "spotkan", "meeting", "plan dnia", "wizyt"],
      "steps": [
        { "tool": "m365-office_get-calendar-view", "label": "Outlook calendar (7 days)",
          "args": { "startDateTime": "{today}T00:00:00Z", "endDateTime": "{today_plus_7d}T23:59:59Z", "top": 20 } },
        { "tool": "aions-connectors_calendar_list", "args": { "limit": 10 } } ] },
    { "name": "TASKS", "triggers": ["zadani", "zadan", "asana", "task", "todo", "do zrobienia", "zlecen"],
      "auto_triggers": ["asana", "moje zadania", "do zrobienia"],
      "steps": [ { "tool": "aions-asana_asana_search_tasks", "args": { "limit": 15 } } ] },
    { "name": "LINUX",
      "triggers": ["linux", "system", "serwer", "server", "maszyn", "usług", "uslug", "service", "dysk", "disk", "miejsc", "pamiec ram", " ram", "procesor", "cpu", "obciazen", "load", "uptime", "log", "dziennik", "journal", "vm160"],
      "auto_triggers": ["uslug", "dysk", "serwer", "maszyn", "obciazen", "uptime", "journal", "vm160"],
      "steps": [
        { "label": "agent services", "exec": ["systemctl", "--user", "is-active", "agent-host.service", "agent-chat-bot.service", "agent-memory-watch.service"] },
        { "label": "disk", "exec": ["df", "-h", "-x", "tmpfs", "-x", "devtmpfs"] },
        { "label": "memory", "exec": ["free", "-h"] },
        { "label": "uptime and load", "exec": ["uptime"] },
        { "label": "agent host log (last 15)", "exec": ["journalctl", "--user", "-u", "agent-host.service", "-n", "15", "--no-pager", "-o", "short-iso"] } ] },
    { "name": "BRIEFING",
      "triggers": ["briefing", "biuro", "office", "poranne", "poranny", "raport", "przeglad", "co nowego", "co slychac", "podsumowan"],
      "auto_triggers": ["briefing", "biuro", "poranne", "poranny", "co nowego"],
      "expands": ["STATUS", "MAIL", "CALENDAR", "TASKS"] }
  ],
  "snapshot": [
    { "file": "cbms.json", "tool": "aions-cbms-context_cbms_ctx_status" },
    { "file": "tle.txt", "tool": "tle_status" },
    { "file": "fleet.txt", "tool": "get_fleet_status" },
    { "file": "services.txt", "exec": ["systemctl", "--user", "is-active", "agent-host.service", "agent-chat-bot.service", "agent-memory-watch.service", "agent-llm-proxy.service"] }
  ]
}"#;

/// The tool description the model sees. Short on purpose.
/// The tool definition to offer the model (name, description, JSON schema).
pub fn definition() -> Value {
    json!({
        "name": REVOLVER_TOOL,
        "description": "FIRST CHOICE for anything about the current state: status, team/agents, mail, calendar, tasks, \
                      morning office/briefing, time, and the Linux machine (services, disk, memory, load, logs). Give \
                      one sentence of what you need (any language). It picks the right read-only tools, commands and \
                      scripts itself, runs them all at once and returns fresh, timestamped results: what ran, in which \
                      order, how long, with what result. Never answer such questions from memory — call this."
,
        "input_schema": {
            "type": "object",
            "properties": { "need": { "type": "string", "description": "What you need to know, in one sentence." } },
            "required": ["need"]
        }
    })
}

/// Chambers from AIONS_REVOLVER_CONFIG (re-read every call, so edits apply at once), else the built-in ones. A broken
/// file never disables the revolver: the built-in chambers run and the report says what was wrong.
pub fn load_config() -> (Config, Option<String>) {
    let builtin = || serde_json::from_str::<Config>(DEFAULT_CONFIG).expect("built-in revolver config");
    match std::env::var(ENV_CONFIG) {
        Ok(p) if !p.trim().is_empty() => match std::fs::read_to_string(&p) {
            Ok(text) => match serde_json::from_str::<Config>(&text) {
                Ok(c) => (c, None),
                Err(e) => (builtin(), Some(format!("config {p} is not valid ({e}); built-in chambers used"))),
            },
            Err(e) => (builtin(), Some(format!("config {p} unreadable ({e}); built-in chambers used"))),
        },
        _ => (builtin(), None),
    }
}

/// Lowercase and fold Polish letters so "Pocztę", "poczte" and "POCZTA" hit the same stem.
pub fn fold(s: &str) -> String {
    s.to_lowercase()
        .chars()
        .map(|c| match c {
            'ą' => 'a',
            'ć' => 'c',
            'ę' => 'e',
            'ł' => 'l',
            'ń' => 'n',
            'ó' => 'o',
            'ś' => 's',
            'ź' | 'ż' => 'z',
            c => c,
        })
        .collect()
}

/// Which chambers a request loads, in config order: `always` ones, every chamber with a matching trigger, and what
/// those expand to.
pub fn chambers_for(cfg: &Config, need: &str) -> Vec<String> {
    let t = format!(" {} ", fold(need));
    let mut want: Vec<String> = Vec::new();
    let add = |n: &str, want: &mut Vec<String>| {
        if !want.iter().any(|w| w == n) {
            want.push(n.to_string());
        }
    };
    for c in &cfg.chambers {
        let hit = c.always || c.triggers.iter().any(|s| t.contains(&fold(s)));
        if hit {
            add(&c.name, &mut want);
            for e in &c.expands {
                add(e, &mut want);
            }
        }
    }
    // config order, not hit order
    cfg.chambers.iter().map(|c| c.name.clone()).filter(|n| want.contains(n)).collect()
}

/// `YYYY-MM-DD` of `secs` (UTC).
fn ymd(secs: i64) -> String {
    let (y, m, d, _, _, _) = crate::clock::civil(secs);
    format!("{y:04}-{m:02}-{d:02}")
}

fn fill(v: &Value, now: i64) -> Value {
    match v {
        Value::String(s) => Value::String(
            s.replace("{today}", &ymd(now))
                .replace("{today_plus_7d}", &ymd(now + 7 * 86_400))
                .replace("{date_minus_42d}", &ymd(now - 42 * 86_400)),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| fill(x, now)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), fill(x, now))).collect()),
        x => x.clone(),
    }
}

/// The steps for the chosen chambers, without duplicates (same tool + args, or same command, runs once).
pub fn plan(cfg: &Config, chambers: &[String], now: i64) -> Vec<Planned> {
    let mut out: Vec<Planned> = Vec::new();
    for c in cfg.chambers.iter().filter(|c| chambers.contains(&c.name)) {
        for s in &c.steps {
            let action = if let Some(t) = &s.tool {
                Action::Tool { name: t.clone(), args: fill(s.args.as_ref().unwrap_or(&json!({})), now) }
            } else if let Some(argv) = &s.exec {
                if argv.is_empty() {
                    continue;
                }
                Action::Exec { argv: argv.clone() }
            } else if let Some(name) = &s.script {
                Action::Script { name: name.clone(), args: s.script_args.clone() }
            } else if let Some(file) = &s.state {
                Action::State { file: file.clone(), fallback_tool: s.fallback_tool.clone() }
            } else {
                continue;
            };
            if out.iter().any(|p| p.action == action) {
                continue;
            }
            let label = s.label.clone().unwrap_or_else(|| match &action {
                Action::Tool { name, .. } => name.clone(),
                Action::Exec { argv } => argv.join(" "),
                Action::Script { name, .. } => format!("script {name}"),
                Action::State { file, .. } => format!("state {file}"),
            });
            out.push(Planned {
                chamber: c.name.clone(),
                label,
                action,
                write: s.mode.as_deref().is_some_and(|m| m.eq_ignore_ascii_case("write")),
                timeout: Duration::from_secs(s.timeout_s.unwrap_or(20).clamp(1, 120)),
            });
        }
    }
    out
}

fn cap(mut s: String) -> String {
    if s.len() > OUT_CAP {
        let mut end = OUT_CAP;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n[output cut at 8 KB]");
    }
    s
}

/// argv[0] as given if it has a slash, else the first executable file of that name in PATH.
pub fn resolve(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        return Path::new(cmd).is_file().then(|| PathBuf::from(cmd));
    }
    let path = std::env::var("PATH").unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    path.split(':').map(|d| Path::new(d).join(cmd)).find(|p| p.is_file())
}

/// A script name must be a plain file name: no slash, no leading dot, only [A-Za-z0-9._-].
pub fn script_path(dir: Option<&str>, name: &str) -> Result<PathBuf, String> {
    let dir = dir.filter(|d| !d.trim().is_empty()).ok_or_else(|| format!("scripts are off ({ENV_SCRIPTS} not set)"))?;
    let ok = !name.is_empty()
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    if !ok {
        return Err(format!("script name {name:?} is not a plain file name"));
    }
    let p = Path::new(dir).join(name);
    if !p.is_file() {
        return Err(format!("script {name} not found in the scripts directory"));
    }
    Ok(p)
}

/// Run a program without a shell: minimal environment, stdin closed, output read on threads, killed at the timeout.
pub fn run_native(program: &Path, args: &[String], timeout: Duration) -> (bool, String) {
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(program);
    cmd.args(args).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    for k in ["PATH", "HOME", "USER", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
        if let Ok(v) = std::env::var(k) {
            cmd.env(k, v);
        }
    }
    cmd.env("LANG", "C.UTF-8").env("SYSTEMD_COLORS", "0");
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return (false, format!("cannot start: {e}")),
    };
    let read_all = |r: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut r) = r {
                let _ = r.by_ref().take((OUT_CAP * 2) as u64).read_to_end(&mut buf);
            }
            String::from_utf8_lossy(&buf).into_owned()
        })
    };
    let out_t = read_all(child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let err_t = read_all(child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>));
    let t0 = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if t0.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => break None,
        }
    };
    let out = out_t.join().unwrap_or_default();
    let err = err_t.join().unwrap_or_default();
    let mut text = out.trim_end().to_string();
    if !err.trim().is_empty() {
        text.push_str(&format!("\n[stderr] {}", err.trim_end()));
    }
    match status {
        Some(st) => {
            // `systemctl is-active` exits 3 when a unit is inactive: still a real, readable answer.
            let ok = st.success();
            if !ok {
                text.push_str(&format!("\n[exit {}]", st.code().map(|c| c.to_string()).unwrap_or_else(|| "signal".into())));
            }
            (ok, cap(text))
        }
        None => (false, cap(format!("{text}\n[killed after {} s]", timeout.as_secs()))),
    }
}

/// Runs one Exec/Script step (the caller runs Tool steps through its own tool path).
pub fn run_step_native(p: &Planned) -> Fired {
    let t = Instant::now();
    let (kind, ok, output) = match &p.action {
        Action::Exec { argv } => match resolve(&argv[0]) {
            Some(prog) => {
                let (ok, o) = run_native(&prog, &argv[1..], p.timeout);
                ("command", ok, o)
            }
            None => ("command", false, format!("command {} not found", argv[0])),
        },
        Action::Script { name, args } => match script_path(std::env::var(ENV_SCRIPTS).ok().as_deref(), name) {
            Ok(path) => {
                let (ok, o) = run_native(&path, args, p.timeout);
                ("script", ok, o)
            }
            Err(e) => ("script", false, e),
        },
        Action::Tool { .. } | Action::State { .. } => ("tool", false, "internal: runs through the tool path".into()),
    };
    Fired { chamber: p.chamber.clone(), label: p.label.clone(), kind, ok, output, ms: t.elapsed().as_millis() }
}

/// Appends one line per run to AIONS_REVOLVER_LOG (if set). Never fails the call.
pub fn log_run(run_id: &str, now: i64, need: &str, chambers: &[String], fired: &[Fired], total_ms: u128) {
    let Ok(p) = std::env::var(ENV_LOG) else { return };
    if p.trim().is_empty() {
        return;
    }
    let line = json!({
        "run_id": run_id, "ts": now, "uk": crate::clock::uk_stamp(now), "need": need,
        "chambers": chambers, "ms": total_ms,
        "steps": fired.iter().map(|f| json!({"chamber": f.chamber, "label": f.label, "kind": f.kind, "ok": f.ok, "ms": f.ms})).collect::<Vec<_>>()
    });
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&p) {
        let _ = writeln!(f, "{line}");
    }
}

/// The one report the model reads: what ran in order, kind, time, result, then each output.
#[allow(clippy::too_many_arguments)]
pub fn render(run_id: &str, need: &str, chambers: &[String], fired: &[Fired], note: Option<&str>, now: i64, total_ms: u128) -> String {
    let mut s = format!(
        "REVOLVER {run_id} [{}] need: {}\nchambers: {} | {} steps in {} ms (parallel, fresh)\n",
        crate::clock::uk_stamp(now),
        need.trim(),
        chambers.join(", "),
        fired.len(),
        total_ms
    );
    if let Some(n) = note {
        s.push_str(&format!("note: {n}\n"));
    }
    s.push_str("\nRUN ORDER:\n");
    for (i, f) in fired.iter().enumerate() {
        let state = if f.ok { "ok" } else if f.kind == "held" { "NOT RUN" } else { "FAILED" };
        s.push_str(&format!("{}. [{}] {} {} — {state}, {} ms\n", i + 1, f.chamber, f.kind, f.label, f.ms));
    }
    for (i, f) in fired.iter().enumerate() {
        s.push_str(&format!("\n### {}. {}\n{}\n", i + 1, f.label, f.output.trim()));
    }
    s.push_str(&format!(
        "\nThis report is archived with your session (search: {run_id}). Answer from it: say the time, what \
         changed since your earlier answer if any, and which tools/commands ran. If something FAILED or was NOT RUN, \
         say so plainly. For anything not covered, call the specific tool yourself."
    ));
    if s.len() > PACK_CAP {
        let mut end = PACK_CAP;
        while !s.is_char_boundary(end) {
            end -= 1;
        }
        s.truncate(end);
        s.push_str("\n[revolver report cut at 48 KB]");
    }
    s
}

/// The user's own words: agent relay boilerplate cut off.
pub fn owner_text(user: &str) -> &str {
    match user.find("\n(Wiadomość od agenta") {
        Some(i) => &user[..i],
        None => user,
    }
}

/// Chambers the Terminator fires by itself (stricter `auto_triggers`); TIME is added when any fires. Off when
/// AIONS_REVOLVER_AUTO=0.
pub fn auto_chambers(cfg: &Config, user: &str) -> Vec<String> {
    if std::env::var(ENV_AUTO).is_ok_and(|v| v.trim() == "0") {
        return Vec::new();
    }
    let t = format!(" {} ", fold(owner_text(user)));
    let mut want: Vec<String> = Vec::new();
    for c in &cfg.chambers {
        if c.auto_triggers.iter().any(|s| t.contains(&fold(s))) {
            for n in std::iter::once(&c.name).chain(c.expands.iter()) {
                if !want.contains(n) {
                    want.push(n.clone());
                }
            }
        }
    }
    if want.is_empty() {
        return want;
    }
    cfg.chambers.iter().map(|c| c.name.clone()).filter(|n| n == "TIME" || want.contains(n)).collect()
}

fn plain_name(name: &str) -> bool {
    !name.is_empty() && !name.starts_with('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn git(dir: &Path, args: &[&str]) -> (bool, String) {
    match resolve("git") {
        Some(g) => {
            let mut a: Vec<String> = vec!["-C".into(), dir.display().to_string()];
            a.extend(args.iter().map(|s| s.to_string()));
            run_native(&g, &a, Duration::from_secs(10))
        }
        None => (false, "git not found".into()),
    }
}

fn last_fired() -> &'static std::sync::Mutex<std::collections::HashMap<String, i64>> {
    static L: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, i64>>> = std::sync::OnceLock::new();
    L.get_or_init(Default::default)
}

/// Reads one snapshot file: content, its age, and the git diff since this file was last read by the revolver.
/// Err = use the live fallback (no repo, file missing, or older than AIONS_STATE_GIT_MAX_AGE_S, default 120 s).
pub fn read_state(file: &str, now: i64) -> Result<String, String> {
    let dir = std::env::var(ENV_STATE_DIR).ok().filter(|d| !d.trim().is_empty()).ok_or("state repo off")?;
    if !plain_name(file) {
        return Err(format!("state file {file:?} is not a plain name"));
    }
    let dir = PathBuf::from(dir);
    let content = std::fs::read_to_string(dir.join(file)).map_err(|e| format!("state {file}: {e}"))?;
    let (ok, ct) = git(&dir, &["log", "-1", "--format=%ct", "--", file]);
    let committed: i64 = if ok { ct.trim().parse().unwrap_or(0) } else { 0 };
    let checked: i64 = std::fs::read_to_string(dir.join(".checked_at")).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(committed);
    let max_age: i64 = std::env::var(ENV_STATE_MAX_AGE).ok().and_then(|s| s.parse().ok()).unwrap_or(120);
    if checked <= 0 || now - checked > max_age {
        return Err(format!("snapshot is {} s old (max {max_age})", now - checked));
    }
    let prev = last_fired().lock().ok().and_then(|mut m| m.insert(file.to_string(), now));
    let diff = match prev {
        Some(p) => {
            let (_, old) = git(&dir, &["rev-list", "-1", &format!("--before=@{p}"), "HEAD"]);
            let old = old.trim().to_string();
            if old.is_empty() {
                "no earlier snapshot".to_string()
            } else {
                let (_, d) = git(&dir, &["diff", "--unified=0", "--no-color", &old, "HEAD", "--", file]);
                let d: String = d.lines().filter(|l| (l.starts_with('+') || l.starts_with('-')) && !l.starts_with("+++") && !l.starts_with("---")).collect::<Vec<_>>().join("\n");
                if d.is_empty() { "no change".to_string() } else { cap(d) }
            }
        }
        None => "first read since the Terminator started".to_string(),
    };
    let since = prev.map(|p| crate::clock::uk_stamp(p)).unwrap_or_else(|| "-".into());
    Ok(cap(format!(
        "[state from git, checked {} s ago, last change {} s ago]\n{}\n[changes since your previous check ({since})]:\n{diff}",
        now - checked,
        now - committed.max(0),
        content.trim()
    )))
}

/// Writes one snapshot: files that changed are rewritten, a commit is made only when git sees a change, and
/// `.checked_at` (untracked) records the time of this check. Creates the repo on first use.
pub fn write_snapshot(dir: &Path, files: &[(String, String)], now: i64) -> Result<bool, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir state repo: {e}"))?;
    if !dir.join(".git").exists() {
        let (ok, o) = git(dir, &["init", "-q"]);
        if !ok {
            return Err(format!("git init: {o}"));
        }
        let _ = git(dir, &["config", "user.name", "state snapshotter"]);
        let _ = git(dir, &["config", "user.email", "state@aions.local"]);
        let _ = std::fs::write(dir.join(".gitignore"), ".checked_at\n");
    }
    for (name, text) in files {
        if !plain_name(name) {
            continue;
        }
        let p = dir.join(name);
        if std::fs::read_to_string(&p).ok().as_deref() != Some(text.as_str()) {
            let tmp = dir.join(format!(".{name}.tmp"));
            std::fs::write(&tmp, text).map_err(|e| format!("write {name}: {e}"))?;
            std::fs::rename(&tmp, &p).map_err(|e| format!("rename {name}: {e}"))?;
        }
    }
    let _ = std::fs::write(dir.join(".checked_at"), now.to_string());
    let (_, st) = git(dir, &["status", "--porcelain"]);
    if st.trim().is_empty() {
        return Ok(false);
    }
    let (ok, o) = git(dir, &["add", "-A"]);
    if !ok {
        return Err(format!("git add: {o}"));
    }
    let msg = format!("state {}", crate::clock::uk_stamp(now));
    let (ok, o) = git(dir, &["commit", "-q", "-m", &msg]);
    if !ok {
        return Err(format!("git commit: {o}"));
    }
    Ok(true)
}

/// Volatile numbers (timestamps, latencies) would make every snapshot a commit; drop them from JSON state.
pub fn stable_json(text: &str) -> String {
    fn strip(v: &mut Value) {
        match v {
            Value::Object(o) => {
                o.retain(|k, _| !matches!(k.as_str(), "measured_at" | "latency_ms" | "at" | "updated" | "last_successful_checkpoint"));
                for x in o.values_mut() {
                    strip(x);
                }
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    match serde_json::from_str::<Value>(text) {
        Ok(mut v) => {
            strip(&mut v);
            serde_json::to_string_pretty(&v).unwrap_or_else(|_| text.to_string()) + "\n"
        }
        Err(_) => text.trim_end().to_string() + "\n",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        serde_json::from_str(DEFAULT_CONFIG).unwrap()
    }

    #[test]
    fn rev_builtin_config_parses_and_routes() {
        let c = cfg();
        assert_eq!(chambers_for(&c, "podaj STATUS"), vec!["TIME", "STATUS"]);
        assert_eq!(chambers_for(&c, "Sprawdź pocztę i kalendarz na jutro"), vec!["TIME", "MAIL", "CALENDAR"]);
        assert_eq!(chambers_for(&c, "poranne biuro"), vec!["TIME", "STATUS", "MAIL", "CALENDAR", "TASKS", "BRIEFING"]);
        assert_eq!(chambers_for(&c, "kto z agentów jest online?"), vec!["TIME", "TEAM"]);
        assert_eq!(chambers_for(&c, "która godzina"), vec!["TIME"]);
        assert_eq!(chambers_for(&c, "ile miejsca na dysku i czy chodzą usługi"), vec!["TIME", "LINUX"]);
    }

    #[test]
    fn rev_plan_templates_dedups_and_marks_writes() {
        let now = 1_797_080_233; // Sat 2026-12-12 12:57 UTC
        let c = cfg();
        let p = plan(&c, &["TIME".into(), "STATUS".into(), "TEAM".into(), "MAIL".into(), "CALENDAR".into()], now);
        let tle = p.iter().filter(|x| matches!(&x.action, Action::State { file, .. } if file == "tle.txt")).count();
        assert_eq!(tle, 1, "deduped");
        let mail = p.iter().find(|x| x.label.starts_with("Outlook flagged")).unwrap();
        let Action::Tool { args, .. } = &mail.action else { panic!() };
        assert_eq!(args["filter"], "receivedDateTime ge 2026-10-31T00:00:00Z and flag/flagStatus eq 'flagged'");
        let cal = p.iter().find(|x| x.label.starts_with("Outlook calendar")).unwrap();
        let Action::Tool { args, .. } = &cal.action else { panic!() };
        assert_eq!((args["startDateTime"].as_str().unwrap(), args["endDateTime"].as_str().unwrap()), ("2026-12-12T00:00:00Z", "2026-12-19T23:59:59Z"));
        let w: Config = serde_json::from_str(r#"{"chambers":[{"name":"X","always":true,"steps":[{"exec":["true"],"mode":"write"},{"exec":["true"]}]}]}"#).unwrap();
        let pw = plan(&w, &["X".into()], now);
        assert_eq!(pw.len(), 1, "same command twice runs once");
        assert!(pw[0].write, "write flag kept");
    }

    #[test]
    fn rev_native_runs_without_shell_and_times_out() {
        let p = Planned { chamber: "LINUX".into(), label: "echo".into(), action: Action::Exec { argv: vec!["echo".into(), "a;b $(x)".into()] }, write: false, timeout: Duration::from_secs(5) };
        let f = run_step_native(&p);
        assert!(f.ok && f.output == "a;b $(x)", "no shell: {:?}", f.output);
        let slow = Planned { action: Action::Exec { argv: vec!["sleep".into(), "5".into()] }, timeout: Duration::from_secs(1), ..p.clone() };
        let t = Instant::now();
        let f = run_step_native(&slow);
        assert!(!f.ok && f.output.contains("[killed after 1 s]") && t.elapsed() < Duration::from_secs(3));
        let missing = Planned { action: Action::Exec { argv: vec!["no-such-cmd-xyz".into()] }, ..p };
        assert!(run_step_native(&missing).output.contains("not found"));
    }

    #[test]
    fn rev_script_names_are_confined() {
        assert!(script_path(None, "a.sh").unwrap_err().contains("scripts are off"));
        let d = std::env::temp_dir().join(format!("rv-scripts-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("ok.sh"), "#!/bin/sh\necho hi\n").unwrap();
        let ds = d.to_str().unwrap();
        for bad in ["../x", "/bin/sh", ".hidden", "a b", "a/b", ""] {
            assert!(script_path(Some(ds), bad).is_err(), "{bad}");
        }
        assert!(script_path(Some(ds), "ok.sh").is_ok());
        assert!(script_path(Some(ds), "nope.sh").unwrap_err().contains("not found"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn rev_render_lists_run_order_and_cbms_hint() {
        let fired = vec![
            Fired { chamber: "TIME".into(), label: "now".into(), kind: "tool", ok: true, output: "12:57".into(), ms: 1 },
            Fired { chamber: "LINUX".into(), label: "restart".into(), kind: "held", ok: false, output: "needs owner approval".into(), ms: 0 },
            Fired { chamber: "STATUS".into(), label: "tle_status".into(), kind: "tool", ok: false, output: "ERR".into(), ms: 5 },
        ];
        let r = render("rv-1-x", "status", &["TIME".into(), "STATUS".into()], &fired, Some("cfg note"), 1_797_080_233, 6);
        assert!(r.starts_with("REVOLVER rv-1-x [Sat 2026-12-12 12:57 UK] need: status"));
        assert!(r.contains("1. [TIME] tool now — ok, 1 ms"));
        assert!(r.contains("2. [LINUX] held restart — NOT RUN"));
        assert!(r.contains("3. [STATUS] tool tle_status — FAILED, 5 ms"));
        assert!(r.contains("note: cfg note") && r.contains("search: rv-1-x"));
    }

    #[test]
    fn rev_definition_requires_need() {
        let d = definition();
        assert_eq!(d["name"], "revolver");
        assert_eq!(d["input_schema"]["required"][0], "need");
    }

    #[test]
    fn auto_chambers_fire_only_on_clear_asks_and_ignore_agent_boilerplate() {
        let cfg: Config = serde_json::from_str(DEFAULT_CONFIG).unwrap();
        assert_eq!(auto_chambers(&cfg, "Test: podaj status."), vec!["TIME", "STATUS"]);
        assert_eq!(auto_chambers(&cfg, "jak się czuje maszyna, ile miejsca na dysku?"), vec!["TIME", "LINUX"]);
        assert_eq!(auto_chambers(&cfg, "Zrób poranny briefing"), vec!["TIME", "STATUS", "MAIL", "CALENDAR", "TASKS", "BRIEFING"]);
        assert!(auto_chambers(&cfg, "Opowiedz mi bajkę o kocie").is_empty());
        assert!(auto_chambers(&cfg, "Dzięki!\n(Wiadomość od agenta X: status mail kalendarz)").is_empty());
    }

    #[test]
    fn state_repo_commits_only_on_change_and_reports_the_diff() {
        let dir = std::env::temp_dir().join(format!("rv-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var(ENV_STATE_DIR, &dir);
        let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64;
        let pause = || std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(write_snapshot(&dir, &[("cbms.json".into(), stable_json(r#"{"l2":10,"measured_at":"x"}"#))], now()).unwrap());
        assert!(!write_snapshot(&dir, &[("cbms.json".into(), stable_json(r#"{"l2":10,"measured_at":"y"}"#))], now()).unwrap(), "volatile field must not commit");
        pause();
        let first = read_state("cbms.json", now()).unwrap();
        assert!(first.contains("\"l2\": 10") && first.contains("first read"), "{first}");
        pause();
        assert!(write_snapshot(&dir, &[("cbms.json".into(), stable_json(r#"{"l2":12}"#))], now()).unwrap());
        let t0 = now();
        let second = read_state("cbms.json", t0).unwrap();
        assert!(second.contains("+  \"l2\": 12") && second.contains("-  \"l2\": 10"), "{second}");
        assert!(read_state("cbms.json", t0 + 1000).is_err(), "stale snapshot must fall back to live");
        assert!(read_state("../etc/passwd", t0 + 2).is_err());
        std::env::remove_var(ENV_STATE_DIR);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
