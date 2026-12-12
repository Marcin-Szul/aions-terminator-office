//! Demo CLI: `aions-revolver "<need>"` plans the chambers for one sentence and fires the native (Linux) steps.
//! Agent-tool steps are reported as held here, because the CLI has no agent tools.
use aions_revolver::{fire, revolver};
use serde_json::Value;

struct NoTools;
impl fire::ToolHost for NoTools {
    fn offered(&self, _: &str) -> bool {
        false
    }
    fn call(&self, name: &str, _: &Value) -> Result<String, String> {
        Err(format!("{name}: no agent tools in the CLI"))
    }
}

fn main() {
    let need = std::env::args().skip(1).collect::<Vec<_>>().join(" ");
    if need.trim().is_empty() {
        eprintln!("usage: aions-revolver \"<what you need, one sentence>\"  (config: AIONS_REVOLVER_CONFIG)");
        std::process::exit(2);
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (cfg, note) = revolver::load_config();
    let chambers = revolver::chambers_for(&cfg, &need);
    let (report, _, _) = fire::fire(&cfg, note.as_deref(), &need, &chambers, &format!("rv-{now}-cli"), now, &NoTools);
    println!("{report}");
}
