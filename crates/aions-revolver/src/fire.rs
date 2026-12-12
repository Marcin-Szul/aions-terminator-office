//! Fire planned steps in parallel and render one report. The host supplies agent tools through a callback, so this
//! crate needs no async runtime and no agent framework.

use crate::revolver::{self as rv, Action, Config, Fired};
use serde_json::{json, Value};
use std::time::Instant;

/// Calls one agent tool: `(name, args) -> Ok(output) | Err(error)`. Return `None` from `offered` for tools the agent
/// does not have this turn; such steps are reported as held, never run.
pub trait ToolHost: Sync {
    fn offered(&self, name: &str) -> bool;
    fn call(&self, name: &str, args: &Value) -> Result<String, String>;
}

/// Plans `chambers`, runs every read step in parallel (writes are held), and returns `(report, steps, total_ms)`.
pub fn fire(cfg: &Config, note: Option<&str>, need: &str, chambers: &[String], run_id: &str, now: i64, host: &dyn ToolHost) -> (String, Vec<Fired>, u128) {
    let planned = rv::plan(cfg, chambers, now);
    let t0 = Instant::now();
    let fired: Vec<Fired> = std::thread::scope(|s| {
        let handles: Vec<_> = planned
            .iter()
            .map(|p| {
                s.spawn(move || {
                    let t = Instant::now();
                    let held = |why: String| Fired { chamber: p.chamber.clone(), label: p.label.clone(), kind: "held", ok: false, output: why, ms: 0 };
                    if p.write {
                        return held("write step: needs approval, not run by the revolver".into());
                    }
                    let tool = |name: &str, args: &Value, prefix: &str| -> Fired {
                        if !host.offered(name) {
                            return held(format!("tool {name} is not offered"));
                        }
                        let (ok, output) = match host.call(name, args) {
                            Ok(o) => (true, o),
                            Err(e) => (false, e),
                        };
                        Fired { chamber: p.chamber.clone(), label: p.label.clone(), kind: "tool", ok, output: format!("{prefix}{output}"), ms: t.elapsed().as_millis() }
                    };
                    match &p.action {
                        Action::Tool { name, args } => tool(name, args, ""),
                        Action::State { file, fallback_tool } => match (rv::read_state(file, now), fallback_tool) {
                            (Ok(text), _) => Fired { chamber: p.chamber.clone(), label: p.label.clone(), kind: "state-git", ok: true, output: text, ms: t.elapsed().as_millis() },
                            (Err(why), Some(fb)) => tool(fb, &json!({}), &format!("[live, because the git snapshot was not usable: {why}]\n")),
                            (Err(why), None) => Fired { chamber: p.chamber.clone(), label: p.label.clone(), kind: "state-git", ok: false, output: why, ms: t.elapsed().as_millis() },
                        },
                        _ => rv::run_step_native(p),
                    }
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().expect("revolver step thread")).collect()
    });
    let total = t0.elapsed().as_millis();
    rv::log_run(run_id, now, need, chambers, &fired, total);
    (rv::render(run_id, need, chambers, &fired, note, now, total), fired, total)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl ToolHost for Fake {
        fn offered(&self, name: &str) -> bool {
            name == "now"
        }
        fn call(&self, _: &str, _: &Value) -> Result<String, String> {
            Ok("Sat 2026-12-12 15:48 UK".into())
        }
    }

    #[test]
    fn fires_in_parallel_holds_unoffered_and_renders_in_order() {
        let cfg: Config = serde_json::from_str(rv::DEFAULT_CONFIG).unwrap();
        let chambers = rv::chambers_for(&cfg, "ile miejsca na dysku i jaki status");
        let (report, fired, _) = fire(&cfg, None, "test", &chambers, "rv-test", 1_797_090_497, &Fake);
        assert!(report.contains("RUN ORDER"), "{report}");
        assert!(fired.iter().any(|f| f.label == "now" && f.ok));
        assert!(fired.iter().any(|f| f.kind == "command"), "native commands ran");
        assert!(fired.iter().any(|f| f.kind == "held" || f.kind == "state-git"), "unoffered tools never run");
    }
}
