//! Integration and proof-of-life tests for fleet-wide live-cadence defaults
//! (static policy checks + Hermes native plugin prompt section & silent-streak nudge).

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::hooks::{render_hermes_plugin_init_py, render_hermes_plugin_yaml};
use birkin::models::{LiveCadencePolicy, RuntimePolicy};
use birkin::static_check::verify_static;
use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn cadence_enabled_policy() -> RuntimePolicy {
    RuntimePolicy {
        live_cadence: LiveCadencePolicy {
            enforce_live_cadence: true,
            ..LiveCadencePolicy::default()
        },
        ..RuntimePolicy::default()
    }
}

fn valid_cadence_hermes_cfg() -> Value {
    json!({
        "model": {
            "provider": "custom",
            "default": "group/makima",
            "base_url": "http://127.0.0.1:3425/v1"
        },
        "providers": {
            "custom": {
                "base_url": "http://127.0.0.1:3425/v1",
                "api_key": "test-key",
                "models": {
                    "group/makima": { "context_length": 1048576 }
                }
            }
        },
        "fallback_providers": [],
        "compression": {
            "enabled": true,
            "threshold": 0.7,
            "target_ratio": 0.2
        },
        "streaming": {
            "enabled": true
        },
        "agent": {
            "gateway_notify_interval": 90
        },
        "display": {
            "streaming": true,
            "interim_assistant_messages": true,
            "show_commentary": true,
            "tool_progress": "all",
            "long_running_notifications": true,
            "platforms": {
                "telegram": {
                    "streaming": true
                }
            }
        }
    })
}

#[test]
fn live_cadence_static_passes_when_all_invariants_hold() {
    let policy = cadence_enabled_policy();
    let cfg = valid_cadence_hermes_cfg();
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_PASS, "expected pass, got {findings:?}");
}

#[test]
fn live_cadence_static_rejects_bulk_only_or_excessive_silence_configs() {
    let policy = cadence_enabled_policy();

    // 1. Top-level streaming disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["streaming"]["enabled"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_LIVE_STREAMING_DISABLED"));

    // 2. display.streaming disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["streaming"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_DISPLAY_STREAMING_DISABLED"));

    // 3. display.interim_assistant_messages disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["interim_assistant_messages"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_INTERIM_MESSAGES_DISABLED"));

    // 4. display.show_commentary disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["show_commentary"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_SHOW_COMMENTARY_DISABLED"));

    // 5. display.tool_progress set to off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["tool_progress"] = json!("off");
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_TOOL_PROGRESS_DISABLED"));

    // 6. display.long_running_notifications disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["long_running_notifications"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_LONG_RUNNING_NOTIFICATIONS_DISABLED"));

    // 7. Telegram streaming explicitly overridden off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["platforms"]["telegram"]["streaming"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_TELEGRAM_STREAMING_OVERRIDDEN_OFF"));

    // 8. agent.gateway_notify_interval exceeds bound (e.g., 600s)
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["agent"]["gateway_notify_interval"] = json!(600);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS"));

    // 9. Remediation respects tighter max_gateway_notify_interval_seconds (e.g., 30s)
    let mut tight_policy = cadence_enabled_policy();
    tight_policy.live_cadence.max_gateway_notify_interval_seconds = 30;
    let (code, findings) = verify_static(&valid_cadence_hermes_cfg(), &tight_policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    let f = findings
        .iter()
        .find(|f| f.rule == "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS")
        .expect("expected interval bound finding");
    assert!(
        f.remediation.contains("30"),
        "expected remediation to respect max=30, got: {}",
        f.remediation
    );
    assert!(!f.remediation.contains("90"));

    // 10. Zero maximum fails closed instead of disabling interval validation
    let mut zero_max_policy = cadence_enabled_policy();
    zero_max_policy.live_cadence.max_gateway_notify_interval_seconds = 0;
    let (code, findings) = verify_static(&valid_cadence_hermes_cfg(), &zero_max_policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_GATEWAY_NOTIFY_MAX_INVALID"));
}

#[test]
fn rendered_hermes_plugin_registers_live_cadence_prompt_and_executes_nudge_thresholds() {
    let yaml = render_hermes_plugin_yaml();
    assert!(yaml.contains("on_interim_message"));
    assert!(yaml.contains("on_session_end"));

    let py = render_hermes_plugin_init_py("/usr/local/bin/birkin");
    assert!(py.contains("register_system_prompt_section"));
    assert!(py.contains("\"birkin.live-cadence\""));
    assert!(py.contains("on_interim_message"));
    assert!(py.contains("birkin_cadence_nudge"));
    assert!(py.contains("Milestone progress updates"));

    // Execute the rendered Python plugin with a controlled monotonic clock.
    let python = ["python3", "python"]
        .into_iter()
        .find(|bin| {
            Command::new(bin)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        })
        .expect("python interpreter required to verify rendered Hermes plugin");

    let tmp = TempDir::new().unwrap();
    let plugin_path = tmp.path().join("birkin_plugin.py");
    fs::write(&plugin_path, &py).unwrap();

    let driver = r#"
import importlib.util, json, sys

spec = importlib.util.spec_from_file_location("birkin_plugin_test", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

clock = [100.0]
mod.time.monotonic = lambda: clock[0]

class FakeCtx:
    def __init__(self):
        self.hooks = {}
        self.sections = {}
    def register_hook(self, name, fn):
        self.hooks[name] = fn
    def register_system_prompt_section(self, sid, content, *, position="after_memory"):
        self.sections[sid] = (content, position)

ctx = FakeCtx()
mod.register(ctx)
assert set(ctx.hooks) == {"pre_llm_call", "pre_tool_call", "post_tool_call", "transform_tool_result", "pre_verify", "on_interim_message", "on_session_end"}
assert "birkin.live-cadence" in ctx.sections
render_fn, pos = ctx.sections["birkin.live-cadence"]
assert pos == "after_memory"
assert "Milestone progress updates" in render_fn({"platform": "desktop", "session_id": "local-1"})
assert render_fn({"platform": "cron", "session_id": "cron_1"}) == ""

# Empty api_request_id across 4 results counts as 1 round, not 4.
for _ in range(4):
    clock[0] += 10.0
    assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s-empty", turn_id="t0", api_request_id="") is None

# Threshold negative: 4 rounds under 25s does NOT nudge.
clock[0] = 200.0
for idx in range(4):
    clock[0] += 5.0  # total elapsed at round 4 = 15s (< 25s)
    assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s1", turn_id="t1", api_request_id=f"r{idx}") is None

# Threshold negative: 3 rounds at 30s does NOT nudge.
clock[0] = 300.0
for idx in range(3):
    clock[0] += 15.0  # total elapsed at round 3 = 30s, only 3 rounds
    assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s2", turn_id="t1", api_request_id=f"r{idx}") is None

# Non-string result at qualifying round 4 does NOT consume cooldown; next string result gets nudged.
clock[0] = 400.0
for idx in range(3):
    assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s3", turn_id="t1", api_request_id=f"r{idx}") is None
clock[0] = 430.0  # +30s elapsed
assert mod.transform_tool_result("vision_analyze", {}, result={"image": True}, session_id="s3", turn_id="t1", api_request_id="r3") is None
clock[0] = 431.0  # 1s later, string result must still receive nudge
nudged = mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s3", turn_id="t1", api_request_id="r4")
assert nudged is not None and "birkin_cadence_nudge" in json.loads(nudged)
# Immediate next round suppressed by cooldown
clock[0] = 432.0
assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s3", turn_id="t1", api_request_id="r5") is None

# on_interim_message with explicit turn_id creates/records T2 without touching T1.
clock[0] = 500.0
mod.on_interim_message(session_id="s3", turn_id="t2")
clock[0] = 526.0
for idx in range(3):
    assert mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s3", turn_id="t2", api_request_id=f"q{idx}") is None
clock[0] = 529.0  # 29s since T2's opening interim message
nudged_t2 = mod.transform_tool_result("read_file", {}, result='{"ok": true}', session_id="s3", turn_id="t2", api_request_id="q3")
assert nudged_t2 is not None and "birkin_cadence_nudge" in json.loads(nudged_t2)

mod.on_session_end(session_id="s3")
assert not any(k.startswith("s3") for k in mod._CADENCE_STATE)
print("CONTROLLED_CLOCK_POL_OK")
"#;

    let out = Command::new(python)
        .arg("-c")
        .arg(driver)
        .arg(&plugin_path)
        .output()
        .expect("run python plugin verification");
    assert!(
        out.status.success(),
        "python plugin test failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("CONTROLLED_CLOCK_POL_OK"));
}
