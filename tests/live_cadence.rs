//! Integration and proof-of-life tests for fleet-wide live-cadence defaults
//! (static policy checks + Hermes native plugin prompt section & silent-streak nudge).

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::hooks::{render_hermes_plugin_init_py, render_hermes_plugin_yaml};
use birkin::models::{LiveCadencePolicy, RuntimePolicy};
use birkin::static_check::verify_static;
use serde_json::{json, Value};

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
    assert!(findings.iter().any(|f| f.rule == "POLICY_LIVE_STREAMING_DISABLED"));

    // 2. display.interim_assistant_messages disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["interim_assistant_messages"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings.iter().any(|f| f.rule == "POLICY_INTERIM_MESSAGES_DISABLED"));

    // 3. display.show_commentary disabled
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["show_commentary"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings.iter().any(|f| f.rule == "POLICY_SHOW_COMMENTARY_DISABLED"));

    // 4. display.tool_progress set to off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["tool_progress"] = json!("off");
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings.iter().any(|f| f.rule == "POLICY_TOOL_PROGRESS_DISABLED"));

    // 5. Telegram streaming explicitly overridden off
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["display"]["platforms"]["telegram"]["streaming"] = json!(false);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_TELEGRAM_STREAMING_OVERRIDDEN_OFF"));

    // 6. agent.gateway_notify_interval exceeds bound (e.g., 600s)
    let mut cfg = valid_cadence_hermes_cfg();
    cfg["agent"]["gateway_notify_interval"] = json!(600);
    let (code, findings) = verify_static(&cfg, &policy, None, None);
    assert_eq!(code, EXIT_STATIC);
    assert!(findings
        .iter()
        .any(|f| f.rule == "POLICY_GATEWAY_NOTIFY_INTERVAL_OUT_OF_BOUNDS"));
}

#[test]
fn rendered_hermes_plugin_registers_live_cadence_prompt_and_nudge_hooks() {
    let yaml = render_hermes_plugin_yaml();
    assert!(yaml.contains("on_interim_message"));
    assert!(yaml.contains("on_session_end"));

    let py = render_hermes_plugin_init_py("/usr/local/bin/birkin");
    assert!(py.contains("register_system_prompt_section"));
    assert!(py.contains("\"birkin.live-cadence\""));
    assert!(py.contains("on_interim_message"));
    assert!(py.contains("birkin_cadence_nudge"));
    assert!(py.contains("Milestone progress updates"));
}
