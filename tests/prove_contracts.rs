//! End-to-end Lean 4 kernel tests (positive + negative falsification) for
//! `proofs.ui_uniformity` and `proofs.data_relations`.

use birkin::constants::{EXIT_PASS, EXIT_STATIC};
use birkin::project_models::load_project_spec;
use birkin::prove::run_prove;
use std::fs;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

fn git(repo: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false"])
        .args(args)
        .env("GIT_AUTHOR_NAME", "Birkin Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Birkin Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_web_repo() -> TempDir {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    git(root, &["init", "-q"]);
    fs::create_dir_all(root.join(".birkin")).unwrap();
    fs::create_dir_all(root.join("lib")).unwrap();
    fs::create_dir_all(root.join("components/features")).unwrap();
    fs::create_dir_all(root.join("app/providers")).unwrap();
    fs::create_dir_all(root.join("app/api/providers")).unwrap();

    fs::write(
        root.join("lib/magpie.ts"),
        "export function getUsage() { return { ok: true }; }\n",
    )
    .unwrap();
    fs::write(
        root.join("lib/guard.ts"),
        "export function guardApi() { return { ok: true }; }\nexport function projectSafe<T>(x: T) { return x; }\n",
    )
    .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { ConsolePage, Badge } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ data }: { data: unknown }) {
  const synced = useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers"><Badge tone="neutral">{String(synced)}</Badge></ConsolePage>;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/providers/page.tsx"),
        r#"import { getUsage } from "@/lib/magpie";
import { projectSafe } from "@/lib/guard";
import { ProvidersClient } from "@/components/features/ProvidersClient";
export default function Page() {
  return <ProvidersClient data={projectSafe(getUsage())} />;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("app/api/providers/route.ts"),
        r#"import { getUsage } from "@/lib/magpie";
import { guardApi } from "@/lib/guard";
export async function GET() {
  guardApi();
  return Response.json(getUsage());
}
"#,
    )
    .unwrap();
    fs::write(
        root.join(".birkin/config.yaml"),
        r#"version: 1
project:
  name: web-contract-demo
  languages: [typescript]
proofs:
  timeout_seconds: 120
  require_zero_sorry: true
  require_standard_axioms_only: true
  prove_architecture: false
  ui_uniformity:
    ui_package: "@hauntedfail/sibyl-ui"
    forbid_local_ui_globs: ["components/ui/**"]
    page_globs: ["app/**/page.tsx"]
    feature_globs: ["components/features/**/*.tsx"]
    approved_templates: ["ConsolePage", "PortalPage", "CanvasPage"]
    forbid_components: ["PrincipalBadge", "BlastRadiusPill"]
    forbid_badge_tones: ["ok", "info", "teal", "emerald"]
    forbid_manual_refresh: true
  data_relations:
    page_globs: ["app/**/page.tsx"]
    api_globs: ["app/api/**/route.ts"]
    client_globs: ["components/features/**/*.tsx"]
    live_sync_markers: ["useLiveSync", "useLiveRefresh"]
    forbid_frozen_initial_state: true
    sources:
      - id: magpie
        module_patterns: ["@/lib/magpie", "lib/magpie.ts"]
    routes:
      - path: app/providers/page.tsx
        kind: page
        sources: ["magpie"]
        live_sync: true
        projector_patterns: ["projectSafe"]
      - path: app/api/providers/route.ts
        kind: api
        sources: ["magpie"]
        auth_guards: ["guardApi"]
    forbid_hardcoded_patterns:
      - id: no-hardcoded-gateway-url
        globs: ["app/**", "components/**", "lib/**"]
        pattern: "https://example\\.invalid/llm/v1"
        message: "Gateway URL must come from runtime config."
"#,
    )
    .unwrap();
    git(root, &["add", "."]);
    git(root, &["commit", "-q", "-m", "initial"]);
    tmp
}

#[test]
fn ui_and_data_contracts_prove_positive_in_lean_kernel() {
    let tmp = init_web_repo();
    let root = tmp.path();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(
        outcome.exit_code, EXIT_PASS,
        "expected PASS, findings={:?}",
        outcome.findings
    );
    assert!(outcome.ui_uniformity_proved);
    assert!(outcome.data_relations_proved);
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.ui_no_local_ui_primitives"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.ui_pages_use_approved_templates"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_all_discovered_routes_declared"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_routes_sources_bound"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_routes_guards_and_sync_valid"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_no_frozen_initial_state"));
    assert!(outcome
        .axioms_audited
        .contains_key("BirkinProof.data_no_hardcoded_state"));
}

#[test]
fn ui_contract_falsifies_local_primitive_and_manual_refresh() {
    let tmp = init_web_repo();
    let root = tmp.path();
    fs::create_dir_all(root.join("components/ui")).unwrap();
    fs::write(root.join("components/ui/badge.tsx"), "export function Badge() { return null; }\n")
        .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { RefreshCw } from "lucide-react";
import { ConsolePage, Badge } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ data }: { data: unknown }) {
  const synced = useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers"><RefreshCw /><Badge tone="teal">{String(synced)}</Badge></ConsolePage>;
}
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_UI_LOCAL_PRIMITIVE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_MANUAL_REFRESH"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_UI_FORBIDDEN_BADGE_TONE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
}

#[test]
fn data_contract_falsifies_undeclared_route_frozen_state_and_hardcode() {
    let tmp = init_web_repo();
    let root = tmp.path();
    fs::create_dir_all(root.join("app/api/shadow")).unwrap();
    fs::write(
        root.join("app/api/shadow/route.ts"),
        "export async function GET() { return Response.json({ url: \"https://example.invalid/llm/v1\" }); }\n",
    )
    .unwrap();
    fs::write(
        root.join("components/features/ProvidersClient.tsx"),
        r#"import { useState } from "react";
import { ConsolePage } from "@hauntedfail/sibyl-ui";
import { useLiveSync } from "@/lib/live";
export function ProvidersClient({ initialData }: { initialData: unknown }) {
  const [data] = useState(initialData);
  useLiveSync("/api/providers", data);
  return <ConsolePage title="Providers">{String(data)}</ConsolePage>;
}
"#,
    )
    .unwrap();
    let (spec, _) = load_project_spec(root, None).unwrap();
    let outcome = run_prove(root, &spec, None, true);
    assert_eq!(outcome.exit_code, EXIT_STATIC);
    let rules: Vec<&str> = outcome.findings.iter().map(|f| f.rule.as_str()).collect();
    assert!(rules.contains(&"PROOF_DATA_UNDECLARED_ROUTE"), "rules={rules:?}");
    assert!(rules.contains(&"PROOF_DATA_FROZEN_INITIAL_STATE"), "rules={rules:?}");
    assert!(
        rules.contains(&"PROOF_DATA_HARDCODED_STATE:no-hardcoded-gateway-url"),
        "rules={rules:?}"
    );
    assert!(rules.contains(&"PROOF_KERNEL_REJECTED"), "rules={rules:?}");
}
