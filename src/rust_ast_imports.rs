//! AST-backed Rust import and qualified-path extractor powered by `syn`.
//!
//! Extracts `use` trees, external `mod` declarations, `extern crate` items,
//! qualified crate/module paths (`ExprPath`, `TypePath`, `Attribute`, `Macro`),
//! and qualified paths inside macro token trees so fully-qualified references
//! like `ax_ng::CaptureOptions` or `#[tauri::command]` cannot bypass layer or
//! forbidden-import checks.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use regex::Regex;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, ItemExternCrate, ItemMod, ItemUse, Macro, Path as SynPath, UseTree};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustImportHit {
    pub line: usize,
    pub raw: String,
    pub resolved_path: Option<String>,
}

fn rel_posix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(
        rel.components()
            .map(|c| c.as_os_str().to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join("/"),
    )
}

fn find_crate_src_dir(file_path: &Path, repo_root: &Path) -> PathBuf {
    let mut cur = file_path.parent();
    while let Some(dir) = cur {
        if dir.file_name().and_then(|n| n.to_str()) == Some("src") {
            return dir.to_path_buf();
        }
        if dir == repo_root {
            break;
        }
        cur = dir.parent();
    }
    repo_root.join("src")
}

fn is_module_root_file(file_path: &Path) -> bool {
    matches!(
        file_path.file_name().and_then(|n| n.to_str()),
        Some("mod.rs" | "lib.rs" | "main.rs")
    )
}

fn resolve_rust_path(parts: &[&str], repo_root: &Path, base_dir: &Path) -> Option<String> {
    if parts.is_empty() {
        return None;
    }
    for len in (1..=parts.len()).rev() {
        let mut candidate = base_dir.to_path_buf();
        for p in &parts[..len] {
            candidate.push(p);
        }
        let rs_file = candidate.with_extension("rs");
        if rs_file.is_file() {
            return rel_posix(&rs_file, repo_root);
        }
        let mod_rs = candidate.join("mod.rs");
        if mod_rs.is_file() {
            return rel_posix(&mod_rs, repo_root);
        }
    }
    None
}

fn resolve_segments(
    segments: &[String],
    file_path: &Path,
    repo_root: &Path,
    crate_src: &Path,
) -> Option<String> {
    let parts: Vec<&str> = segments
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty() && *s != "*")
        .collect();
    if parts.is_empty() {
        return None;
    }
    match parts[0] {
        "crate" if crate_src.is_dir() => resolve_rust_path(&parts[1..], repo_root, crate_src),
        "self" => {
            let base = if is_module_root_file(file_path) {
                file_path.parent().unwrap_or(repo_root).to_path_buf()
            } else {
                file_path.with_extension("")
            };
            resolve_rust_path(&parts[1..], repo_root, &base)
        }
        "super" => {
            let mut ups = 0usize;
            while ups < parts.len() && parts[ups] == "super" {
                ups += 1;
            }
            if ups >= parts.len() {
                return None;
            }
            let mut dir = file_path.parent().unwrap_or(repo_root).to_path_buf();
            // For `foo/bar.rs`, `super` is `foo/` (0 extra parent hops).
            // For `foo/mod.rs`, `super` is the parent of `foo/` (1 hop per `super`).
            let extra_hops = if is_module_root_file(file_path) {
                ups
            } else {
                ups.saturating_sub(1)
            };
            for _ in 0..extra_hops {
                if let Some(p) = dir.parent() {
                    dir = p.to_path_buf();
                }
            }
            resolve_rust_path(&parts[ups..], repo_root, &dir)
        }
        _ => None,
    }
}

fn is_crate_or_module_qualified(leading_colon: bool, segments: &[String]) -> bool {
    if segments.len() < 2 {
        return false;
    }
    if leading_colon {
        return true;
    }
    let first = segments[0].as_str();
    matches!(first, "crate" | "super" | "self")
        || first.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
}

struct RustAstVisitor<'a> {
    file_path: &'a Path,
    repo_root: &'a Path,
    crate_src: PathBuf,
    hits: Vec<RustImportHit>,
    seen: HashSet<(String, Option<String>)>,
}

impl<'a> RustAstVisitor<'a> {
    fn new(file_path: &'a Path, repo_root: &'a Path) -> Self {
        let crate_src = find_crate_src_dir(file_path, repo_root);
        Self {
            file_path,
            repo_root,
            crate_src,
            hits: Vec::new(),
            seen: HashSet::new(),
        }
    }

    fn record_raw(&mut self, line: usize, raw: String, resolved: Option<String>) {
        if raw.is_empty() {
            return;
        }
        if self.seen.insert((raw.clone(), resolved.clone())) {
            self.hits.push(RustImportHit {
                line: line.max(1),
                raw,
                resolved_path: resolved,
            });
        }
    }

    fn record_segments(&mut self, line: usize, segments: &[String]) {
        if segments.is_empty() {
            return;
        }
        let raw = segments.join("::");
        let resolved = resolve_segments(segments, self.file_path, self.repo_root, &self.crate_src);
        self.record_raw(line, raw, resolved);
    }

    fn collect_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>, fallback_line: usize) {
        match tree {
            UseTree::Path(p) => {
                let line = p.ident.span().start().line.max(fallback_line);
                prefix.push(p.ident.to_string());
                self.collect_use_tree(&p.tree, prefix, line);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let line = n.ident.span().start().line.max(fallback_line);
                let name = n.ident.to_string();
                if name == "self" {
                    self.record_segments(line, prefix);
                } else {
                    prefix.push(name);
                    self.record_segments(line, prefix);
                    prefix.pop();
                }
            }
            UseTree::Rename(r) => {
                let line = r.ident.span().start().line.max(fallback_line);
                let name = r.ident.to_string();
                if name == "self" {
                    self.record_segments(line, prefix);
                } else {
                    prefix.push(name);
                    self.record_segments(line, prefix);
                    prefix.pop();
                }
            }
            UseTree::Glob(g) => {
                let line = g.star_token.span().start().line.max(fallback_line);
                prefix.push("*".into());
                self.record_segments(line, prefix);
                prefix.pop();
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.collect_use_tree(item, prefix, fallback_line);
                }
            }
        }
    }

    fn record_syn_path(&mut self, path: &SynPath) {
        let segments: Vec<String> = path.segments.iter().map(|s| s.ident.to_string()).collect();
        if !is_crate_or_module_qualified(path.leading_colon.is_some(), &segments) {
            return;
        }
        let line = path
            .segments
            .first()
            .map(|s| s.ident.span().start().line)
            .unwrap_or(1);
        self.record_segments(line, &segments);
    }

    fn scan_token_stream(&mut self, stream: TokenStream) {
        let tokens: Vec<TokenTree> = stream.into_iter().collect();
        let mut i = 0;
        while i < tokens.len() {
            if let TokenTree::Group(group) = &tokens[i] {
                if !matches!(group.delimiter(), Delimiter::None) || !group.stream().is_empty() {
                    self.scan_token_stream(group.stream());
                }
                i += 1;
                continue;
            }

            let mut leading_colon = false;
            let mut j = i;
            if j + 1 < tokens.len()
                && is_colon_pair(&tokens[j], &tokens[j + 1])
            {
                leading_colon = true;
                j += 2;
            }

            if let Some(TokenTree::Ident(first_ident)) = tokens.get(j) {
                let line = first_ident.span().start().line;
                let mut segs = vec![first_ident.to_string()];
                j += 1;
                while j + 2 < tokens.len() && is_colon_pair(&tokens[j], &tokens[j + 1]) {
                    if let TokenTree::Ident(next_ident) = &tokens[j + 2] {
                        segs.push(next_ident.to_string());
                        j += 3;
                    } else {
                        break;
                    }
                }
                if is_crate_or_module_qualified(leading_colon, &segs) {
                    self.record_segments(line, &segs);
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }
}

fn is_colon_pair(a: &TokenTree, b: &TokenTree) -> bool {
    matches!(
        (a, b),
        (TokenTree::Punct(pa), TokenTree::Punct(pb))
            if pa.as_char() == ':' && pb.as_char() == ':' && pa.spacing() == Spacing::Joint
    )
}

impl<'ast> Visit<'ast> for RustAstVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let line = node.use_token.span().start().line;
        let mut prefix = Vec::new();
        self.collect_use_tree(&node.tree, &mut prefix, line);
        visit::visit_item_use(self, node);
    }

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if node.content.is_none() {
            let line = node.ident.span().start().line;
            let mod_name = node.ident.to_string();
            let resolved = if is_module_root_file(self.file_path) {
                let base = self.file_path.parent().unwrap_or(self.repo_root);
                resolve_rust_path(&[mod_name.as_str()], self.repo_root, base)
            } else {
                let sub_dir = self.file_path.with_extension("");
                resolve_rust_path(&[mod_name.as_str()], self.repo_root, &sub_dir).or_else(|| {
                    let base = self.file_path.parent().unwrap_or(self.repo_root);
                    resolve_rust_path(&[mod_name.as_str()], self.repo_root, base)
                })
            };
            self.record_raw(line, format!("mod {mod_name}"), resolved);
        }
        visit::visit_item_mod(self, node);
    }

    fn visit_item_extern_crate(&mut self, node: &'ast ItemExternCrate) {
        let line = node.ident.span().start().line;
        self.record_raw(line, node.ident.to_string(), None);
        visit::visit_item_extern_crate(self, node);
    }

    fn visit_path(&mut self, node: &'ast SynPath) {
        self.record_syn_path(node);
        visit::visit_path(self, node);
    }

    fn visit_attribute(&mut self, node: &'ast Attribute) {
        if let syn::Meta::List(ref list) = node.meta {
            self.scan_token_stream(list.tokens.clone());
        }
        visit::visit_attribute(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        self.scan_token_stream(node.tokens.clone());
        visit::visit_macro(self, node);
    }
}

fn fallback_regex_rust_imports(text: &str, file_path: &Path, repo_root: &Path) -> Vec<RustImportHit> {
    let crate_src = find_crate_src_dir(file_path, repo_root);
    let use_re = Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);").unwrap();
    let mod_re = Regex::new(r"^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;").unwrap();
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if let Some(caps) = use_re.captures(line) {
            let raw = caps[1].trim().to_string();
            let base = raw.split('{').next().unwrap_or(&raw).trim_end_matches(':');
            let segs: Vec<String> = base
                .split("::")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
                .collect();
            let resolved = resolve_segments(&segs, file_path, repo_root, &crate_src);
            out.push(RustImportHit { line: line_no, raw, resolved_path: resolved });
        } else if let Some(caps) = mod_re.captures(line) {
            let mod_name = &caps[1];
            let base = file_path.parent().unwrap_or(repo_root);
            let resolved = resolve_rust_path(&[mod_name], repo_root, base);
            out.push(RustImportHit {
                line: line_no,
                raw: format!("mod {mod_name}"),
                resolved_path: resolved,
            });
        }
    }
    out
}

/// Extract Rust imports and qualified module/crate references via `syn` AST parsing.
pub fn extract_rust_ast_imports(file_path: &Path, repo_root: &Path) -> Vec<RustImportHit> {
    let Ok(text) = fs::read_to_string(file_path) else {
        return Vec::new();
    };
    match syn::parse_file(&text) {
        Ok(file) => {
            let mut visitor = RustAstVisitor::new(file_path, repo_root);
            visitor.visit_file(&file);
            visitor.hits
        }
        Err(_) => fallback_regex_rust_imports(&text, file_path, repo_root),
    }
}
