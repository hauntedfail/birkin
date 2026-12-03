//! Renderer for Birkin's zero-latency in-process Hermes stagnation detector and rewind memory.
//!
//! Pure Python stdlib, zero subprocesses on the hot path. Tracks normalized
//! `(tool_name, target/cmd, error_fingerprint)` per session and injects a ReTRAIL
//! experience-preserving `[birkin stagnation-rewind]` directive with a mandatory
//! non-empty 1-line failed-hypothesis summary and `DO NOT REPEAT` pivot instruction.

pub fn render_hermes_stagnation_py() -> &'static str {
    r###"# Stagnation detector with ReTRAIL experience-preserving rewind memory (0ms, stdlib-only).
_STAGNATION_LOCK = threading.Lock()
_STAGNATION_STATE: OrderedDict[str, dict[str, Any]] = OrderedDict()
_POLICY_CACHE: dict[str, Any] = {"path": "", "mtime": -1.0, "max_bounce_cap": 3, "exact_repeat": 2, "same_target": 3}
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_HEX_RE = re.compile(r"\b(?:0x)?[0-9a-fA-F]{8,}\b")
_NUM_RE = re.compile(r"\b\d+\b")
_WS_RE = re.compile(r"\s+")
_PATH_TOOLS = frozenset({"write_file", "patch", "read_file", "edit_file", "Write", "Edit", "MultiEdit"})
_CMD_TOOLS = frozenset({"terminal", "bash", "run_command"})
_FAIL_STATUSES = frozenset({"error", "failed", "blocked", "rejected", "timeout"})


def _load_autonomy_limits() -> tuple[int, int, int]:
    """Read autonomy_guard limits from birkin-policy.yaml (mtime-cached, stdlib-only)."""
    raw_env = (os.environ.get("BIRKIN_POLICY_PATH") or "").strip()
    policy_path = Path(raw_env) if raw_env else (Path(os.environ.get("HERMES_HOME") or (Path.home() / ".hermes")) / "birkin-policy.yaml")
    p_str = str(policy_path)
    try:
        st = policy_path.stat()
        mtime = float(st.st_mtime)
    except OSError:
        return (3, 2, 3)
    with _STAGNATION_LOCK:
        if _POLICY_CACHE["path"] == p_str and _POLICY_CACHE["mtime"] == mtime:
            return (_POLICY_CACHE["max_bounce_cap"], _POLICY_CACHE["exact_repeat"], _POLICY_CACHE["same_target"])
    bounce, exact, target = 3, 2, 3
    try:
        in_section = False
        for line in policy_path.read_text(encoding="utf-8", errors="replace").splitlines():
            stripped = line.split("#", 1)[0].rstrip()
            if not stripped.strip():
                continue
            indent = len(stripped) - len(stripped.lstrip(" "))
            key_line = stripped.strip()
            if indent == 0:
                in_section = key_line == "autonomy_guard:"
                continue
            if not in_section or ":" not in key_line:
                continue
            k, v = (part.strip() for part in key_line.split(":", 1))
            try:
                num = int(v)
            except ValueError:
                continue
            if k == "max_bounce_cap":
                bounce = max(1, min(8, num))
            elif k == "exact_repeat_threshold":
                exact = max(2, num)
            elif k == "same_target_fail_threshold":
                target = max(2, num)
        target = max(target, exact)
    except Exception:
        pass
    with _STAGNATION_LOCK:
        _POLICY_CACHE.update({"path": p_str, "mtime": mtime, "max_bounce_cap": bounce, "exact_repeat": exact, "same_target": target})
    return (bounce, exact, target)


def _effective_max_bounce_cap() -> int:
    return _load_autonomy_limits()[0]


def _normalize_stagnation_target(tool_name: str, args: Any) -> str:
    parsed = _parse_args(args)
    if isinstance(parsed, dict):
        if tool_name in _PATH_TOOLS:
            raw = str(parsed.get("path") or parsed.get("file_path") or "").strip()
            if raw:
                return os.path.normpath(raw)[:120]
        if tool_name in _CMD_TOOLS:
            raw = str(parsed.get("command") or parsed.get("cmd") or "").strip()
            if raw:
                norm = _WS_RE.sub(" ", _HEX_RE.sub("<hex>", _ISO_TS_RE.sub("<ts>", raw))).strip()
                return norm[:120]
        for key in ("path", "file_path", "command", "cmd", "url", "query", "name", "task_id"):
            val = parsed.get(key)
            if isinstance(val, str) and val.strip():
                return _WS_RE.sub(" ", val.strip())[:120]
        if parsed:
            compact = json.dumps(parsed, sort_keys=True, ensure_ascii=False)
            return _WS_RE.sub(" ", compact)[:120]
    return "<default>"


def _extract_failure_line(result: Any) -> str | None:
    if result is None:
        return None
    payload: Mapping[str, Any] | None = None
    if isinstance(result, Mapping):
        payload = result
    elif isinstance(result, str):
        s = result.strip()
        if not s:
            return None
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, Mapping):
                    payload = parsed
            except ValueError:
                payload = None
        if payload is None:
            low = s.lower()
            markers = ("error:", "traceback (most recent call last):", "command failed", "permissionerror", "filenotfounderror", "syntaxerror", "[birkin pre-tool]", "file edit failed")
            has_nonzero_exit = bool(re.search(r"\bexit(?:_code|\s+code)\s*[:=]\s*[1-9]\d*", low))
            if not has_nonzero_exit and not any(m in low for m in markers):
                return None
            lines = [ln.strip() for ln in s.splitlines() if ln.strip()]
            return (lines[-1] if lines else s)[:180]
    if payload is not None:
        exit_code = payload.get("exit_code")
        if exit_code is None:
            exit_code = payload.get("returncode")
        err_val = payload.get("error")
        status = payload.get("status")
        failed = (
            (isinstance(exit_code, int) and not isinstance(exit_code, bool) and exit_code != 0)
            or bool(err_val)
            or payload.get("ok") is False
            or payload.get("success") is False
            or (isinstance(status, str) and status.strip().lower() in _FAIL_STATUSES)
            or (isinstance(payload.get("action"), str) and payload.get("action").strip().lower() == "block")
        )
        if not failed:
            return None
        for key in ("error", "stderr", "message", "output"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                lines = [ln.strip() for ln in val.splitlines() if ln.strip()]
                if lines:
                    return lines[-1][:180]
        return f"exit_code={exit_code}" if isinstance(exit_code, int) else f"status={status or 'failed'}"
    return None


def _fingerprint_error(tool_name: str, norm_target: str, raw_err: str) -> tuple[str, str]:
    clean = _WS_RE.sub(" ", _ANSI_RE.sub("", raw_err or "")).strip()
    summary = clean[:160] if clean else f"{tool_name} failed on {norm_target}"
    canonical = _NUM_RE.sub("#", _HEX_RE.sub("<hex>", _ISO_TS_RE.sub("<ts>", summary.lower())))
    fp = hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()[:16]
    return (fp, summary)


def _clear_stagnation_state(session_id: str) -> None:
    if not session_id:
        return
    with _STAGNATION_LOCK:
        _STAGNATION_STATE.pop(session_id, None)


def _record_stagnation_and_maybe_rewind(tool_name: str, args: Any, result: Any, session_id: str, can_attach: bool) -> str | None:
    if not tool_name:
        return None
    sid = (session_id or "").strip() or "__default__"
    norm_target = _normalize_stagnation_target(tool_name, args)
    fail_line = _extract_failure_line(result)
    _, exact_thresh, target_thresh = _load_autonomy_limits()
    with _STAGNATION_LOCK:
        st = _STAGNATION_STATE.get(sid)
        if st is None:
            st = {"exact": {}, "target": {}, "history": []}
            _STAGNATION_STATE[sid] = st
            while len(_STAGNATION_STATE) > _MAX_TRACKED_SESSIONS:
                _STAGNATION_STATE.popitem(last=False)
        else:
            _STAGNATION_STATE.move_to_end(sid)
        tkey = (tool_name, norm_target)
        if fail_line is None:
            st["target"].pop(tkey, None)
            for ek in [k for k in st["exact"] if k[0] == tool_name and k[1] == norm_target]:
                st["exact"].pop(ek, None)
            return None
        fp, summary = _fingerprint_error(tool_name, norm_target, fail_line)
        ekey = (tool_name, norm_target, fp)
        exact_count = int(st["exact"].get(ekey, 0)) + 1
        target_count = int(st["target"].get(tkey, 0)) + 1
        st["exact"][ekey] = exact_count
        st["target"][tkey] = target_count
        entry = f"{tool_name}({norm_target}): {summary}"
        st["history"] = (st["history"] + [entry])[-8:]
        if not can_attach:
            return None
        if exact_count < exact_thresh and target_count < target_thresh:
            return None
        return (
            f"[birkin stagnation-rewind] Stagnation detected (exact_repeat={exact_count}/{exact_thresh}, "
            f"same_target_fail={target_count}/{target_thresh}) on {tool_name} ({norm_target}).\n"
            f"Failed hypothesis: {entry}\n"
            "DO NOT REPEAT the same failing command or edit, and never bare-reset without carrying this failure memory. "
            "Pivot to a distinct root-cause hypothesis, inspect the underlying state directly, or escalate with DECISION_NEEDED if genuinely blocked."
        )
"###
}
