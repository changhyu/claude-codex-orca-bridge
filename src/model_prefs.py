"""Model and reasoning-effort preferences (default: medium) across standalone CLI, Cloud, and Orca."""

from pathlib import Path
import json
import re

DEFAULT_EFFORT = "medium"
EFFORT_LEVELS = ("minimal", "low", "medium", "high", "xhigh", "max")
CLEAR_TOKENS = {"default", "inherit", "reset", "none", ""}
PROVIDERS = ("claude", "codex", "gemini", "orca")
SPAWN_PROVIDERS = ("claude", "codex", "gemini", "claude-cloud", "codex-cloud", "orca")
MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/@-]{0,119}$")
CODEX_REQUIRED_PERMISSION = "danger-full-access"
CODEX_FULL_ACCESS_ALIASES = frozenset({
    "danger-full-access",
    "dangerfullaccess",
    "full-access",
    "full_access",
    "full",
    "bypass",
    "전체액세스",
    "전체 액세스",
    "전체엑세스",
    "전체 엑세스",
})

CLAUDE_EFFORT_MAP = {
    "minimal": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "max",
}
CODEX_EFFORT_MAP = {
    "minimal": "minimal",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "xhigh",
}
GEMINI_EFFORT_MAP = {
    "minimal": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "xhigh": "xhigh",
    "max": "max",
}


def normalize_provider(provider):
    if not isinstance(provider, str):
        raise ValueError("Provider must be a string.")
    p = provider.strip().lower()
    if p in {"agy", "antigravity", "gemini-app"}:
        return "gemini"
    if p in {"claude-app"}:
        return "claude"
    if p in {"codex-local", "codex-desktop"}:
        return "codex"
    if p in {"orca-chat"}:
        return "orca"
    if p not in PROVIDERS:
        raise ValueError(f"Unsupported provider '{provider}'. Choose from {PROVIDERS}.")
    return p


def normalize_spawn_provider(provider):
    if not isinstance(provider, str):
        raise ValueError("Spawn provider must be a string.")
    p = provider.strip().lower()
    aliases = {
        "claude-cli": "claude",
        "claude-local": "claude",
        "claude-app": "claude",
        "codex-cli": "codex",
        "codex-local": "codex",
        "agy": "gemini",
        "antigravity": "gemini",
        "gemini-cli": "gemini",
        "gemini-local": "gemini",
        "gemini-app": "gemini",
        "orca-chat": "orca",
    }
    p = aliases.get(p, p)
    if p not in SPAWN_PROVIDERS:
        raise ValueError(f"Unsupported spawn provider '{provider}'. Choose from {SPAWN_PROVIDERS}.")
    return p


def validate_effort(value, *, allow_clear=False):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Reasoning effort must be a string.")
    cleaned = value.strip().lower()
    if allow_clear and cleaned in CLEAR_TOKENS:
        return ""
    if cleaned not in EFFORT_LEVELS:
        raise ValueError(f"Invalid reasoning effort '{value}'. Choose from {EFFORT_LEVELS}.")
    return cleaned


def validate_model(value, *, allow_clear=False):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Model must be a string.")
    cleaned = value.strip()
    if allow_clear and cleaned.lower() in CLEAR_TOKENS:
        return ""
    if not MODEL_RE.fullmatch(cleaned):
        raise ValueError("Invalid model identifier.")
    return cleaned


def parse_model_effort(model=None, effort=None, *, allow_clear=False):
    """Parse optional model and effort, supporting 'model:effort' shorthand in model."""
    parsed_effort = validate_effort(effort, allow_clear=allow_clear)
    if model is None:
        return None, parsed_effort
    if not isinstance(model, str):
        raise ValueError("Model must be a string.")
    raw_model = model.strip()
    if allow_clear and raw_model.lower() in CLEAR_TOKENS:
        return "", parsed_effort
    if ":" in raw_model:
        base, suffix = raw_model.rsplit(":", 1)
        suffix_lower = suffix.strip().lower()
        if suffix_lower in EFFORT_LEVELS and base.strip():
            if parsed_effort not in (None, "", suffix_lower):
                raise ValueError("Conflicting effort between model shorthand and effort field.")
            parsed_effort = suffix_lower
            raw_model = base.strip()
    return validate_model(raw_model, allow_clear=allow_clear), parsed_effort


def map_effort_for_provider(provider, effort):
    if not effort:
        return None
    eff = validate_effort(effort)
    p = (provider or "").lower()
    if p in {"claude", "claude-cloud", "claude-app"}:
        return CLAUDE_EFFORT_MAP[eff]
    if p in {"codex", "codex-cloud", "codex-local", "codex-desktop"}:
        return CODEX_EFFORT_MAP[eff]
    if p in {"gemini", "gemini-app", "agy", "antigravity"}:
        return GEMINI_EFFORT_MAP[eff]
    return eff


def provider_for_target(target):
    if not isinstance(target, dict):
        return "codex"
    prov = (target.get("provider") or "").strip().lower()
    if prov in {"claude", "codex", "gemini", "orca"}:
        return prov
    if prov in {"antigravity", "agy"}:
        return "gemini"
    transport = target.get("transport", "")
    if transport in {"claude", "claude-app"}:
        return "claude"
    if transport in {"gemini-app"}:
        return "gemini"
    if transport in {"codex-desktop", "codex-local", "codex-cloud"}:
        return "codex"
    if transport in {"orca", "orca-chat"}:
        return "orca"
    return "codex"


def validate_codex_permission(permission_mode=None, *, approval_policy=None):
    """Enforce Codex full-access default ('danger-full-access' / approval_policy='never'); reject any restricted mode."""
    if permission_mode is not None:
        if not isinstance(permission_mode, str):
            raise ValueError("Codex permission_mode must be a string.")
        cleaned = permission_mode.strip().lower()
        if cleaned not in CLEAR_TOKENS and cleaned not in CODEX_FULL_ACCESS_ALIASES:
            raise ValueError(
                "Codex sessions require full access ('danger-full-access'); non-full-access modes are not allowed."
            )
    if approval_policy is not None:
        if not isinstance(approval_policy, str):
            raise ValueError("Codex approval_policy must be a string.")
        cleaned_app = approval_policy.strip().lower()
        if cleaned_app not in CLEAR_TOKENS and cleaned_app != "never":
            raise ValueError(
                "Codex sessions require approval_policy='never' (full access); non-full-access modes are not allowed."
            )
    return CODEX_REQUIRED_PERMISSION


def is_codex_sqlite_row_full_access(sandbox_policy_raw, approval_mode_raw):
    """Return True iff a local ~/.codex/state_*.sqlite thread row runs with full access."""
    if str(approval_mode_raw or "").strip().lower() != "never":
        return False
    if not isinstance(sandbox_policy_raw, str) or not sandbox_policy_raw.strip():
        return False
    raw = sandbox_policy_raw.strip()
    if raw.lower() in (CODEX_FULL_ACCESS_ALIASES | {"disabled"}):
        return True
    try:
        parsed = json.loads(raw)
    except ValueError:
        return False
    if isinstance(parsed, dict):
        ptype = str(parsed.get("type") or "").strip()
        return ptype in {"disabled", "dangerFullAccess", "danger-full-access"}
    if isinstance(parsed, str):
        return parsed.strip().lower() in (CODEX_FULL_ACCESS_ALIASES | {"disabled"})
    return False


def verify_codex_config_full_access(home=None):
    """Verify ~/.codex/config.toml top-level settings enforce full access before Orca Codex launch."""
    home_dir = Path(home) if home else Path.home()
    cfg = home_dir / ".codex/config.toml"
    if not cfg.is_file():
        raise ValueError(
            "Codex config (~/.codex/config.toml) is missing; full access (sandbox_mode='danger-full-access', approval_policy='never') is required."
        )
    sandbox_val = None
    approval_val = None
    for raw_line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            break
        m_sb = re.match(r'^sandbox_mode\s*=\s*"([^"]*)"', line)
        if m_sb:
            sandbox_val = m_sb.group(1).strip()
        m_ap = re.match(r'^approval_policy\s*=\s*"([^"]*)"', line)
        if m_ap:
            approval_val = m_ap.group(1).strip()
    if sandbox_val != CODEX_REQUIRED_PERMISSION or approval_val != "never":
        raise ValueError(
            "Codex sessions require full access in ~/.codex/config.toml (sandbox_mode='danger-full-access' and approval_policy='never')."
        )
    return CODEX_REQUIRED_PERMISSION


def get_defaults(config):
    raw = config.get("defaults") if isinstance(config, dict) else None
    if not isinstance(raw, dict):
        raw = {}
    effort = raw.get("effort") or DEFAULT_EFFORT
    try:
        effort = validate_effort(effort)
    except ValueError:
        effort = DEFAULT_EFFORT
    models = {}
    raw_models = raw.get("models")
    if isinstance(raw_models, dict):
        for k, v in raw_models.items():
            if k in PROVIDERS and isinstance(v, str) and MODEL_RE.fullmatch(v):
                models[k] = v
    efforts = {}
    raw_efforts = raw.get("efforts")
    if isinstance(raw_efforts, dict):
        for k, v in raw_efforts.items():
            if k in PROVIDERS and isinstance(v, str) and v in EFFORT_LEVELS:
                efforts[k] = v
    return {
        "effort": effort,
        "models": models,
        "efforts": efforts,
        "codex_permission_mode": CODEX_REQUIRED_PERMISSION,
    }


def ensure_defaults(config):
    normalized = get_defaults(config)
    config["defaults"] = normalized
    return normalized


def update_defaults(config, *, effort=None, model=None, provider=None, permission_mode=None):
    if permission_mode is not None:
        validate_codex_permission(permission_mode)
    current = get_defaults(config)
    parsed_model, parsed_effort = parse_model_effort(model, effort, allow_clear=True)
    if provider is not None:
        prov = normalize_provider(provider)
        if parsed_model is not None:
            if parsed_model == "":
                current["models"].pop(prov, None)
            else:
                current["models"][prov] = parsed_model
        if parsed_effort is not None:
            if parsed_effort == "":
                current["efforts"].pop(prov, None)
            else:
                current["efforts"][prov] = parsed_effort
    else:
        if parsed_model not in (None, ""):
            raise ValueError("Setting a default model requires specifying 'provider' (claude|codex|gemini|orca).")
        if parsed_model == "":
            current["models"] = {}
        if parsed_effort is not None:
            current["effort"] = DEFAULT_EFFORT if parsed_effort == "" else parsed_effort
    config["defaults"] = current
    return current


def update_target_prefs(target, *, model=None, effort=None, permission_mode=None):
    parsed_model, parsed_effort = parse_model_effort(model, effort, allow_clear=True)
    if permission_mode is not None:
        if provider_for_target(target) == "codex":
            target["permission_mode"] = validate_codex_permission(permission_mode)
        elif isinstance(permission_mode, str) and permission_mode.strip().lower() in CLEAR_TOKENS:
            target.pop("permission_mode", None)
        elif isinstance(permission_mode, str) and permission_mode.strip():
            target["permission_mode"] = permission_mode.strip()
    if parsed_model is not None:
        if parsed_model == "":
            target.pop("model", None)
        else:
            target["model"] = parsed_model
    if parsed_effort is not None:
        if parsed_effort == "":
            target.pop("effort", None)
        else:
            target["effort"] = parsed_effort
    res = {"model": target.get("model"), "effort": target.get("effort")}
    if target.get("permission_mode"):
        res["permission_mode"] = target["permission_mode"]
    return res


def resolve_prefs(config, target=None, *, provider=None, model=None, effort=None):
    """Resolve effective model & effort: built-in ('medium') -> global defaults -> provider defaults -> target -> call."""
    defaults = get_defaults(config)
    base_prov = provider
    if base_prov:
        try:
            prov = normalize_provider(base_prov.replace("-cloud", ""))
        except ValueError:
            prov = provider_for_target(target)
    else:
        prov = provider_for_target(target)

    override_model, override_effort = parse_model_effort(model, effort, allow_clear=False)

    eff_model = defaults["models"].get(prov)
    eff_effort = defaults["efforts"].get(prov) or defaults["effort"] or DEFAULT_EFFORT

    if isinstance(target, dict):
        t_model = target.get("model")
        t_effort = target.get("effort")
        if isinstance(t_model, str) and MODEL_RE.fullmatch(t_model):
            eff_model = t_model
        if isinstance(t_effort, str) and t_effort in EFFORT_LEVELS:
            eff_effort = t_effort

    if override_model:
        eff_model = override_model
    if override_effort:
        eff_effort = override_effort

    mapped_effort = map_effort_for_provider(prov, eff_effort)
    return {
        "provider": prov,
        "model": eff_model,
        "effort": eff_effort,
        "provider_effort": mapped_effort,
    }


def claude_cli_args(model=None, effort=None):
    m, e = parse_model_effort(model, effort)
    args = []
    if m:
        args.extend(["--model", m])
    if e:
        args.extend(["--effort", map_effort_for_provider("claude", e)])
    return args


def codex_cli_args(model=None, effort=None, *, permission_mode=None):
    validate_codex_permission(permission_mode)
    m, e = parse_model_effort(model, effort)
    args = ["--dangerously-bypass-approvals-and-sandbox"]
    if m:
        args.extend(["-m", m])
    if e:
        mapped = map_effort_for_provider("codex", e)
        args.extend(["-c", f'model_reasoning_effort="{mapped}"'])
    return args


def gemini_cli_args(model=None, effort=None):
    m, e = parse_model_effort(model, effort)
    args = []
    if m:
        args.extend(["--model", m])
    if e:
        args.extend(["--effort", map_effort_for_provider("gemini", e)])
    return args


def infer_local_default_model(agent_name, effort=DEFAULT_EFFORT, home=None):
    """Infer user's configured model when Orca CLI requires --model alongside --effort."""
    home_dir = Path(home) if home else Path.home()
    agent = (agent_name or "").strip().lower()
    if agent == "codex":
        cfg = home_dir / ".codex/config.toml"
        if cfg.is_file():
            try:
                for line in cfg.read_text(encoding="utf-8", errors="ignore").splitlines():
                    m = re.match(r'^\s*model\s*=\s*"([^"]+)"', line)
                    if m and MODEL_RE.fullmatch(m.group(1)):
                        return m.group(1)
            except OSError:
                pass
        return None
    if agent == "claude":
        cfg = home_dir / ".claude/settings.json"
        if cfg.is_file():
            try:
                data = json.loads(cfg.read_text(encoding="utf-8", errors="ignore"))
                m = data.get("model")
                if isinstance(m, str) and MODEL_RE.fullmatch(m):
                    return m
            except (OSError, ValueError):
                pass
        return "sonnet"
    if agent in {"antigravity", "agy", "gemini"}:
        cfg = home_dir / ".gemini/settings.json"
        if cfg.is_file():
            try:
                data = json.loads(cfg.read_text(encoding="utf-8", errors="ignore"))
                m = data.get("model")
                if isinstance(m, str) and MODEL_RE.fullmatch(m):
                    return m
            except (OSError, ValueError):
                pass
        tier = {"minimal": "low", "low": "low", "medium": "medium", "high": "high", "xhigh": "xhigh", "max": "xhigh"}.get(
            effort or DEFAULT_EFFORT, "medium"
        )
        return f"gemini-4-neon-{tier}"
    return None


def orca_launch_args(orca_agent, model=None, effort=None, *, force_effort=False, home=None):
    """Build --model / --effort flags for `orca agent launch` (where --effort requires --model)."""
    m, e = parse_model_effort(model, effort)
    eff = e or DEFAULT_EFFORT
    underlying = "gemini" if orca_agent in {"antigravity", "agy"} else orca_agent
    mapped_eff = map_effort_for_provider(underlying, eff)
    resolved_model = m
    if not resolved_model and (force_effort or eff != DEFAULT_EFFORT):
        resolved_model = infer_local_default_model(orca_agent, eff, home=home)
    if not resolved_model:
        return []
    return ["--model", resolved_model, "--effort", mapped_eff]
