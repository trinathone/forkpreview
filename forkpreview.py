#!/usr/bin/env python3
"""forkpreview: audit a repo for fork-PR preview build exposure.

A pull request from a fork can edit the build command, the install hooks or a
build script. If a Vercel or Netlify preview build runs that code with the
project's environment variables, the fork author can read those variables.
forkpreview reads the files in a repo and reports which of those paths exist.

Read-only. Standard library only. No network. It never reads .env values and
never prints a secret value: only variable names are reported.
"""

import json
import os
import re
import sys
from dataclasses import dataclass, field

VERSION = "0.1.0"

# Findings and verdicts
CRITICAL, HIGH, MEDIUM = "CRITICAL", "HIGH", "MEDIUM"
SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2}
EXPOSED, REVIEW, NO_PREVIEW, CLEAN = "EXPOSED", "REVIEW", "NO-PREVIEW", "CLEAN"

# Env name classification
SECRET_TOKENS = {
    "KEY", "KEYS", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD",
    "PASSWD", "PRIVATE", "DSN", "CREDENTIAL", "CREDENTIALS", "AUTH",
    "APIKEY",
}
SECRET_SUBSTRINGS = ("DATABASE_URL", "SERVICE_ROLE", "SERVICEROLE")
# Names that contain a secret-looking token but are public by design.
BENIGN_MARKERS = ("ANON", "PUBLISHABLE", "PUBLIC_KEY", "SITE_KEY", "CLIENT_ID")
PUBLIC_PREFIXES = (
    "NEXT_PUBLIC_", "VITE_", "PUBLIC_", "REACT_APP_", "EXPO_PUBLIC_",
    "NUXT_PUBLIC_", "GATSBY_",
)

# package.json scripts
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "prepare")
BUILD_SCRIPTS = ("build", "prebuild", "postbuild", "vercel-build",
                 "netlify-build") + INSTALL_HOOKS
LIFECYCLE_NO_RUN = {"build", "test", "start", "install", "prepare"}

# Files and env references
PLATFORM_FILES = ("vercel.json", "netlify.toml")
ENV_EXAMPLE_NAMES = (".env.example", ".env.sample", ".env.template",
                     ".env.dist", "env.example")
CODE_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts",
             ".py", ".sh", ".vue", ".svelte", ".astro", ".rb", ".go"}
SKIP_DIRS = {"node_modules", ".git", ".next", "dist", "build", ".venv",
             "venv", "__pycache__", ".turbo", ".vercel", ".netlify",
             "coverage", "vendor"}
MAX_CODE_FILES = 2000
MAX_FILE_BYTES = 256 * 1024
NAME = r"([A-Za-z_][A-Za-z0-9_]*)"
ENV_REF_PATTERNS = [
    re.compile(r"process\.env\." + NAME),
    re.compile(r"process\.env\[\s*['\"]" + NAME + r"['\"]\s*\]"),
    re.compile(r"import\.meta\.env\." + NAME),
    re.compile(r"Deno\.env\.get\(\s*['\"]" + NAME + r"['\"]"),
    re.compile(r"os\.environ\[\s*['\"]" + NAME + r"['\"]\s*\]"),
    re.compile(r"os\.environ\.get\(\s*['\"]" + NAME + r"['\"]"),
    re.compile(r"os\.getenv\(\s*['\"]" + NAME + r"['\"]"),
]
ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=")

# Command chain tracing
SPLIT_RE = re.compile(r"\s*(?:&&|\|\||;|\||\n)\s*")
PM_RE = re.compile(
    r"^(?:\w+=\S+\s+)*(?:(?:npx|corepack)\s+)?(npm|pnpm|yarn|bun)"
    r"(?:\s+(?P<rest>.*))?$")
PM_FLAGS_WITH_VALUE = {"--prefix", "--filter", "-F", "--workspace", "-w",
                       "--cwd", "-C", "--dir", "--registry", "--cache"}
PM_RUN_WORDS = {"run", "run-script"}
PM_NOT_SCRIPTS = {"exec", "x", "dlx"}
SCRIPT_NAME_RE = re.compile(r"[\w:.\-]+")
INTERP_RE = re.compile(
    r"^(?:(?:\w+=\S+)\s+)*(node|bash|sh|zsh|python3?|deno|tsx|ts-node)\s+"
    r"(?P<rest>[^;&|]+)")
# Per-interpreter flags. WITH_VALUE flags take a separate value; NO_FILE flags
# mean inline code or a module name, so there is no script file to trace.
# For shells, -e/-x/-u are ordinary flags and only -c is inline.
NODE_FLAGS_WITH_VALUE = {"-r", "--require", "--import", "--loader",
                         "--experimental-loader"}
NODE_NO_FILE_FLAGS = {"-e", "-p", "--eval", "--print"}
PY_FLAGS_WITH_VALUE = {"-W", "-X"}
SHELL_FLAGS_WITH_VALUE = {"--rcfile", "--init-file"}
SHELLS = {"bash", "sh", "zsh"}
PYTHONS = {"python", "python3"}
DIRECT_SCRIPT_RE = re.compile(r"^(\./[^\s;&|]+|[\w./\-]+\.(?:sh|js|mjs|cjs|py))")
MAX_DEPTH = 6


@dataclass
class Finding:
    rule: str
    severity: str
    message: str
    details: list = field(default_factory=list)

    def to_dict(self):
        return {"rule": self.rule, "severity": self.severity,
                "message": self.message, "details": list(self.details)}


def load_json_safe(path):
    """Return parsed JSON object from path, or None on any read/parse error."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, (dict, list)) else None


TOML_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f",
                '"': '"', "\\": "\\"}


def _toml_value(raw):
    raw = raw.strip()
    if raw[:1] == '"':
        out, i = [], 1
        while i < len(raw) and raw[i] != '"':
            if raw[i] == "\\" and i + 1 < len(raw):
                out.append(TOML_ESCAPES.get(raw[i + 1], raw[i:i + 2]))
                i += 2
            else:
                out.append(raw[i])
                i += 1
        return "".join(out)
    if raw[:1] == "'":
        end = raw.find("'", 1)
        return raw[1:end] if end > 0 else raw[1:]
    return raw.split("#", 1)[0].strip()


def parse_netlify_toml(text):
    """Line parser for the few netlify.toml parts we need.

    Returns {"commands": [(section, command)], "env_keys": [(section, name)],
    "plugins": [package]}. Env values are never stored.
    """
    out = {"commands": [], "env_keys": [], "plugins": []}
    section = ""
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("[["):
            section = line.strip("[] \t#").split("#")[0].strip()
            if section == "plugins":
                out["plugins"].append(None)
            continue
        if line.startswith("["):
            section = line.split("]")[0].strip("[] \t")
            continue
        if "=" not in line:
            continue
        key, _, raw = line.partition("=")
        key = key.strip().strip("\"'")
        raw = raw.strip()
        is_build = section == "build" or re.fullmatch(
            r"context\.[^.]+(?:\.build)?", section) is not None
        is_env = section.endswith("environment")
        if key == "command" and is_build:
            if raw.startswith('"""') or raw.startswith("'''"):
                delim, body = raw[:3], raw[3:]
                while delim not in body and i < len(lines):
                    body += "\n" + lines[i]
                    i += 1
                value = body.split(delim)[0].strip()
            else:
                value = _toml_value(raw)
            out["commands"].append((section, value))
        elif is_env:
            out["env_keys"].append((section, key))
        elif key == "package" and section == "plugins":
            value = _toml_value(raw)
            if out["plugins"] and out["plugins"][-1] is None:
                out["plugins"][-1] = value
            else:
                out["plugins"].append(value)
    out["plugins"] = [p for p in out["plugins"] if p]
    return out


def read_package_scripts(root):
    """Return the scripts dict of root/package.json ({} if absent or bad)."""
    data = load_json_safe(os.path.join(root, "package.json"))
    scripts = data.get("scripts") if isinstance(data, dict) else None
    if not isinstance(scripts, dict):
        return {}
    return {str(k): v for k, v in scripts.items() if isinstance(v, str)}


def pm_script_name(seg):
    """Return the package.json script a package manager command runs, or None."""
    pm = PM_RE.match(seg)
    if not pm:
        return None
    words = []
    tokens = (pm.group("rest") or "").split()
    i = 0
    while i < len(tokens) and len(words) < 2:
        tok = tokens[i]
        if tok.startswith("-"):
            i += 2 if tok in PM_FLAGS_WITH_VALUE else 1
            continue
        words.append(tok)
        i += 1
    if not words:
        return None
    if words[0] in PM_RUN_WORDS:
        name = words[1] if len(words) > 1 else None
    else:
        name = words[0]
        if name in PM_NOT_SCRIPTS:
            return None
        if pm.group(1) == "bun":
            return None
        if pm.group(1) == "npm" and name not in LIFECYCLE_NO_RUN:
            return None
    return name if name and SCRIPT_NAME_RE.fullmatch(name) else None


def interp_script_path(rest, interp="node"):
    """Return the script file in an interpreter's arguments, or None."""
    tokens = rest.split()
    i = 0
    while i < len(tokens) and tokens[i][:1] in "-+" and len(tokens[i]) > 1:
        tok = tokens[i]
        flag = tok.split("=", 1)[0]
        if interp in SHELLS:
            if tok[0] == "-" and tok[1] != "-" and "c" in tok[1:]:
                return None
            # -o and +o, alone or ending a cluster like -euo, take a value
            takes = ((tok[-1] == "o" and not tok.startswith("--"))
                     or flag in SHELL_FLAGS_WITH_VALUE)
        elif interp in PYTHONS:
            if flag[:2] in ("-c", "-m"):
                return None
            takes = tok in PY_FLAGS_WITH_VALUE
        else:
            if flag in NODE_NO_FILE_FLAGS:
                return None
            takes = tok in NODE_FLAGS_WITH_VALUE
        i += 2 if takes else 1
    return tokens[i] if i < len(tokens) else None


def resolve_command_chain(command, scripts, root=None, _seen=None, _depth=0):
    """Trace a build command to its package.json scripts and script files.

    Returns a list of readable steps, for example
    ["npm run build", "build: node scripts/build.js && next build",
     "file: scripts/build.js"]. Loops and deep chains are cut off.
    """
    seen = set() if _seen is None else _seen
    steps = []
    if _depth == 0:
        steps.append(command)
    if _depth >= MAX_DEPTH or not isinstance(command, str):
        return steps
    for seg in SPLIT_RE.split(command.strip()):
        seg = seg.strip()
        if not seg:
            continue
        if PM_RE.match(seg):
            name = pm_script_name(seg)
            if name and name in scripts and name not in seen:
                seen.add(name)
                for hook in ("pre" + name, name, "post" + name):
                    if hook in scripts:
                        steps.append("%s: %s" % (hook, scripts[hook]))
                        steps.extend(resolve_command_chain(
                            scripts[hook], scripts, root, seen, _depth + 1)[0:])
            continue
        im = INTERP_RE.match(seg)
        if im:
            path = interp_script_path(im.group("rest"), im.group(1))
        else:
            dm = DIRECT_SCRIPT_RE.match(seg)
            path = dm.group(1) if dm else None
        if path:
            note = "file: " + path
            if root is not None:
                full = os.path.join(root, path)
                note += "" if os.path.isfile(full) else " (not found in repo)"
            steps.append(note)
    return steps


def has_secret_look(name):
    """True if the env name looks like it holds a secret."""
    upper = name.upper()
    if any(m in upper for m in BENIGN_MARKERS):
        return False
    if any(s in upper for s in SECRET_SUBSTRINGS):
        return True
    return any(tok in SECRET_TOKENS for tok in upper.split("_"))


def classify_env_name(name):
    """Return 'secret', 'public', 'secret-public' or 'plain' for an env name."""
    upper = name.upper()
    public = upper.startswith(PUBLIC_PREFIXES)
    secret = has_secret_look(upper)
    if public and secret:
        return "secret-public"
    if public:
        return "public"
    return "secret" if secret else "plain"


# PART 2: env collection, scan, verdict, output


def _read_text(path):
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(MAX_FILE_BYTES)
    except OSError:
        return ""


def _rel(path, root):
    return os.path.relpath(path, root).replace(os.sep, "/")


def collect_env_names(root):
    """Collect env variable NAMES referenced in code and listed in example files.

    Plain .env files are never opened. Example files (.env.example and
    friends) yield names only; their values are dropped at the regex.
    Returns {"names": {name: [source, ...]}, "files_scanned": int,
    "truncated": bool}.
    """
    names = {}
    scanned = 0
    truncated = False

    def add(name, source):
        sources = names.setdefault(name, [])
        if source not in sources:
            sources.append(source)

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            path = os.path.join(dirpath, fname)
            if fname in ENV_EXAMPLE_NAMES:
                for line in _read_text(path).splitlines():
                    m = ENV_LINE.match(line)
                    if m:
                        add(m.group(1), _rel(path, root))
                continue
            if os.path.splitext(fname)[1].lower() not in CODE_EXTS:
                continue
            if scanned >= MAX_CODE_FILES:
                truncated = True
                continue
            scanned += 1
            text = _read_text(path)
            for pattern in ENV_REF_PATTERNS:
                for m in pattern.finditer(text):
                    add(m.group(1), _rel(path, root))
    return {"names": names, "files_scanned": scanned, "truncated": truncated}


def _vercel_info(root):
    """Return (commands, env_keys) from vercel.json: [(source, cmd)], [(src, name)]."""
    data = load_json_safe(os.path.join(root, "vercel.json"))
    commands, env_keys = [], []
    if not isinstance(data, dict):
        return commands, env_keys
    for key in ("buildCommand", "installCommand"):
        if isinstance(data.get(key), str) and data[key].strip():
            commands.append(("vercel.json " + key, data[key]))
    for holder, label in ((data, "vercel.json env"),
                          (data.get("build"), "vercel.json build.env")):
        env = holder.get("env") if isinstance(holder, dict) else None
        if isinstance(env, dict):
            env_keys.extend((label, str(k)) for k in env)
    return commands, env_keys


def _netlify_info(root):
    """Return (commands, env_keys, plugins) from netlify.toml."""
    path = os.path.join(root, "netlify.toml")
    parsed = parse_netlify_toml(_read_text(path))
    commands = [("netlify.toml [%s] command" % sec, cmd)
                for sec, cmd in parsed["commands"] if cmd]
    env_keys = [("netlify.toml [%s]" % sec, key)
                for sec, key in parsed["env_keys"]]
    return commands, env_keys, parsed["plugins"]


def _names_of(entries, name_class):
    return sorted(n for n, c in entries if c == name_class)


def scan(root):
    """Scan a repo directory and return the full result dict."""
    display = root.rstrip("/") or root
    scripts = read_package_scripts(root)
    platforms, commands, plugins = [], [], []
    plat_env = []
    if os.path.isfile(os.path.join(root, "vercel.json")):
        platforms.append("vercel")
        cmds, keys = _vercel_info(root)
        commands.extend(cmds)
        plat_env.extend(keys)
    if os.path.isfile(os.path.join(root, "netlify.toml")):
        platforms.append("netlify")
        cmds, keys, plugins = _netlify_info(root)
        commands.extend(cmds)
        plat_env.extend(keys)
    if platforms and not commands and "build" in scripts:
        commands.append(("package.json (platform default)", "npm run build"))

    traced = [{"source": src, "command": cmd,
               "chain": resolve_command_chain(cmd, scripts, root)}
              for src, cmd in commands]

    hooks = [h for h in INSTALL_HOOKS if h in scripts]
    has_build_script = any(s in scripts for s in BUILD_SCRIPTS)

    collected = collect_env_names(root)
    sources = {n: list(s) for n, s in collected["names"].items()}
    for label, key in plat_env:
        sources.setdefault(key, [])
        if label not in sources[key]:
            sources[key].append(label)
    env = [{"name": n, "class": classify_env_name(n), "sources": sources[n]}
           for n in sorted(sources)]

    findings = []
    if platforms:
        findings.extend(_build_findings(traced, scripts, hooks, env, platforms))
    findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule))

    if not platforms and not has_build_script:
        verdict = NO_PREVIEW
    elif any(f.severity in (CRITICAL, HIGH) for f in findings):
        verdict = EXPOSED
    elif findings:
        verdict = REVIEW
    else:
        verdict = CLEAN

    return {
        "tool": "forkpreview", "version": VERSION, "path": display,
        "platforms": platforms, "plugins": plugins, "commands": traced,
        "install_hooks": {h: scripts[h] for h in hooks},
        "env": env, "files_scanned": collected["files_scanned"],
        "scan_truncated": collected["truncated"],
        "findings": [f.to_dict() for f in findings], "verdict": verdict,
    }


def _build_findings(traced, scripts, hooks, env, platforms):
    findings = []
    if traced:
        details = []
        for item in traced:
            details.append("%s: %s" % (item["source"], item["command"]))
            details.extend("  -> " + step for step in item["chain"][1:])
        findings.append(Finding(
            "FORK-BUILD-COMMAND", HIGH,
            "Preview build or install command is defined in repo files a fork "
            "can edit.", details))
    if hooks:
        findings.append(Finding(
            "INSTALL-HOOK", HIGH,
            "Install-time scripts run during the preview install.",
            ["package.json scripts.%s: %s" % (h, scripts[h]) for h in hooks]))
    secret = [e for e in env if e["class"] == "secret"]
    if secret:
        findings.append(Finding(
            "SECRET-ENV", HIGH,
            "Secret-looking env names are reachable by the build.",
            ["%s (%s)" % (e["name"], ", ".join(e["sources"][:2]) or "config")
             for e in secret]))
    leaked = [e for e in env if e["class"] == "secret-public"]
    if leaked:
        findings.append(Finding(
            "PUBLIC-SECRET", CRITICAL,
            "Secret-looking name sits behind a public prefix and ships to "
            "the browser.",
            ["%s (%s)" % (e["name"], ", ".join(e["sources"][:2]) or "config")
             for e in leaked]))
    findings.append(Finding(
        "NO-APPROVAL-EVIDENCE", MEDIUM,
        "Preview platform present (%s). The repo cannot prove fork-build "
        "approval is on; verify the dashboard setting." % ", ".join(platforms),
        []))
    return findings


def render_text(result, quiet=False):
    """Render a scan result as plain text."""
    lines = []
    findings = result["findings"]
    if quiet:
        lines.extend("%s %s" % (f["severity"], f["rule"]) for f in findings)
        lines.append("Verdict: " + result["verdict"])
        return "\n".join(lines)
    lines.append("forkpreview %s: %s" % (result["version"], result["path"]))
    lines.append("Platforms: " + (", ".join(result["platforms"]) or "none"))
    if result["plugins"]:
        lines.append("Netlify plugins: " + ", ".join(result["plugins"]))
    if result["commands"]:
        lines.append("Build commands:")
        for item in result["commands"]:
            lines.append("  %s: %s" % (item["source"], item["command"]))
            lines.extend("    -> " + s for s in item["chain"][1:])
    env = result["env"]
    counts = {c: sum(1 for e in env if e["class"] == c)
              for c in ("secret", "secret-public", "public", "plain")}
    lines.append("Env names: %d (%d secret-looking, %d behind public prefix "
                 "and secret-looking, %d public, %d other)" % (
                     len(env), counts["secret"], counts["secret-public"],
                     counts["public"], counts["plain"]))
    note = "Code files scanned: %d" % result["files_scanned"]
    if result["scan_truncated"]:
        note += " (cap reached, scan incomplete)"
    lines.append(note)
    if findings:
        lines.append("Findings:")
        for f in findings:
            lines.append("  [%s] %s: %s" % (f["severity"], f["rule"], f["message"]))
            lines.extend("      " + d for d in f["details"])
    else:
        lines.append("Findings: none")
    lines.append("Verdict: " + result["verdict"])
    return "\n".join(lines)


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(
        prog="forkpreview",
        description="Audit a repo for fork-PR preview build exposure. "
                    "Read-only, no network, never prints secret values.")
    parser.add_argument("path", nargs="?", default=".",
                        help="repo directory to scan (default: .)")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--quiet", action="store_true",
                        help="print only finding rules and the verdict")
    args = parser.parse_args(argv)
    if not os.path.isdir(args.path):
        print("forkpreview: not a directory: %s" % args.path, file=sys.stderr)
        return 2
    result = scan(args.path)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_text(result, quiet=args.quiet))
    return 1 if result["verdict"] in (EXPOSED, REVIEW) else 0


if __name__ == "__main__":
    sys.exit(main())
