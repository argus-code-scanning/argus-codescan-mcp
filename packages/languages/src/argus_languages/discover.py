from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path

from argus_languages.skipped import (
    MAX_SCAN_DEPTH,
    NOT_A_REGULAR_FILE,
    SYMLINK,
    TOO_DEEP,
    UNREADABLE,
    SkipLog,
)

SKIP_DIRS = {
    "node_modules", ".git", "dist", "build", ".next", "coverage", "vendor",
    "__pycache__", "target", "obj", ".venv", "venv", ".terraform",
    ".idea", ".vscode", "Pods", "DerivedData", ".dart_tool", ".pub-cache",
    ".gradle",
}

# Flutter platform folders under android/ are scanned; skip build artifacts only
FLUTTER_SKIP_DIR_NAMES = {".gradle", "build", "Pods", "DerivedData"}

GENERATED_DART_SUFFIXES = (".g.dart", ".freezed.dart", ".gr.dart", ".mocks.dart")

LanguageId = str

EXT_MAP: dict[str, LanguageId] = {
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript", ".mts": "typescript", ".cts": "typescript",
    ".py": "python", ".pyw": "python",
    ".java": "java", ".jsp": "jsp",
    ".php": "php", ".phtml": "php",
    ".go": "go",
    ".rb": "ruby", ".erb": "ruby",
    ".cs": "csharp",
    ".rs": "rust",
    ".tf": "terraform", ".tfvars": "terraform", ".hcl": "terraform",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".bat": "batch", ".cmd": "batch",
    ".ps1": "powershell", ".psm1": "powershell", ".psd1": "powershell",
    ".vbs": "vbscript", ".vbe": "vbscript",
    ".hta": "hta",
    ".html": "html", ".htm": "html",
    ".sql": "sql",
    ".kt": "kotlin", ".kts": "kotlin",
    ".swift": "swift",
    ".scala": "scala",
    ".pl": "perl", ".pm": "perl",
    ".lua": "lua",
    ".ex": "elixir", ".exs": "elixir",
    ".vue": "vue",
    ".dart": "dart",
}

ANSIBLE_PATH_MARKERS = (
    "/roles/", "/playbooks/", "/tasks/", "/handlers/", "/vars/", "/defaults/",
    "/group_vars/", "/host_vars/", "/inventory/",
)


@dataclass
class ScannedFile:
    path: Path
    relative: str
    language: LanguageId


def _is_ansible_yaml(rel: str, content: str) -> bool:
    lower = rel.lower()
    if any(m in lower for m in ANSIBLE_PATH_MARKERS):
        return True
    if re.search(r"ansible\.builtin|ansible\.legacy|- hosts:|become:|gather_facts:", content):
        return True
    return "playbook" in Path(lower).name


def _is_kubernetes_yaml(rel: str, content: str) -> bool:
    lower = rel.lower()
    if any(p in lower for p in ("/k8s/", "/kubernetes/", "/manifests/")):
        return True
    return bool(
        re.search(r"^\s*apiVersion:", content, re.M) and re.search(r"^\s*kind:", content, re.M)
    )


def _is_flutter_pubspec(name: str, content: str) -> bool:
    if name != "pubspec.yaml":
        return False
    return "dependencies:" in content or "flutter:" in content


# Committed environment files. A plain local ``.env`` is not scanned: it is
# normally gitignored and holds developer-only settings.
DOTENV_EXAMPLE_NAMES = {".env.example", ".env.sample", ".env.dist", ".env.template"}
DOTENV_PRODUCTION_NAMES = {".env.production", ".env.prod"}


def _dotenv_language(name: str) -> LanguageId | None:
    if name in DOTENV_EXAMPLE_NAMES:
        return "dotenv-example"
    if name in DOTENV_PRODUCTION_NAMES:
        return "dotenv-production"
    return None


def _is_github_actions(rel: str, name: str) -> bool:
    """.github/workflows/*.yml and action.yml (composite and JavaScript actions)."""
    if not name.endswith((".yml", ".yaml")):
        return False
    posix = "/" + Path(rel).as_posix().lower()
    return "/.github/workflows/" in posix or name in ("action.yml", "action.yaml")


# AI coding-agent instruction files (#148). Agents follow these without the user seeing them.
AGENT_RULES_FILES = frozenset(
    {".cursorrules", ".windsurfrules", ".clinerules", ".roorules", "agents.md", "claude.md",
     "claude.local.md", "gemini.md", "copilot-instructions.md"}
)
AGENT_DIRS = frozenset(
    {".cursor", ".claude", ".continue", ".windsurf", ".clinerules", ".gemini", ".roo"}
)
_AGENT_RULE_DIRS = (
    "/.cursor/rules/", "/.claude/", "/.continue/", "/.windsurf/rules/", "/.clinerules/",
    "/.github/instructions/", "/.github/prompts/", "/.gemini/", "/.roo/rules",
)


def _is_agent_rules(rel: str, name: str) -> bool:
    if name in AGENT_RULES_FILES:
        return True
    posix = "/" + Path(rel).as_posix().lower()
    if not name.endswith((".md", ".mdc", ".txt", ".prompt")):
        return False
    return any(d in posix for d in _AGENT_RULE_DIRS)


def _is_spring_config(name: str) -> bool:
    """application.properties, application-prod.yml, ... (Spring Boot externalised config)."""
    return name.startswith("application") and name.endswith((".properties", ".yml", ".yaml"))


_TOMCAT_MANAGER_CONTEXT = re.compile(
    r"(?:^|/)(?:host-)?manager/meta-inf/context\.xml$|(?:^|/)catalina/[^/]+/(?:host-)?manager\.xml$"
)


def _web_server_language(rel: str, name: str) -> LanguageId | None:
    """IIS web.config (and its transforms, not web.Debug.config), Tomcat, Caddyfile (#376)."""
    if name == "web.config" or (
        name.startswith("web.") and name.endswith(".config") and name != "web.debug.config"
    ):
        return "iis-config"
    if name == "tomcat-users.xml" or _TOMCAT_MANAGER_CONTEXT.search(rel.lower()):
        return "tomcat-config"
    if name == "caddyfile" or name.startswith("caddyfile.") or name.endswith(".caddyfile"):
        return "caddy-config"
    return None


def _is_generated_dart(name: str) -> bool:
    lower = name.lower()
    return any(lower.endswith(suffix) for suffix in GENERATED_DART_SUFFIXES)


_BUILD_OUTPUT_SUFFIXES = (".dll", ".pdb", ".class", ".exe", ".jar", ".so", ".o")


def _is_build_output(directory: Path) -> bool:
    """.NET / Java / C build output (bin/Debug, bin/*.dll) rather than a folder of scripts."""
    try:
        for child in directory.iterdir():
            if child.name in {"Debug", "Release", "net8.0", "net6.0"}:
                return True
            if child.suffix.lower() in _BUILD_OUTPUT_SUFFIXES:
                return True
    except OSError:
        return False  # the walk reports it as unreadable
    return False


_SHEBANG = re.compile(r"^#!\s*(?:/usr)?(?:/local)?/bin/(?:env\s+(?:-\S+\s+)*)?(\w+)")
_SHEBANG_LANG = {
    "sh": "shell", "bash": "shell", "zsh": "shell", "dash": "shell", "ksh": "shell",
    "pwsh": "powershell", "powershell": "powershell",
}


def _shebang_language(content: str) -> LanguageId | None:
    """Extensionless scripts (bin/deploy, scripts/setup) by their #! line."""
    match = _SHEBANG.match(content[:200])
    return _SHEBANG_LANG.get(match.group(1)) if match else None  # type: ignore[return-value]


def classify_file(path: Path, root: Path, content: str) -> LanguageId | None:
    rel = path.relative_to(root).as_posix()
    name = path.name.lower()

    if _is_generated_dart(name):
        return None
    if _is_agent_rules(rel, name):
        return "agent-rules"

    if name == "androidmanifest.xml":
        parts = [part.lower() for part in Path(rel).parts]
        if any(parts[i : i + 2] == ["src", "debug"] for i in range(len(parts) - 1)):
            return None
        return "android-manifest"
    apple_path = "ios" in rel.lower() or "macos" in rel.lower()
    if name == "info.plist" and (apple_path or "CFBundle" in content):
        return "flutter"
    if _is_flutter_pubspec(name, content):
        return "flutter"

    dotenv = _dotenv_language(name)
    if dotenv:
        return dotenv
    if name.endswith(".blade.php"):
        return "blade"
    if name == "composer.json":
        return "composer"
    if name == "package.json":
        return "npm-manifest"
    if name.startswith("requirements") and name.endswith(".txt"):
        return "python-requirements"
    if name == "pyproject.toml":
        return "python-manifest"

    web_server = _web_server_language(rel, name)
    if web_server:
        return web_server

    if name == "dockerfile" or name.endswith(".dockerfile"):
        return "docker"
    if name.startswith("docker-compose") and name.endswith((".yml", ".yaml")):
        return "docker"

    ext = path.suffix.lower()
    if ext in (".yaml", ".yml"):
        if _is_github_actions(rel, name):
            return "github-actions"
        if _is_ansible_yaml(rel, content):
            return "ansible"
        if _is_kubernetes_yaml(rel, content):
            return "kubernetes"
        if _is_spring_config(name):
            return "spring-config"
        return None

    if ext == ".json" and _is_kubernetes_yaml(rel, content):
        return "kubernetes"

    if ext == ".properties" and _is_spring_config(name):
        return "spring-config"

    if not ext:
        return _shebang_language(content)
    return EXT_MAP.get(ext)


def _may_be_scanned(path: Path, root: Path) -> bool:
    """Whether a file that was not read could have been scanned, going by its name.

    YAML, JSON, Info.plist and extensionless files are classified by their content, so they count.
    """
    if classify_file(path, root, "") is not None:
        return True
    return path.suffix.lower() in ("", ".yaml", ".yml", ".json") or path.name == "Info.plist"


def discover_files(target: Path, skipped: SkipLog | None = None) -> list[ScannedFile]:
    """Files under ``target`` to scan; what could not be looked at is added to ``skipped``."""
    root = target if target.is_dir() else target.parent
    out: list[ScannedFile] = []
    log = skipped if skipped is not None else SkipLog()

    def skip(entry: Path, reason: str) -> None:
        log.add(entry.relative_to(root).as_posix(), reason)

    def should_skip_dir(entry: Path, name: str) -> bool:
        if name in SKIP_DIRS:
            return True
        if name == "bin":
            return _is_build_output(entry)  # bin/ with scripts (bin/setup, bin/deploy) is scanned
        if name == ".github":
            return False  # workflows live in .github/workflows
        if name in AGENT_DIRS or name.lower() in AGENT_RULES_FILES:
            return False  # AI agent rules (#148): .cursor/, .claude/, .cursorrules, ...
        if name.startswith(".") and not _dotenv_language(name.lower()):
            return True
        # Keep android/ but skip nested Gradle build dirs
        if name in FLUTTER_SKIP_DIR_NAMES and "android" in str(entry).lower():
            return True
        return False

    def add_file(entry: Path, mode: int) -> None:
        # Opening a FIFO or a device can block the scan, so only regular files are read.
        if not stat.S_ISREG(mode):
            if _may_be_scanned(entry, root):
                skip(entry, NOT_A_REGULAR_FILE)
            return
        try:
            content = entry.read_text(encoding="utf-8", errors="replace")
        except OSError:
            if _may_be_scanned(entry, root):
                skip(entry, UNREADABLE)
            return
        language = classify_file(entry, root, content)
        if language:
            relative = entry.relative_to(root).as_posix()
            out.append(ScannedFile(path=entry, relative=relative, language=language))

    def visit(entry: Path, depth: int) -> None:
        mode = entry.lstat().st_mode
        # Do not follow project symlinks: they can escape the scan root or
        # create cycles, and relative-path reporting assumes files stay inside it.
        if stat.S_ISLNK(mode):
            if entry.name != "bin" and should_skip_dir(entry, entry.name):
                log.ignored += 1
            elif entry.is_dir() or _may_be_scanned(entry, root):
                skip(entry, SYMLINK)
        elif should_skip_dir(entry, entry.name):
            log.ignored += 1
        elif stat.S_ISDIR(mode):
            walk(entry, depth + 1)
        else:
            add_file(entry, mode)

    def walk(directory: Path, depth: int) -> None:
        if depth > MAX_SCAN_DEPTH:
            skip(directory, TOO_DEEP)
            return
        try:
            entries = list(directory.iterdir())
        except OSError:
            skip(directory, UNREADABLE)
            return
        for entry in entries:
            try:
                visit(entry, depth)
            except OSError:  # in a folder that can be listed but not entered
                skip(entry, UNREADABLE)

    if target.is_dir():
        walk(target, 0)
    elif target.exists():
        add_file(target, target.stat().st_mode)

    return out


SUPPORTED_LANGUAGES = sorted(
    set(EXT_MAP.values())
    | {
        "terraform",
        "ansible",
        "docker",
        "kubernetes",
        "shell",
        "batch",
        "powershell",
        "vbscript",
        "hta",
        "html",
        "sql",
        "flutter",
        "android-manifest",
        "dart",
        "blade",
        "composer",
        "dotenv-production",
        "dotenv-example",
        "spring-config",
        "github-actions",
        "agent-rules",
        "npm-manifest",
        "python-requirements",
        "python-manifest",
        "iis-config",
        "tomcat-config",
        "caddy-config",
    }
)
