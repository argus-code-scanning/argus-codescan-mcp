"""Detect archive extraction path traversal (Zip Slip) in Python, JS/TS, PHP, and C#."""

from __future__ import annotations

import ast
import re
import warnings
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

from argus_languages.models import Finding, Severity

TOOL_NAME = "argus-languages"
TITLE = "Unsafe archive extraction (Zip Slip)"

SUPPORTED_ZIP_SLIP_LANGUAGES = frozenset({"python", "javascript", "typescript", "php", "csharp"})

RULE_IDS: dict[str, str] = {
    "python": "python-zip-slip",
    "javascript": "js-zip-slip",
    "typescript": "js-zip-slip",
    "php": "php-zip-slip",
    "csharp": "csharp-zip-slip",
}

FIX_GUIDANCE: dict[str, str] = {
    "python-zip-slip": (
        "Validate every archive member path resolves inside the destination directory before "
        "extracting (for tarfile, pass filter='data' on Python 3.12+ or check "
        "os.path.realpath(dest_path).startswith(os.path.realpath(dest) + os.sep) and reject "
        "symlinks)."
    ),
    "js-zip-slip": (
        "Resolve each archive entry against the destination directory and verify "
        "path.resolve(dest, entryName).startsWith(path.resolve(dest) + path.sep) before "
        "writing to disk."
    ),
    "php-zip-slip": (
        "Validate each archive entry name before extracting: reject '..' and absolute paths, "
        "resolve the target path with realpath(), and verify it starts with "
        "realpath($dest) . DIRECTORY_SEPARATOR before writing."
    ),
    "csharp-zip-slip": (
        "Canonicalize the target path with Path.GetFullPath(Path.Combine(dest, entry.FullName)) "
        "and verify it starts with Path.GetFullPath(dest) + Path.DirectorySeparatorChar before "
        "extracting, or use ZipFile.ExtractToDirectory on .NET 8+."
    ),
}

_MAX_CALL_CHARS = 600
_MAX_CALL_NEWLINES = 15

# --- Request / upload severity cues ---------------------------------------------------------

_PY_REQUEST_RE = re.compile(
    r"\b(?:request\.(?:files|FILES|data|body|stream|get_data|form|args|json)|"
    r"req\.files|UploadFile|UploadedFile|InMemoryUploadedFile|FileStorage)\b"
    r"|@\s*(?:(?:app|router|bp)\.(?:route|post|put)|api_view)\b"
)
_PY_UPLOAD_VAR_RE = re.compile(
    r"\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|data|stream))?|"
    r"req(?:uest)?_?(?:file|body|data|upload|archive)|"
    r"user_?(?:file|archive|zip|tar|upload)|"
    r"client_?(?:file|archive|zip|tar))\b",
    re.IGNORECASE,
)

_JS_REQUEST_RE = re.compile(
    r"\b(?:(?:req|request)\.(?:files?|body|query|params)|"
    r"ctx\.request\.files|formData\.get|multipart|multer|busboy|formidable|"
    r"Multer|NextRequest)\b"
    r"|@\s*(?:UploadedFiles?|Post)\b"
    r"|\.formData\s*\("
    r"|\(\s*(?:req|request)(?:\s*:[^,)\n]{1,60})?\s*,\s*(?:res|response)\b"
    r"|\b(?:app|router)\.(?:post|put)\s*\("
)
_JS_MULTIPART_MIME_RE = re.compile(r"multipart/form-data", re.IGNORECASE)
_JS_UPLOAD_VAR_RE = re.compile(
    r"\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|buf|buffer|data))?|"
    r"req(?:uest)?_?(?:file|body|data|upload|archive)|"
    r"user_?(?:file|archive|zip|tar|upload)|"
    r"client_?(?:file|archive|zip|tar))\b",
    re.IGNORECASE,
)

_PHP_REQUEST_RE = re.compile(
    r"\$_(?:FILES|POST|GET|REQUEST)\b"
    r"|\$request\s*->\s*file\s*\("
    r"|\brequest\s*\(\s*\)\s*->\s*file\s*\("
    r"|\b(?:getUploadedFiles|UploadedFile|move_uploaded_file)\b",
    re.IGNORECASE,
)
_PHP_INPUT_STREAM_RE = re.compile(r"php://input", re.IGNORECASE)
_PHP_UPLOAD_VAR_RE = re.compile(
    r"\$(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path))?|"
    r"user_?(?:file|archive|zip|tar|upload)|"
    r"req(?:uest)?_?(?:file|upload|archive))\b",
    re.IGNORECASE,
)

_CS_REQUEST_RE = re.compile(
    r"\b(?:IFormFileCollection|IFormFile|Request\.Form\.Files|HttpContext\.Request|"
    r"Request\.Body|MultipartFormDataContent|HttpPostedFileBase)\b"
    r"|\[\s*(?:HttpPost|HttpPut|FromForm)\b"
    r"|\.OpenReadStream\s*\(\s*\)"
)
_CS_UPLOAD_VAR_RE = re.compile(
    r"\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|stream|path))?|"
    r"user_?(?:file|archive|zip|upload)|"
    r"req(?:uest)?_?(?:file|archive|zip|stream))\b",
    re.IGNORECASE,
)

# --- Guard patterns (checked strictly within the enclosing block's non-string code) ---------

_PY_CANON_RE = re.compile(
    r"\bos\s*\.\s*path\s*\.\s*(?:realpath|abspath)\s*\("
    r"|(?<![.\w])(?:realpath|abspath)\s*\("
    r"|\.resolve\s*\("
)
_PY_CONTAIN_RE = re.compile(
    r"\.startswith\s*\(|\.is_relative_to\s*\(|\b(?:os\s*\.\s*path\s*\.\s*)?commonpath\s*\("
)

_JS_CANON_RE = re.compile(
    r"\bpath\s*\.\s*resolve\s*\("
    r"|\b(?:fs\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)realpath(?:Sync)?\s*\("
    r"|(?<![.\w$])(?:resolve|realpathSync|realpath)\s*\("
)
_JS_STARTS_WITH_RE = re.compile(r"\.startsWith\s*\(")

_PHP_REALPATH_RE = re.compile(r"(?<![>:\w\\])\\?realpath\s*\(", re.IGNORECASE)
_PHP_PREFIX_RE = re.compile(
    r"(?<![>:\w\\])\\?(?:str_starts_with|strpos|strncmp|substr)\s*\(", re.IGNORECASE
)

_CS_GETFULLPATH_RE = re.compile(r"\bPath\s*\.\s*GetFullPath\s*\(")
_CS_STARTSWITH_RE = re.compile(r"\.StartsWith\s*\(")

# --- Archive / extraction patterns ----------------------------------------------------------

_PY_TAR_OPEN_RE = re.compile(r"\b(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\(")
_PY_ZIP_OPEN_RE = re.compile(r"\b(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\(")
_PY_ASSIGN_TAR_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\("
)
_PY_ASSIGN_ZIP_RE = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\("
)
_PY_EXTRACT_CALL_RE = re.compile(
    r"\b(?P<recv>[A-Za-z_]\w*)\s*\.\s*(?P<method>extractall|extract)\s*\("
)
_PY_UNPACK_ARCHIVE_RE = re.compile(r"\b(?:shutil\s*\.\s*)?unpack_archive\s*\(")
_PY_TAR_VAR_NAMES = frozenset(
    {"tar", "tf", "tarf", "tar_file", "tarfile_obj", "tarball", "archive", "arc", "pkg_tar"}
)
_PY_ZIP_VAR_NAMES = frozenset(
    {"zf", "zipf", "zip_file", "zip_ref", "zipfile_obj", "archive", "arc", "pkg_zip"}
)
_PY_NON_ARCHIVE_RECEIVERS = frozenset(
    {"str", "soup", "tag", "bs", "re", "regex", "pattern", "df", "series"}
)
_PY_ARCHIVE_CONTEXT_RE = re.compile(
    r"\b(?:tarfile|zipfile|TarFile|ZipFile)\b|\.(?:getmembers|infolist|namelist)\s*\("
)
_PY_MANUAL_WRITE_RE = re.compile(
    r"(?:\bopen\s*\(|\.(?:write_bytes|write_text)\s*\(|\bshutil\s*\.\s*copyfileobj\s*\()"
)
_PY_MEMBER_PATH_RE = re.compile(
    r"(?:\b(?:os\s*\.\s*path\s*\.\s*)?join\s*\([^)\n]*\b[A-Za-z_]\w*\.(?:name|filename)\b|"
    r"\b(?:Path|PurePath|PosixPath|WindowsPath)\s*\([^)\n]*\b[A-Za-z_]\w*\.(?:name|filename)\b|"
    r"\.joinpath\s*\([^)\n]*\b[A-Za-z_]\w*\.(?:name|filename)\b|"
    r"(?:[fF][rRbB]?|[rRbB][fF])['\"][^'\"\n]*\{[^}\n]*\b[A-Za-z_]\w*\.(?:name|filename)\b|"
    r"[+/]\s*[A-Za-z_]\w*\.(?:name|filename)\b)"
)
_PY_BASENAME_RE = re.compile(
    r"\b(?:os\s*\.\s*path\s*\.\s*)?basename\s*\(|\bPath\s*\([^)\n]*\)\s*\.\s*name\b"
)
_PY_UNSAFE_FILTERS = frozenset(
    {
        '"fully_trusted"',
        "'fully_trusted'",
        'b"fully_trusted"',
        "b'fully_trusted'",
        "tarfile.fully_trusted_filter",
        "fully_trusted_filter",
        "None",
    }
)
_PY_TOP_LEVEL_ARCHIVE_RE = re.compile(
    r"\.(?:extractall|extract|write_bytes|write_text)\s*\(|\bunpack_archive\s*\("
    r"|\bshutil\s*\.\s*copyfileobj\s*\(|\bopen\s*\("
)

_JS_ADMZIP_CALL_RE = re.compile(r"\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo)\s*\(")
_JS_UNZIPPER_EXTRACT_RE = re.compile(r"\bunzipper\s*\.\s*Extract\s*\(")
_JS_DESTRUCTURED_EXTRACT_RE = re.compile(r"(?<!\.)\bExtract\s*\(")
_JS_TAR_EXTRACT_RE = re.compile(r"\btar\s*\.\s*(?:x|extract)\s*\(")
_JS_PRESERVE_PATHS_RE = re.compile(r"\bpreservePaths\s*:\s*true\b")
_JS_WRITE_CALL_RE = re.compile(r"\b(?:writeFileSync|writeFile|createWriteStream)\s*\(")
_JS_ENTRY_STRONG_RE = re.compile(r"\b[A-Za-z_$][\w$]*\s*\.\s*(?:entryName|fileName)\b")
_JS_ENTRY_WEAK_RE = re.compile(r"\b[A-Za-z_$][\w$]*\s*\.\s*(?:path|name)\b")
_JS_ARCHIVE_CONTEXT_RE = re.compile(
    r"\b(?:unzipper|yauzl|jszip|JSZip|adm-zip|AdmZip)\b"
    r"|\.(?:entries|getEntries)\s*\("
    r"|\.on\s*\(\s*['\"]entry['\"]"
)
_JS_PATH_BUILD_RE = re.compile(r"\b(?:path\s*\.\s*)?(?:join|resolve)\s*\(|\+|`")
_JS_BASENAME_RE = re.compile(r"\b(?:path\s*\.\s*)?basename\s*\(")
_JS_VAR_ASSIGN_RE = re.compile(
    r"(?:\b(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)"
)

_PHP_EXTRACT_TO_RE = re.compile(r"->\s*extractTo\s*\(", re.IGNORECASE)
_PHP_MANUAL_WRITE_RE = re.compile(r"\b(?P<fn>file_put_contents|fopen|copy)\s*\(", re.IGNORECASE)
_PHP_ENTRY_NAME_RE = re.compile(r"->\s*getNameIndex\s*\(|\bzip_entry_name\s*\(", re.IGNORECASE)
_PHP_BASENAME_RE = re.compile(r"\bbasename\s*\(", re.IGNORECASE)
_PHP_VAR_ASSIGN_RE = re.compile(r"(\$[A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)")
_PHP_READONLY_MODE_RE = re.compile(r"^['\"]r[bt]?['\"]$", re.IGNORECASE)

_CS_EXTRACT_TO_FILE_RE = re.compile(r"\.\s*ExtractToFile\s*\(")
_CS_MANUAL_WRITE_RE = re.compile(
    r"\b(?:File\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)|"
    r"new\s+FileStream)\s*\("
)
_CS_EXTRACT_TO_DIR_RE = re.compile(r"\bZipFile\s*\.\s*ExtractToDirectory\s*\(")
_CS_ARCHIVE_CONTEXT_RE = re.compile(
    r"\b(?:ZipArchive|ZipArchiveEntry|ZipFile|ZipFileExtensions|System\.IO\.Compression|"
    r"SharpCompress|ICSharpCode\.SharpZipLib|TarReader|TarEntry|ZipInputStream|ZipEntry)\b"
    r"|\.\s*(?:Entries|ExtractToFile|ExtractToDirectory)\b"
)
_CS_FILESTREAM_WRITE_ACCESS_RE = re.compile(r"\bFileAccess\s*\.\s*(?:Write|ReadWrite)\b")
_CS_FILESTREAM_READ_ONLY_RE = re.compile(r"\b(?:FileMode\s*\.\s*Open|FileAccess\s*\.\s*Read)\b")
_CS_FULLNAME_RE = re.compile(r"\b[A-Za-z_]\w*\s*\.\s*FullName\b")
_CS_GETFILENAME_RE = re.compile(r"\bPath\s*\.\s*GetFileName\s*\(")
_CS_VAR_ASSIGN_RE = re.compile(
    r"(?:\b(?:var|string|readonly\s+string)\s+)?([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)"
)
_CS_STRING_LITERAL_RE = re.compile(r'^@?"[^"]*"$')

_CSPROJ_TFM_TAG_RE = re.compile(
    r"<TargetFrameworks?\b[^>]*>([^<]+)</TargetFrameworks?>", re.IGNORECASE
)
_DOTNET_MODERN_TFM_RE = re.compile(r"^net(\d+)\.(\d+)(?:-.*)?$", re.IGNORECASE)
_DOTNET_FRAMEWORK_TFM_RE = re.compile(r"^net[1-4]\d{1,2}(?:-.*)?$", re.IGNORECASE)
_DOTNET_CORE_TFM_RE = re.compile(r"^netcoreapp\d+(?:\.\d+)*(?:-.*)?$", re.IGNORECASE)

_TYPE_CONTAINER_KW_RE = re.compile(
    r"(?:^|[\s\])=])(?:class|interface|struct|record|namespace|enum|module|trait)\b"
)
_CONTROL_FLOW_HEADER_RE = re.compile(
    r"^(?:if|else\s+if|else|for(?:\s+await)?|foreach|while|do|try|catch|finally|switch|"
    r"using|lock|fixed|unsafe|checked|unchecked)\b"
)
_ITERATOR_CALLBACK_RE = re.compile(
    r"\.(?:forEach|map|flatMap|filter|reduce|each|on|once|then|pipe|open|readEntry)\s*\("
)
_FUNC_DECL_START_RE = re.compile(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b")
_JS_REGEX_PRECEDING_KEYWORDS = frozenset(
    {
        "return",
        "case",
        "throw",
        "typeof",
        "void",
        "delete",
        "in",
        "instanceof",
        "of",
        "new",
        "yield",
        "await",
        "else",
        "do",
    }
)
_JS_REGEX_PRECEDING_CHARS = frozenset("=(,[{!&|?:;~+-*%^<>")
_XML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_BRACE_TOP_ARCHIVE_RE = re.compile(
    r"(?:\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo|ExtractToFile)\s*\(|"
    r"(?i:->\s*extractTo\s*\(|\b(?:file_put_contents|fopen|copy)\s*\()|"
    r"\b(?:writeFileSync|writeFile|createWriteStream)\s*\(|"
    r"\bZipFile\s*\.\s*ExtractToDirectory\s*\(|\bunzipper\s*\.\s*Extract\s*\(|"
    r"\btar\s*\.\s*(?:x|extract)\s*\()"
)


# --- Preprocessing & lexical utilities ------------------------------------------------------


def _line_starts(text: str) -> list[int]:
    starts = [0]
    starts.extend(idx + 1 for idx, ch in enumerate(text) if ch == "\n")
    return starts


def _offset_to_line(starts: list[int], offset: int) -> int:
    return bisect_right(starts, offset)


def _mask_string_spans(text: str, string_spans: list[tuple[int, int]]) -> str:
    """Replace string literal spans with spaces while preserving line numbers and offsets."""
    if not string_spans:
        return text
    chars = list(text)
    limit = len(chars)
    for start, end in string_spans:
        for idx in range(start, min(end, limit)):
            if chars[idx] != "\n":
                chars[idx] = " "
    return "".join(chars)


def _python_inert_lines(content: str) -> set[int]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            tree = ast.parse(content)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return set()
    lines: set[int] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Expr)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        ):
            lines.update(range(node.lineno, (node.end_lineno or node.lineno) + 1))
    return lines


def _mentions_any_var(expr: str, var_names: set[str], *, word_boundary: bool = True) -> bool:
    prefix = r"\b" if word_boundary else ""
    return any(re.search(rf"{prefix}{re.escape(v)}\b", expr) for v in var_names)


def _preceding_paragraph(lines: list[str], start: int) -> tuple[int, int] | None:
    """Return (p_start, p_end) for the contiguous non-blank paragraph immediately before `start`."""
    probe = start - 1
    while probe >= 0 and not lines[probe].strip():
        probe -= 1
    if probe < 0:
        return None
    p_start = probe
    while p_start > 0 and lines[p_start - 1].strip():
        p_start -= 1
    return p_start, probe + 1


def _preprocess_python(
    content: str, docstrings: set[int] | None = None
) -> tuple[str, list[tuple[int, int]]]:
    """Strip Python comments and docstring lines while preserving exact line numbers."""
    inert = docstrings if docstrings is not None else _python_inert_lines(content)
    out = list(content)
    string_spans: list[tuple[int, int]] = []
    n = len(content)
    i = 0
    while i < n:
        ch = content[i]
        if ch == "#":
            while i < n and content[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if ch in ("'", '"'):
            triple = content[i : i + 3] == ch * 3
            quote = ch * 3 if triple else ch
            start = i
            i += len(quote)
            while i < n:
                c = content[i]
                if c == "\\":
                    i += 2
                    continue
                if triple:
                    if content[i : i + 3] == quote:
                        i += 3
                        break
                elif c == ch:
                    i += 1
                    break
                elif c == "\n":
                    break
                i += 1
            string_spans.append((start, min(i, n)))
            continue
        i += 1

    cleaned = "".join(out)
    if inert:
        lines = cleaned.splitlines(keepends=True)
        for line_no in inert:
            if 1 <= line_no <= len(lines):
                line = lines[line_no - 1]
                ending = "\n" if line.endswith("\n") else ""
                lines[line_no - 1] = (" " * (len(line) - len(ending))) + ending
        cleaned = "".join(lines)
    return cleaned, string_spans


def _can_start_js_regex(out: list[str], pos: int) -> bool:
    """True when `/` at `pos` is in expression position and can open a JS/TS regex literal."""
    j = pos - 1
    while j >= 0 and out[j] in (" ", "\t", "\r", "\n"):
        j -= 1
    if j < 0:
        return True
    prev = out[j]
    if prev in _JS_REGEX_PRECEDING_CHARS:
        return True
    if prev.isalnum() or prev in ("_", "$"):
        end = j + 1
        while j >= 0 and (out[j].isalnum() or out[j] in ("_", "$")):
            j -= 1
        return "".join(out[j + 1 : end]) in _JS_REGEX_PRECEDING_KEYWORDS
    return False


def _scan_js_template_segment(
    content: str,
    seg_start: int,
    string_spans: list[tuple[int, int]],
    brace_stack: list[tuple[str, int]],
) -> int:
    """Scan a JS/TS template segment from `` ` `` or interpolation closing `` } ``."""
    n = len(content)
    i = seg_start + 1
    while i < n:
        c = content[i]
        if c == "\\":
            i += 2
            continue
        if c == "$" and i + 1 < n and content[i + 1] == "{":
            string_spans.append((seg_start, i + 2))
            brace_stack.append(("tpl", -1))
            return i + 2
        if c == "`":
            i += 1
            string_spans.append((seg_start, i))
            return i
        i += 1
    string_spans.append((seg_start, min(i, n)))
    return min(i, n)


def _preprocess_brace_language(
    content: str, language: str
) -> tuple[str, list[tuple[int, int]], list[tuple[int, int]]]:
    """Strip comments while preserving line numbers, string spans, and code brace pairs."""
    allow_hash = language == "php"
    allow_backtick = language in ("javascript", "typescript")
    allow_verbatim = language == "csharp"

    out = list(content)
    string_spans: list[tuple[int, int]] = []
    brace_pairs: list[tuple[int, int]] = []
    # Stack entries: ("code", open_idx) or ("tpl", -1) for JS template `${...}` expressions
    brace_stack: list[tuple[str, int]] = []
    n = len(content)
    i = 0

    while i < n:
        ch = content[i]
        nxt = content[i + 1] if i + 1 < n else ""

        # Block comment /* ... */
        if ch == "/" and nxt == "*":
            out[i] = " "
            out[i + 1] = " "
            i += 2
            while i < n:
                if content[i] == "*" and i + 1 < n and content[i + 1] == "/":
                    out[i] = " "
                    out[i + 1] = " "
                    i += 2
                    break
                if content[i] != "\n":
                    out[i] = " "
                i += 1
            continue

        # Single-line // comment or PHP # comment (preserving PHP 8 #[Attribute] syntax)
        if (ch == "/" and nxt == "/") or (allow_hash and ch == "#" and nxt != "["):
            while i < n and content[i] != "\n":
                out[i] = " "
                i += 1
            continue

        # JS/TS regex literal `/.../flags` (avoid treating `/*` or quotes inside regex as code)
        if allow_backtick and ch == "/" and nxt not in ("/", "*") and _can_start_js_regex(out, i):
            scan = i + 1
            in_class = False
            closed = False
            while scan < n:
                rc = content[scan]
                if rc in ("\n", "\r"):
                    break
                if rc == "\\":
                    if scan + 1 < n and content[scan + 1] in ("\n", "\r"):
                        break
                    scan += 2
                    continue
                if rc == "[":
                    in_class = True
                elif rc == "]":
                    in_class = False
                elif rc == "/" and not in_class:
                    scan += 1
                    while scan < n and content[scan].isalpha():
                        scan += 1
                    closed = True
                    break
                scan += 1
            if closed:
                string_spans.append((i, scan))
                i = scan
                continue

        # C# raw string literal `"""..."""` (C# 11+, with optional leading `$+`)
        if allow_verbatim and (ch == '"' or ch == "$"):
            probe = i
            while probe < n and content[probe] == "$":
                probe += 1
            quote_start = probe
            while probe < n and content[probe] == '"':
                probe += 1
            quote_count = probe - quote_start
            if quote_count >= 3:
                start = i
                closing = '"' * quote_count
                end_pos = content.find(closing, probe)
                i = end_pos + quote_count if end_pos != -1 else n
                string_spans.append((start, i))
                continue

        # C# verbatim string @"...", $@"...", or @$"..."
        if allow_verbatim and (
            (ch == "@" and nxt == '"')
            or (
                ch in ("@", "$")
                and nxt in ("@", "$")
                and ch != nxt
                and i + 2 < n
                and content[i + 2] == '"'
            )
        ):
            start = i
            i += 2 if ch == "@" and nxt == '"' else 3
            while i < n:
                if content[i] == '"':
                    if i + 1 < n and content[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            string_spans.append((start, i))
            continue

        # Single or double quoted string
        if ch in ("'", '"'):
            start = i
            i += 1
            while i < n:
                c = content[i]
                if c == "\\":
                    i += 2
                    continue
                if c == ch:
                    i += 1
                    break
                if c == "\n" and language != "php":
                    break
                i += 1
            string_spans.append((start, min(i, n)))
            continue

        # JS/TS template literal `...` (track ${...} expressions without corrupting code braces)
        if allow_backtick and ch == "`":
            i = _scan_js_template_segment(content, i, string_spans, brace_stack)
            continue

        if ch == "{":
            brace_stack.append(("code", i))
            i += 1
            continue

        if ch == "}":
            if brace_stack:
                kind, open_idx = brace_stack.pop()
                if kind == "code":
                    brace_pairs.append((open_idx, i))
                    i += 1
                    continue
                # Closing `}` of a JS template `${...}`: resume template literal scanning
                i = _scan_js_template_segment(content, i, string_spans, brace_stack)
                continue
            i += 1
            continue

        i += 1

    brace_pairs.sort(key=lambda pair: (pair[0], -pair[1]))
    return "".join(out), string_spans, brace_pairs


def _extract_balanced_parens(cleaned: str, code_only: str, open_paren: int) -> tuple[str, str, int]:
    """Read balanced parens starting at `open_paren` using masked `code_only`."""
    limit = min(len(code_only), open_paren + _MAX_CALL_CHARS)
    depth = 0
    newlines = 0
    i = open_paren

    while i < limit:
        ch = code_only[i]
        if ch == "\n":
            newlines += 1
            if newlines > _MAX_CALL_NEWLINES:
                break
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return cleaned[open_paren + 1 : i], code_only[open_paren + 1 : i], i
        i += 1

    return cleaned[open_paren + 1 : i], code_only[open_paren + 1 : i], i


def _split_top_level_args(args_text: str, code_args: str) -> list[str]:
    """Split a call's argument string on top-level commas using masked `code_args`."""
    parts: list[str] = []
    start = 0
    depth = 0

    for i, ch in enumerate(code_args):
        if ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(args_text[start:i].strip())
            start = i + 1

    tail = args_text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


# --- Enclosing block extraction -------------------------------------------------------------


def _indent_of(line: str) -> int:
    expanded = line.expandtabs(4)
    return len(expanded) - len(expanded.lstrip(" "))


def _python_enclosing_block(lines: list[str], line_no: int) -> tuple[int, int]:
    """Return 0-based (start_idx, end_idx_exclusive) for the enclosing Python block."""
    total = len(lines)
    idx = max(0, min(line_no - 1, total - 1))
    target_indent = _indent_of(lines[idx])

    # Search upward for innermost enclosing `def` / `async def`
    min_indent = target_indent
    for up in range(idx - 1, -1, -1):
        stripped = lines[up].lstrip()
        if not stripped:
            continue
        ind = _indent_of(lines[up])
        if ind < min_indent:
            if stripped.startswith(("def ", "async def ")):
                start = up
                # Include up to 5 immediately preceding decorator lines
                deco_count = 0
                probe = up - 1
                while probe >= 0 and deco_count < 5:
                    p_stripped = lines[probe].lstrip()
                    if not p_stripped:
                        break
                    p_ind = _indent_of(lines[probe])
                    if p_ind == ind and p_stripped.startswith("@"):
                        start = probe
                        deco_count += 1
                        probe -= 1
                        continue
                    # Multiline decorator continuation lines indented deeper than `@`
                    if p_ind > ind:
                        # Only accept if an `@` decorator at `ind` sits above
                        scan_up = probe - 1
                        found_deco = False
                        while scan_up >= max(0, probe - 4):
                            s = lines[scan_up].lstrip()
                            if not s:
                                break
                            if _indent_of(lines[scan_up]) == ind and s.startswith("@"):
                                found_deco = True
                                break
                            scan_up -= 1
                        if found_deco:
                            start = probe
                            deco_count += 1
                            probe -= 1
                            continue
                    break

                end = up + 1
                while end < total:
                    e_stripped = lines[end].lstrip()
                    if e_stripped and _indent_of(lines[end]) <= ind:
                        break
                    end += 1
                return start, end
            if stripped.startswith("class "):
                break
            min_indent = ind

    # Module top level (no enclosing `def`)
    if target_indent > 0:
        header = idx
        for up in range(idx - 1, -1, -1):
            stripped = lines[up].lstrip()
            if not stripped:
                continue
            ind = _indent_of(lines[up])
            if ind == 0:
                if stripped.startswith(("def ", "async def ", "class ")):
                    break
                header = up
                break
        # Include contiguous indent-0 setup lines right above this compound block
        start = header
        probe = header - 1
        while probe >= 0:
            p_stripped = lines[probe].lstrip()
            if not p_stripped:
                break
            if _indent_of(lines[probe]) != 0:
                break
            if p_stripped.startswith(("def ", "async def ", "class ")):
                break
            if _PY_TOP_LEVEL_ARCHIVE_RE.search(p_stripped):
                break
            start = probe
            probe -= 1

        end = header + 1
        while end < total:
            e_stripped = lines[end].lstrip()
            if e_stripped and _indent_of(lines[end]) == 0:
                if e_stripped.startswith(("elif ", "else:", "except", "finally:")):
                    end += 1
                    continue
                break
            end += 1
        return start, end

    # Indent 0 top-level segment: expand across contiguous non-blank lines, and include
    # preceding non-archive/non-guard setup paragraphs bounded by def/class or archive blocks.
    start = idx
    while start > 0:
        prev = lines[start - 1]
        p_stripped = prev.lstrip()
        if not p_stripped:
            break
        if _indent_of(prev) != 0 or p_stripped.startswith(("def ", "async def ", "class ")):
            break
        start -= 1

    end = idx + 1
    while end < total:
        nxt_line = lines[end]
        n_stripped = nxt_line.lstrip()
        if not n_stripped:
            break
        if n_stripped.startswith(("def ", "async def ", "class ")):
            break
        end += 1

    # Also allow an immediately preceding top-level setup paragraph if it contains no archive
    # extraction or guard (e.g., `upload = request.files['f']\n\ntarfile.open(upload)...`).
    prev_para = _preceding_paragraph(lines, start)
    if prev_para is not None:
        p_start, p_end = prev_para
        para_lines = lines[p_start:p_end]
        para_text = "\n".join(para_lines)
        is_plain_top = all(
            _indent_of(ln) == 0 and not ln.lstrip().startswith(("def ", "async def ", "class "))
            for ln in para_lines
        )
        if (
            is_plain_top
            and not _PY_TOP_LEVEL_ARCHIVE_RE.search(para_text)
            and not (_PY_CANON_RE.search(para_text) and _PY_CONTAIN_RE.search(para_text))
        ):
            start = p_start

    return start, end


def _block_header_span(cleaned: str, open_brace: int, window: int = 300) -> tuple[int, str]:
    """Return (start_offset, stripped_header) for the statement header right before `{`."""
    window_start = max(0, open_brace - window)
    header = cleaned[window_start:open_brace]
    cut = max((header.rfind(sep) for sep in (";", "{", "}")), default=-1)
    if cut != -1:
        return window_start + cut + 1, header[cut + 1 :].strip()
    return window_start, header.strip()


def _is_type_container_header(cleaned: str, open_brace: int) -> bool:
    """True when the header before `{` declares a class/interface/struct/record/namespace/etc."""
    _, header = _block_header_span(cleaned, open_brace)
    # Strip parameter lists so `void M(Record record)` does not trigger on `record`, while
    # `public class Foo(int x)` still exposes `class` before `(`.
    paren_idx = header.find("(")
    prefix = header[:paren_idx] if paren_idx != -1 else header
    if _TYPE_CONTAINER_KW_RE.search(prefix):
        return True
    # Object literal assignment (`const svc = {`, `return {`, `export default {`)
    if header.endswith("=") or re.search(r"(?:^|\s)(?:return|export\s+default)\s*$", header):
        return True
    return False


def _should_walk_out_of_block(cleaned: str, open_brace: int) -> bool:
    """True for control-flow blocks and inline iterator/event callbacks inside a function."""
    _, header = _block_header_span(cleaned, open_brace)
    if not header:
        return True
    if _CONTROL_FLOW_HEADER_RE.match(header):
        return True
    if _ITERATOR_CALLBACK_RE.search(header) and not _FUNC_DECL_START_RE.match(header):
        return True
    return False


def _brace_enclosing_block(
    cleaned: str,
    lines: list[str],
    code_lines: list[str],
    starts: list[int],
    brace_pairs: list[tuple[int, int]],
    pos: int,
    language: str,
) -> tuple[str, str, int, int]:
    """Return (block_text, code_block, start_line_0based, end_line_0based_excl) for brace langs."""
    enclosing = [(o, c) for o, c in brace_pairs if o < pos < c]
    # Order innermost to outermost (largest open index first)
    enclosing.sort(key=lambda pair: pair[0], reverse=True)

    chosen: tuple[int, int] | None = None
    for open_idx, close_idx in enclosing:
        if _is_type_container_header(cleaned, open_idx):
            break
        chosen = (open_idx, close_idx)
        if not _should_walk_out_of_block(cleaned, open_idx):
            break

    if chosen is not None:
        open_idx, close_idx = chosen
        # Include the header line(s) right before `{` back to previous `;` / `{` / `}`
        block_char_start, _ = _block_header_span(cleaned, open_idx, window=250)
        start_line = _offset_to_line(starts, block_char_start) - 1
        # Advance past leading empty lines after `;` or `}`
        open_line = _offset_to_line(starts, open_idx) - 1
        while start_line < open_line and not lines[start_line].strip():
            start_line += 1
        end_line = _offset_to_line(starts, close_idx)  # exclusive (1-based line -> 0-based excl)

        # Include up to 5 attribute/decorator lines immediately above the header
        attr_prefix = {"csharp": "[", "php": "#[", "javascript": "@", "typescript": "@"}.get(
            language, "@"
        )
        added = 0
        probe = start_line - 1
        while probe >= 0 and added < 5:
            stripped = lines[probe].lstrip()
            if not stripped:
                break
            if stripped.startswith(attr_prefix):
                start_line = probe
                added += 1
                probe -= 1
                continue
            break

        return (
            "\n".join(lines[start_line:end_line]),
            "\n".join(code_lines[start_line:end_line]),
            start_line,
            end_line,
        )

    # Top-level (not inside any brace block): mask out all top-level `{ ... }` bodies so
    # sibling functions/classes never leak into top-level scope, then take the paragraph
    # around `pos` (plus immediately preceding non-archive/non-guard setup paragraphs).
    masked_lines = list(lines)
    masked_code_lines = list(code_lines)
    for o, c in brace_pairs:
        if any(o2 < o and c < c2 for o2, c2 in brace_pairs):
            continue
        for ln in range(_offset_to_line(starts, o) - 1, _offset_to_line(starts, c)):
            masked_lines[ln] = ""
            masked_code_lines[ln] = ""

    line_idx = _offset_to_line(starts, pos) - 1
    total = len(masked_lines)
    start_line = line_idx
    while start_line > 0 and masked_lines[start_line - 1].strip():
        start_line -= 1
    end_line = line_idx + 1
    while end_line < total and masked_lines[end_line].strip():
        end_line += 1

    # Include preceding non-archive, non-guard top-level setup paragraph
    prev_para = _preceding_paragraph(masked_lines, start_line)
    if prev_para is not None:
        p_start, p_end = prev_para
        para_code = "\n".join(masked_code_lines[p_start:p_end])
        if not _BRACE_TOP_ARCHIVE_RE.search(para_code) and not _has_brace_guard(
            para_code, language
        ):
            start_line = p_start

    return (
        "\n".join(masked_lines[start_line:end_line]),
        "\n".join(masked_code_lines[start_line:end_line]),
        start_line,
        end_line,
    )


# --- Guard & request/upload checks ----------------------------------------------------------


_GUARD_PATTERNS: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {
    "javascript": (_JS_CANON_RE, _JS_STARTS_WITH_RE),
    "typescript": (_JS_CANON_RE, _JS_STARTS_WITH_RE),
    "php": (_PHP_REALPATH_RE, _PHP_PREFIX_RE),
    "csharp": (_CS_GETFULLPATH_RE, _CS_STARTSWITH_RE),
}
_UPLOAD_PATTERNS: dict[str, tuple[re.Pattern[str], re.Pattern[str], re.Pattern[str] | None]] = {
    "python": (_PY_REQUEST_RE, _PY_UPLOAD_VAR_RE, None),
    "javascript": (_JS_REQUEST_RE, _JS_UPLOAD_VAR_RE, _JS_MULTIPART_MIME_RE),
    "typescript": (_JS_REQUEST_RE, _JS_UPLOAD_VAR_RE, _JS_MULTIPART_MIME_RE),
    "php": (_PHP_REQUEST_RE, _PHP_UPLOAD_VAR_RE, _PHP_INPUT_STREAM_RE),
    "csharp": (_CS_REQUEST_RE, _CS_UPLOAD_VAR_RE, None),
}


def _has_python_guard(code_block: str) -> bool:
    return bool(_PY_CANON_RE.search(code_block) and _PY_CONTAIN_RE.search(code_block))


def _has_brace_guard(code_block: str, language: str) -> bool:
    pair = _GUARD_PATTERNS.get(language)
    return bool(pair and pair[0].search(code_block) and pair[1].search(code_block))


def _is_request_or_upload(
    language: str, call_code: str, code_block: str, raw_block: str = ""
) -> bool:
    spec = _UPLOAD_PATTERNS.get(language)
    if spec is None:
        return False
    req_re, var_re, raw_re = spec
    combined = f"{call_code}\n{code_block}"
    return bool(
        req_re.search(combined)
        or var_re.search(combined)
        or (raw_re is not None and raw_block and raw_re.search(raw_block))
    )


# --- .NET TargetFramework inspection --------------------------------------------------------


def _is_legacy_tfm(tfm: str) -> bool:
    """True for .NET Framework (net4x/3x/2x), .NET Core (netcoreapp*), and .NET 5-7."""
    if _DOTNET_CORE_TFM_RE.match(tfm) or _DOTNET_FRAMEWORK_TFM_RE.match(tfm):
        return True
    modern = _DOTNET_MODERN_TFM_RE.match(tfm)
    if modern is not None:
        return int(modern.group(1)) < 8
    return False


def _csproj_has_legacy_tfm(text: str) -> bool | None:
    """Return True if any TFM is < .NET 8, False if TFMs exist and all are .NET 8+, else None."""
    uncommented = _XML_COMMENT_RE.sub("", text)
    found_any = False
    for match in _CSPROJ_TFM_TAG_RE.finditer(uncommented):
        for raw_tfm in match.group(1).split(";"):
            tfm = raw_tfm.strip()
            if not tfm:
                continue
            found_any = True
            if _is_legacy_tfm(tfm):
                return True
    return False if found_any else None


def _is_legacy_dotnet_project(
    file_path: Path | None,
    scan_root: Path | None,
    csproj_cache: dict[Path, bool] | None,
) -> bool:
    """True only when a `.csproj` or `Directory.Build.props` up to `scan_root` targets < .NET 8."""
    if file_path is None:
        return False
    try:
        current = file_path.resolve().parent
        root = scan_root.resolve() if scan_root is not None else current
    except OSError:
        return False

    visited: list[Path] = []
    result = False

    while True:
        if csproj_cache is not None and current in csproj_cache:
            result = csproj_cache[current]
            break

        visited.append(current)
        decided: bool | None = None

        try:
            csproj_files = sorted(current.glob("*.csproj"))
        except OSError:
            csproj_files = []

        for csproj in csproj_files:
            try:
                csproj_text = csproj.read_text(encoding="utf-8", errors="replace")
                status = _csproj_has_legacy_tfm(csproj_text)
            except OSError:
                continue
            if status is True:
                decided = True
                break
            if status is False and decided is None:
                decided = False

        if decided is None:
            props = current / "Directory.Build.props"
            if props.is_file():
                try:
                    decided = _csproj_has_legacy_tfm(
                        props.read_text(encoding="utf-8", errors="replace")
                    )
                except OSError:
                    decided = None

        if decided is not None:
            result = decided
            break

        if current == root or current.parent == current:
            break
        # Stop if current is outside scan_root
        try:
            current.relative_to(root)
        except ValueError:
            break
        current = current.parent

    if csproj_cache is not None:
        for directory in visited:
            csproj_cache[directory] = result
    return result


# --- Python analyzer ------------------------------------------------------------------------


def _python_has_safe_filter_kw(args_text: str, code_args: str) -> bool:
    for arg in _split_top_level_args(args_text, code_args):
        match = re.match(r"^filter\s*=\s*(.+)$", arg, re.DOTALL)
        if not match:
            continue
        value = match.group(1).strip()
        if not value:
            return False
        return value not in _PY_UNSAFE_FILTERS
    return False


def _python_has_safe_extraction_filter_attr(
    lines: list[str], block_start: int, call_line_0based: int, var_name: str | None
) -> bool:
    prefix = "\n".join(lines[block_start:call_line_0based])
    pattern = re.compile(
        r"^\s*(?:tarfile\s*\.\s*)?([A-Za-z_]\w*)\s*\.\s*extraction_filter"
        r"\s*(?<![!=<>])=(?!=)\s*([^\n#;]+)",
        re.MULTILINE,
    )
    last_safe = False
    for match in pattern.finditer(prefix):
        target_var = match.group(1)
        if var_name is not None and target_var not in (var_name, "TarFile"):
            continue
        rhs = match.group(2).strip()
        last_safe = bool(rhs) and rhs not in _PY_UNSAFE_FILTERS
    return last_safe


def _collect_python_archive_vars(cleaned: str, code_only: str) -> tuple[set[str], set[str]]:
    tar_vars = {match.group(1) for match in _PY_ASSIGN_TAR_RE.finditer(code_only)}
    zip_vars = {match.group(1) for match in _PY_ASSIGN_ZIP_RE.finditer(code_only)}

    for regex, target_set in ((_PY_TAR_OPEN_RE, tar_vars), (_PY_ZIP_OPEN_RE, zip_vars)):
        for match in regex.finditer(code_only):
            _, _, close_idx = _extract_balanced_parens(cleaned, code_only, match.end() - 1)
            after = code_only[close_idx + 1 : close_idx + 80]
            as_match = re.match(r"\s+as\s+([A-Za-z_]\w*)\b", after)
            if as_match:
                target_set.add(as_match.group(1))

    return tar_vars, zip_vars


def _python_is_write_open_mode(args: list[str]) -> bool:
    if len(args) < 2:
        return False
    mode_arg = args[1]
    for arg in args[1:]:
        kw = re.match(r"^mode\s*=\s*(.+)$", arg)
        if kw:
            mode_arg = kw.group(1).strip()
            break
    mode_match = re.match(r"""^[brufBRUF]*['"]([^'"]+)['"]$""", mode_arg)
    if not mode_match:
        return False
    return any(flag in mode_match.group(1) for flag in ("w", "x", "a", "+"))


def _python_expr_uses_entry_var(expr: str, entry_vars: set[str]) -> bool:
    if not entry_vars:
        return False
    var_alt = "|".join(re.escape(v) for v in sorted(entry_vars))
    join_var_re = re.compile(
        rf"(?:\b(?:os\s*\.\s*path\s*\.\s*)?join\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"\b(?:Path|PurePath|PosixPath|WindowsPath)\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"\.joinpath\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"(?:[fF][rRbB]?|[rRbB][fF])['\"][^'\"\n]*\{{[^}}\n]*\b(?:{var_alt})\b|"
        rf"[+/]\s*(?:{var_alt})\b|"
        rf"^\s*(?:{var_alt})\s*$)"
    )
    return bool(join_var_re.search(expr))


def _python_tainted_path_vars(block_text: str) -> tuple[set[str], set[str]]:
    """Return (tainted_path_vars, tainted_entry_name_vars) in statement order."""
    entry_vars: set[str] = set()
    path_vars: set[str] = set()

    for loop_match in re.finditer(
        r"^\s*(?:async\s+)?for\s+([A-Za-z_]\w*)\s+in\s+[^\n]*\.namelist\s*\(",
        block_text,
        re.MULTILINE,
    ):
        entry_vars.add(loop_match.group(1))

    assign_re = re.compile(
        r"^\s*([A-Za-z_]\w*)(?:\s*:\s*[^=\n#]+)?\s*(?<![!=<>])=(?!=)\s*(.+)$",
        re.MULTILINE,
    )
    for match in assign_re.finditer(block_text):
        var_name = match.group(1)
        rhs = match.group(2).strip()
        if _PY_BASENAME_RE.search(rhs):
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            continue
        if _PY_MEMBER_PATH_RE.search(rhs):
            path_vars.add(var_name)
            continue
        if re.search(r"\b[A-Za-z_]\w*\.(?:name|filename)\b", rhs):
            entry_vars.add(var_name)
            continue
        if _python_expr_uses_entry_var(rhs, entry_vars):
            path_vars.add(var_name)
            continue
        if path_vars and _mentions_any_var(rhs, path_vars):
            path_vars.add(var_name)

    return path_vars, entry_vars


def _scan_python(content: str, docstrings: set[int] | None) -> list[tuple[int, bool]]:
    """Return list of (line_no, is_high_severity) for Python zip-slip hits."""
    cleaned, string_spans = _preprocess_python(content, docstrings)
    code_only = _mask_string_spans(cleaned, string_spans)
    lines = cleaned.splitlines()
    code_lines = code_only.splitlines()
    starts = _line_starts(cleaned)
    tar_vars, zip_vars = _collect_python_archive_vars(cleaned, code_only)
    has_tarfile = bool(re.search(r"\b(?:tarfile|TarFile)\b", code_only))
    has_zipfile = bool(re.search(r"\b(?:zipfile|ZipFile)\b", code_only))
    has_shutil_unpack_import = bool(
        re.search(r"\bfrom\s+shutil\s+import\b[^\n]*\bunpack_archive\b", code_only)
    )
    has_archive_ctx_file = bool(_PY_ARCHIVE_CONTEXT_RE.search(code_only))

    hits: list[tuple[int, bool]] = []
    chained_extract_positions: set[int] = set()

    def _record_if_unguarded(
        line_no: int, start: int, close_idx: int, b_start: int, b_end: int
    ) -> None:
        code_block = "\n".join(code_lines[b_start:b_end])
        if not _has_python_guard(code_block):
            call_code = code_only[start : close_idx + 1]
            hits.append((line_no, _is_request_or_upload("python", call_code, code_block)))

    # 1. Chained tarfile.open(...).extractall(...) / zipfile.ZipFile(...).extractall(...)
    for open_re, is_tar in ((_PY_TAR_OPEN_RE, True), (_PY_ZIP_OPEN_RE, False)):
        for match in open_re.finditer(code_only):
            _, _, close_idx = _extract_balanced_parens(cleaned, code_only, match.end() - 1)
            tail = code_only[close_idx + 1 : close_idx + 80]
            chain = re.match(r"(?:\\\r?\n|[ \t\r\n])*\.\s*(extractall|extract)\s*\(", tail)
            if not chain:
                continue
            extract_open = close_idx + 1 + chain.end() - 1
            chained_extract_positions.add(extract_open)
            extract_args, extract_code_args, extract_close = _extract_balanced_parens(
                cleaned, code_only, extract_open
            )
            if chain.group(1) == "extract" and not extract_args.strip():
                continue
            if is_tar and _python_has_safe_filter_kw(extract_args, extract_code_args):
                continue
            line_no = _offset_to_line(starts, close_idx + 1 + chain.start(1))
            b_start, b_end = _python_enclosing_block(lines, line_no)
            _record_if_unguarded(line_no, match.start(), extract_close, b_start, b_end)

    # 2. Variable calls `<var>.extractall(...)` and `<var>.extract(<non-empty>)`
    for match in _PY_EXTRACT_CALL_RE.finditer(code_only):
        open_paren = match.end() - 1
        if open_paren in chained_extract_positions:
            continue
        recv = match.group("recv")
        method = match.group("method")
        if recv in _PY_NON_ARCHIVE_RECEIVERS:
            continue

        args_text, code_args, close_idx = _extract_balanced_parens(cleaned, code_only, open_paren)
        if method == "extract" and not args_text.strip():
            continue

        if method == "extract":
            is_tar = recv in tar_vars or (recv in _PY_TAR_VAR_NAMES and recv not in zip_vars)
            is_zip = recv in zip_vars or (recv in _PY_ZIP_VAR_NAMES and recv not in tar_vars)
        else:
            is_tar = (
                recv in tar_vars
                or recv in _PY_TAR_VAR_NAMES
                or (has_tarfile and recv not in zip_vars)
            )
            is_zip = (
                recv in zip_vars
                or recv in _PY_ZIP_VAR_NAMES
                or (has_zipfile and recv not in tar_vars)
            )
        if not (is_tar or is_zip):
            continue

        line_no = _offset_to_line(starts, match.start("method"))
        b_start, b_end = _python_enclosing_block(lines, line_no)
        if is_tar and _python_has_safe_filter_kw(args_text, code_args):
            continue
        if is_tar and _python_has_safe_extraction_filter_attr(lines, b_start, line_no - 1, recv):
            continue
        _record_if_unguarded(line_no, match.start(), close_idx, b_start, b_end)

    # 3. shutil.unpack_archive(...)
    for match in _PY_UNPACK_ARCHIVE_RE.finditer(code_only):
        if not match.group(0).startswith("shutil") and not has_shutil_unpack_import:
            continue
        args_text, code_args, close_idx = _extract_balanced_parens(
            cleaned, code_only, match.end() - 1
        )
        if _python_has_safe_filter_kw(args_text, code_args):
            continue
        line_no = _offset_to_line(starts, match.start())
        b_start, b_end = _python_enclosing_block(lines, line_no)
        _record_if_unguarded(line_no, match.start(), close_idx, b_start, b_end)

    # 4. Manual extraction via open(..., write_mode), .write_bytes, .write_text, shutil.copyfileobj
    if has_archive_ctx_file:
        for match in _PY_MANUAL_WRITE_RE.finditer(code_only):
            token = match.group(0)
            args_text, code_args, close_idx = _extract_balanced_parens(
                cleaned, code_only, match.end() - 1
            )
            args = _split_top_level_args(args_text, code_args)
            line_no = _offset_to_line(starts, match.start())
            b_start, b_end = _python_enclosing_block(lines, line_no)
            block_text = "\n".join(lines[b_start:b_end])
            code_block = "\n".join(code_lines[b_start:b_end])
            if _has_python_guard(code_block):
                continue

            tainted_vars, entry_vars = _python_tainted_path_vars(block_text)
            if token.startswith("open"):
                if not args or not _python_is_write_open_mode(args):
                    continue
                target_expr = args[0]
            elif token.startswith("shutil"):
                if len(args) < 2:
                    continue
                target_expr = args[1]
            else:
                # `.write_bytes(` / `.write_text(`: inspect receiver expression before `.`
                target_expr = cleaned[starts[line_no - 1] : match.start()].strip()

            if _PY_BASENAME_RE.search(target_expr):
                continue
            uses_tainted_var = _mentions_any_var(
                target_expr, tainted_vars
            ) or _python_expr_uses_entry_var(target_expr, entry_vars)
            if not (_PY_MEMBER_PATH_RE.search(target_expr) or uses_tainted_var):
                continue

            call_code = code_only[match.start() : close_idx + 1]
            hits.append((line_no, _is_request_or_upload("python", call_code, code_block)))

    return hits


# --- Shared brace-language scan context -----------------------------------------------------


@dataclass
class _BraceContext:
    language: str
    cleaned: str
    code_only: str
    lines: list[str]
    code_lines: list[str]
    starts: list[int]
    brace_pairs: list[tuple[int, int]]

    @classmethod
    def from_source(cls, content: str, language: str) -> _BraceContext:
        cleaned, string_spans, brace_pairs = _preprocess_brace_language(content, language)
        code_only = _mask_string_spans(cleaned, string_spans)
        return cls(
            language=language,
            cleaned=cleaned,
            code_only=code_only,
            lines=cleaned.splitlines(),
            code_lines=code_only.splitlines(),
            starts=_line_starts(cleaned),
            brace_pairs=brace_pairs,
        )

    def enclosing_block(self, pos: int) -> tuple[int, str, str]:
        line_no = _offset_to_line(self.starts, pos)
        block_text, code_block, _, _ = _brace_enclosing_block(
            self.cleaned,
            self.lines,
            self.code_lines,
            self.starts,
            self.brace_pairs,
            pos,
            self.language,
        )
        return line_no, block_text, code_block

    def record_hit(
        self,
        hits: list[tuple[int, bool]],
        line_no: int,
        start: int,
        close_idx: int,
        block_text: str,
        code_block: str,
    ) -> None:
        call_code = f"{self.code_lines[line_no - 1]}\n{self.code_only[start : close_idx + 1]}"
        hits.append(
            (line_no, _is_request_or_upload(self.language, call_code, code_block, block_text))
        )

    def record_if_unguarded(self, hits: list[tuple[int, bool]], start: int, close_idx: int) -> None:
        line_no, block_text, code_block = self.enclosing_block(start)
        if not _has_brace_guard(code_block, self.language):
            self.record_hit(hits, line_no, start, close_idx, block_text, code_block)


# --- JS / TS analyzer -----------------------------------------------------------------------


def _js_tainted_path_vars(block_text: str, has_archive_ctx: bool) -> set[str]:
    entry_vars: set[str] = set()
    path_vars: set[str] = set()

    for match in _JS_VAR_ASSIGN_RE.finditer(block_text):
        var_name = match.group(1)
        rhs = match.group(2).strip()
        if _JS_BASENAME_RE.search(rhs):
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            continue
        has_entry = bool(_JS_ENTRY_STRONG_RE.search(rhs)) or (
            has_archive_ctx and bool(_JS_ENTRY_WEAK_RE.search(rhs))
        )
        if has_entry:
            if _JS_PATH_BUILD_RE.search(rhs):
                path_vars.add(var_name)
            else:
                entry_vars.add(var_name)
            continue
        if entry_vars and _JS_PATH_BUILD_RE.search(rhs) and _mentions_any_var(rhs, entry_vars):
            path_vars.add(var_name)

    return path_vars


def _scan_js_ts(content: str, language: str) -> list[tuple[int, bool]]:
    ctx = _BraceContext.from_source(content, language)
    has_archive_ctx_file = bool(_JS_ARCHIVE_CONTEXT_RE.search(ctx.cleaned))
    hits: list[tuple[int, bool]] = []

    # 1. AdmZip .extractAllTo / .extractAllToAsync / .extractEntryTo
    # 2. unzipper.Extract(...) (and destructured Extract(...) when unzipper is imported)
    direct_sinks = [_JS_ADMZIP_CALL_RE, _JS_UNZIPPER_EXTRACT_RE]
    if re.search(r"\bunzipper\b", ctx.cleaned):
        direct_sinks.append(_JS_DESTRUCTURED_EXTRACT_RE)
    for sink_re in direct_sinks:
        for match in sink_re.finditer(ctx.code_only):
            _, _, close_idx = _extract_balanced_parens(ctx.cleaned, ctx.code_only, match.end() - 1)
            ctx.record_if_unguarded(hits, match.start(), close_idx)

    # 3. tar.x / tar.extract ONLY when preservePaths: true is passed in code (not strings)
    for match in _JS_TAR_EXTRACT_RE.finditer(ctx.code_only):
        _, code_args, close_idx = _extract_balanced_parens(
            ctx.cleaned, ctx.code_only, match.end() - 1
        )
        if not _JS_PRESERVE_PATHS_RE.search(code_args):
            continue
        ctx.record_if_unguarded(hits, match.start(), close_idx)

    # 4. Manual entry writes (writeFileSync / writeFile / createWriteStream)
    for match in _JS_WRITE_CALL_RE.finditer(ctx.code_only):
        args_text, code_args, close_idx = _extract_balanced_parens(
            ctx.cleaned, ctx.code_only, match.end() - 1
        )
        args = _split_top_level_args(args_text, code_args)
        if not args or not args[0]:
            continue
        target_arg = args[0]
        if _JS_BASENAME_RE.search(target_arg):
            continue

        line_no, block_text, code_block = ctx.enclosing_block(match.start())
        if _has_brace_guard(code_block, language):
            continue

        has_archive_ctx = has_archive_ctx_file or bool(_JS_ARCHIVE_CONTEXT_RE.search(block_text))
        inline_strong = bool(_JS_ENTRY_STRONG_RE.search(target_arg))
        inline_weak = has_archive_ctx and bool(
            _JS_ENTRY_WEAK_RE.search(target_arg) and _JS_PATH_BUILD_RE.search(target_arg)
        )
        tainted_vars = _js_tainted_path_vars(block_text, has_archive_ctx)
        uses_var = _mentions_any_var(target_arg, tainted_vars)

        if not (inline_strong or inline_weak or uses_var):
            continue

        ctx.record_hit(hits, line_no, match.start(), close_idx, block_text, code_block)

    return hits


# --- PHP analyzer ---------------------------------------------------------------------------


def _php_tainted_path_vars(block_text: str) -> set[str]:
    entry_vars: set[str] = set()
    path_vars: set[str] = set()

    for match in _PHP_VAR_ASSIGN_RE.finditer(block_text):
        var_name = match.group(1)
        rhs = match.group(2).strip()
        if _PHP_BASENAME_RE.search(rhs):
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            continue
        if _PHP_ENTRY_NAME_RE.search(rhs):
            entry_vars.add(var_name)
            path_vars.add(var_name)
            continue
        if entry_vars and _mentions_any_var(rhs, entry_vars, word_boundary=False):
            path_vars.add(var_name)

    return path_vars


def _scan_php(content: str) -> list[tuple[int, bool]]:
    ctx = _BraceContext.from_source(content, "php")
    hits: list[tuple[int, bool]] = []

    # 1. ->extractTo(...)
    for match in _PHP_EXTRACT_TO_RE.finditer(ctx.code_only):
        _, _, close_idx = _extract_balanced_parens(ctx.cleaned, ctx.code_only, match.end() - 1)
        ctx.record_if_unguarded(hits, match.start(), close_idx)

    # 2. Manual extraction via file_put_contents / fopen / copy
    for match in _PHP_MANUAL_WRITE_RE.finditer(ctx.code_only):
        fn_name = match.group("fn").lower()
        args_text, code_args, close_idx = _extract_balanced_parens(
            ctx.cleaned, ctx.code_only, match.end() - 1
        )
        args = _split_top_level_args(args_text, code_args)
        if fn_name == "copy":
            if len(args) < 2:
                continue
            target_arg = args[1]
        elif fn_name == "fopen":
            if len(args) < 2 or _PHP_READONLY_MODE_RE.match(args[1]):
                continue
            target_arg = args[0]
        else:
            if not args:
                continue
            target_arg = args[0]

        if _PHP_BASENAME_RE.search(target_arg):
            continue

        line_no, block_text, code_block = ctx.enclosing_block(match.start())
        if _has_brace_guard(code_block, "php"):
            continue

        tainted_vars = _php_tainted_path_vars(block_text)
        uses_var = _mentions_any_var(target_arg, tainted_vars, word_boundary=False)
        if not (_PHP_ENTRY_NAME_RE.search(target_arg) or uses_var):
            continue

        ctx.record_hit(hits, line_no, match.start(), close_idx, block_text, code_block)

    return hits


# --- C# analyzer ----------------------------------------------------------------------------


def _csharp_path_vars(block_text: str) -> tuple[set[str], set[str]]:
    """Return (tainted_fullname_vars, safe_getfilename_vars) assigned in the block."""
    tainted_vars: set[str] = set()
    safe_vars: set[str] = set()

    for match in _CS_VAR_ASSIGN_RE.finditer(block_text):
        var_name = match.group(1)
        rhs = match.group(2).strip()
        if _CS_GETFILENAME_RE.search(rhs):
            tainted_vars.discard(var_name)
            safe_vars.add(var_name)
            continue
        if _CS_FULLNAME_RE.search(rhs):
            safe_vars.discard(var_name)
            tainted_vars.add(var_name)
            continue
        if tainted_vars and _mentions_any_var(rhs, tainted_vars):
            safe_vars.discard(var_name)
            tainted_vars.add(var_name)
            continue
        if safe_vars and _mentions_any_var(rhs, safe_vars):
            tainted_vars.discard(var_name)
            safe_vars.add(var_name)

    return tainted_vars, safe_vars


def _scan_csharp(
    content: str,
    file_path: Path | None,
    scan_root: Path | None,
    csproj_cache: dict[Path, bool] | None,
) -> list[tuple[int, bool]]:
    ctx = _BraceContext.from_source(content, "csharp")
    has_archive_ctx_file = bool(_CS_ARCHIVE_CONTEXT_RE.search(ctx.code_only))
    hits: list[tuple[int, bool]] = []

    # 1. entry.ExtractToFile(...)
    for match in _CS_EXTRACT_TO_FILE_RE.finditer(ctx.code_only):
        args_text, code_args, close_idx = _extract_balanced_parens(
            ctx.cleaned, ctx.code_only, match.end() - 1
        )
        args = _split_top_level_args(args_text, code_args)
        if not args or not args[0] or _CS_GETFILENAME_RE.search(args[0]):
            continue
        target_arg = args[0]

        line_no, block_text, code_block = ctx.enclosing_block(match.start())
        if _has_brace_guard(code_block, "csharp"):
            continue

        tainted_vars, safe_vars = _csharp_path_vars(block_text)
        if _mentions_any_var(target_arg, safe_vars) and not _CS_FULLNAME_RE.search(target_arg):
            continue
        uses_fullname = bool(_CS_FULLNAME_RE.search(target_arg)) or _mentions_any_var(
            target_arg, tainted_vars
        )
        if not uses_fullname and _CS_STRING_LITERAL_RE.match(target_arg):
            continue

        ctx.record_hit(hits, line_no, match.start(), close_idx, block_text, code_block)

    # 2. Manual extraction via File.WriteAllBytes / WriteAllText / Create / OpenWrite / FileStream
    if has_archive_ctx_file:
        for match in _CS_MANUAL_WRITE_RE.finditer(ctx.code_only):
            args_text, code_args, close_idx = _extract_balanced_parens(
                ctx.cleaned, ctx.code_only, match.end() - 1
            )
            if match.group(0).startswith("new"):
                if _CS_FILESTREAM_READ_ONLY_RE.search(
                    code_args
                ) and not _CS_FILESTREAM_WRITE_ACCESS_RE.search(code_args):
                    continue
            args = _split_top_level_args(args_text, code_args)
            if not args or not args[0] or _CS_GETFILENAME_RE.search(args[0]):
                continue
            target_arg = args[0]

            line_no, block_text, code_block = ctx.enclosing_block(match.start())
            if _has_brace_guard(code_block, "csharp"):
                continue

            tainted_vars, _ = _csharp_path_vars(block_text)
            uses_fullname = bool(_CS_FULLNAME_RE.search(target_arg)) or _mentions_any_var(
                target_arg, tainted_vars
            )
            if not uses_fullname:
                continue

            ctx.record_hit(hits, line_no, match.start(), close_idx, block_text, code_block)

    # 3. ZipFile.ExtractToDirectory(...) ONLY on legacy .NET (< .NET 8)
    for match in _CS_EXTRACT_TO_DIR_RE.finditer(ctx.code_only):
        if not _is_legacy_dotnet_project(file_path, scan_root, csproj_cache):
            break
        _, _, close_idx = _extract_balanced_parens(ctx.cleaned, ctx.code_only, match.end() - 1)
        ctx.record_if_unguarded(hits, match.start(), close_idx)

    return hits


# --- Public entry point ---------------------------------------------------------------------


def scan_zip_slip(
    relative: str,
    language: str,
    content: str,
    *,
    file_path: Path | None = None,
    scan_root: Path | None = None,
    csproj_cache: dict[Path, bool] | None = None,
    docstrings: set[int] | None = None,
) -> list[Finding]:
    """Scan a single source file for unsafe archive extraction (Zip Slip)."""
    if language not in SUPPORTED_ZIP_SLIP_LANGUAGES or not content:
        return []

    if language == "python":
        raw_hits = _scan_python(content, docstrings)
    elif language in ("javascript", "typescript"):
        raw_hits = _scan_js_ts(content, language)
    elif language == "php":
        raw_hits = _scan_php(content)
    elif language == "csharp":
        raw_hits = _scan_csharp(content, file_path, scan_root, csproj_cache)
    else:
        return []

    rule_id = RULE_IDS[language]
    guidance = FIX_GUIDANCE[rule_id]

    # Deduplicate by (file, line, rule_id), keeping high severity if any hit on that line is high.
    by_line: dict[int, bool] = {}
    for line_no, is_high in raw_hits:
        by_line[line_no] = by_line.get(line_no, False) or is_high

    findings: list[Finding] = []
    for line_no in sorted(by_line):
        is_high = by_line[line_no]
        findings.append(
            Finding(
                title=TITLE,
                severity=Severity.HIGH if is_high else Severity.MEDIUM,
                tool=TOOL_NAME,
                file=relative,
                line=line_no,
                rule_id=rule_id,
                description=f"Language: {language}",
                language=language,
                fix_guidance=guidance,
                confidence="high" if is_high else "medium",
            )
        )
    return findings
