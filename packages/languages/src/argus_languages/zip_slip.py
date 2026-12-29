"""Post-processor and manual entry-loop analyzer for bundled ``zip-slip.yaml`` rules.

Direct sinks live in ``bundled_rules/zip-slip.yaml`` (synced to npm via
``sync-shared-rules.mjs``). This module handles the checks a single regex cannot:
1. Code-only verification (ignoring comments, strings, JS regexes, C# raw strings).
2. Safe forms / FP filters (multiline Python ``filter=``, ``extraction_filter``,
   non-archive ``.extract()``, chained ``tarfile.open().extractall()``, destructured
   JS ``Extract()``, ``tar.x`` ``preservePaths: true`` in code, C# ``.csproj`` TFM
   for .NET 8+, and ``Path.GetFileName``).
3. Same-block path guard suppression (isolated per function/method/block).
4. Request / upload severity escalation (``HIGH`` vs ``MEDIUM``).
5. Archive-context-gated manual entry-loop extraction writes.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path

from argus_languages.models import Severity

ZIP_SLIP_RULE_IDS = frozenset({"python-zip-slip", "js-zip-slip", "php-zip-slip", "csharp-zip-slip"})
_MAX_CALL_CHARS = 600
_MAX_CALL_NEWLINES = 15

# --- Patterns -------------------------------------------------------------------------------

_UPLOAD_CUES: dict[str, tuple[re.Pattern[str], re.Pattern[str] | None]] = {
    "python": (
        re.compile(
            r"\b(?:request\.(?:files|FILES|data|body|stream|get_data|form|args|json)|req\.files"
            r"|UploadFile|UploadedFile|InMemoryUploadedFile|FileStorage)\b"
            r"|@\s*(?:(?:app|router|bp)\.(?:route|post|put)|api_view)\b"
            r"|(?i:\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|data|stream))?"
            r"|req(?:uest)?_?(?:file|body|data|upload|archive)"
            r"|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b)"
        ),
        None,
    ),
    "javascript": (
        re.compile(
            r"\b(?:(?:req|request)\.(?:files?|body|query|params)|ctx\.request\.files"
            r"|formData\.get|multipart|multer|busboy|formidable|Multer|NextRequest)\b"
            r"|@\s*(?:UploadedFiles?|Post)\b|\.formData\s*\("
            r"|\(\s*(?:req|request)(?:\s*:[^,)\n]{1,60})?\s*,\s*(?:res|response)\b"
            r"|\b(?:app|router)\.(?:post|put)\s*\("
            r"|(?i:\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|buf|buffer|data))?"
            r"|req(?:uest)?_?(?:file|body|data|upload|archive)"
            r"|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b)"
        ),
        re.compile(r"multipart/form-data", re.IGNORECASE),
    ),
    "php": (
        re.compile(
            r"(?i:\$_(?:FILES|POST|GET|REQUEST)\b|\$request\s*->\s*file\s*\("
            r"|\brequest\s*\(\s*\)\s*->\s*file\s*\("
            r"|\b(?:getUploadedFiles|UploadedFile|move_uploaded_file)\b"
            r"|\$(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path))?"
            r"|user_?(?:file|archive|zip|tar|upload)|req(?:uest)?_?(?:file|upload|archive))\b)"
        ),
        re.compile(r"php://input", re.IGNORECASE),
    ),
    "csharp": (
        re.compile(
            r"\b(?:IFormFileCollection|IFormFile|Request\.Form\.Files|HttpContext\.Request"
            r"|Request\.Body|MultipartFormDataContent|HttpPostedFileBase)\b"
            r"|\[\s*(?:HttpPost|HttpPut|FromForm)\b|\.OpenReadStream\s*\(\s*\)"
            r"|(?i:\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|stream|path))?"
            r"|user_?(?:file|archive|zip|upload)|req(?:uest)?_?(?:file|archive|zip|stream))\b)"
        ),
        None,
    ),
}
_UPLOAD_CUES["typescript"] = _UPLOAD_CUES["javascript"]

_GUARD_PAIRS: dict[str, tuple[re.Pattern[str], re.Pattern[str]]] = {
    "python": (
        re.compile(
            r"\bos\s*\.\s*path\s*\.\s*(?:realpath|abspath)\s*\("
            r"|(?<![.\w])(?:realpath|abspath)\s*\(|\.resolve\s*\("
        ),
        re.compile(
            r"\.startswith\s*\(|\.is_relative_to\s*\(|\b(?:os\s*\.\s*path\s*\.\s*)?commonpath\s*\("
        ),
    ),
    "javascript": (
        re.compile(
            r"\bpath\s*\.\s*resolve\s*\("
            r"|\b(?:fs\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)realpath(?:Sync)?\s*\("
            r"|(?<![.\w$])(?:resolve|realpathSync|realpath)\s*\("
        ),
        re.compile(r"\.startsWith\s*\("),
    ),
    "php": (
        re.compile(r"(?<![>:\w\\])\\?realpath\s*\(", re.IGNORECASE),
        re.compile(
            r"(?<![>:\w\\])\\?(?:str_starts_with|strpos|strncmp|substr)\s*\(", re.IGNORECASE
        ),
    ),
    "csharp": (re.compile(r"\bPath\s*\.\s*GetFullPath\s*\("), re.compile(r"\.StartsWith\s*\(")),
}
_GUARD_PAIRS["typescript"] = _GUARD_PAIRS["javascript"]

_PY_TAR_OPEN = re.compile(r"\b(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\(")
_PY_ZIP_OPEN = re.compile(r"\b(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\(")
_PY_ASSIGN_TAR = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\("
)
_PY_ASSIGN_ZIP = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\("
)
_PY_DOT_EXTRACT = re.compile(r"\.\s*(?P<method>extractall|extract)\s*\(")
_PY_UNPACK = re.compile(r"\b(?:shutil\s*\.\s*)?unpack_archive\s*\(")
_PY_FILTER_ATTR = re.compile(
    r"^\s*(?:tarfile\s*\.\s*)?([A-Za-z_]\w*)\s*\.\s*extraction_filter"
    r"\s*(?<![!=<>])=(?!=)\s*([^\n#;]+)",
    re.MULTILINE,
)
_PY_TOP_ARCHIVE = re.compile(
    r"\.(?:extractall|extract|write_bytes|write_text)\s*\(|\bunpack_archive\s*\("
    r"|\bshutil\s*\.\s*copyfileobj\s*\(|(?<![.\w])open\s*\("
)
_PY_ARCHIVE_CONTEXT = re.compile(
    r"\b(?:tarfile|zipfile|TarFile|ZipFile)\b"
    r"|\.(?:getmembers|getmember|infolist|getinfo|namelist|getnames)\s*\("
)
_PY_MANUAL_WRITE = re.compile(
    r"(?<![.\w])open\s*\(|\.\s*(?:write_bytes|write_text|open)\s*\(|\bshutil\s*\.\s*copyfileobj\s*\("
)
_PY_BASENAME = re.compile(
    r"\b(?:os\s*\.\s*path\s*\.\s*)?basename\s*\(|\bPath\s*\([^)\n]*\)\s*\.\s*name\b"
)
_PY_MEMBER_TYPE_ANNOT = re.compile(
    r"\b([A-Za-z_]\w*)\s*:\s*(?:(?:tarfile|zipfile)\s*\.\s*)?(?:TarInfo|ZipInfo)\b"
)
_PY_FOR_LOOP = re.compile(
    r"^\s*(?:async\s+)?for\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+(.+)$"
)
_PY_WALRUS_MEMBER = re.compile(
    r"\(\s*([A-Za-z_]\w*)\s*:=\s*[^\n)]*\.(?:next|getmember|getinfo)\s*\("
)
_PY_DIRECT_MEMBER_LIST = re.compile(r"\.(?:getmembers|infolist)\s*\([^)\n]*\)\s*$")
_PY_DIRECT_NAME_LIST = re.compile(r"\.(?:namelist|getnames)\s*\([^)\n]*\)\s*$")
_PY_DIRECT_MEMBER_OBJ = re.compile(
    r"\.(?:getmember|getinfo)\s*\(|\.(?:getmembers|infolist)\s*\([^)\n]*\)\s*\["
)
_PY_DIRECT_MEMBER_PROP = re.compile(
    r"\.(?:getmember|getinfo)\s*\([^)\n]*\)\s*\.\s*(?:name|filename)\b"
)
_PY_DIRECT_MEMBER_PROP_FULL = re.compile(
    r"^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\.(?:getmember|getinfo)\s*\([^)\n]*\)\s*\.\s*(?:name|filename)$"
)
_PY_DIRECT_NAME_INDEX = re.compile(r"\.(?:namelist|getnames)\s*\([^)\n]*\)\s*\[")
_PY_WRAPPER_CALL = re.compile(r"^(?:enumerate|reversed|sorted|list|iter)\s*\((.+)\)\s*$")
_PY_VAR_ASSIGN = re.compile(
    r"^\s*([A-Za-z_]\w*)(?:\s*:\s*[^=\n#]+)?\s*(?<![!=<>])=(?!=)\s*(.+)$",
    re.MULTILINE,
)
_PY_OPEN_MODE_LIT = re.compile(r"""^[bruBRU]*['"]([^'"]+)['"]$""")
_PY_TAR_NAMES = frozenset(
    {"tar", "tf", "tarf", "tar_file", "tarfile_obj", "tarball", "archive", "arc", "pkg_tar"}
)
_PY_ZIP_NAMES = frozenset(
    {"zf", "zipf", "zip_file", "zip_ref", "zipfile_obj", "archive", "arc", "pkg_zip"}
)
_PY_NON_ARCHIVE = frozenset({"str", "soup", "tag", "bs", "re", "regex", "pattern", "df", "series"})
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

_JS_ADMZIP = re.compile(r"\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo)\s*\(")
_JS_UNZIPPER = re.compile(r"\bunzipper\s*\.\s*Extract\s*\(")
_JS_DESTRUCTURED = re.compile(r"(?<!\.)\bExtract\s*\(")
_JS_TAR = re.compile(r"\btar\s*\.\s*(?:x|extract)\s*\(")
_JS_PRESERVE = re.compile(r"\bpreservePaths\s*:\s*true\b")
_JS_WRITE_CALL = re.compile(
    r"(?:\b(?:fs(?:\s*\.\s*promises)?|fsPromises|fsp)\s*\.\s*|(?<![.\w$]))"
    r"(?:writeFileSync|writeFile|createWriteStream)\s*\("
)
_JS_ARCHIVE_CONTEXT = re.compile(
    r"\b(?:unzipper|yauzl|jszip|JSZip|adm-zip|AdmZip|node-stream-zip|StreamZip|tar-stream)\b"
    r"|\.(?:getEntries|getEntry|openReadStream|autodrain)\s*\("
    r"|\.(?:on|once)\s*\(\s*['\"]entry['\"]"
)
_JS_ARCHIVE_NAMES = frozenset(
    {
        "zip",
        "zf",
        "zipfile",
        "zipFile",
        "archive",
        "admZip",
        "jsZip",
        "jszip",
        "zipArchive",
        "tarArchive",
        "tarball",
    }
)
_JS_ARCHIVE_ASSIGN = re.compile(
    r"(?:^|[;{\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*(?:await\s+)?"
    r"(?:new\s+(?:AdmZip|JSZip|StreamZip(?:\.async)?)|JSZip\s*\.\s*loadAsync|"
    r"unzipper\s*\.\s*Open\s*\.\s*(?:file|buffer|url|s3)|StreamZip\s*\.\s*async)\s*\("
)
_JS_ARCHIVE_THEN = re.compile(
    r"(?:loadAsync|unzipper\s*\.\s*Open\s*\.\s*(?:file|buffer|url|s3))\s*\([^)]*\)\s*"
    r"\.\s*then\s*\(\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*)"
)
_JS_ENTRY_STRONG = re.compile(r"\b[A-Za-z_$][\w$]*\s*\.\s*(?:entryName|fileName)\b")
_JS_ENTRY_STRONG_FULL = re.compile(r"^[A-Za-z_$][\w$]*\s*\.\s*(?:entryName|fileName)$")
_JS_ENTRY_TYPE_ANNOT = re.compile(
    r"\b([A-Za-z_$][\w$]*)\s*:\s*(?:(?:AdmZip|JSZip|unzipper|yauzl)\s*\.\s*)?"
    r"(?:IZipEntry|ZipEntry|JSZipObject|TarEntry)\b"
)
_JS_PATH_BUILD = re.compile(r"\b(?:path\s*\.\s*)?(?:join|resolve)\s*\(|\+|`[^`]*\$\{")
_JS_BASENAME = re.compile(r"\b(?:path\s*\.\s*)?basename\s*\(")
_JS_FOR_HEAD = re.compile(r"\bfor\s+(?:await\s+)?\(")
_JS_ON_ENTRY = re.compile(
    r"\.\s*(?:on|once)\s*\(\s*['\"]entry['\"]\s*,\s*(?:async\s*)?(?:function\s*\w*\s*)?"
    r"\(?\s*([A-Za-z_$][\w$]*)"
)
_JS_CALLBACK_HEAD = re.compile(r"\.\s*(?:forEach|map)\s*\(")
_JS_DESTRUCTURE = re.compile(
    r"(?:^|[;{\n])\s*(?:const|let|var)\s*\{([^}\n]+)\}\s*=\s*([A-Za-z_$][\w$]*)\b"
)
_JS_VAR_ASSIGN = re.compile(
    r"(?:^|[;{\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)"
    r"(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)"
)
_PHP_EXTRACT_TO = re.compile(r"->\s*extractTo\s*\(", re.IGNORECASE)
_PHP_MANUAL_WRITE = re.compile(
    r"(?<![>:\w\\])\\?(?P<fn>file_put_contents|fopen|copy)\s*\(", re.IGNORECASE
)
_PHP_ENTRY_NAME = re.compile(r"->\s*getNameIndex\s*\(|\bzip_entry_name\s*\(", re.IGNORECASE)
_PHP_BASENAME = re.compile(r"(?<![>:\w\\])\\?basename\s*\(", re.IGNORECASE)
_PHP_VAR_ASSIGN = re.compile(r"(\$[A-Za-z_]\w*)\s*\.?(?<![!=<>])=(?![=>])\s*([^;\n]+)")
_PHP_WRITE_MODE = re.compile(r"^['\"][^'\"]*[waxc+][^'\"]*['\"]$", re.IGNORECASE)
_CS_EXTRACT_FILE = re.compile(r"\.\s*ExtractToFile\s*\(")
_CS_EXTRACT_DIR = re.compile(r"\bZipFile\s*\.\s*ExtractToDirectory\s*\(")
_CS_MANUAL_WRITE = re.compile(
    r"\b(?:File\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)|"
    r"new\s+FileStream)\s*\("
)
_CS_ARCHIVE_CONTEXT = re.compile(
    r"\b(?:ZipArchive|ZipArchiveEntry|ZipFile|ZipFileExtensions|System\.IO\.Compression|"
    r"SharpCompress|ICSharpCode\.SharpZipLib|TarReader|TarEntry|ZipInputStream|ZipEntry)\b"
    r"|\.\s*(?:Entries|ExtractToFile|ExtractToDirectory)\b"
)
_CS_FILESTREAM_WRITE_ACCESS = re.compile(r"\bFileAccess\s*\.\s*(?:Write|ReadWrite)\b")
_CS_FILESTREAM_READ_ONLY = re.compile(r"\b(?:FileMode\s*\.\s*Open|FileAccess\s*\.\s*Read)\b")
_CS_FULLNAME = re.compile(r"\b([A-Za-z_]\w*)\s*\.\s*FullName\b")
_CS_NON_ARCHIVE_DECL = re.compile(r"\b(?:FileInfo|DirectoryInfo)\??\s+([A-Za-z_]\w*)\b")
_CS_NON_ARCHIVE_ASSIGN = re.compile(
    r"\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*new\s+(?:FileInfo|DirectoryInfo)\s*\("
)
_CS_GETFILENAME = re.compile(r"\bPath\s*\.\s*GetFileName\s*\(")
_CS_STR_LIT = re.compile(r'^@?"[^"]*"$')
_CS_VAR_ASSIGN = re.compile(
    r"(?:\b(?:var|readonly\s+string\??|string\??)\s+)?([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)"
)
_TFM_TAG = re.compile(r"<TargetFrameworks?\b[^>]*>([^<]+)</TargetFrameworks?>", re.IGNORECASE)
_DOTNET_MODERN = re.compile(r"^net(\d+)\.(\d+)(?:-.*)?$", re.IGNORECASE)
_DOTNET_LEGACY = re.compile(r"^(?:net[1-4]\d{1,2}|netcoreapp\d+(?:\.\d+)*)(?:-.*)?$", re.IGNORECASE)
_XML_COMMENT = re.compile(r"<!--[\s\S]*?-->")
_CONTAINER_KW = re.compile(
    r"(?:^|[\s\])=])(?:class|interface|struct|record|namespace|enum|module|trait)\b"
)
_CONTROL_KW = re.compile(
    r"^(?:if|else\s+if|else|for(?:\s+await)?|foreach|while|do|try|catch|finally|switch|"
    r"using|lock|fixed|unsafe|checked|unchecked)\b"
)
_CALLBACK_CALL = re.compile(
    r"\.(?:forEach|map|flatMap|filter|reduce|each|on|once|then|pipe|open|readEntry)\s*\("
)
_FUNC_START = re.compile(r"^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b")
_JS_REGEX_KW = frozenset(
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
_JS_REGEX_CHARS = frozenset("=(,[{!&|?:;~+-*%^<>")
_BRACE_TOP_ARCHIVE = re.compile(
    r"(?:\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo|ExtractToFile)\s*\(|"
    r"(?i:->\s*extractTo\s*\(|\b(?:file_put_contents|fopen|copy)\s*\()|"
    r"\b(?:writeFileSync|writeFile|createWriteStream)\s*\(|"
    r"\bFile\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)\s*\(|"
    r"\bnew\s+FileStream\s*\(|"
    r"\bZipFile\s*\.\s*ExtractToDirectory\s*\(|\bunzipper\s*\.\s*Extract\s*\(|"
    r"\btar\s*\.\s*(?:x|extract)\s*\()"
)

# --- Lexical utilities ----------------------------------------------------------------------


def _line_starts(text: str) -> list[int]:
    return [0, *(i + 1 for i, ch in enumerate(text) if ch == "\n")]


def _offset_to_line(starts: list[int], offset: int) -> int:
    return bisect_right(starts, offset)


def _line_bounds(text: str, starts: list[int], line_no: int) -> tuple[int, int]:
    if not 1 <= line_no <= len(starts):
        return 0, 0
    s = starts[line_no - 1]
    e = starts[line_no] - 1 if line_no < len(starts) else len(text)
    return s, max(s, e)


def _mask(chars: list[str], start: int, end: int) -> None:
    for idx in range(start, min(end, len(chars))):
        if chars[idx] != "\n":
            chars[idx] = " "


def _mentions_any(expr: str, names: set[str]) -> bool:
    return any(re.search(rf"\b{re.escape(v)}\b", expr) for v in names)


def _mentions_bare_var(expr: str, names: set[str], *, js: bool = False) -> bool:
    if not names:
        return False
    if js:
        return any(re.search(rf"(?<![.\w$]){re.escape(v)}(?![\w$])", expr) for v in names)
    return any(re.search(rf"(?<![.\w]){re.escape(v)}\b", expr) for v in names)


def _mentions_php_var(expr: str, names: set[str]) -> bool:
    return any(re.search(rf"{re.escape(v)}(?!\w)", expr) for v in names)


def _has_guard(code_block: str, language: str) -> bool:
    pair = _GUARD_PAIRS.get(language)
    return bool(pair and pair[0].search(code_block) and pair[1].search(code_block))


def _is_upload(language: str, call_code: str, code_block: str, raw_block: str = "") -> bool:
    cue, raw_cue = _UPLOAD_CUES[language]
    return bool(
        cue.search(f"{call_code}\n{code_block}")
        or (raw_cue and raw_block and raw_cue.search(raw_block))
    )


def _prev_paragraph(lines: list[str], start: int) -> tuple[int, int] | None:
    end = start - 1
    while end >= 0 and not lines[end].strip():
        end -= 1
    if end < 0:
        return None
    p_start = end
    while p_start > 0 and lines[p_start - 1].strip():
        p_start -= 1
    return p_start, end + 1


def _balanced_parens(cleaned: str, code_only: str, open_idx: int) -> tuple[str, str, int]:
    limit = min(len(code_only), open_idx + _MAX_CALL_CHARS)
    depth = newlines = 0
    i = open_idx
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
                return cleaned[open_idx + 1 : i], code_only[open_idx + 1 : i], i
        i += 1
    return cleaned[open_idx + 1 : i], code_only[open_idx + 1 : i], i


def _split_args(args_text: str, code_args: str) -> list[str]:
    parts: list[str] = []
    start = depth = 0
    for i, ch in enumerate(code_args):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(args_text[start:i].strip())
            start = i + 1
    tail = args_text[start:].strip()
    if tail or parts:
        parts.append(tail)
    return parts


def _preprocess_python(content: str, docstrings: set[int] | None) -> tuple[str, str]:
    clean, code = list(content), list(content)
    n, i = len(content), 0
    while i < n:
        ch = content[i]
        if ch == "#":
            while i < n and content[i] != "\n":
                clean[i] = code[i] = " "
                i += 1
            continue
        if ch in ("'", '"'):
            triple = content[i : i + 3] == ch * 3
            quote = ch * 3 if triple else ch
            start, i = i, i + len(quote)
            while i < n:
                if content[i] == "\\":
                    i += 2
                    continue
                if triple and content[i : i + 3] == quote:
                    i += 3
                    break
                if not triple and content[i] in (ch, "\n"):
                    i += content[i] == ch
                    break
                i += 1
            _mask(code, start, i)
            if triple and docstrings is None:
                j = start - 1
                while j >= 0 and content[j] in " \t":
                    j -= 1
                k = i
                while k < n and content[k] in " \t\r":
                    k += 1
                if (j < 0 or content[j] == "\n") and (k >= n or content[k] in "\n#"):
                    _mask(clean, start, i)
            continue
        i += 1
    cleaned = "".join(clean)
    if docstrings:
        lines = cleaned.splitlines(keepends=True)
        for ln in docstrings:
            if 1 <= ln <= len(lines):
                end = "\n" if lines[ln - 1].endswith("\n") else ""
                lines[ln - 1] = " " * (len(lines[ln - 1]) - len(end)) + end
        cleaned = "".join(lines)
    return cleaned, "".join(code)


def _can_start_js_regex(out: list[str], pos: int) -> bool:
    j = pos - 1
    while j >= 0 and out[j] in " \t\r\n":
        j -= 1
    if j < 0 or out[j] in _JS_REGEX_CHARS:
        return True
    if out[j].isalnum() or out[j] in "_$":
        end = j + 1
        while j >= 0 and (out[j].isalnum() or out[j] in "_$"):
            j -= 1
        return "".join(out[j + 1 : end]) in _JS_REGEX_KW
    return False


def _scan_js_template(
    content: str, start: int, code: list[str], stack: list[tuple[str, int]]
) -> int:
    n, i = len(content), start + 1
    while i < n:
        if content[i] == "\\":
            i += 2
            continue
        if content[i : i + 2] == "${":
            _mask(code, start, i + 2)
            stack.append(("tpl", -1))
            return i + 2
        if content[i] == "`":
            _mask(code, start, i + 1)
            return i + 1
        i += 1
    _mask(code, start, n)
    return n


def _preprocess_brace(content: str, language: str) -> tuple[str, str, list[tuple[int, int]]]:
    is_php, is_js, is_cs = (
        language == "php",
        language in ("javascript", "typescript"),
        language == "csharp",
    )
    clean, code = list(content), list(content)
    pairs: list[tuple[int, int]] = []
    stack: list[tuple[str, int]] = []
    n, i = len(content), 0
    while i < n:
        ch, nxt = content[i], content[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "*":
            end = content.find("*/", i + 2)
            end = end + 2 if end != -1 else n
            _mask(clean, i, end)
            _mask(code, i, end)
            i = end
            continue
        if (ch == "/" and nxt == "/") or (is_php and ch == "#" and nxt != "["):
            end = content.find("\n", i)
            end = end if end != -1 else n
            _mask(clean, i, end)
            _mask(code, i, end)
            i = end
            continue
        if is_js and ch == "/" and nxt not in ("/", "*") and _can_start_js_regex(clean, i):
            s, in_cls, closed = i + 1, False, False
            while s < n and content[s] not in "\r\n":
                if content[s] == "\\":
                    if s + 1 < n and content[s + 1] in "\r\n":
                        break
                    s += 2
                    continue
                if content[s] == "[":
                    in_cls = True
                elif content[s] == "]":
                    in_cls = False
                elif content[s] == "/" and not in_cls:
                    s += 1
                    while s < n and content[s].isalpha():
                        s += 1
                    closed = True
                    break
                s += 1
            if closed:
                _mask(code, i, s)
                i = s
                continue
        if is_cs and ch in '"$':
            p = i
            while p < n and content[p] == "$":
                p += 1
            q = p
            while p < n and content[p] == '"':
                p += 1
            if p - q >= 3:
                end = content.find('"' * (p - q), p)
                end = end + (p - q) if end != -1 else n
                _mask(code, i, end)
                i = end
                continue
        if is_cs and (
            (ch == "@" and nxt == '"')
            or (ch in "@$" and nxt in "@$" and ch != nxt and content[i + 2 : i + 3] == '"')
        ):
            start, i = i, i + (2 if ch == "@" and nxt == '"' else 3)
            while i < n:
                if content[i] == '"':
                    if i + 1 < n and content[i + 1] == '"':
                        i += 2
                        continue
                    i += 1
                    break
                i += 1
            _mask(code, start, i)
            continue
        if ch in ("'", '"'):
            start, i = i, i + 1
            while i < n:
                if content[i] == "\\":
                    i += 2
                    continue
                if content[i] == ch:
                    i += 1
                    break
                if content[i] == "\n" and not is_php:
                    break
                i += 1
            _mask(code, start, i)
            continue
        if is_js and ch == "`":
            i = _scan_js_template(content, i, code, stack)
            continue
        if ch == "{":
            stack.append(("code", i))
        elif ch == "}" and stack:
            kind, open_idx = stack.pop()
            if kind == "code":
                pairs.append((open_idx, i))
            else:
                i = _scan_js_template(content, i, code, stack)
                continue
        i += 1
    pairs.sort(key=lambda pair: (pair[0], -pair[1]))
    return "".join(clean), "".join(code), pairs


# --- Enclosing block extraction -------------------------------------------------------------


def _indent(line: str) -> int:
    exp = line.expandtabs(4)
    return len(exp) - len(exp.lstrip(" "))


def _preceding_decorators(lines: list[str], def_idx: int, ind: int) -> int:
    start, probe, deco = def_idx, def_idx - 1, 0
    while probe >= 0 and deco < 5:
        ps = lines[probe].lstrip()
        if not ps:
            break
        p_ind = _indent(lines[probe])
        if p_ind == ind and ps.startswith("@"):
            start, deco, probe = probe, deco + 1, probe - 1
            continue
        if p_ind > ind or (p_ind == ind and ps.startswith(")")):
            k = probe - 1
            found: int | None = None
            while k >= max(0, probe - 5):
                sk = lines[k].lstrip()
                if not sk:
                    break
                k_ind = _indent(lines[k])
                if k_ind == ind:
                    found = k if sk.startswith("@") else None
                    break
                if k_ind < ind:
                    break
                k -= 1
            if found is not None:
                start, deco, probe = found, deco + 1, found - 1
                continue
        break
    return start


def _py_block(lines: list[str], line_no: int) -> tuple[int, int]:
    total = len(lines)
    idx = max(0, min(line_no - 1, total - 1))
    min_ind = _indent(lines[idx])
    for up in range(idx - 1, -1, -1):
        s = lines[up].lstrip()
        if not s:
            continue
        ind = _indent(lines[up])
        if ind < min_ind:
            if s.startswith(("def ", "async def ")):
                start = _preceding_decorators(lines, up, ind)
                end = up + 1
                while end < total and (not lines[end].lstrip() or _indent(lines[end]) > ind):
                    end += 1
                return start, end
            if s.startswith("class "):
                break
            min_ind = ind

    if _indent(lines[idx]) > 0:
        header = idx
        for up in range(idx - 1, -1, -1):
            s = lines[up].lstrip()
            if s and _indent(lines[up]) == 0:
                if not s.startswith(("def ", "async def ", "class ")):
                    header = up
                break
        start = header
        while start > 0:
            ps = lines[start - 1].lstrip()
            if (
                not ps
                or _indent(lines[start - 1]) != 0
                or ps.startswith(("def ", "async def ", "class "))
                or _PY_TOP_ARCHIVE.search(ps)
            ):
                break
            start -= 1
        end = header + 1
        while end < total:
            es = lines[end].lstrip()
            if es and _indent(lines[end]) == 0:
                if es.startswith(("elif ", "else:", "except", "finally:")):
                    end += 1
                    continue
                break
            end += 1
        return start, end

    start = idx
    while start > 0:
        ps = lines[start - 1].lstrip()
        if (
            not ps
            or _indent(lines[start - 1]) != 0
            or ps.startswith(("def ", "async def ", "class "))
        ):
            break
        start -= 1
    end = idx + 1
    while (
        end < total
        and lines[end].lstrip()
        and not lines[end].lstrip().startswith(("def ", "async def ", "class "))
    ):
        end += 1
    prev = _prev_paragraph(lines, start)
    if prev:
        para = lines[prev[0] : prev[1]]
        text = "\n".join(para)
        if (
            all(
                _indent(ln) == 0 and not ln.lstrip().startswith(("def ", "async def ", "class "))
                for ln in para
            )
            and not _PY_TOP_ARCHIVE.search(text)
            and not _has_guard(text, "python")
        ):
            start = prev[0]
    return start, end


def _header_span(cleaned: str, open_brace: int, window: int = 300) -> tuple[int, str]:
    ws = max(0, open_brace - window)
    hdr = cleaned[ws:open_brace]
    cut = max(hdr.rfind(";"), hdr.rfind("{"), hdr.rfind("}"))
    return (ws + cut + 1, hdr[cut + 1 :].strip()) if cut != -1 else (ws, hdr.strip())


def _is_container(cleaned: str, open_brace: int) -> bool:
    _, hdr = _header_span(cleaned, open_brace)
    prefix = hdr.split("(", 1)[0]
    return bool(
        _CONTAINER_KW.search(prefix)
        or hdr.endswith("=")
        or re.search(r"(?:^|\s)(?:return|export\s+default)\s*$", hdr)
    )


def _walk_out(cleaned: str, open_brace: int) -> bool:
    _, hdr = _header_span(cleaned, open_brace)
    return (
        not hdr
        or bool(_CONTROL_KW.match(hdr))
        or bool(_CALLBACK_CALL.search(hdr) and not _FUNC_START.match(hdr))
    )


def _brace_block_with_prefix(state: ZipSlipFileState, pos: int) -> tuple[str, str, str]:
    enclosing = sorted(
        ((o, c) for o, c in state.brace_pairs if o < pos < c), key=lambda p: p[0], reverse=True
    )
    chosen: tuple[int, int] | None = None
    for pair in enclosing:
        if _is_container(state.cleaned, pair[0]):
            break
        chosen = pair
        if not _walk_out(state.cleaned, pair[0]):
            break

    if chosen:
        open_idx, close_idx = chosen
        char_start, _ = _header_span(state.cleaned, open_idx, 250)
        start_ln = bisect_right(state.starts, char_start) - 1
        open_ln = bisect_right(state.starts, open_idx) - 1
        while start_ln < open_ln and not state.lines[start_ln].strip():
            start_ln += 1
        end_ln = bisect_right(state.starts, close_idx)
        attr = {"csharp": "[", "php": "#[", "javascript": "@", "typescript": "@"}[state.language]
        added = 0
        while start_ln > 0 and added < 5:
            s = state.lines[start_ln - 1].lstrip()
            if not s or not s.startswith(attr):
                break
            start_ln -= 1
            added += 1
        return (
            "\n".join(state.lines[start_ln:end_ln]),
            "\n".join(state.code_lines[start_ln:end_ln]),
            state.cleaned[state.starts[start_ln] : pos],
        )

    m_clean, m_code = list(state.lines), list(state.code_lines)
    for o, c in state.brace_pairs:
        if any(o2 < o and c < c2 for o2, c2 in state.brace_pairs):
            continue
        for ln in range(bisect_right(state.starts, o) - 1, bisect_right(state.starts, c)):
            m_clean[ln] = m_code[ln] = ""
    idx = bisect_right(state.starts, pos) - 1
    start_ln = end_ln = idx
    while start_ln > 0 and m_clean[start_ln - 1].strip():
        start_ln -= 1
    end_ln += 1
    while end_ln < len(m_clean) and m_clean[end_ln].strip():
        end_ln += 1
    prev = _prev_paragraph(m_clean, start_ln)
    if prev:
        para_code = "\n".join(m_code[prev[0] : prev[1]])
        if not _BRACE_TOP_ARCHIVE.search(para_code) and not _has_guard(para_code, state.language):
            start_ln = prev[0]
    prefix_head = "\n".join(m_clean[start_ln:idx])
    prefix_tail = m_clean[idx][: max(0, pos - state.starts[idx])]
    prefix = f"{prefix_head}\n{prefix_tail}" if prefix_head else prefix_tail
    return "\n".join(m_clean[start_ln:end_ln]), "\n".join(m_code[start_ln:end_ln]), prefix


def _brace_block(state: ZipSlipFileState, pos: int) -> tuple[str, str]:
    block_t, code_b, _ = _brace_block_with_prefix(state, pos)
    return block_t, code_b


# --- .NET TargetFramework inspection --------------------------------------------------------


def _csproj_legacy(text: str) -> bool | None:
    found = False
    for match in _TFM_TAG.finditer(_XML_COMMENT.sub("", text)):
        for tfm in (t.strip() for t in match.group(1).split(";")):
            if not tfm:
                continue
            found = True
            if _DOTNET_LEGACY.match(tfm):
                return True
            mod = _DOTNET_MODERN.match(tfm)
            if mod and int(mod.group(1)) < 8:
                return True
    return False if found else None


def _is_legacy_dotnet(
    file_path: Path | None, scan_root: Path | None, cache: dict[Path, bool] | None
) -> bool:
    if file_path is None:
        return False
    try:
        cur = file_path.resolve().parent
        root = scan_root.resolve() if scan_root is not None else cur
    except OSError:
        return False
    visited: list[Path] = []
    result = False
    while True:
        if cache is not None and cur in cache:
            result = cache[cur]
            break
        visited.append(cur)
        decided: bool | None = None
        for csproj in sorted(cur.glob("*.csproj")) if cur.is_dir() else ():
            try:
                status = _csproj_legacy(csproj.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            if status is True:
                decided = True
                break
            if status is False and decided is None:
                decided = False
        if decided is None and (props := cur / "Directory.Build.props").is_file():
            try:
                decided = _csproj_legacy(props.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                decided = None
        if decided is not None:
            result = decided
            break
        if cur == root or cur.parent == cur:
            break
        try:
            cur.relative_to(root)
        except ValueError:
            break
        cur = cur.parent
    if cache is not None:
        for d in visited:
            cache[d] = result
    return result


# --- State & refinement ---------------------------------------------------------------------


@dataclass
class ZipSlipFileState:
    language: str
    cleaned: str
    code_only: str
    lines: list[str]
    code_lines: list[str]
    starts: list[int]
    brace_pairs: list[tuple[int, int]]
    py_tar_vars: set[str]
    py_zip_vars: set[str]
    py_has_tarfile: bool = False
    py_has_zipfile: bool = False
    py_has_shutil_unpack: bool = False
    js_has_unzipper: bool = False

    @classmethod
    def from_source(
        cls, language: str, content: str, docstrings: set[int] | None = None
    ) -> ZipSlipFileState:
        if language == "python":
            cleaned, code_only = _preprocess_python(content, docstrings)
            tar_vars = {m.group(1) for m in _PY_ASSIGN_TAR.finditer(code_only)}
            zip_vars = {m.group(1) for m in _PY_ASSIGN_ZIP.finditer(code_only)}
            for regex, target in ((_PY_TAR_OPEN, tar_vars), (_PY_ZIP_OPEN, zip_vars)):
                for m in regex.finditer(code_only):
                    _, _, close = _balanced_parens(cleaned, code_only, m.end() - 1)
                    as_m = re.match(r"\s+as\s+([A-Za-z_]\w*)\b", code_only[close + 1 : close + 80])
                    if as_m:
                        target.add(as_m.group(1))
            return cls(
                language,
                cleaned,
                code_only,
                cleaned.splitlines(),
                code_only.splitlines(),
                _line_starts(cleaned),
                [],
                tar_vars,
                zip_vars,
                bool(re.search(r"\b(?:tarfile|TarFile)\b", code_only)),
                bool(re.search(r"\b(?:zipfile|ZipFile)\b", code_only)),
                bool(re.search(r"\bfrom\s+shutil\s+import\b[^\n]*\bunpack_archive\b", code_only)),
            )
        cleaned, code_only, pairs = _preprocess_brace(content, language)
        return cls(
            language,
            cleaned,
            code_only,
            cleaned.splitlines(),
            code_only.splitlines(),
            _line_starts(cleaned),
            pairs,
            set(),
            set(),
            js_has_unzipper=language in ("javascript", "typescript")
            and bool(re.search(r"\bunzipper\b", cleaned)),
        )


def _py_safe_filter(args_text: str, code_args: str) -> bool:
    for arg in _split_args(args_text, code_args):
        m = re.match(r"^filter\s*=\s*(.+)$", arg, re.DOTALL)
        if m:
            val = m.group(1).strip()
            return bool(val) and val not in _PY_UNSAFE_FILTERS
    return False


def _py_chained_kind(code_only: str, dot_pos: int) -> tuple[bool, bool, str] | None:
    i = dot_pos - 1
    while i >= 0 and code_only[i] in " \t\r\n\\":
        i -= 1
    if i < 0 or code_only[i] != ")":
        return None
    depth, limit = 0, max(0, i - _MAX_CALL_CHARS)
    while i >= limit:
        if code_only[i] == ")":
            depth += 1
        elif code_only[i] == "(":
            depth -= 1
            if depth == 0:
                head = code_only[max(0, i - 40) : i + 1]
                if _PY_TAR_OPEN.search(head):
                    return True, False, code_only[max(0, i - 40) : dot_pos]
                if _PY_ZIP_OPEN.search(head):
                    return False, True, code_only[max(0, i - 40) : dot_pos]
                return None
        i -= 1
    return None


def _refine_python(state: ZipSlipFileState, line_no: int) -> Severity | None:
    ls, le = _line_bounds(state.code_only, state.starts, line_no)
    line_code = state.code_only[ls:le]
    b_start, b_end = _py_block(state.lines, line_no)
    code_block = "\n".join(state.code_lines[b_start:b_end])
    if _has_guard(code_block, "python"):
        return None
    prefix = "\n".join(state.lines[b_start : line_no - 1])
    found = is_high = False

    for m in _PY_DOT_EXTRACT.finditer(line_code):
        dot, method = ls + m.start(), m.group("method")
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, ls + m.end() - 1)
        if method == "extract" and not args_t.strip():
            continue
        chained = _py_chained_kind(state.code_only, dot)
        recv: str | None = None
        chain_prefix = ""
        if chained:
            is_tar, is_zip, chain_prefix = chained
        else:
            rm = re.search(r"\b([A-Za-z_]\w*)\s*$", state.code_only[max(ls, dot - 64) : dot])
            if not rm or (recv := rm.group(1)) in _PY_NON_ARCHIVE:
                continue
            is_tar = recv in state.py_tar_vars or (
                recv in _PY_TAR_NAMES
                if method == "extract"
                else recv in _PY_TAR_NAMES
                or (state.py_has_tarfile and recv not in state.py_zip_vars)
            )
            is_zip = recv in state.py_zip_vars or (
                recv in _PY_ZIP_NAMES
                if method == "extract"
                else recv in _PY_ZIP_NAMES
                or (state.py_has_zipfile and recv not in state.py_tar_vars)
            )
            if method == "extract":
                is_tar = is_tar and recv not in state.py_zip_vars
                is_zip = is_zip and recv not in state.py_tar_vars
            if not (is_tar or is_zip):
                continue
        if is_tar and _py_safe_filter(args_t, code_a):
            continue
        if is_tar and recv is not None:
            last_safe = False
            for am in _PY_FILTER_ATTR.finditer(prefix):
                if am.group(1) in (recv, "TarFile"):
                    rhs = am.group(2).strip()
                    last_safe = bool(rhs) and rhs not in _PY_UNSAFE_FILTERS
            if last_safe:
                continue
        found = True
        is_high = is_high or _is_upload(
            "python", f"{chain_prefix}\n{state.code_only[dot : close + 1]}", code_block
        )

    for m in _PY_UNPACK.finditer(line_code):
        if not m.group(0).startswith("shutil") and not state.py_has_shutil_unpack:
            continue
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, ls + m.end() - 1)
        if _py_safe_filter(args_t, code_a):
            continue
        found = True
        is_high = is_high or _is_upload(
            "python", state.code_only[ls + m.start() : close + 1], code_block
        )
    return (Severity.HIGH if is_high else Severity.MEDIUM) if found else None


def _refine_brace(
    state: ZipSlipFileState, line_no: int, patterns: list[tuple[re.Pattern[str], bool]]
) -> Severity | None:
    ls, le = _line_bounds(state.code_only, state.starts, line_no)
    line_code = state.code_only[ls:le]
    found = is_high = False
    for regex, need_preserve in patterns:
        for m in regex.finditer(line_code):
            pos = ls + m.start()
            _, code_a, close = _balanced_parens(state.cleaned, state.code_only, ls + m.end() - 1)
            if need_preserve and not _JS_PRESERVE.search(code_a):
                continue
            block_t, code_b = _brace_block(state, pos)
            if _has_guard(code_b, state.language):
                continue
            found = True
            is_high = is_high or _is_upload(
                state.language, f"{line_code}\n{state.code_only[pos : close + 1]}", code_b, block_t
            )
    return (Severity.HIGH if is_high else Severity.MEDIUM) if found else None


def _cs_has_archive_fullname(expr: str, non_archive_vars: set[str]) -> bool:
    return any(m.group(1) not in non_archive_vars for m in _CS_FULLNAME.finditer(expr))


def _csharp_path_vars(block_text: str) -> tuple[set[str], set[str], set[str]]:
    """Return ``(tainted_vars, safe_vars, non_archive_vars)`` in statement order."""
    non_archive_vars = {m.group(1) for m in _CS_NON_ARCHIVE_DECL.finditer(block_text)}
    non_archive_vars.update(m.group(1) for m in _CS_NON_ARCHIVE_ASSIGN.finditer(block_text))
    tainted: set[str] = set()
    safe: set[str] = set()
    for am in _CS_VAR_ASSIGN.finditer(block_text):
        var, rhs = am.group(1), am.group(2).strip()
        if _CS_GETFILENAME.search(rhs):
            tainted.discard(var)
            safe.add(var)
        elif _cs_has_archive_fullname(rhs, non_archive_vars):
            safe.discard(var)
            tainted.add(var)
        elif tainted and _mentions_any(rhs, tainted):
            safe.discard(var)
            tainted.add(var)
        elif safe and _mentions_any(rhs, safe):
            tainted.discard(var)
            safe.add(var)
    return tainted, safe, non_archive_vars


def _refine_csharp(
    state: ZipSlipFileState,
    line_no: int,
    file_path: Path | None,
    scan_root: Path | None,
    cache: dict[Path, bool] | None,
) -> Severity | None:
    ls, le = _line_bounds(state.code_only, state.starts, line_no)
    line_code = state.code_only[ls:le]
    found = is_high = False
    for m in _CS_EXTRACT_FILE.finditer(line_code):
        pos = ls + m.start()
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, ls + m.end() - 1)
        args = _split_args(args_t, code_a)
        if not args or not args[0] or _CS_GETFILENAME.search(args[0]):
            continue
        target = args[0]
        block_t, code_b = _brace_block(state, pos)
        if _has_guard(code_b, "csharp"):
            continue
        tainted, safe, non_archive_vars = _csharp_path_vars(block_t)
        if _mentions_any(target, safe) and not _cs_has_archive_fullname(target, non_archive_vars):
            continue
        if not (
            _cs_has_archive_fullname(target, non_archive_vars) or _mentions_any(target, tainted)
        ) and _CS_STR_LIT.match(target):
            continue
        found = True
        is_high = is_high or _is_upload(
            "csharp", f"{line_code}\n{state.code_only[pos : close + 1]}", code_b, block_t
        )
    if _CS_EXTRACT_DIR.search(line_code) and _is_legacy_dotnet(file_path, scan_root, cache):
        sev = _refine_brace(state, line_no, [(_CS_EXTRACT_DIR, False)])
        if sev is not None:
            found, is_high = True, is_high or sev == Severity.HIGH
    return (Severity.HIGH if is_high else Severity.MEDIUM) if found else None


# --- Manual entry-loop extraction scanners --------------------------------------------------


def _py_extract_open_mode(args: list[str], *, mode_pos: int = 1) -> str | None:
    for arg in args[mode_pos:]:
        kw = re.match(r"^mode\s*=\s*(.+)$", arg)
        if kw:
            return kw.group(1).strip()
    return args[mode_pos].strip() if len(args) > mode_pos else None


def _py_is_write_open_mode(args: list[str], *, mode_pos: int = 1) -> bool:
    mode_arg = _py_extract_open_mode(args, mode_pos=mode_pos)
    if not mode_arg:
        return False
    mode_match = _PY_OPEN_MODE_LIT.match(mode_arg)
    return bool(mode_match and any(flag in mode_match.group(1) for flag in ("w", "x", "a", "+")))


def _py_join_uses_entry_var(expr: str, entry_vars: set[str]) -> bool:
    if not entry_vars:
        return False
    var_alt = "|".join(re.escape(v) for v in sorted(entry_vars))
    join_re = re.compile(
        rf"(?:\b(?:os\s*\.\s*path\s*\.\s*)?join\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"\b(?:Path|PurePath|PosixPath|WindowsPath)\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"\.joinpath\s*\([^)\n]*\b(?:{var_alt})\b|"
        rf"(?:[fF][rRbB]?|[rRbB][fF])['\"][^'\"\n]*\{{[^}}\n]*\b(?:{var_alt})\b|"
        rf"[+/]\s*(?:{var_alt})\b)"
    )
    return bool(join_re.search(expr))


def _py_unwrap_iterable(iterable: str) -> str:
    cur = iterable.rstrip()
    if cur.endswith(":"):
        cur = cur[:-1].strip()
    while True:
        m = _PY_WRAPPER_CALL.match(cur)
        if not m:
            break
        cur = m.group(1).strip()
        if "," in cur:
            cur = cur.split(",", 1)[0].strip()
    return cur


def _py_expr_is_member_prop(expr: str, member_vars: set[str]) -> bool:
    if _PY_DIRECT_MEMBER_PROP.search(expr):
        return True
    if not member_vars:
        return False
    alt = "|".join(re.escape(v) for v in sorted(member_vars))
    return bool(re.search(rf"(?<![.\w])(?:{alt})\s*\.\s*(?:name|filename)\b", expr))


def _py_expr_uses_member_path(
    expr: str,
    member_vars: set[str],
    entry_vars: set[str],
    path_vars: set[str],
    *,
    allow_bare_entry: bool = False,
) -> bool:
    if _PY_BASENAME.search(expr):
        return False
    if _mentions_bare_var(expr, path_vars):
        return True
    token_parts: list[str] = [
        r"[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\.(?:getmember|getinfo)\s*\([^)\n]*\)\s*\.\s*(?:name|filename)\b"
    ]
    if entry_vars:
        entry_alt = "|".join(re.escape(v) for v in sorted(entry_vars))
        token_parts.append(rf"(?<![.\w])(?:{entry_alt})\b")
    if member_vars:
        member_alt = "|".join(re.escape(v) for v in sorted(member_vars))
        token_parts.append(rf"(?<![.\w])(?:{member_alt})\s*\.\s*(?:name|filename)\b")
    tok = f"(?:{'|'.join(token_parts)})"
    join_re = re.compile(
        rf"(?:\b(?:os\s*\.\s*path\s*\.\s*)?join\s*\([^)\n]*{tok}|"
        rf"\b(?:Path|PurePath|PosixPath|WindowsPath)\s*\([^)\n]*{tok}|"
        rf"\.joinpath\s*\([^)\n]*{tok}|"
        rf"(?:[fF][rRbB]?|[rRbB][fF])['\"][^'\"\n]*\{{[^}}\n]*{tok}|"
        rf"[+/]\s*{tok})"
    )
    if join_re.search(expr):
        return True
    if allow_bare_entry:
        stripped = expr.strip()
        if stripped in entry_vars or _PY_DIRECT_MEMBER_PROP_FULL.match(stripped):
            return True
        if member_vars:
            member_alt = "|".join(re.escape(v) for v in sorted(member_vars))
            return bool(re.fullmatch(rf"(?:{member_alt})\s*\.\s*(?:name|filename)", stripped))
    return False


def _py_is_tar_iterable(state: ZipSlipFileState, expr: str, member_list_vars: set[str]) -> bool:
    if _PY_DIRECT_MEMBER_LIST.search(expr) or _PY_TAR_OPEN.search(expr):
        return True
    bare = re.fullmatch(r"[A-Za-z_]\w*", expr)
    if not bare:
        return False
    name = bare.group(0)
    return (
        name in member_list_vars
        or name in state.py_tar_vars
        or (state.py_has_tarfile and name in _PY_TAR_NAMES)
    )


def _py_tainted_vars(
    state: ZipSlipFileState, block_lines: list[str], rel_line: int
) -> tuple[set[str], set[str], set[str]]:
    """Return ``(path_vars, entry_vars, member_vars)`` bound before ``rel_line``."""
    prefix_lines = block_lines[: rel_line + 1]
    prefix_text = "\n".join(prefix_lines)
    member_vars = {m.group(1) for m in _PY_MEMBER_TYPE_ANNOT.finditer(prefix_text)}
    entry_vars: set[str] = set()
    path_vars: set[str] = set()
    member_list_vars: set[str] = set()
    namelist_vars: set[str] = set()

    for idx, line in enumerate(prefix_lines):
        loop_m = _PY_FOR_LOOP.match(line)
        if loop_m:
            targets = [v.strip() for v in loop_m.group(1).split(",") if v.strip()]
            iterable = _py_unwrap_iterable(loop_m.group(2))
            if _py_is_tar_iterable(state, iterable, member_list_vars):
                for v in targets:
                    entry_vars.discard(v)
                    path_vars.discard(v)
                member_vars.add(targets[-1])
            elif _PY_DIRECT_NAME_LIST.search(iterable) or iterable in namelist_vars:
                for v in targets:
                    member_vars.discard(v)
                    path_vars.discard(v)
                entry_vars.add(targets[-1])
            else:
                for v in targets:
                    member_vars.discard(v)
                    entry_vars.discard(v)
                    path_vars.discard(v)
            continue

        walrus_m = _PY_WALRUS_MEMBER.search(line)
        if walrus_m:
            v = walrus_m.group(1)
            entry_vars.discard(v)
            path_vars.discard(v)
            member_vars.add(v)

        if idx >= rel_line:
            continue

        assign_m = _PY_VAR_ASSIGN.match(line)
        if not assign_m:
            continue
        var_name, rhs = assign_m.group(1), assign_m.group(2).strip()
        if _PY_BASENAME.search(rhs):
            member_vars.discard(var_name)
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            member_list_vars.discard(var_name)
            namelist_vars.discard(var_name)
        elif _PY_DIRECT_MEMBER_LIST.search(rhs):
            member_vars.discard(var_name)
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            member_list_vars.add(var_name)
        elif _PY_DIRECT_NAME_LIST.search(rhs):
            member_vars.discard(var_name)
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            namelist_vars.add(var_name)
        elif (
            _PY_DIRECT_MEMBER_OBJ.search(rhs)
            or any(
                re.search(rf"(?<![.\w]){re.escape(v)}\s*\.\s*next\s*\(", rhs)
                for v in state.py_tar_vars
            )
            or any(re.search(rf"(?<![.\w]){re.escape(v)}\s*\[", rhs) for v in member_list_vars)
            or rhs in member_vars
        ):
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            member_vars.add(var_name)
        elif _py_expr_uses_member_path(
            rhs, member_vars, entry_vars, path_vars, allow_bare_entry=False
        ):
            member_vars.discard(var_name)
            entry_vars.discard(var_name)
            path_vars.add(var_name)
        elif (
            _py_expr_is_member_prop(rhs, member_vars)
            or _PY_DIRECT_NAME_INDEX.search(rhs)
            or any(re.search(rf"(?<![.\w]){re.escape(v)}\s*\[", rhs) for v in namelist_vars)
            or _mentions_bare_var(rhs, entry_vars)
        ):
            member_vars.discard(var_name)
            path_vars.discard(var_name)
            entry_vars.add(var_name)
        else:
            member_vars.discard(var_name)
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
            member_list_vars.discard(var_name)
            namelist_vars.discard(var_name)

    return path_vars, entry_vars, member_vars


def _py_handle_bound_to_tainted_nonliteral_open(
    block_prefix: str,
    dst: str,
    member_vars: set[str],
    entry_vars: set[str],
    path_vars: set[str],
) -> bool:
    # Avoid duplicating findings when open() already carries a literal write mode, and
    # skip handles opened with a literal read-only mode or omitted mode (defaults to "r").
    handle_re = re.compile(
        rf"(?:^\s*{re.escape(dst)}\s*=\s*open\s*\((?P<args2>)|(?<![.\w])open\s*\((?P<args1>))",
        re.MULTILINE,
    )
    for m in handle_re.finditer(block_prefix):
        open_idx = m.end() - 1
        args_t, code_a, close = _balanced_parens(block_prefix, block_prefix, open_idx)
        if m.group("args1") is not None:
            tail = block_prefix[close + 1 : close + 40]
            if not re.match(rf"\s+as\s+{re.escape(dst)}\b", tail):
                continue
        open_args = _split_args(args_t, code_a)
        if len(open_args) < 2:
            continue
        mode_arg = _py_extract_open_mode(open_args, mode_pos=1)
        if not mode_arg or _PY_OPEN_MODE_LIT.match(mode_arg):
            continue
        if _py_expr_uses_member_path(
            open_args[0], member_vars, entry_vars, path_vars, allow_bare_entry=True
        ):
            return True
    return False


def _scan_python_manual(state: ZipSlipFileState) -> list[tuple[int, Severity]]:
    if not _PY_ARCHIVE_CONTEXT.search(state.code_only):
        return []
    hits: list[tuple[int, Severity]] = []
    for match in _PY_MANUAL_WRITE.finditer(state.code_only):
        token = match.group(0)
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, match.end() - 1)
        args = _split_args(args_t, code_a)
        line_no = _offset_to_line(state.starts, match.start())
        b_start, b_end = _py_block(state.lines, line_no)
        code_block = "\n".join(state.code_lines[b_start:b_end])
        if _has_guard(code_block, "python"):
            continue
        block_lines = state.lines[b_start:b_end]
        rel_line = (line_no - 1) - b_start
        path_vars, entry_vars, member_vars = _py_tainted_vars(state, block_lines, rel_line)

        if token.startswith("open"):
            if not args or not _py_is_write_open_mode(args, mode_pos=1):
                continue
            if not _py_expr_uses_member_path(
                args[0], member_vars, entry_vars, path_vars, allow_bare_entry=True
            ):
                continue
        elif token.startswith("shutil"):
            if len(args) < 2:
                continue
            dst = args[1].strip()
            direct = _py_expr_uses_member_path(
                dst, member_vars, entry_vars, path_vars, allow_bare_entry=True
            )
            indirect = (
                not direct
                and bool(re.fullmatch(r"[A-Za-z_]\w*", dst))
                and _py_handle_bound_to_tainted_nonliteral_open(
                    "\n".join(block_lines[:rel_line]), dst, member_vars, entry_vars, path_vars
                )
            )
            if not (direct or indirect):
                continue
        else:
            # `.write_bytes(`, `.write_text(`, or `.open(`: inspect receiver expression before `.`
            if token.rstrip().endswith("open(") and not _py_is_write_open_mode(args, mode_pos=0):
                continue
            ls, _ = _line_bounds(state.cleaned, state.starts, line_no)
            receiver = state.cleaned[ls : match.start()].strip()
            if not _py_expr_uses_member_path(
                receiver, member_vars, entry_vars, path_vars, allow_bare_entry=False
            ):
                continue

        call_code = state.code_only[match.start() : close + 1]
        is_high = _is_upload("python", call_code, code_block)
        hits.append((line_no, Severity.HIGH if is_high else Severity.MEDIUM))
    return hits


def _js_archive_vars(state: ZipSlipFileState) -> set[str]:
    archive_vars = {m.group(1) for m in _JS_ARCHIVE_ASSIGN.finditer(state.cleaned)}
    archive_vars.update(m.group(1) for m in _JS_ARCHIVE_THEN.finditer(state.cleaned))
    return archive_vars


def _js_is_archive_recv(recv: str, archive_vars: set[str], has_archive_ctx: bool) -> bool:
    return recv in archive_vars or (has_archive_ctx and recv in _JS_ARCHIVE_NAMES)


def _js_is_archive_entries_expr(
    expr: str, archive_vars: set[str], entry_list_vars: set[str], has_archive_ctx: bool
) -> bool:
    cleaned = expr.strip()
    while cleaned.startswith("(") and cleaned.endswith(")"):
        cleaned = cleaned[1:-1].strip()
    cleaned = re.sub(r"^await\s+", "", cleaned)
    if re.search(r"\.\s*getEntries\s*\(\s*\)\s*$", cleaned):
        return True
    if cleaned in entry_list_vars:
        return True
    m = re.fullmatch(r"([A-Za-z_$][\w$]*)\s*\.\s*(files|entries\s*\(\s*\))", cleaned)
    return bool(m and _js_is_archive_recv(m.group(1), archive_vars, has_archive_ctx))


def _js_unwrap_object_call(expr: str, method: str) -> str | None:
    m = re.fullmatch(rf"Object\s*\.\s*{method}\s*\(([\s\S]+)\)", expr.strip())
    return m.group(1).strip() if m else None


def _js_extract_receiver(text: str, dot_pos: int) -> str:
    i = dot_pos - 1
    while i >= 0 and text[i] in " \t\r\n":
        i -= 1
    end = i + 1
    depth = 0
    limit = max(0, end - 160)
    while i >= limit:
        ch = text[i]
        if ch in ")]}":
            depth += 1
        elif ch in "([{":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and ch in ";{}\n,=":
            break
        i -= 1
    return text[i + 1 : end].strip()


def _js_extract_callback_params(text: str, open_idx: int) -> list[str]:
    tail = text[open_idx + 1 : open_idx + 120].lstrip()
    tail = re.sub(r"^(?:async\s+)?(?:function\s*[A-Za-z_$]*\s*)?", "", tail)
    if tail.startswith("("):
        params_t, _, _ = _balanced_parens(tail, tail, 0)
        return _split_args(params_t, params_t)
    m = re.match(r"([A-Za-z_$][\w$]*)", tail)
    return [m.group(1)] if m else []


def _js_bind_tuple(
    param: str,
    entry_vars: set[str],
    member_vars: set[str],
    path_vars: set[str],
    taint: bool,
) -> None:
    inner = param.strip()
    if inner.startswith("[") and inner.endswith("]"):
        parts = [p.strip().split(":", 1)[0].strip() for p in inner[1:-1].split(",")]
        for idx, name in enumerate(parts):
            if not re.fullmatch(r"[A-Za-z_$][\w$]*", name):
                continue
            member_vars.discard(name)
            entry_vars.discard(name)
            path_vars.discard(name)
            if taint:
                if idx == 0:
                    entry_vars.add(name)
                elif idx == 1:
                    member_vars.add(name)
    elif re.fullmatch(r"[A-Za-z_$][\w$]*", inner):
        member_vars.discard(inner)
        entry_vars.discard(inner)
        path_vars.discard(inner)


def _js_expr_uses_weak_member_prop(expr: str, member_vars: set[str]) -> bool:
    if not member_vars:
        return False
    alt = "|".join(re.escape(v) for v in sorted(member_vars))
    return bool(re.search(rf"(?<![.\w$])(?:{alt})\s*\.\s*(?:path|name)\b", expr))


def _js_expr_uses_entry_path(
    expr: str,
    member_vars: set[str],
    entry_vars: set[str],
    path_vars: set[str],
    *,
    allow_bare_strong: bool = False,
) -> bool:
    if _JS_BASENAME.search(expr):
        return False
    if _mentions_bare_var(expr, path_vars, js=True):
        return True
    if _JS_PATH_BUILD.search(expr) and (
        _JS_ENTRY_STRONG.search(expr)
        or _js_expr_uses_weak_member_prop(expr, member_vars)
        or _mentions_bare_var(expr, entry_vars, js=True)
    ):
        return True
    if allow_bare_strong:
        stripped = expr.strip()
        if _JS_ENTRY_STRONG_FULL.match(stripped) or stripped in entry_vars:
            return True
        if member_vars:
            alt = "|".join(re.escape(v) for v in sorted(member_vars))
            return bool(re.fullmatch(rf"(?:{alt})\s*\.\s*(?:path|name)", stripped))
    return False


def _js_tainted_vars(
    prefix_t: str, archive_vars: set[str], has_archive_ctx: bool
) -> tuple[set[str], set[str], set[str]]:
    member_vars = {m.group(1) for m in _JS_ENTRY_TYPE_ANNOT.finditer(prefix_t)}
    entry_vars: set[str] = set()
    path_vars: set[str] = set()
    entry_list_vars: set[str] = set()

    events: list[tuple[int, str, re.Match[str]]] = []
    for m in _JS_ON_ENTRY.finditer(prefix_t):
        events.append((m.start(), "on_entry", m))
    for m in _JS_FOR_HEAD.finditer(prefix_t):
        events.append((m.start(), "for", m))
    for m in _JS_CALLBACK_HEAD.finditer(prefix_t):
        events.append((m.start(), "cb", m))
    for m in _JS_DESTRUCTURE.finditer(prefix_t):
        events.append((m.start(), "destr", m))
    for m in _JS_VAR_ASSIGN.finditer(prefix_t):
        events.append((m.start(), "assign", m))
    events.sort(key=lambda item: item[0])

    def _clear(name: str) -> None:
        member_vars.discard(name)
        entry_vars.discard(name)
        path_vars.discard(name)
        entry_list_vars.discard(name)

    for _, kind, m in events:
        if kind == "on_entry":
            var = m.group(1)
            entry_vars.discard(var)
            path_vars.discard(var)
            member_vars.add(var)
        elif kind == "for":
            header, _, _ = _balanced_parens(prefix_t, prefix_t, m.end() - 1)
            hm = re.match(
                r"^\s*(?:(?:const|let|var)\s+)?(\[[^]]+\]|[A-Za-z_$][\w$]*)\s+(of|in)\s+([\s\S]+)$",
                header,
            )
            if not hm:
                continue
            lhs, op, rhs = hm.group(1).strip(), hm.group(2), hm.group(3).strip()
            if lhs.startswith("["):
                inner = _js_unwrap_object_call(rhs, "entries") if op == "of" else None
                taint = bool(
                    inner
                    and _js_is_archive_entries_expr(
                        inner, archive_vars, entry_list_vars, has_archive_ctx
                    )
                )
                _js_bind_tuple(lhs, entry_vars, member_vars, path_vars, taint)
            else:
                _clear(lhs)
                if op == "of":
                    rhs_norm = re.sub(r"^await\s+", "", rhs)
                    values_inner = _js_unwrap_object_call(rhs_norm, "values")
                    keys_inner = _js_unwrap_object_call(rhs_norm, "keys")
                    if (
                        _js_is_archive_entries_expr(
                            rhs_norm, archive_vars, entry_list_vars, has_archive_ctx
                        )
                        or (
                            values_inner
                            and _js_is_archive_entries_expr(
                                values_inner, archive_vars, entry_list_vars, has_archive_ctx
                            )
                        )
                        or "unzipper.Parse(" in rhs_norm
                        or rhs_norm in archive_vars
                    ):
                        member_vars.add(lhs)
                    elif keys_inner and _js_is_archive_entries_expr(
                        keys_inner, archive_vars, entry_list_vars, has_archive_ctx
                    ):
                        entry_vars.add(lhs)
                elif op == "in" and _js_is_archive_entries_expr(
                    rhs, archive_vars, entry_list_vars, has_archive_ctx
                ):
                    entry_vars.add(lhs)
        elif kind == "cb":
            recv = _js_extract_receiver(prefix_t, m.start())
            params = _js_extract_callback_params(prefix_t, m.end() - 1)
            if not params:
                continue
            p0 = params[0].strip()
            entries_inner = _js_unwrap_object_call(recv, "entries")
            values_inner = _js_unwrap_object_call(recv, "values")
            keys_inner = _js_unwrap_object_call(recv, "keys")
            if entries_inner is not None:
                taint = _js_is_archive_entries_expr(
                    entries_inner, archive_vars, entry_list_vars, has_archive_ctx
                )
                _js_bind_tuple(p0, entry_vars, member_vars, path_vars, taint)
            elif _js_is_archive_entries_expr(
                recv, archive_vars, entry_list_vars, has_archive_ctx
            ) or (
                values_inner is not None
                and _js_is_archive_entries_expr(
                    values_inner, archive_vars, entry_list_vars, has_archive_ctx
                )
            ):
                p0_name = p0.split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", p0_name):
                    _clear(p0_name)
                    member_vars.add(p0_name)
            elif keys_inner is not None and _js_is_archive_entries_expr(
                keys_inner, archive_vars, entry_list_vars, has_archive_ctx
            ):
                p0_name = p0.split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", p0_name):
                    _clear(p0_name)
                    entry_vars.add(p0_name)
            elif _js_is_archive_recv(recv, archive_vars, has_archive_ctx):
                p0_name = p0.split(":", 1)[0].strip()
                if re.fullmatch(r"[A-Za-z_$][\w$]*", p0_name):
                    _clear(p0_name)
                    entry_vars.add(p0_name)
                if len(params) >= 2:
                    p1_name = params[1].strip().split(":", 1)[0].strip()
                    if re.fullmatch(r"[A-Za-z_$][\w$]*", p1_name):
                        _clear(p1_name)
                        member_vars.add(p1_name)
            else:
                for p in params[:2]:
                    _js_bind_tuple(p, entry_vars, member_vars, path_vars, False)
        elif kind == "destr":
            fields, src = m.group(1), m.group(2)
            for part in fields.split(","):
                item = part.strip()
                if not item:
                    continue
                if ":" in item:
                    prop, local = (s.strip() for s in item.split(":", 1))
                else:
                    prop = local = item
                local = local.split("=", 1)[0].strip()
                if not re.fullmatch(r"[A-Za-z_$][\w$]*", local):
                    continue
                _clear(local)
                if src in member_vars and prop in ("path", "name", "entryName", "fileName"):
                    entry_vars.add(local)
        elif kind == "assign":
            var_name, rhs = m.group(1), m.group(2).strip()
            if _JS_BASENAME.search(rhs):
                _clear(var_name)
            elif _js_is_archive_entries_expr(rhs, archive_vars, entry_list_vars, has_archive_ctx):
                _clear(var_name)
                entry_list_vars.add(var_name)
            elif (
                re.search(r"\.\s*getEntry\s*\(", rhs)
                or rhs in member_vars
                or any(re.search(rf"(?<![.\w$]){re.escape(v)}\s*\[", rhs) for v in entry_list_vars)
                or bool(
                    (fm := re.search(r"\b([A-Za-z_$][\w$]*)\s*\.\s*files\s*\[", rhs))
                    and _js_is_archive_recv(fm.group(1), archive_vars, has_archive_ctx)
                )
            ):
                _clear(var_name)
                member_vars.add(var_name)
            elif _js_expr_uses_entry_path(rhs, member_vars, entry_vars, path_vars):
                _clear(var_name)
                path_vars.add(var_name)
            elif (
                _JS_ENTRY_STRONG.search(rhs)
                or _js_expr_uses_weak_member_prop(rhs, member_vars)
                or _mentions_bare_var(rhs, entry_vars, js=True)
            ):
                _clear(var_name)
                entry_vars.add(var_name)
            else:
                _clear(var_name)

    return path_vars, entry_vars, member_vars


def _scan_js_manual(state: ZipSlipFileState) -> list[tuple[int, Severity]]:
    file_has_archive_ctx = bool(_JS_ARCHIVE_CONTEXT.search(state.cleaned))
    archive_vars = _js_archive_vars(state)
    hits: list[tuple[int, Severity]] = []
    for match in _JS_WRITE_CALL.finditer(state.code_only):
        pos = match.start()
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, match.end() - 1)
        args = _split_args(args_t, code_a)
        if not args or not args[0] or _JS_BASENAME.search(args[0]):
            continue
        block_t, code_b, prefix_t = _brace_block_with_prefix(state, pos)
        if _has_guard(code_b, state.language):
            continue
        has_archive_ctx = file_has_archive_ctx or bool(_JS_ARCHIVE_CONTEXT.search(block_t))
        path_vars, entry_vars, member_vars = _js_tainted_vars(
            prefix_t, archive_vars, has_archive_ctx
        )
        if not _js_expr_uses_entry_path(
            args[0], member_vars, entry_vars, path_vars, allow_bare_strong=True
        ):
            continue
        line_no = _offset_to_line(state.starts, pos)
        call_code = f"{state.code_lines[line_no - 1]}\n{state.code_only[pos : close + 1]}"
        is_high = _is_upload(state.language, call_code, code_b, block_t)
        hits.append((line_no, Severity.HIGH if is_high else Severity.MEDIUM))
    return hits


def _php_tainted_vars(block_text: str) -> tuple[set[str], set[str]]:
    entry_vars: set[str] = set()
    path_vars: set[str] = set()
    for match in _PHP_VAR_ASSIGN.finditer(block_text):
        var_name, rhs = match.group(1), match.group(2).strip()
        if _PHP_BASENAME.search(rhs):
            entry_vars.discard(var_name)
            path_vars.discard(var_name)
        elif _PHP_ENTRY_NAME.search(rhs):
            entry_vars.add(var_name)
            path_vars.add(var_name)
        elif (entry_vars and _mentions_php_var(rhs, entry_vars)) or (
            path_vars and _mentions_php_var(rhs, path_vars)
        ):
            path_vars.add(var_name)
    return path_vars, entry_vars


def _scan_php_manual(state: ZipSlipFileState) -> list[tuple[int, Severity]]:
    hits: list[tuple[int, Severity]] = []
    for match in _PHP_MANUAL_WRITE.finditer(state.code_only):
        fn_name = match.group("fn").lower()
        pos = match.start()
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, match.end() - 1)
        args = _split_args(args_t, code_a)
        if fn_name == "copy":
            if len(args) < 2:
                continue
            target = args[1]
        elif fn_name == "fopen":
            if len(args) < 2 or not _PHP_WRITE_MODE.match(args[1].strip()):
                continue
            target = args[0]
        else:
            if not args or not args[0]:
                continue
            target = args[0]
        if _PHP_BASENAME.search(target):
            continue
        block_t, code_b = _brace_block(state, pos)
        if _has_guard(code_b, "php"):
            continue
        path_vars, entry_vars = _php_tainted_vars(block_t)
        if not (
            _PHP_ENTRY_NAME.search(target)
            or _mentions_php_var(target, path_vars)
            or _mentions_php_var(target, entry_vars)
        ):
            continue
        line_no = _offset_to_line(state.starts, pos)
        call_code = f"{state.code_lines[line_no - 1]}\n{state.code_only[pos : close + 1]}"
        is_high = _is_upload("php", call_code, code_b, block_t)
        hits.append((line_no, Severity.HIGH if is_high else Severity.MEDIUM))
    return hits


def _scan_csharp_manual(state: ZipSlipFileState) -> list[tuple[int, Severity]]:
    if not _CS_ARCHIVE_CONTEXT.search(state.code_only):
        return []
    hits: list[tuple[int, Severity]] = []
    for match in _CS_MANUAL_WRITE.finditer(state.code_only):
        pos = match.start()
        args_t, code_a, close = _balanced_parens(state.cleaned, state.code_only, match.end() - 1)
        if match.group(0).startswith("new"):
            if _CS_FILESTREAM_READ_ONLY.search(code_a) and not _CS_FILESTREAM_WRITE_ACCESS.search(
                code_a
            ):
                continue
        args = _split_args(args_t, code_a)
        if not args or not args[0] or _CS_GETFILENAME.search(args[0]):
            continue
        target = args[0]
        block_t, code_b = _brace_block(state, pos)
        if _has_guard(code_b, "csharp"):
            continue
        tainted, safe, non_archive_vars = _csharp_path_vars(block_t)
        has_archive_fullname = _cs_has_archive_fullname(target, non_archive_vars)
        if _mentions_any(target, safe) and not has_archive_fullname:
            continue
        if not (has_archive_fullname or _mentions_any(target, tainted)):
            continue
        line_no = _offset_to_line(state.starts, pos)
        call_code = f"{state.code_lines[line_no - 1]}\n{state.code_only[pos : close + 1]}"
        is_high = _is_upload("csharp", call_code, code_b, block_t)
        hits.append((line_no, Severity.HIGH if is_high else Severity.MEDIUM))
    return hits


def _has_manual_candidate(rule_id: str, content: str) -> bool:
    if rule_id == "python-zip-slip":
        return bool(_PY_ARCHIVE_CONTEXT.search(content) and _PY_MANUAL_WRITE.search(content))
    if rule_id == "js-zip-slip":
        return bool(
            _JS_WRITE_CALL.search(content)
            and (_JS_ENTRY_STRONG.search(content) or _JS_ARCHIVE_CONTEXT.search(content))
        )
    if rule_id == "php-zip-slip":
        return bool(_PHP_ENTRY_NAME.search(content) and _PHP_MANUAL_WRITE.search(content))
    if rule_id == "csharp-zip-slip":
        return bool(
            _CS_ARCHIVE_CONTEXT.search(content)
            and _CS_MANUAL_WRITE.search(content)
            and _CS_FULLNAME.search(content)
        )
    return False


def scan_manual_zip_slip(
    rule_id: str,
    language: str,
    content: str,
    *,
    docstrings: set[int] | None = None,
    state: ZipSlipFileState | None = None,
) -> list[tuple[int, Severity]]:
    """Return sorted ``(line_no, severity)`` pairs for manual entry-loop Zip Slip writes."""
    if rule_id not in ZIP_SLIP_RULE_IDS or not content:
        return []
    if not _has_manual_candidate(rule_id, content):
        return []
    st = state or ZipSlipFileState.from_source(language, content, docstrings)
    if rule_id == "python-zip-slip":
        raw = _scan_python_manual(st)
    elif rule_id == "js-zip-slip":
        raw = _scan_js_manual(st)
    elif rule_id == "php-zip-slip":
        raw = _scan_php_manual(st)
    elif rule_id == "csharp-zip-slip":
        raw = _scan_csharp_manual(st)
    else:
        return []
    by_line: dict[int, Severity] = {}
    for line_no, sev in raw:
        prev = by_line.get(line_no)
        if prev is None or sev == Severity.HIGH:
            by_line[line_no] = sev
    return [(ln, by_line[ln]) for ln in sorted(by_line)]


def refine_zip_slip_finding(
    rule_id: str,
    line_no: int,
    language: str,
    content: str,
    *,
    file_path: Path | None = None,
    scan_root: Path | None = None,
    csproj_cache: dict[Path, bool] | None = None,
    docstrings: set[int] | None = None,
    state: ZipSlipFileState | None = None,
) -> Severity | None:
    """Return ``Severity.HIGH`` / ``Severity.MEDIUM`` for a real finding, or ``None`` to skip."""
    if rule_id not in ZIP_SLIP_RULE_IDS or not content:
        return None
    st = state or ZipSlipFileState.from_source(language, content, docstrings)
    if rule_id == "python-zip-slip":
        return _refine_python(st, line_no)
    if rule_id == "js-zip-slip":
        pats = [(_JS_ADMZIP, False), (_JS_UNZIPPER, False), (_JS_TAR, True)]
        if st.js_has_unzipper:
            pats.append((_JS_DESTRUCTURED, False))
        return _refine_brace(st, line_no, pats)
    if rule_id == "php-zip-slip":
        return _refine_brace(st, line_no, [(_PHP_EXTRACT_TO, False)])
    if rule_id == "csharp-zip-slip":
        return _refine_csharp(st, line_no, file_path, scan_root, csproj_cache)
    return None
