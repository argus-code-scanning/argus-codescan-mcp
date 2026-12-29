/**
 * Post-processor and manual entry-loop analyzer for the bundled `zip-slip.yaml` rules
 * (synced via `sync-shared-rules.mjs`).
 *
 * Refines candidate YAML matches using the checks a single regex cannot express:
 * 1. Code-only verification (ignoring comments, strings, JS regexes, C# raw strings).
 * 2. Safe forms / FP filters (multiline Python `filter=`, `extraction_filter`, non-archive
 *    `.extract()`, chained `tarfile.open().extractall()`, destructured JS `Extract()`,
 *    `tar.x` `preservePaths: true` in code, C# `.csproj` TFM for .NET 8+, `Path.GetFileName`).
 * 3. Same-block path guard suppression (isolated per function/method/block).
 * 4. Request / upload severity escalation (`"high"` vs `"moderate"`).
 * 5. Archive-context-gated manual entry-loop extraction writes.
 */

import { readdirSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

export type ZipSlipRuleId = "python-zip-slip" | "js-zip-slip" | "php-zip-slip" | "csharp-zip-slip";
export const ZIP_SLIP_RULE_IDS: ReadonlySet<string> = new Set<ZipSlipRuleId>([
  "python-zip-slip", "js-zip-slip", "php-zip-slip", "csharp-zip-slip",
]);

export interface ZipSlipRefineOptions {
  filePath?: string;
  scanRoot?: string;
  csprojCache?: Map<string, boolean>;
  state?: ZipSlipFileState;
}

const MAX_CALL_CHARS = 600;
const MAX_CALL_NEWLINES = 15;

// --- Patterns -------------------------------------------------------------------------------

const JS_UPLOAD = /\b(?:(?:req|request)\.(?:files?|body|query|params)|ctx\.request\.files|formData\.get|multipart|multer|busboy|formidable|Multer|NextRequest)\b|@\s*(?:UploadedFiles?|Post)\b|\.formData\s*\(|\(\s*(?:req|request)(?:\s*:[^,)\n]{1,60})?\s*,\s*(?:res|response)\b|\b(?:app|router)\.(?:post|put)\s*\(|\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|buf|buffer|data))?|req(?:uest)?_?(?:file|body|data|upload|archive)|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b/i;
const UPLOAD_CUES: Record<string, [RegExp, RegExp | null]> = {
  python: [/\b(?:request\.(?:files|FILES|data|body|stream|get_data|form|args|json)|req\.files|UploadFile|UploadedFile|InMemoryUploadedFile|FileStorage)\b|@\s*(?:(?:app|router|bp)\.(?:route|post|put)|api_view)\b|\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|data|stream))?|req(?:uest)?_?(?:file|body|data|upload|archive)|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b/i, null],
  javascript: [JS_UPLOAD, /multipart\/form-data/i],
  typescript: [JS_UPLOAD, /multipart\/form-data/i],
  php: [/\$_(?:FILES|POST|GET|REQUEST)\b|\$request\s*->\s*file\s*\(|\brequest\s*\(\s*\)\s*->\s*file\s*\(|\b(?:getUploadedFiles|UploadedFile|move_uploaded_file)\b|\$(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path))?|user_?(?:file|archive|zip|tar|upload)|req(?:uest)?_?(?:file|upload|archive))\b/i, /php:\/\/input/i],
  csharp: [/\b(?:IFormFileCollection|IFormFile|Request\.Form\.Files|HttpContext\.Request|Request\.Body|MultipartFormDataContent|HttpPostedFileBase)\b|\[\s*(?:HttpPost|HttpPut|FromForm)\b|\.OpenReadStream\s*\(\s*\)|\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|stream|path))?|user_?(?:file|archive|zip|upload)|req(?:uest)?_?(?:file|archive|zip|stream))\b/i, null],
};

const JS_GUARD: [RegExp, RegExp] = [/\bpath\s*\.\s*resolve\s*\(|\b(?:fs\s*\.\s*(?:promises\s*\.\s*)?|fsp\s*\.\s*)realpath(?:Sync)?\s*\(|(?<![.\w$])(?:resolve|realpathSync|realpath)\s*\(/, /\.startsWith\s*\(/];
const GUARD_PAIRS: Record<string, [RegExp, RegExp]> = {
  python: [/\bos\s*\.\s*path\s*\.\s*(?:realpath|abspath)\s*\(|(?<![.\w])(?:realpath|abspath)\s*\(|\.resolve\s*\(/, /\.startswith\s*\(|\.is_relative_to\s*\(|\b(?:os\s*\.\s*path\s*\.\s*)?commonpath\s*\(/],
  javascript: JS_GUARD,
  typescript: JS_GUARD,
  php: [/(?<![>:\w\\])\\?realpath\s*\(/i, /(?<![>:\w\\])\\?(?:str_starts_with|strpos|strncmp|substr)\s*\(/i],
  csharp: [/\bPath\s*\.\s*GetFullPath\s*\(/, /\.StartsWith\s*\(/],
};

const PY_TAR_OPEN = /\b(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\(/g;
const PY_ZIP_OPEN = /\b(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\(/g;
const PY_TAR_OPEN_T = /\b(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\(/;
const PY_ZIP_OPEN_T = /\b(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\(/;
const PY_ASSIGN_TAR = /\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:tarfile\s*\.\s*(?:open|TarFile)|TarFile)\s*\(/g;
const PY_ASSIGN_ZIP = /\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?!=)\s*(?:zipfile\s*\.\s*ZipFile|ZipFile)\s*\(/g;
const PY_DOT_EXTRACT = /\.\s*(extractall|extract)\s*\(/g;
const PY_UNPACK = /\b(?:shutil\s*\.\s*)?unpack_archive\s*\(/g;
const PY_FILTER_ATTR = /^\s*(?:tarfile\s*\.\s*)?([A-Za-z_]\w*)\s*\.\s*extraction_filter\s*(?<![!=<>])=(?!=)\s*([^\n#;]+)/gm;
const PY_TOP_ARCHIVE = /\.(?:extractall|extract|write_bytes|write_text)\s*\(|\bunpack_archive\s*\(|\bshutil\s*\.\s*copyfileobj\s*\(|(?<![.\w])open\s*\(/;
const PY_ARCHIVE_CONTEXT = /\b(?:tarfile|zipfile|TarFile|ZipFile)\b|\.(?:getmembers|getmember|infolist|getinfo|namelist|getnames)\s*\(/;
const PY_MANUAL_WRITE = /(?<![.\w])open\s*\(|\.\s*(?:write_bytes|write_text|open)\s*\(|\bshutil\s*\.\s*copyfileobj\s*\(/g;
const PY_MANUAL_WRITE_T = /(?<![.\w])open\s*\(|\.\s*(?:write_bytes|write_text|open)\s*\(|\bshutil\s*\.\s*copyfileobj\s*\(/;
const PY_BASENAME = /\b(?:os\s*\.\s*path\s*\.\s*)?basename\s*\(|\bPath\s*\([^)\n]*\)\s*\.\s*name\b/;
const PY_MEMBER_TYPE_ANNOT = /\b([A-Za-z_]\w*)\s*:\s*(?:(?:tarfile|zipfile)\s*\.\s*)?(?:TarInfo|ZipInfo)\b/g;
const PY_FOR_LOOP = /^\s*(?:async\s+)?for\s+([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s+in\s+(.+)$/;
const PY_WALRUS_MEMBER = /\(\s*([A-Za-z_]\w*)\s*:=\s*[^\n)]*\.(?:next|getmember|getinfo)\s*\(/;
const PY_DIRECT_MEMBER_LIST = /\.(?:getmembers|infolist)\s*\([^)\n]*\)\s*$/;
const PY_DIRECT_NAME_LIST = /\.(?:namelist|getnames)\s*\([^)\n]*\)\s*$/;
const PY_DIRECT_MEMBER_OBJ = /\.(?:getmember|getinfo)\s*\(|\.(?:getmembers|infolist)\s*\([^)\n]*\)\s*\[/;
const PY_DIRECT_MEMBER_PROP = /\.(?:getmember|getinfo)\s*\([^)\n]*\)\s*\.\s*(?:name|filename)\b/;
const PY_DIRECT_MEMBER_PROP_FULL = /^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\.(?:getmember|getinfo)\s*\([^)\n]*\)\s*\.\s*(?:name|filename)$/;
const PY_DIRECT_NAME_INDEX = /\.(?:namelist|getnames)\s*\([^)\n]*\)\s*\[/;
const PY_WRAPPER_CALL = /^(?:enumerate|reversed|sorted|list|iter)\s*\((.+)\)\s*$/;
const PY_VAR_ASSIGN = /^\s*([A-Za-z_]\w*)(?:\s*:\s*[^=\n#]+)?\s*(?<![!=<>])=(?!=)\s*(.+)$/;
const PY_OPEN_MODE_LIT = /^[bruBRU]*['"]([^'"]+)['"]$/;
const PY_TAR_NAMES = new Set(["tar", "tf", "tarf", "tar_file", "tarfile_obj", "tarball", "archive", "arc", "pkg_tar"]);
const PY_ZIP_NAMES = new Set(["zf", "zipf", "zip_file", "zip_ref", "zipfile_obj", "archive", "arc", "pkg_zip"]);
const PY_NON_ARCHIVE = new Set(["str", "soup", "tag", "bs", "re", "regex", "pattern", "df", "series"]);
const PY_UNSAFE_FILTERS = new Set(['"fully_trusted"', "'fully_trusted'", 'b"fully_trusted"', "b'fully_trusted'", "tarfile.fully_trusted_filter", "fully_trusted_filter", "None"]);

const JS_ADMZIP = /\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo)\s*\(/g;
const JS_UNZIPPER = /\bunzipper\s*\.\s*Extract\s*\(/g;
const JS_DESTRUCTURED = /(?<!\.)\bExtract\s*\(/g;
const JS_TAR = /\btar\s*\.\s*(?:x|extract)\s*\(/g;
const JS_PRESERVE = /\bpreservePaths\s*:\s*true\b/;
const JS_WRITE_CALL = /(?:\b(?:fs(?:\s*\.\s*promises)?|fsPromises|fsp)\s*\.\s*|(?<![.\w$]))(?:writeFileSync|writeFile|createWriteStream)\s*\(/g;
const JS_WRITE_CALL_T = /(?:\b(?:fs(?:\s*\.\s*promises)?|fsPromises|fsp)\s*\.\s*|(?<![.\w$]))(?:writeFileSync|writeFile|createWriteStream)\s*\(/;
const JS_ARCHIVE_CONTEXT = /\b(?:unzipper|yauzl|jszip|JSZip|adm-zip|AdmZip|node-stream-zip|StreamZip|tar-stream)\b|\.(?:getEntries|getEntry|openReadStream|autodrain)\s*\(|\.(?:on|once)\s*\(\s*['"]entry['"]/;
const JS_ARCHIVE_NAMES = new Set(["zip", "zf", "zipfile", "zipFile", "archive", "admZip", "jsZip", "jszip", "zipArchive", "tarArchive", "tarball"]);
const JS_ARCHIVE_ASSIGN = /(?:^|[;{\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*(?:await\s+)?(?:new\s+(?:AdmZip|JSZip|StreamZip(?:\.async)?)|JSZip\s*\.\s*loadAsync|unzipper\s*\.\s*Open\s*\.\s*(?:file|buffer|url|s3)|StreamZip\s*\.\s*async)\s*\(/g;
const JS_ARCHIVE_THEN = /(?:loadAsync|unzipper\s*\.\s*Open\s*\.\s*(?:file|buffer|url|s3))\s*\([^)]*\)\s*\.\s*then\s*\(\s*(?:async\s*)?\(?\s*([A-Za-z_$][\w$]*)/g;
const JS_ENTRY_STRONG = /\b[A-Za-z_$][\w$]*\s*\.\s*(?:entryName|fileName)\b/;
const JS_ENTRY_STRONG_FULL = /^[A-Za-z_$][\w$]*\s*\.\s*(?:entryName|fileName)$/;
const JS_ENTRY_TYPE_ANNOT = /\b([A-Za-z_$][\w$]*)\s*:\s*(?:(?:AdmZip|JSZip|unzipper|yauzl)\s*\.\s*)?(?:IZipEntry|ZipEntry|JSZipObject|TarEntry)\b/g;
const JS_PATH_BUILD = /\b(?:path\s*\.\s*)?(?:join|resolve)\s*\(|\+|`[^`]*\$\{/;
const JS_BASENAME = /\b(?:path\s*\.\s*)?basename\s*\(/;
const JS_FOR_HEAD = /\bfor\s+(?:await\s+)?\(/g;
const JS_ON_ENTRY = /\.\s*(?:on|once)\s*\(\s*['"]entry['"]\s*,\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*([A-Za-z_$][\w$]*)/g;
const JS_CALLBACK_HEAD = /\.\s*(?:forEach|map)\s*\(/g;
const JS_DESTRUCTURE = /(?:^|[;{\n])\s*(?:const|let|var)\s*\{([^}\n]+)\}\s*=\s*([A-Za-z_$][\w$]*)\b/g;
const JS_VAR_ASSIGN = /(?:^|[;{\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
const PHP_EXTRACT_TO = /->\s*extractTo\s*\(/gi;
const PHP_MANUAL_WRITE = /(?<![>:\w\\])\\?(file_put_contents|fopen|copy)\s*\(/gi;
const PHP_MANUAL_WRITE_T = /(?<![>:\w\\])\\?(?:file_put_contents|fopen|copy)\s*\(/i;
const PHP_ENTRY_NAME = /->\s*getNameIndex\s*\(|\bzip_entry_name\s*\(/i;
const PHP_BASENAME = /(?<![>:\w\\])\\?basename\s*\(/i;
const PHP_VAR_ASSIGN = /(\$[A-Za-z_]\w*)\s*\.?(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
const PHP_WRITE_MODE = /^['"][^'"]*[waxc+][^'"]*['"]$/i;
const CS_EXTRACT_FILE = /\.\s*ExtractToFile\s*\(/g;
const CS_EXTRACT_DIR = /\bZipFile\s*\.\s*ExtractToDirectory\s*\(/g;
const CS_EXTRACT_DIR_T = /\bZipFile\s*\.\s*ExtractToDirectory\s*\(/;
const CS_MANUAL_WRITE = /\b(?:File\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)|new\s+FileStream)\s*\(/g;
const CS_MANUAL_WRITE_T = /\b(?:File\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)|new\s+FileStream)\s*\(/;
const CS_ARCHIVE_CONTEXT = /\b(?:ZipArchive|ZipArchiveEntry|ZipFile|ZipFileExtensions|System\.IO\.Compression|SharpCompress|ICSharpCode\.SharpZipLib|TarReader|TarEntry|ZipInputStream|ZipEntry)\b|\.\s*(?:Entries|ExtractToFile|ExtractToDirectory)\b/;
const CS_FILESTREAM_WRITE_ACCESS = /\bFileAccess\s*\.\s*(?:Write|ReadWrite)\b/;
const CS_FILESTREAM_READ_ONLY = /\b(?:FileMode\s*\.\s*Open|FileAccess\s*\.\s*Read)\b/;
const CS_FULLNAME = /\b([A-Za-z_]\w*)\s*\.\s*FullName\b/g;
const CS_FULLNAME_T = /\b[A-Za-z_]\w*\s*\.\s*FullName\b/;
const CS_NON_ARCHIVE_DECL = /\b(?:FileInfo|DirectoryInfo)\??\s+([A-Za-z_]\w*)\b/g;
const CS_NON_ARCHIVE_ASSIGN = /\b([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*new\s+(?:FileInfo|DirectoryInfo)\s*\(/g;
const CS_GETFILENAME = /\bPath\s*\.\s*GetFileName\s*\(/;
const CS_STR_LIT = /^@?"[^"]*"$/;
const CS_VAR_ASSIGN = /(?:\b(?:var|readonly\s+string\??|string\??)\s+)?([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
const TFM_TAG = /<TargetFrameworks?\b[^>]*>([^<]+)<\/TargetFrameworks?>/gi;
const DOTNET_MODERN = /^net(\d+)\.(\d+)(?:-.*)?$/i;
const DOTNET_LEGACY = /^(?:net[1-4]\d{1,2}|netcoreapp\d+(?:\.\d+)*)(?:-.*)?$/i;
const XML_COMMENT = /<!--[\s\S]*?-->/g;
const CONTAINER_KW = /(?:^|[\s\])=])(?:class|interface|struct|record|namespace|enum|module|trait)\b/;
const CONTROL_KW = /^(?:if|else\s+if|else|for(?:\s+await)?|foreach|while|do|try|catch|finally|switch|using|lock|fixed|unsafe|checked|unchecked)\b/;
const CALLBACK_CALL = /\.(?:forEach|map|flatMap|filter|reduce|each|on|once|then|pipe|open|readEntry)\s*\(/;
const FUNC_START = /^(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b/;
const JS_REGEX_KW = new Set(["return", "case", "throw", "typeof", "void", "delete", "in", "instanceof", "of", "new", "yield", "await", "else", "do"]);
const JS_REGEX_CHARS = new Set("=(,[{!&|?:;~+-*%^<>");
const BRACE_TOP_ARCHIVE = /(?:\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo|ExtractToFile)\s*\(|->\s*extractTo\s*\(|\b(?:file_put_contents|fopen|copy|writeFileSync|writeFile|createWriteStream)\s*\(|\bFile\s*\.\s*(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)\s*\(|\bnew\s+FileStream\s*\(|\bZipFile\s*\.\s*ExtractToDirectory\s*\(|\bunzipper\s*\.\s*Extract\s*\(|\btar\s*\.\s*(?:x|extract)\s*\()/i;

// --- Lexical utilities ----------------------------------------------------------------------

const buildLineStarts = (t: string): number[] => {
  const s = [0];
  for (let i = 0; i < t.length; i++) if (t[i] === "\n") s.push(i + 1);
  return s;
};

const offsetToLine = (starts: number[], off: number): number => {
  let lo = 0, hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (starts[mid] <= off) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, lo);
};

const lineBounds = (t: string, starts: number[], ln: number): [number, number] => {
  if (ln < 1 || ln > starts.length) return [0, 0];
  const s = starts[ln - 1];
  const e = ln < starts.length ? starts[ln] - 1 : t.length;
  return [s, Math.max(s, e)];
};

const mask = (c: string[], s: number, e: number): void => {
  for (let i = s; i < Math.min(e, c.length); i++) if (c[i] !== "\n") c[i] = " ";
};

const mentionsAny = (expr: string, names: Set<string>): boolean => {
  for (const v of names) if (new RegExp(`\\b${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`).test(expr)) return true;
  return false;
};

const mentionsBareVar = (expr: string, names: Set<string>, js = false): boolean => {
  if (!names.size) return false;
  for (const v of names) {
    const esc = v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const re = js ? new RegExp(`(?<![.\\w$])${esc}(?![\\w$])`) : new RegExp(`(?<![.\\w])${esc}\\b`);
    if (re.test(expr)) return true;
  }
  return false;
};

const mentionsPhpVar = (expr: string, names: Set<string>): boolean => {
  for (const v of names) if (new RegExp(`${v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?!\\w)`).test(expr)) return true;
  return false;
};

const hasGuard = (code: string, lang: string): boolean => {
  const p = GUARD_PAIRS[lang];
  return Boolean(p && p[0].test(code) && p[1].test(code));
};

const isUpload = (lang: string, callCode: string, codeBlock: string, rawBlock = ""): boolean => {
  const [cue, rawCue] = UPLOAD_CUES[lang];
  return cue.test(`${callCode}\n${codeBlock}`) || Boolean(rawCue && rawBlock && rawCue.test(rawBlock));
};

const prevParagraph = (lines: string[], start: number): [number, number] | null => {
  let end = start - 1;
  while (end >= 0 && !lines[end].trim()) end--;
  if (end < 0) return null;
  let ps = end;
  while (ps > 0 && lines[ps - 1].trim()) ps--;
  return [ps, end + 1];
};

function balancedParens(clean: string, code: string, open: number): [string, string, number] {
  const limit = Math.min(code.length, open + MAX_CALL_CHARS);
  let depth = 0, nl = 0, i = open;
  while (i < limit) {
    const ch = code[i];
    if (ch === "\n" && ++nl > MAX_CALL_NEWLINES) break;
    if (ch === "(") depth++;
    else if (ch === ")" && --depth === 0) return [clean.slice(open + 1, i), code.slice(open + 1, i), i];
    i++;
  }
  return [clean.slice(open + 1, i), code.slice(open + 1, i), i];
}

function splitArgs(argsText: string, codeArgs: string): string[] {
  const parts: string[] = [];
  let start = 0, depth = 0;
  for (let i = 0; i < codeArgs.length; i++) {
    const ch = codeArgs[i];
    if ("([{".includes(ch)) depth++;
    else if (")]}".includes(ch)) depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) { parts.push(argsText.slice(start, i).trim()); start = i + 1; }
  }
  const tail = argsText.slice(start).trim();
  if (tail || parts.length) parts.push(tail);
  return parts;
}

function preprocessPython(content: string): { clean: string; codeOnly: string } {
  const clean = Array.from(content), code = Array.from(content);
  const n = content.length;
  let i = 0;
  while (i < n) {
    const ch = content[i];
    if (ch === "#") {
      const end = content.indexOf("\n", i);
      const stop = end === -1 ? n : end;
      mask(clean, i, stop); mask(code, i, stop); i = stop; continue;
    }
    if (ch === "'" || ch === '"') {
      const triple = content.slice(i, i + 3) === ch.repeat(3);
      const quote = triple ? ch.repeat(3) : ch;
      const start = i;
      i += quote.length;
      while (i < n) {
        if (content[i] === "\\") { i += 2; continue; }
        if (triple && content.slice(i, i + 3) === quote) { i += 3; break; }
        if (!triple && (content[i] === ch || content[i] === "\n")) { if (content[i] === ch) i++; break; }
        i++;
      }
      mask(code, start, i);
      if (triple) {
        let j = start - 1, k = i;
        while (j >= 0 && (content[j] === " " || content[j] === "\t")) j--;
        while (k < n && (content[k] === " " || content[k] === "\t" || content[k] === "\r")) k++;
        if ((j < 0 || content[j] === "\n") && (k >= n || content[k] === "\n" || content[k] === "#")) {
          mask(clean, start, i);
        }
      }
      continue;
    }
    i++;
  }
  return { clean: clean.join(""), codeOnly: code.join("") };
}

function canStartJsRegex(out: string[], pos: number): boolean {
  let j = pos - 1;
  while (j >= 0 && " \t\r\n".includes(out[j])) j--;
  if (j < 0 || JS_REGEX_CHARS.has(out[j])) return true;
  if (/[A-Za-z0-9_$]/.test(out[j])) {
    const end = j + 1;
    while (j >= 0 && /[A-Za-z0-9_$]/.test(out[j])) j--;
    return JS_REGEX_KW.has(out.slice(j + 1, end).join(""));
  }
  return false;
}

function scanJsTemplate(content: string, start: number, code: string[], stack: Array<[string, number]>): number {
  const n = content.length;
  let i = start + 1;
  while (i < n) {
    if (content[i] === "\\") { i += 2; continue; }
    if (content.slice(i, i + 2) === "${") { mask(code, start, i + 2); stack.push(["tpl", -1]); return i + 2; }
    if (content[i] === "`") { mask(code, start, i + 1); return i + 1; }
    i++;
  }
  mask(code, start, n);
  return n;
}

function preprocessBrace(content: string, lang: string): { clean: string; codeOnly: string; pairs: Array<[number, number]> } {
  const isPhp = lang === "php", isJs = lang === "javascript" || lang === "typescript", isCs = lang === "csharp";
  const clean = Array.from(content), code = Array.from(content);
  const pairs: Array<[number, number]> = [], stack: Array<[string, number]> = [];
  const n = content.length;
  let i = 0;
  while (i < n) {
    const ch = content[i], nxt = i + 1 < n ? content[i + 1] : "";
    if (ch === "/" && nxt === "*") {
      const idx = content.indexOf("*/", i + 2), end = idx === -1 ? n : idx + 2;
      mask(clean, i, end); mask(code, i, end); i = end; continue;
    }
    if ((ch === "/" && nxt === "/") || (isPhp && ch === "#" && nxt !== "[")) {
      const idx = content.indexOf("\n", i), end = idx === -1 ? n : idx;
      mask(clean, i, end); mask(code, i, end); i = end; continue;
    }
    if (isJs && ch === "/" && nxt !== "/" && nxt !== "*" && canStartJsRegex(clean, i)) {
      let s = i + 1, inCls = false, closed = false;
      while (s < n && content[s] !== "\n" && content[s] !== "\r") {
        if (content[s] === "\\") { if (s + 1 < n && (content[s + 1] === "\n" || content[s + 1] === "\r")) break; s += 2; continue; }
        if (content[s] === "[") inCls = true;
        else if (content[s] === "]") inCls = false;
        else if (content[s] === "/" && !inCls) { s++; while (s < n && /[A-Za-z]/.test(content[s])) s++; closed = true; break; }
        s++;
      }
      if (closed) { mask(code, i, s); i = s; continue; }
    }
    if (isCs && (ch === '"' || ch === "$")) {
      let p = i;
      while (p < n && content[p] === "$") p++;
      const q = p;
      while (p < n && content[p] === '"') p++;
      if (p - q >= 3) {
        const idx = content.indexOf('"'.repeat(p - q), p), end = idx === -1 ? n : idx + (p - q);
        mask(code, i, end); i = end; continue;
      }
    }
    if (isCs && ((ch === "@" && nxt === '"') || ((ch === "@" || ch === "$") && (nxt === "@" || nxt === "$") && ch !== nxt && content[i + 2] === '"'))) {
      const start = i;
      i += ch === "@" && nxt === '"' ? 2 : 3;
      while (i < n) {
        if (content[i] === '"') { if (content[i + 1] === '"') { i += 2; continue; } i++; break; }
        i++;
      }
      mask(code, start, i); continue;
    }
    if (ch === "'" || ch === '"') {
      const start = i++;
      while (i < n) {
        if (content[i] === "\\") { i += 2; continue; }
        if (content[i] === ch) { i++; break; }
        if (content[i] === "\n" && !isPhp) break;
        i++;
      }
      mask(code, start, i); continue;
    }
    if (isJs && ch === "`") { i = scanJsTemplate(content, i, code, stack); continue; }
    if (ch === "{") stack.push(["code", i]);
    else if (ch === "}" && stack.length) {
      const [kind, openIdx] = stack.pop()!;
      if (kind === "code") pairs.push([openIdx, i]);
      else { i = scanJsTemplate(content, i, code, stack); continue; }
    }
    i++;
  }
  pairs.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
  return { clean: clean.join(""), codeOnly: code.join(""), pairs };
}

// --- Enclosing block extraction -------------------------------------------------------------

function indentOf(line: string): number {
  let c = 0;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === " ") c++;
    else if (line[i] === "\t") c += 4 - (c % 4);
    else break;
  }
  return c;
}

function precedingDecorators(lines: string[], defIdx: number, ind: number): number {
  let start = defIdx, probe = defIdx - 1, deco = 0;
  while (probe >= 0 && deco < 5) {
    const ps = lines[probe].trimStart();
    if (!ps) break;
    const pInd = indentOf(lines[probe]);
    if (pInd === ind && ps.startsWith("@")) { start = probe--; deco++; continue; }
    if (pInd > ind || (pInd === ind && ps.startsWith(")"))) {
      let found: number | null = null;
      for (let k = probe - 1; k >= Math.max(0, probe - 5); k--) {
        const sk = lines[k].trimStart();
        if (!sk) break;
        const kInd = indentOf(lines[k]);
        if (kInd === ind) { found = sk.startsWith("@") ? k : null; break; }
        if (kInd < ind) break;
      }
      if (found !== null) { start = found; probe = found - 1; deco++; continue; }
    }
    break;
  }
  return start;
}

function pyBlock(lines: string[], lineNo: number): [number, number] {
  const total = lines.length, idx = Math.max(0, Math.min(lineNo - 1, total - 1));
  let minInd = indentOf(lines[idx]);
  for (let up = idx - 1; up >= 0; up--) {
    const s = lines[up].trimStart();
    if (!s) continue;
    const ind = indentOf(lines[up]);
    if (ind < minInd) {
      if (s.startsWith("def ") || s.startsWith("async def ")) {
        const start = precedingDecorators(lines, up, ind);
        let end = up + 1;
        while (end < total && (!lines[end].trimStart() || indentOf(lines[end]) > ind)) end++;
        return [start, end];
      }
      if (s.startsWith("class ")) break;
      minInd = ind;
    }
  }
  if (indentOf(lines[idx]) > 0) {
    let header = idx;
    for (let up = idx - 1; up >= 0; up--) {
      const s = lines[up].trimStart();
      if (s && indentOf(lines[up]) === 0) {
        if (!s.startsWith("def ") && !s.startsWith("async def ") && !s.startsWith("class ")) header = up;
        break;
      }
    }
    let start = header;
    while (start > 0) {
      const ps = lines[start - 1].trimStart();
      if (!ps || indentOf(lines[start - 1]) !== 0 || ps.startsWith("def ") || ps.startsWith("async def ") || ps.startsWith("class ") || PY_TOP_ARCHIVE.test(ps)) break;
      start--;
    }
    let end = header + 1;
    while (end < total) {
      const es = lines[end].trimStart();
      if (es && indentOf(lines[end]) === 0) {
        if (es.startsWith("elif ") || es.startsWith("else:") || es.startsWith("except") || es.startsWith("finally:")) { end++; continue; }
        break;
      }
      end++;
    }
    return [start, end];
  }
  let start = idx, end = idx + 1;
  while (start > 0) {
    const ps = lines[start - 1].trimStart();
    if (!ps || indentOf(lines[start - 1]) !== 0 || ps.startsWith("def ") || ps.startsWith("async def ") || ps.startsWith("class ")) break;
    start--;
  }
  while (end < total && lines[end].trimStart() && !/^(?:def |async def |class )/.test(lines[end].trimStart())) end++;
  const prev = prevParagraph(lines, start);
  if (prev) {
    const para = lines.slice(prev[0], prev[1]), text = para.join("\n");
    if (para.every((l) => indentOf(l) === 0 && !/^(?:def |async def |class )/.test(l.trimStart())) && !PY_TOP_ARCHIVE.test(text) && !hasGuard(text, "python")) {
      start = prev[0];
    }
  }
  return [start, end];
}

function headerSpan(clean: string, openBrace: number, win = 300): [number, string] {
  const ws = Math.max(0, openBrace - win), hdr = clean.slice(ws, openBrace);
  const cut = Math.max(hdr.lastIndexOf(";"), hdr.lastIndexOf("{"), hdr.lastIndexOf("}"));
  return cut !== -1 ? [ws + cut + 1, hdr.slice(cut + 1).trim()] : [ws, hdr.trim()];
}

const isContainer = (clean: string, o: number): boolean => {
  const [, hdr] = headerSpan(clean, o);
  return CONTAINER_KW.test(hdr.split("(", 1)[0]) || hdr.endsWith("=") || /(?:^|\s)(?:return|export\s+default)\s*$/.test(hdr);
};

const walkOut = (clean: string, o: number): boolean => {
  const [, hdr] = headerSpan(clean, o);
  return !hdr || CONTROL_KW.test(hdr) || (CALLBACK_CALL.test(hdr) && !FUNC_START.test(hdr));
};

function braceBlockWithPrefix(st: ZipSlipFileState, pos: number): [string, string, string] {
  const enc = st.pairs.filter(([o, c]) => o < pos && pos < c).sort((a, b) => b[0] - a[0]);
  let chosen: [number, number] | null = null;
  for (const p of enc) {
    if (isContainer(st.clean, p[0])) break;
    chosen = p;
    if (!walkOut(st.clean, p[0])) break;
  }
  if (chosen) {
    const [charStart] = headerSpan(st.clean, chosen[0], 250);
    let sLn = offsetToLine(st.starts, charStart) - 1;
    const oLn = offsetToLine(st.starts, chosen[0]) - 1, eLn = offsetToLine(st.starts, chosen[1]);
    while (sLn < oLn && !st.lines[sLn].trim()) sLn++;
    const attr = st.language === "csharp" ? "[" : st.language === "php" ? "#[" : "@";
    for (let added = 0; sLn > 0 && added < 5; added++) {
      const s = st.lines[sLn - 1].trimStart();
      if (!s || !s.startsWith(attr)) break;
      sLn--;
    }
    return [
      st.lines.slice(sLn, eLn).join("\n"),
      st.codeLines.slice(sLn, eLn).join("\n"),
      st.clean.slice(st.starts[sLn], pos),
    ];
  }
  const mc = [...st.lines], mCode = [...st.codeLines];
  for (const [o, c] of st.pairs) {
    if (st.pairs.some(([o2, c2]) => o2 < o && c < c2)) continue;
    for (let ln = offsetToLine(st.starts, o) - 1; ln < offsetToLine(st.starts, c); ln++) mc[ln] = mCode[ln] = "";
  }
  const idx = offsetToLine(st.starts, pos) - 1;
  let sLn = idx, eLn = idx + 1;
  while (sLn > 0 && mc[sLn - 1].trim()) sLn--;
  while (eLn < mc.length && mc[eLn].trim()) eLn++;
  const prev = prevParagraph(mc, sLn);
  if (prev) {
    const paraCode = mCode.slice(prev[0], prev[1]).join("\n");
    if (!BRACE_TOP_ARCHIVE.test(paraCode) && !hasGuard(paraCode, st.language)) sLn = prev[0];
  }
  const prefixHead = mc.slice(sLn, idx).join("\n");
  const prefixTail = mc[idx].slice(0, Math.max(0, pos - st.starts[idx]));
  const prefix = prefixHead ? `${prefixHead}\n${prefixTail}` : prefixTail;
  return [mc.slice(sLn, eLn).join("\n"), mCode.slice(sLn, eLn).join("\n"), prefix];
}

function braceBlock(st: ZipSlipFileState, pos: number): [string, string] {
  const [blockT, codeB] = braceBlockWithPrefix(st, pos);
  return [blockT, codeB];
}

// --- .NET TargetFramework inspection --------------------------------------------------------

function csprojLegacy(text: string): boolean | null {
  let found = false;
  for (const m of text.replace(XML_COMMENT, "").matchAll(TFM_TAG)) {
    for (const raw of m[1].split(";")) {
      const tfm = raw.trim();
      if (!tfm) continue;
      found = true;
      if (DOTNET_LEGACY.test(tfm)) return true;
      const mod = DOTNET_MODERN.exec(tfm);
      if (mod && Number.parseInt(mod[1], 10) < 8) return true;
    }
  }
  return found ? false : null;
}

function isLegacyDotnet(filePath?: string, scanRoot?: string, cache?: Map<string, boolean>): boolean {
  if (!filePath) return false;
  let cur = dirname(resolve(filePath));
  const root = scanRoot ? resolve(scanRoot) : cur, visited: string[] = [];
  let result = false;
  while (true) {
    const hit = cache?.get(cur);
    if (hit !== undefined) { result = hit; break; }
    visited.push(cur);
    let decided: boolean | null = null;
    try {
      for (const name of readdirSync(cur).filter((f) => f.endsWith(".csproj")).sort()) {
        try {
          const s = csprojLegacy(readFileSync(join(cur, name), "utf8"));
          if (s === true) { decided = true; break; }
          if (s === false && decided === null) decided = false;
        } catch { /* unreadable csproj */ }
      }
    } catch { /* unreadable dir */ }
    if (decided === null) {
      try { decided = csprojLegacy(readFileSync(join(cur, "Directory.Build.props"), "utf8")); }
      catch { decided = null; }
    }
    if (decided !== null) { result = decided; break; }
    const parent = dirname(cur);
    if (cur === root || parent === cur) break;
    const rel = relative(root, cur);
    if (rel.startsWith("..") || isAbsolute(rel)) break;
    cur = parent;
  }
  if (cache) for (const d of visited) cache.set(d, result);
  return result;
}

// --- State & refinement ---------------------------------------------------------------------

export interface ZipSlipFileState {
  language: string;
  clean: string;
  codeOnly: string;
  lines: string[];
  codeLines: string[];
  starts: number[];
  pairs: Array<[number, number]>;
  pyTarVars: Set<string>;
  pyZipVars: Set<string>;
  pyHasTarfile: boolean;
  pyHasZipfile: boolean;
  pyHasShutilUnpack: boolean;
  jsHasUnzipper: boolean;
}

export function createZipSlipFileState(language: string, content: string): ZipSlipFileState {
  if (language === "python") {
    const { clean, codeOnly } = preprocessPython(content);
    const pyTarVars = new Set<string>(), pyZipVars = new Set<string>();
    for (const m of codeOnly.matchAll(PY_ASSIGN_TAR)) pyTarVars.add(m[1]);
    for (const m of codeOnly.matchAll(PY_ASSIGN_ZIP)) pyZipVars.add(m[1]);
    for (const [re, target] of [[PY_TAR_OPEN, pyTarVars], [PY_ZIP_OPEN, pyZipVars]] as const) {
      for (const m of codeOnly.matchAll(re)) {
        const [, , close] = balancedParens(clean, codeOnly, (m.index ?? 0) + m[0].length - 1);
        const asM = /^\s+as\s+([A-Za-z_]\w*)\b/.exec(codeOnly.slice(close + 1, close + 80));
        if (asM) target.add(asM[1]);
      }
    }
    return {
      language, clean, codeOnly, lines: clean.split("\n"), codeLines: codeOnly.split("\n"),
      starts: buildLineStarts(clean), pairs: [], pyTarVars, pyZipVars,
      pyHasTarfile: /\b(?:tarfile|TarFile)\b/.test(codeOnly),
      pyHasZipfile: /\b(?:zipfile|ZipFile)\b/.test(codeOnly),
      pyHasShutilUnpack: /\bfrom\s+shutil\s+import\b[^\n]*\bunpack_archive\b/.test(codeOnly),
      jsHasUnzipper: false,
    };
  }
  const { clean, codeOnly, pairs } = preprocessBrace(content, language);
  return {
    language, clean, codeOnly, lines: clean.split("\n"), codeLines: codeOnly.split("\n"),
    starts: buildLineStarts(clean), pairs, pyTarVars: new Set(), pyZipVars: new Set(),
    pyHasTarfile: false, pyHasZipfile: false, pyHasShutilUnpack: false,
    jsHasUnzipper: (language === "javascript" || language === "typescript") && /\bunzipper\b/.test(clean),
  };
}

function pySafeFilter(argsText: string, codeArgs: string): boolean {
  for (const arg of splitArgs(argsText, codeArgs)) {
    const m = /^filter\s*=\s*([\s\S]+)$/.exec(arg);
    if (m) { const val = m[1].trim(); return val.length > 0 && !PY_UNSAFE_FILTERS.has(val); }
  }
  return false;
}

function pyChainedKind(codeOnly: string, dotPos: number): [boolean, boolean, string] | null {
  let i = dotPos - 1;
  while (i >= 0 && " \t\r\n\\".includes(codeOnly[i])) i--;
  if (i < 0 || codeOnly[i] !== ")") return null;
  let depth = 0;
  const limit = Math.max(0, i - MAX_CALL_CHARS);
  while (i >= limit) {
    if (codeOnly[i] === ")") depth++;
    else if (codeOnly[i] === "(" && --depth === 0) {
      const head = codeOnly.slice(Math.max(0, i - 40), i + 1);
      if (PY_TAR_OPEN_T.test(head)) return [true, false, codeOnly.slice(Math.max(0, i - 40), dotPos)];
      if (PY_ZIP_OPEN_T.test(head)) return [false, true, codeOnly.slice(Math.max(0, i - 40), dotPos)];
      return null;
    }
    i--;
  }
  return null;
}

function refinePython(st: ZipSlipFileState, lineNo: number): "high" | "moderate" | null {
  const [ls, le] = lineBounds(st.codeOnly, st.starts, lineNo);
  const lineCode = st.codeOnly.slice(ls, le);
  const [bStart, bEnd] = pyBlock(st.lines, lineNo);
  const codeBlock = st.codeLines.slice(bStart, bEnd).join("\n");
  if (hasGuard(codeBlock, "python")) return null;
  const prefix = st.lines.slice(bStart, lineNo - 1).join("\n");
  let found = false, isHigh = false;

  for (const m of lineCode.matchAll(PY_DOT_EXTRACT)) {
    const dot = ls + (m.index ?? 0), method = m[1];
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, dot + m[0].length - 1);
    if (method === "extract" && !argsT.trim()) continue;
    const chained = pyChainedKind(st.codeOnly, dot);
    let isTar = false, isZip = false, recv: string | null = null, chainPrefix = "";
    if (chained) [isTar, isZip, chainPrefix] = chained;
    else {
      const rm = /\b([A-Za-z_]\w*)\s*$/.exec(st.codeOnly.slice(Math.max(ls, dot - 64), dot));
      if (!rm || PY_NON_ARCHIVE.has((recv = rm[1]))) continue;
      isTar = st.pyTarVars.has(recv) || (method === "extract" ? PY_TAR_NAMES.has(recv) && !st.pyZipVars.has(recv) : PY_TAR_NAMES.has(recv) || (st.pyHasTarfile && !st.pyZipVars.has(recv)));
      isZip = st.pyZipVars.has(recv) || (method === "extract" ? PY_ZIP_NAMES.has(recv) && !st.pyTarVars.has(recv) : PY_ZIP_NAMES.has(recv) || (st.pyHasZipfile && !st.pyTarVars.has(recv)));
      if (!isTar && !isZip) continue;
    }
    if (isTar && pySafeFilter(argsT, codeA)) continue;
    if (isTar && recv !== null) {
      let lastSafe = false;
      for (const am of prefix.matchAll(PY_FILTER_ATTR)) {
        if (am[1] === recv || am[1] === "TarFile") { const rhs = am[2].trim(); lastSafe = rhs.length > 0 && !PY_UNSAFE_FILTERS.has(rhs); }
      }
      if (lastSafe) continue;
    }
    found = true;
    isHigh = isHigh || isUpload("python", `${chainPrefix}\n${st.codeOnly.slice(dot, close + 1)}`, codeBlock);
  }
  for (const m of lineCode.matchAll(PY_UNPACK)) {
    if (!m[0].startsWith("shutil") && !st.pyHasShutilUnpack) continue;
    const pos = ls + (m.index ?? 0);
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
    if (pySafeFilter(argsT, codeA)) continue;
    found = true;
    isHigh = isHigh || isUpload("python", st.codeOnly.slice(pos, close + 1), codeBlock);
  }
  return found ? (isHigh ? "high" : "moderate") : null;
}

function refineBrace(st: ZipSlipFileState, lineNo: number, patterns: Array<[RegExp, boolean]>): "high" | "moderate" | null {
  const [ls, le] = lineBounds(st.codeOnly, st.starts, lineNo);
  const lineCode = st.codeOnly.slice(ls, le);
  let found = false, isHigh = false;
  for (const [re, needPreserve] of patterns) {
    for (const m of lineCode.matchAll(re)) {
      const pos = ls + (m.index ?? 0);
      const [, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
      if (needPreserve && !JS_PRESERVE.test(codeA)) continue;
      const [blockT, codeB] = braceBlock(st, pos);
      if (hasGuard(codeB, st.language)) continue;
      found = true;
      isHigh = isHigh || isUpload(st.language, `${lineCode}\n${st.codeOnly.slice(pos, close + 1)}`, codeB, blockT);
    }
  }
  return found ? (isHigh ? "high" : "moderate") : null;
}

function csHasArchiveFullname(expr: string, nonArchiveVars: Set<string>): boolean {
  for (const m of expr.matchAll(CS_FULLNAME)) {
    if (!nonArchiveVars.has(m[1])) return true;
  }
  return false;
}

function csharpPathVars(blockText: string): { tainted: Set<string>; safe: Set<string>; nonArchiveVars: Set<string> } {
  const nonArchiveVars = new Set<string>();
  for (const m of blockText.matchAll(CS_NON_ARCHIVE_DECL)) nonArchiveVars.add(m[1]);
  for (const m of blockText.matchAll(CS_NON_ARCHIVE_ASSIGN)) nonArchiveVars.add(m[1]);
  const tainted = new Set<string>(), safe = new Set<string>();
  for (const am of blockText.matchAll(CS_VAR_ASSIGN)) {
    const v = am[1], rhs = am[2].trim();
    if (CS_GETFILENAME.test(rhs)) { tainted.delete(v); safe.add(v); }
    else if (csHasArchiveFullname(rhs, nonArchiveVars)) { safe.delete(v); tainted.add(v); }
    else if (tainted.size && mentionsAny(rhs, tainted)) { safe.delete(v); tainted.add(v); }
    else if (safe.size && mentionsAny(rhs, safe)) { tainted.delete(v); safe.add(v); }
  }
  return { tainted, safe, nonArchiveVars };
}

function refineCsharp(st: ZipSlipFileState, lineNo: number, opts: ZipSlipRefineOptions): "high" | "moderate" | null {
  const [ls, le] = lineBounds(st.codeOnly, st.starts, lineNo);
  const lineCode = st.codeOnly.slice(ls, le);
  let found = false, isHigh = false;
  for (const m of lineCode.matchAll(CS_EXTRACT_FILE)) {
    const pos = ls + (m.index ?? 0);
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
    const args = splitArgs(argsT, codeA);
    if (!args.length || !args[0] || CS_GETFILENAME.test(args[0])) continue;
    const target = args[0];
    const [blockT, codeB] = braceBlock(st, pos);
    if (hasGuard(codeB, "csharp")) continue;
    const { tainted, safe, nonArchiveVars } = csharpPathVars(blockT);
    const hasArchiveFullname = csHasArchiveFullname(target, nonArchiveVars);
    if (mentionsAny(target, safe) && !hasArchiveFullname) continue;
    if (!(hasArchiveFullname || mentionsAny(target, tainted)) && CS_STR_LIT.test(target)) continue;
    found = true;
    isHigh = isHigh || isUpload("csharp", `${lineCode}\n${st.codeOnly.slice(pos, close + 1)}`, codeB, blockT);
  }
  if (CS_EXTRACT_DIR_T.test(lineCode) && isLegacyDotnet(opts.filePath, opts.scanRoot, opts.csprojCache)) {
    const sev = refineBrace(st, lineNo, [[CS_EXTRACT_DIR, false]]);
    if (sev !== null) { found = true; isHigh = isHigh || sev === "high"; }
  }
  return found ? (isHigh ? "high" : "moderate") : null;
}

// --- Manual entry-loop extraction scanners --------------------------------------------------

export interface ZipSlipManualMatch {
  line: number;
  severity: "high" | "moderate";
}

function pyExtractOpenMode(args: string[], modePos = 1): string | null {
  for (const arg of args.slice(modePos)) {
    const kw = /^mode\s*=\s*(.+)$/.exec(arg);
    if (kw) return kw[1].trim();
  }
  return args.length > modePos ? args[modePos].trim() : null;
}

function pyIsWriteOpenMode(args: string[], modePos = 1): boolean {
  const modeArg = pyExtractOpenMode(args, modePos);
  if (!modeArg) return false;
  const m = PY_OPEN_MODE_LIT.exec(modeArg);
  return Boolean(m && /[wxa+]/.test(m[1]));
}

function pyJoinUsesEntryVar(expr: string, entryVars: Set<string>): boolean {
  if (!entryVars.size) return false;
  const alt = [...entryVars].sort().map((v) => v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const re = new RegExp(
    `(?:\\b(?:os\\s*\\.\\s*path\\s*\\.\\s*)?join\\s*\\([^)\\n]*\\b(?:${alt})\\b|` +
    `\\b(?:Path|PurePath|PosixPath|WindowsPath)\\s*\\([^)\\n]*\\b(?:${alt})\\b|` +
    `\\.joinpath\\s*\\([^)\\n]*\\b(?:${alt})\\b|` +
    `(?:[fF][rRbB]?|[rRbB][fF])['"][^'"\\n]*\\{[^}\\n]*\\b(?:${alt})\\b|` +
    `[+/]\\s*(?:${alt})\\b)`,
  );
  return re.test(expr);
}

function escRe(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function pyUnwrapIterable(iterable: string): string {
  let cur = iterable.trimEnd();
  if (cur.endsWith(":")) cur = cur.slice(0, -1).trim();
  while (true) {
    const m = PY_WRAPPER_CALL.exec(cur);
    if (!m) break;
    cur = m[1].trim();
    const comma = cur.indexOf(",");
    if (comma !== -1) cur = cur.slice(0, comma).trim();
  }
  return cur;
}

function pyExprIsMemberProp(expr: string, memberVars: Set<string>): boolean {
  if (PY_DIRECT_MEMBER_PROP.test(expr)) return true;
  if (!memberVars.size) return false;
  const alt = [...memberVars].sort().map(escRe).join("|");
  return new RegExp(`(?<![.\\w])(?:${alt})\\s*\\.\\s*(?:name|filename)\\b`).test(expr);
}

function pyExprUsesMemberPath(
  expr: string,
  memberVars: Set<string>,
  entryVars: Set<string>,
  pathVars: Set<string>,
  allowBareEntry = false,
): boolean {
  if (PY_BASENAME.test(expr)) return false;
  if (mentionsBareVar(expr, pathVars)) return true;
  const parts: string[] = [
    "[A-Za-z_]\\w*(?:\\s*\\.\\s*[A-Za-z_]\\w*)*\\.(?:getmember|getinfo)\\s*\\([^)\\n]*\\)\\s*\\.\\s*(?:name|filename)\\b",
  ];
  if (entryVars.size) {
    const alt = [...entryVars].sort().map(escRe).join("|");
    parts.push(`(?<![.\\w])(?:${alt})\\b`);
  }
  if (memberVars.size) {
    const alt = [...memberVars].sort().map(escRe).join("|");
    parts.push(`(?<![.\\w])(?:${alt})\\s*\\.\\s*(?:name|filename)\\b`);
  }
  const tok = `(?:${parts.join("|")})`;
  const joinRe = new RegExp(
    `(?:\\b(?:os\\s*\\.\\s*path\\s*\\.\\s*)?join\\s*\\([^)\\n]*${tok}|` +
      `\\b(?:Path|PurePath|PosixPath|WindowsPath)\\s*\\([^)\\n]*${tok}|` +
      `\\.joinpath\\s*\\([^)\\n]*${tok}|` +
      `(?:[fF][rRbB]?|[rRbB][fF])['"][^'"\\n]*\\{[^}\\n]*${tok}|` +
      `[+/]\\s*${tok})`,
  );
  if (joinRe.test(expr)) return true;
  if (allowBareEntry) {
    const trimmed = expr.trim();
    if (entryVars.has(trimmed) || PY_DIRECT_MEMBER_PROP_FULL.test(trimmed)) return true;
    if (memberVars.size) {
      const alt = [...memberVars].sort().map(escRe).join("|");
      return new RegExp(`^(?:${alt})\\s*\\.\\s*(?:name|filename)$`).test(trimmed);
    }
  }
  return false;
}

function pyIsTarIterable(st: ZipSlipFileState, expr: string, memberListVars: Set<string>): boolean {
  if (PY_DIRECT_MEMBER_LIST.test(expr) || PY_TAR_OPEN_T.test(expr)) return true;
  if (!/^[A-Za-z_]\w*$/.test(expr)) return false;
  return memberListVars.has(expr) || st.pyTarVars.has(expr) || (st.pyHasTarfile && PY_TAR_NAMES.has(expr));
}

function pyTaintedVars(
  st: ZipSlipFileState,
  blockLines: string[],
  relLine: number,
): { pathVars: Set<string>; entryVars: Set<string>; memberVars: Set<string> } {
  const prefixLines = blockLines.slice(0, relLine + 1);
  const prefixText = prefixLines.join("\n");
  const memberVars = new Set<string>();
  for (const m of prefixText.matchAll(PY_MEMBER_TYPE_ANNOT)) memberVars.add(m[1]);
  const entryVars = new Set<string>();
  const pathVars = new Set<string>();
  const memberListVars = new Set<string>();
  const namelistVars = new Set<string>();

  for (let idx = 0; idx < prefixLines.length; idx++) {
    const line = prefixLines[idx];
    const loopM = PY_FOR_LOOP.exec(line);
    if (loopM) {
      const targets = loopM[1].split(",").map((s) => s.trim()).filter(Boolean);
      const iterable = pyUnwrapIterable(loopM[2]);
      if (pyIsTarIterable(st, iterable, memberListVars)) {
        for (const v of targets) { entryVars.delete(v); pathVars.delete(v); }
        memberVars.add(targets[targets.length - 1]);
      } else if (PY_DIRECT_NAME_LIST.test(iterable) || namelistVars.has(iterable)) {
        for (const v of targets) { memberVars.delete(v); pathVars.delete(v); }
        entryVars.add(targets[targets.length - 1]);
      } else {
        for (const v of targets) { memberVars.delete(v); entryVars.delete(v); pathVars.delete(v); }
      }
      continue;
    }

    const walrusM = PY_WALRUS_MEMBER.exec(line);
    if (walrusM) {
      const v = walrusM[1];
      entryVars.delete(v); pathVars.delete(v); memberVars.add(v);
    }

    if (idx >= relLine) continue;

    const assignM = PY_VAR_ASSIGN.exec(line);
    if (!assignM) continue;
    const name = assignM[1], rhs = assignM[2].trim();
    const isTarNext = [...st.pyTarVars].some((v) => new RegExp(`(?<![.\\w])${escRe(v)}\\s*\\.\\s*next\\s*\\(`).test(rhs));
    const isMemberListIdx = [...memberListVars].some((v) => new RegExp(`(?<![.\\w])${escRe(v)}\\s*\\[`).test(rhs));
    const isNameListIdx = [...namelistVars].some((v) => new RegExp(`(?<![.\\w])${escRe(v)}\\s*\\[`).test(rhs));

    if (PY_BASENAME.test(rhs)) {
      memberVars.delete(name); entryVars.delete(name); pathVars.delete(name);
      memberListVars.delete(name); namelistVars.delete(name);
    } else if (PY_DIRECT_MEMBER_LIST.test(rhs)) {
      memberVars.delete(name); entryVars.delete(name); pathVars.delete(name);
      memberListVars.add(name);
    } else if (PY_DIRECT_NAME_LIST.test(rhs)) {
      memberVars.delete(name); entryVars.delete(name); pathVars.delete(name);
      namelistVars.add(name);
    } else if (PY_DIRECT_MEMBER_OBJ.test(rhs) || isTarNext || isMemberListIdx || memberVars.has(rhs)) {
      entryVars.delete(name); pathVars.delete(name); memberVars.add(name);
    } else if (pyExprUsesMemberPath(rhs, memberVars, entryVars, pathVars, false)) {
      memberVars.delete(name); entryVars.delete(name); pathVars.add(name);
    } else if (pyExprIsMemberProp(rhs, memberVars) || PY_DIRECT_NAME_INDEX.test(rhs) || isNameListIdx || mentionsBareVar(rhs, entryVars)) {
      memberVars.delete(name); pathVars.delete(name); entryVars.add(name);
    } else {
      memberVars.delete(name); entryVars.delete(name); pathVars.delete(name);
      memberListVars.delete(name); namelistVars.delete(name);
    }
  }
  return { pathVars, entryVars, memberVars };
}

function pyHandleBoundToTaintedNonliteralOpen(
  blockPrefix: string,
  dst: string,
  memberVars: Set<string>,
  entryVars: Set<string>,
  pathVars: Set<string>,
): boolean {
  const escaped = escRe(dst);
  const handleRe = new RegExp(`(?:^\\s*${escaped}\\s*=\\s*open\\s*\\(|(?<![.\\w])open\\s*\\()`, "gm");
  for (const m of blockPrefix.matchAll(handleRe)) {
    const isWithForm = /^\s*open\s*\(/.test(m[0]);
    const openIdx = (m.index ?? 0) + m[0].length - 1;
    const [argsT, codeA, close] = balancedParens(blockPrefix, blockPrefix, openIdx);
    if (isWithForm && !new RegExp(`^\\s+as\\s+${escaped}\\b`).test(blockPrefix.slice(close + 1, close + 40))) {
      continue;
    }
    const openArgs = splitArgs(argsT, codeA);
    if (openArgs.length < 2) continue;
    const modeArg = pyExtractOpenMode(openArgs, 1);
    if (!modeArg || PY_OPEN_MODE_LIT.test(modeArg)) continue;
    if (pyExprUsesMemberPath(openArgs[0], memberVars, entryVars, pathVars, true)) return true;
  }
  return false;
}

function scanPythonManual(st: ZipSlipFileState): ZipSlipManualMatch[] {
  if (!PY_ARCHIVE_CONTEXT.test(st.codeOnly)) return [];
  const hits: ZipSlipManualMatch[] = [];
  for (const m of st.codeOnly.matchAll(PY_MANUAL_WRITE)) {
    const token = m[0], pos = m.index ?? 0;
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + token.length - 1);
    const args = splitArgs(argsT, codeA);
    const lineNo = offsetToLine(st.starts, pos);
    const [bStart, bEnd] = pyBlock(st.lines, lineNo);
    const codeBlock = st.codeLines.slice(bStart, bEnd).join("\n");
    if (hasGuard(codeBlock, "python")) continue;
    const blockLines = st.lines.slice(bStart, bEnd);
    const relLine = (lineNo - 1) - bStart;
    const { pathVars, entryVars, memberVars } = pyTaintedVars(st, blockLines, relLine);

    if (token.startsWith("open")) {
      if (!args.length || !pyIsWriteOpenMode(args, 1)) continue;
      if (!pyExprUsesMemberPath(args[0], memberVars, entryVars, pathVars, true)) continue;
    } else if (token.startsWith("shutil")) {
      if (args.length < 2) continue;
      const dst = args[1].trim();
      const direct = pyExprUsesMemberPath(dst, memberVars, entryVars, pathVars, true);
      const indirect =
        !direct &&
        /^[A-Za-z_]\w*$/.test(dst) &&
        pyHandleBoundToTaintedNonliteralOpen(blockLines.slice(0, relLine).join("\n"), dst, memberVars, entryVars, pathVars);
      if (!direct && !indirect) continue;
    } else {
      if (token.trimEnd().endsWith("open(") && !pyIsWriteOpenMode(args, 0)) continue;
      const [ls] = lineBounds(st.clean, st.starts, lineNo);
      const receiver = st.clean.slice(ls, pos).trim();
      if (!pyExprUsesMemberPath(receiver, memberVars, entryVars, pathVars, false)) continue;
    }

    const callCode = st.codeOnly.slice(pos, close + 1);
    hits.push({ line: lineNo, severity: isUpload("python", callCode, codeBlock) ? "high" : "moderate" });
  }
  return hits;
}

function jsArchiveVars(st: ZipSlipFileState): Set<string> {
  const vars = new Set<string>();
  for (const m of st.clean.matchAll(JS_ARCHIVE_ASSIGN)) vars.add(m[1]);
  for (const m of st.clean.matchAll(JS_ARCHIVE_THEN)) vars.add(m[1]);
  return vars;
}

function jsIsArchiveRecv(recv: string, archiveVars: Set<string>, hasArchiveCtx: boolean): boolean {
  return archiveVars.has(recv) || (hasArchiveCtx && JS_ARCHIVE_NAMES.has(recv));
}

function jsIsArchiveEntriesExpr(
  expr: string,
  archiveVars: Set<string>,
  entryListVars: Set<string>,
  hasArchiveCtx: boolean,
): boolean {
  let cleaned = expr.trim();
  while (cleaned.startsWith("(") && cleaned.endsWith(")")) cleaned = cleaned.slice(1, -1).trim();
  cleaned = cleaned.replace(/^await\s+/, "");
  if (/\.\s*getEntries\s*\(\s*\)\s*$/.test(cleaned)) return true;
  if (entryListVars.has(cleaned)) return true;
  const m = /^([A-Za-z_$][\w$]*)\s*\.\s*(files|entries\s*\(\s*\))$/.exec(cleaned);
  return Boolean(m && jsIsArchiveRecv(m[1], archiveVars, hasArchiveCtx));
}

function jsUnwrapObjectCall(expr: string, method: string): string | null {
  const m = new RegExp(`^Object\\s*\\.\\s*${method}\\s*\\(([\\s\\S]+)\\)$`).exec(expr.trim());
  return m ? m[1].trim() : null;
}

function jsExtractReceiver(text: string, dotPos: number): string {
  let i = dotPos - 1;
  while (i >= 0 && " \t\r\n".includes(text[i])) i--;
  const end = i + 1;
  let depth = 0;
  const limit = Math.max(0, end - 160);
  while (i >= limit) {
    const ch = text[i];
    if (")]}".includes(ch)) depth++;
    else if ("([{".includes(ch)) {
      if (depth === 0) break;
      depth--;
    } else if (depth === 0 && ";{}\n,=".includes(ch)) {
      break;
    }
    i--;
  }
  return text.slice(i + 1, end).trim();
}

function jsExtractCallbackParams(text: string, openIdx: number): string[] {
  let tail = text.slice(openIdx + 1, openIdx + 120).trimStart();
  tail = tail.replace(/^(?:async\s+)?(?:function\s*[A-Za-z_$]*\s*)?/, "");
  if (tail.startsWith("(")) {
    const [paramsT] = balancedParens(tail, tail, 0);
    return splitArgs(paramsT, paramsT);
  }
  const m = /^([A-Za-z_$][\w$]*)/.exec(tail);
  return m ? [m[1]] : [];
}

function jsBindTuple(
  param: string,
  entryVars: Set<string>,
  memberVars: Set<string>,
  pathVars: Set<string>,
  taint: boolean,
): void {
  const inner = param.trim();
  if (inner.startsWith("[") && inner.endsWith("]")) {
    const parts = inner.slice(1, -1).split(",").map((p) => p.trim().split(":", 1)[0].trim());
    parts.forEach((name, idx) => {
      if (!/^[A-Za-z_$][\w$]*$/.test(name)) return;
      memberVars.delete(name); entryVars.delete(name); pathVars.delete(name);
      if (taint) {
        if (idx === 0) entryVars.add(name);
        else if (idx === 1) memberVars.add(name);
      }
    });
  } else if (/^[A-Za-z_$][\w$]*$/.test(inner)) {
    memberVars.delete(inner); entryVars.delete(inner); pathVars.delete(inner);
  }
}

function jsExprUsesWeakMemberProp(expr: string, memberVars: Set<string>): boolean {
  if (!memberVars.size) return false;
  const alt = [...memberVars].sort().map(escRe).join("|");
  return new RegExp(`(?<![.\\w$])(?:${alt})\\s*\\.\\s*(?:path|name)\\b`).test(expr);
}

function jsExprUsesEntryPath(
  expr: string,
  memberVars: Set<string>,
  entryVars: Set<string>,
  pathVars: Set<string>,
  allowBareStrong = false,
): boolean {
  if (JS_BASENAME.test(expr)) return false;
  if (mentionsBareVar(expr, pathVars, true)) return true;
  if (
    JS_PATH_BUILD.test(expr) &&
    (JS_ENTRY_STRONG.test(expr) || jsExprUsesWeakMemberProp(expr, memberVars) || mentionsBareVar(expr, entryVars, true))
  ) {
    return true;
  }
  if (allowBareStrong) {
    const trimmed = expr.trim();
    if (JS_ENTRY_STRONG_FULL.test(trimmed) || entryVars.has(trimmed)) return true;
    if (memberVars.size) {
      const alt = [...memberVars].sort().map(escRe).join("|");
      return new RegExp(`^(?:${alt})\\s*\\.\\s*(?:path|name)$`).test(trimmed);
    }
  }
  return false;
}

function jsTaintedVars(
  prefixT: string,
  archiveVars: Set<string>,
  hasArchiveCtx: boolean,
): { pathVars: Set<string>; entryVars: Set<string>; memberVars: Set<string> } {
  const memberVars = new Set<string>();
  for (const m of prefixT.matchAll(JS_ENTRY_TYPE_ANNOT)) memberVars.add(m[1]);
  const entryVars = new Set<string>(), pathVars = new Set<string>(), entryListVars = new Set<string>();

  type Event = { pos: number; kind: "on_entry" | "for" | "cb" | "destr" | "assign"; m: RegExpMatchArray };
  const events: Event[] = [];
  for (const m of prefixT.matchAll(JS_ON_ENTRY)) events.push({ pos: m.index ?? 0, kind: "on_entry", m });
  for (const m of prefixT.matchAll(JS_FOR_HEAD)) events.push({ pos: m.index ?? 0, kind: "for", m });
  for (const m of prefixT.matchAll(JS_CALLBACK_HEAD)) events.push({ pos: m.index ?? 0, kind: "cb", m });
  for (const m of prefixT.matchAll(JS_DESTRUCTURE)) events.push({ pos: m.index ?? 0, kind: "destr", m });
  for (const m of prefixT.matchAll(JS_VAR_ASSIGN)) events.push({ pos: m.index ?? 0, kind: "assign", m });
  events.sort((a, b) => a.pos - b.pos);

  const clear = (name: string): void => {
    memberVars.delete(name); entryVars.delete(name); pathVars.delete(name); entryListVars.delete(name);
  };

  for (const { kind, m } of events) {
    if (kind === "on_entry") {
      const v = m[1];
      entryVars.delete(v); pathVars.delete(v); memberVars.add(v);
    } else if (kind === "for") {
      const [header] = balancedParens(prefixT, prefixT, (m.index ?? 0) + m[0].length - 1);
      const hm = /^\s*(?:(?:const|let|var)\s+)?(\[[^\]]+\]|[A-Za-z_$][\w$]*)\s+(of|in)\s+([\s\S]+)$/.exec(header);
      if (!hm) continue;
      const lhs = hm[1].trim(), op = hm[2], rhs = hm[3].trim();
      if (lhs.startsWith("[")) {
        const inner = op === "of" ? jsUnwrapObjectCall(rhs, "entries") : null;
        const taint = Boolean(inner && jsIsArchiveEntriesExpr(inner, archiveVars, entryListVars, hasArchiveCtx));
        jsBindTuple(lhs, entryVars, memberVars, pathVars, taint);
      } else {
        clear(lhs);
        if (op === "of") {
          const rhsNorm = rhs.replace(/^await\s+/, "");
          const valuesInner = jsUnwrapObjectCall(rhsNorm, "values");
          const keysInner = jsUnwrapObjectCall(rhsNorm, "keys");
          if (
            jsIsArchiveEntriesExpr(rhsNorm, archiveVars, entryListVars, hasArchiveCtx) ||
            (valuesInner && jsIsArchiveEntriesExpr(valuesInner, archiveVars, entryListVars, hasArchiveCtx)) ||
            rhsNorm.includes("unzipper.Parse(") ||
            archiveVars.has(rhsNorm)
          ) {
            memberVars.add(lhs);
          } else if (keysInner && jsIsArchiveEntriesExpr(keysInner, archiveVars, entryListVars, hasArchiveCtx)) {
            entryVars.add(lhs);
          }
        } else if (op === "in" && jsIsArchiveEntriesExpr(rhs, archiveVars, entryListVars, hasArchiveCtx)) {
          entryVars.add(lhs);
        }
      }
    } else if (kind === "cb") {
      const recv = jsExtractReceiver(prefixT, m.index ?? 0);
      const params = jsExtractCallbackParams(prefixT, (m.index ?? 0) + m[0].length - 1);
      if (!params.length) continue;
      const p0 = params[0].trim();
      const entriesInner = jsUnwrapObjectCall(recv, "entries");
      const valuesInner = jsUnwrapObjectCall(recv, "values");
      const keysInner = jsUnwrapObjectCall(recv, "keys");
      if (entriesInner !== null) {
        const taint = jsIsArchiveEntriesExpr(entriesInner, archiveVars, entryListVars, hasArchiveCtx);
        jsBindTuple(p0, entryVars, memberVars, pathVars, taint);
      } else if (
        jsIsArchiveEntriesExpr(recv, archiveVars, entryListVars, hasArchiveCtx) ||
        (valuesInner !== null && jsIsArchiveEntriesExpr(valuesInner, archiveVars, entryListVars, hasArchiveCtx))
      ) {
        const p0Name = p0.split(":", 1)[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(p0Name)) { clear(p0Name); memberVars.add(p0Name); }
      } else if (keysInner !== null && jsIsArchiveEntriesExpr(keysInner, archiveVars, entryListVars, hasArchiveCtx)) {
        const p0Name = p0.split(":", 1)[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(p0Name)) { clear(p0Name); entryVars.add(p0Name); }
      } else if (jsIsArchiveRecv(recv, archiveVars, hasArchiveCtx)) {
        const p0Name = p0.split(":", 1)[0].trim();
        if (/^[A-Za-z_$][\w$]*$/.test(p0Name)) { clear(p0Name); entryVars.add(p0Name); }
        if (params.length >= 2) {
          const p1Name = params[1].trim().split(":", 1)[0].trim();
          if (/^[A-Za-z_$][\w$]*$/.test(p1Name)) { clear(p1Name); memberVars.add(p1Name); }
        }
      } else {
        for (const p of params.slice(0, 2)) jsBindTuple(p, entryVars, memberVars, pathVars, false);
      }
    } else if (kind === "destr") {
      const fields = m[1], src = m[2];
      for (const part of fields.split(",")) {
        const item = part.trim();
        if (!item) continue;
        const [propRaw, localRaw] = item.includes(":") ? item.split(":", 2) : [item, item];
        const prop = propRaw.trim(), local = localRaw.split("=", 1)[0].trim();
        if (!/^[A-Za-z_$][\w$]*$/.test(local)) continue;
        clear(local);
        if (memberVars.has(src) && ["path", "name", "entryName", "fileName"].includes(prop)) entryVars.add(local);
      }
    } else if (kind === "assign") {
      const name = m[1], rhs = m[2].trim();
      const filesIdx = /\b([A-Za-z_$][\w$]*)\s*\.\s*files\s*\[/.exec(rhs);
      const isEntryListIdx = [...entryListVars].some((v) => new RegExp(`(?<![.\\w$])${escRe(v)}\\s*\\[`).test(rhs));
      if (JS_BASENAME.test(rhs)) {
        clear(name);
      } else if (jsIsArchiveEntriesExpr(rhs, archiveVars, entryListVars, hasArchiveCtx)) {
        clear(name); entryListVars.add(name);
      } else if (
        /\.\s*getEntry\s*\(/.test(rhs) ||
        memberVars.has(rhs) ||
        isEntryListIdx ||
        Boolean(filesIdx && jsIsArchiveRecv(filesIdx[1], archiveVars, hasArchiveCtx))
      ) {
        clear(name); memberVars.add(name);
      } else if (jsExprUsesEntryPath(rhs, memberVars, entryVars, pathVars)) {
        clear(name); pathVars.add(name);
      } else if (JS_ENTRY_STRONG.test(rhs) || jsExprUsesWeakMemberProp(rhs, memberVars) || mentionsBareVar(rhs, entryVars, true)) {
        clear(name); entryVars.add(name);
      } else {
        clear(name);
      }
    }
  }
  return { pathVars, entryVars, memberVars };
}

function scanJsManual(st: ZipSlipFileState): ZipSlipManualMatch[] {
  const fileHasArchiveCtx = JS_ARCHIVE_CONTEXT.test(st.clean);
  const archiveVars = jsArchiveVars(st);
  const hits: ZipSlipManualMatch[] = [];
  for (const m of st.codeOnly.matchAll(JS_WRITE_CALL)) {
    const pos = m.index ?? 0;
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
    const args = splitArgs(argsT, codeA);
    if (!args.length || !args[0] || JS_BASENAME.test(args[0])) continue;
    const [blockT, codeB, prefixT] = braceBlockWithPrefix(st, pos);
    if (hasGuard(codeB, st.language)) continue;
    const hasArchiveCtx = fileHasArchiveCtx || JS_ARCHIVE_CONTEXT.test(blockT);
    const { pathVars, entryVars, memberVars } = jsTaintedVars(prefixT, archiveVars, hasArchiveCtx);
    if (!jsExprUsesEntryPath(args[0], memberVars, entryVars, pathVars, true)) continue;
    const lineNo = offsetToLine(st.starts, pos);
    const callCode = `${st.codeLines[lineNo - 1]}\n${st.codeOnly.slice(pos, close + 1)}`;
    hits.push({ line: lineNo, severity: isUpload(st.language, callCode, codeB, blockT) ? "high" : "moderate" });
  }
  return hits;
}

function phpTaintedVars(blockText: string): { pathVars: Set<string>; entryVars: Set<string> } {
  const entryVars = new Set<string>(), pathVars = new Set<string>();
  for (const m of blockText.matchAll(PHP_VAR_ASSIGN)) {
    const name = m[1], rhs = m[2].trim();
    if (PHP_BASENAME.test(rhs)) { entryVars.delete(name); pathVars.delete(name); }
    else if (PHP_ENTRY_NAME.test(rhs)) { entryVars.add(name); pathVars.add(name); }
    else if ((entryVars.size && mentionsPhpVar(rhs, entryVars)) || (pathVars.size && mentionsPhpVar(rhs, pathVars))) {
      pathVars.add(name);
    }
  }
  return { pathVars, entryVars };
}

function scanPhpManual(st: ZipSlipFileState): ZipSlipManualMatch[] {
  const hits: ZipSlipManualMatch[] = [];
  for (const m of st.codeOnly.matchAll(PHP_MANUAL_WRITE)) {
    const fn = m[1].toLowerCase(), pos = m.index ?? 0;
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
    const args = splitArgs(argsT, codeA);
    let target: string;
    if (fn === "copy") {
      if (args.length < 2) continue;
      target = args[1];
    } else if (fn === "fopen") {
      if (args.length < 2 || !PHP_WRITE_MODE.test(args[1].trim())) continue;
      target = args[0];
    } else {
      if (!args.length || !args[0]) continue;
      target = args[0];
    }
    if (PHP_BASENAME.test(target)) continue;
    const [blockT, codeB] = braceBlock(st, pos);
    if (hasGuard(codeB, "php")) continue;
    const { pathVars, entryVars } = phpTaintedVars(blockT);
    if (!PHP_ENTRY_NAME.test(target) && !mentionsPhpVar(target, pathVars) && !mentionsPhpVar(target, entryVars)) {
      continue;
    }
    const lineNo = offsetToLine(st.starts, pos);
    const callCode = `${st.codeLines[lineNo - 1]}\n${st.codeOnly.slice(pos, close + 1)}`;
    hits.push({ line: lineNo, severity: isUpload("php", callCode, codeB, blockT) ? "high" : "moderate" });
  }
  return hits;
}

function scanCsharpManual(st: ZipSlipFileState): ZipSlipManualMatch[] {
  if (!CS_ARCHIVE_CONTEXT.test(st.codeOnly)) return [];
  const hits: ZipSlipManualMatch[] = [];
  for (const m of st.codeOnly.matchAll(CS_MANUAL_WRITE)) {
    const pos = m.index ?? 0;
    const [argsT, codeA, close] = balancedParens(st.clean, st.codeOnly, pos + m[0].length - 1);
    if (m[0].startsWith("new") && CS_FILESTREAM_READ_ONLY.test(codeA) && !CS_FILESTREAM_WRITE_ACCESS.test(codeA)) {
      continue;
    }
    const args = splitArgs(argsT, codeA);
    if (!args.length || !args[0] || CS_GETFILENAME.test(args[0])) continue;
    const target = args[0];
    const [blockT, codeB] = braceBlock(st, pos);
    if (hasGuard(codeB, "csharp")) continue;
    const { tainted, safe, nonArchiveVars } = csharpPathVars(blockT);
    const hasArchiveFullname = csHasArchiveFullname(target, nonArchiveVars);
    if (mentionsAny(target, safe) && !hasArchiveFullname) continue;
    if (!hasArchiveFullname && !mentionsAny(target, tainted)) continue;
    const lineNo = offsetToLine(st.starts, pos);
    const callCode = `${st.codeLines[lineNo - 1]}\n${st.codeOnly.slice(pos, close + 1)}`;
    hits.push({ line: lineNo, severity: isUpload("csharp", callCode, codeB, blockT) ? "high" : "moderate" });
  }
  return hits;
}

function hasManualCandidate(ruleId: string, content: string): boolean {
  if (ruleId === "python-zip-slip") return PY_ARCHIVE_CONTEXT.test(content) && PY_MANUAL_WRITE_T.test(content);
  if (ruleId === "js-zip-slip") return JS_WRITE_CALL_T.test(content) && (JS_ENTRY_STRONG.test(content) || JS_ARCHIVE_CONTEXT.test(content));
  if (ruleId === "php-zip-slip") return PHP_ENTRY_NAME.test(content) && PHP_MANUAL_WRITE_T.test(content);
  if (ruleId === "csharp-zip-slip") return CS_ARCHIVE_CONTEXT.test(content) && CS_MANUAL_WRITE_T.test(content) && CS_FULLNAME_T.test(content);
  return false;
}

export function scanManualZipSlip(
  ruleId: string,
  language: string,
  content: string,
  options: ZipSlipRefineOptions = {},
): ZipSlipManualMatch[] {
  if (!ZIP_SLIP_RULE_IDS.has(ruleId) || !content || !hasManualCandidate(ruleId, content)) return [];
  const st = options.state ?? createZipSlipFileState(language, content);
  let raw: ZipSlipManualMatch[];
  if (ruleId === "python-zip-slip") raw = scanPythonManual(st);
  else if (ruleId === "js-zip-slip") raw = scanJsManual(st);
  else if (ruleId === "php-zip-slip") raw = scanPhpManual(st);
  else if (ruleId === "csharp-zip-slip") raw = scanCsharpManual(st);
  else return [];
  const byLine = new Map<number, "high" | "moderate">();
  for (const hit of raw) {
    const prev = byLine.get(hit.line);
    if (prev === undefined || hit.severity === "high") byLine.set(hit.line, hit.severity);
  }
  return [...byLine.entries()].sort((a, b) => a[0] - b[0]).map(([line, severity]) => ({ line, severity }));
}

export function refineZipSlipFinding(
  ruleId: string,
  lineNo: number,
  language: string,
  content: string,
  options: ZipSlipRefineOptions = {},
): "high" | "moderate" | null {
  if (!ZIP_SLIP_RULE_IDS.has(ruleId) || !content) return null;
  const st = options.state ?? createZipSlipFileState(language, content);
  if (ruleId === "python-zip-slip") return refinePython(st, lineNo);
  if (ruleId === "js-zip-slip") {
    const pats: Array<[RegExp, boolean]> = [[JS_ADMZIP, false], [JS_UNZIPPER, false], [JS_TAR, true]];
    if (st.jsHasUnzipper) pats.push([JS_DESTRUCTURED, false]);
    return refineBrace(st, lineNo, pats);
  }
  if (ruleId === "php-zip-slip") return refineBrace(st, lineNo, [[PHP_EXTRACT_TO, false]]);
  if (ruleId === "csharp-zip-slip") return refineCsharp(st, lineNo, options);
  return null;
}
