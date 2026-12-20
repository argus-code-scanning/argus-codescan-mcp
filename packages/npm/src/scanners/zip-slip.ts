/**
 * Zip Slip (unsafe archive extraction) detection for Python, JS/TS, PHP, and C#.
 *
 * Implemented as a dedicated analyzer rather than static YAML regexes because
 * issue #362 requires:
 * - dynamic severity (high in request/upload context, moderate otherwise),
 * - same-block guard suppression (not file-wide confidence lowering),
 * - balanced-parentheses multiline call inspection (e.g. tarfile filter="data"),
 * - .csproj / Directory.Build.props TargetFramework inspection for .NET 8+.
 */

import { readdirSync, readFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

export type ZipSlipRuleId =
  | "python-zip-slip"
  | "js-zip-slip"
  | "php-zip-slip"
  | "csharp-zip-slip";

export interface ZipSlipMatch {
  ruleId: ZipSlipRuleId;
  title: string;
  severity: "high" | "moderate";
  confidence: "high" | "medium";
  line: number;
  fix: string;
}

export interface ZipSlipScanOptions {
  filePath?: string;
  scanRoot?: string;
  csprojCache?: Map<string, boolean>;
}

const TITLE = "Unsafe archive extraction (Zip Slip)";

const FIX_GUIDANCE: Record<ZipSlipRuleId, string> = {
  "python-zip-slip":
    "Validate every archive member path resolves inside the destination directory before extracting (for tarfile, pass filter='data' on Python 3.12+ or check os.path.realpath(dest_path).startswith(os.path.realpath(dest) + os.sep) and reject symlinks).",
  "js-zip-slip":
    "Resolve each archive entry against the destination directory and verify path.resolve(dest, entryName).startsWith(path.resolve(dest) + path.sep) before writing to disk.",
  "php-zip-slip":
    "Validate each archive entry name before extracting: reject '..' and absolute paths, resolve the target path with realpath(), and verify it starts with realpath($dest) . DIRECTORY_SEPARATOR before writing.",
  "csharp-zip-slip":
    "Canonicalize the target path with Path.GetFullPath(Path.Combine(dest, entry.FullName)) and verify it starts with Path.GetFullPath(dest) + Path.DirectorySeparatorChar before extracting, or use ZipFile.ExtractToDirectory on .NET 8+.",
};

function pushMatch(
  matches: ZipSlipMatch[],
  ruleId: ZipSlipRuleId,
  line: number,
  isHigh: boolean,
): void {
  matches.push({
    ruleId,
    title: TITLE,
    severity: isHigh ? "high" : "moderate",
    confidence: isHigh ? "high" : "medium",
    line,
    fix: FIX_GUIDANCE[ruleId],
  });
}

interface Preprocessed {
  clean: string;
  codeOnly: string;
  cleanLines: string[];
  codeLines: string[];
  lineStarts: number[];
}

interface BlockScope {
  startLine: number;
  endLine: number;
  cleanText: string;
  codeText: string;
}

interface BraceBlock {
  openIdx: number;
  closeIdx: number;
  openLine: number;
  closeLine: number;
  isContainer: boolean;
  isControlOrCallback: boolean;
}

function buildLineStarts(text: string): number[] {
  const starts: number[] = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === "\n") starts.push(i + 1);
  }
  return starts;
}

/** Convert a 0-based character offset into a 1-based line number. */
function offsetToLine(lineStarts: number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid] <= offset) {
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return Math.max(1, lo);
}

const JS_REGEX_PRECEDING_KEYWORDS = new Set([
  "return", "case", "throw", "in", "of", "typeof", "void", "delete", "new", "await", "yield", "else", "do",
]);

function canPrecedeJsRegex(codeChars: string[]): boolean {
  let i = codeChars.length - 1;
  while (i >= 0 && (codeChars[i] === " " || codeChars[i] === "\t" || codeChars[i] === "\n")) i--;
  if (i < 0) return true;
  const ch = codeChars[i];
  if ("=([{,;:!&|?+-*%^~<>".includes(ch)) return true;
  if (/[A-Za-z0-9_$]/.test(ch)) {
    let start = i;
    while (start > 0 && /[A-Za-z0-9_$]/.test(codeChars[start - 1])) start--;
    const word = codeChars.slice(start, i + 1).join("");
    return JS_REGEX_PRECEDING_KEYWORDS.has(word);
  }
  return false;
}

/**
 * Single-pass O(N) preprocessor producing two equal-length strings with exact line parity:
 * - `clean`: comments (and standalone Python docstrings) replaced by spaces, strings kept.
 * - `codeOnly`: comments AND string/regex interiors replaced by spaces (JS `${...}` kept).
 */
function preprocessSource(content: string, lang: string): Preprocessed {
  const src = content.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const n = src.length;
  const cleanChars: string[] = [];
  const codeChars: string[] = [];

  const pushBoth = (ch: string) => {
    cleanChars.push(ch);
    codeChars.push(ch);
  };
  const pushBlankBoth = (ch: string) => {
    const out = ch === "\n" ? "\n" : " ";
    cleanChars.push(out);
    codeChars.push(out);
  };
  const pushCleanOnly = (ch: string) => {
    cleanChars.push(ch);
    codeChars.push(ch === "\n" ? "\n" : " ");
  };

  let i = 0;
  const skipLineComment = () => {
    while (i < n && src[i] !== "\n") pushBlankBoth(src[i++]);
  };
  const skipBlockComment = () => {
    pushBlankBoth(src[i++]);
    pushBlankBoth(src[i++]);
    while (i < n) {
      if (src[i] === "*" && i + 1 < n && src[i + 1] === "/") {
        pushBlankBoth(src[i++]);
        pushBlankBoth(src[i++]);
        break;
      }
      pushBlankBoth(src[i++]);
    }
  };
  const skipQuotedString = (q: string, allowNewline: boolean) => {
    pushBoth(src[i++]);
    while (i < n && (allowNewline || src[i] !== "\n")) {
      if (src[i] === "\\" && i + 1 < n) {
        pushCleanOnly(src[i++]);
        pushCleanOnly(src[i++]);
        continue;
      }
      if (src[i] === q) {
        pushBoth(src[i++]);
        break;
      }
      pushCleanOnly(src[i++]);
    }
  };

  if (lang === "python") {
    let atLineStart = true;
    while (i < n) {
      const ch = src[i];
      if (ch === "\n") {
        pushBoth("\n");
        atLineStart = true;
        i++;
        continue;
      }
      if (ch === "#") {
        skipLineComment();
        continue;
      }
      // Optional Python string prefix (r, u, b, f, rb, fr, etc.)
      let prefixLen = 0;
      if (/[rRuUbBfF]/.test(ch)) {
        if (i + 1 < n && (src[i + 1] === '"' || src[i + 1] === "'")) {
          prefixLen = 1;
        } else if (
          i + 2 < n &&
          /[rRuUbBfF]/.test(src[i + 1]) &&
          (src[i + 2] === '"' || src[i + 2] === "'")
        ) {
          prefixLen = 2;
        }
      }
      const qStart = i + prefixLen;
      if (qStart < n && (src[qStart] === '"' || src[qStart] === "'")) {
        const q = src[qStart];
        const isTriple = qStart + 2 < n && src[qStart + 1] === q && src[qStart + 2] === q;
        const isDocstring = isTriple && atLineStart;
        const emitDelim = (c: string) => (isDocstring ? pushBlankBoth(c) : pushBoth(c));
        const emitBody = (c: string) => (isDocstring ? pushBlankBoth(c) : pushCleanOnly(c));
        for (let p = 0; p < prefixLen; p++) emitDelim(src[i + p]);
        i = qStart;
        if (isTriple) {
          emitDelim(src[i++]);
          emitDelim(src[i++]);
          emitDelim(src[i++]);
          while (i < n) {
            if (src[i] === "\\" && i + 1 < n) {
              emitBody(src[i++]);
              emitBody(src[i++]);
              continue;
            }
            if (i + 2 < n && src[i] === q && src[i + 1] === q && src[i + 2] === q) {
              emitDelim(src[i++]);
              emitDelim(src[i++]);
              emitDelim(src[i++]);
              break;
            }
            emitBody(src[i++]);
          }
        } else {
          skipQuotedString(q, false);
        }
        atLineStart = false;
        continue;
      }
      if (ch !== " " && ch !== "\t") atLineStart = false;
      pushBoth(ch);
      i++;
    }
  } else if (lang === "javascript" || lang === "typescript" || lang === "php" || lang === "csharp") {
    const isJs = lang === "javascript" || lang === "typescript";
    const isPhp = lang === "php";
    const isCsharp = lang === "csharp";
    const templateBraceStack: number[] = [];
    let braceDepth = 0;

    const scanTemplateChunk = () => {
      while (i < n) {
        if (src[i] === "\\" && i + 1 < n) {
          pushCleanOnly(src[i++]);
          pushCleanOnly(src[i++]);
          continue;
        }
        if (src[i] === "`") {
          pushBoth(src[i++]);
          return;
        }
        if (src[i] === "$" && i + 1 < n && src[i + 1] === "{") {
          pushBoth(src[i++]);
          pushBoth(src[i++]);
          braceDepth++;
          templateBraceStack.push(braceDepth);
          return;
        }
        pushCleanOnly(src[i++]);
      }
    };

    while (i < n) {
      const ch = src[i];
      if (ch === "/" && i + 1 < n && src[i + 1] === "/") {
        skipLineComment();
        continue;
      }
      if (ch === "/" && i + 1 < n && src[i + 1] === "*") {
        skipBlockComment();
        continue;
      }
      // Preserve PHP 8 attributes `#[Route(...)]` while stripping `#` comments.
      if (isPhp && ch === "#" && (i + 1 >= n || src[i + 1] !== "[")) {
        skipLineComment();
        continue;
      }
      if (isCsharp) {
        // Verbatim strings: @"...", $@"...", @$"..."
        const isVerbatim =
          (ch === "@" && i + 1 < n && src[i + 1] === '"') ||
          (ch === "$" && i + 2 < n && src[i + 1] === "@" && src[i + 2] === '"') ||
          (ch === "@" && i + 2 < n && src[i + 1] === "$" && src[i + 2] === '"');
        if (isVerbatim) {
          while (src[i] !== '"') pushBoth(src[i++]);
          pushBoth(src[i++]);
          while (i < n) {
            if (src[i] === '"') {
              if (i + 1 < n && src[i + 1] === '"') {
                pushCleanOnly(src[i++]);
                pushCleanOnly(src[i++]);
                continue;
              }
              pushBoth(src[i++]);
              break;
            }
            pushCleanOnly(src[i++]);
          }
          continue;
        }
        // Raw string literals """..."""
        if (ch === '"' && i + 2 < n && src[i + 1] === '"' && src[i + 2] === '"') {
          let quotes = 0;
          while (i < n && src[i] === '"') {
            pushBoth(src[i++]);
            quotes++;
          }
          while (i < n) {
            if (src[i] === '"') {
              let run = 0;
              while (i + run < n && src[i + run] === '"') run++;
              if (run >= quotes) {
                for (let k = 0; k < run; k++) pushBoth(src[i++]);
                break;
              }
            }
            pushCleanOnly(src[i++]);
          }
          continue;
        }
      }
      if (ch === "'" || ch === '"') {
        skipQuotedString(ch, isPhp);
        continue;
      }
      if (isJs) {
        if (ch === "`") {
          pushBoth(src[i++]);
          scanTemplateChunk();
          continue;
        }
        if (ch === "/" && canPrecedeJsRegex(codeChars)) {
          pushBoth(src[i++]);
          let inClass = false;
          while (i < n && src[i] !== "\n") {
            if (src[i] === "\\" && i + 1 < n) {
              pushCleanOnly(src[i++]);
              pushCleanOnly(src[i++]);
              continue;
            }
            if (src[i] === "[") inClass = true;
            else if (src[i] === "]") inClass = false;
            else if (src[i] === "/" && !inClass) {
              pushBoth(src[i++]);
              break;
            }
            pushCleanOnly(src[i++]);
          }
          continue;
        }
        if (ch === "{") {
          braceDepth++;
          pushBoth(ch);
          i++;
          continue;
        }
        if (ch === "}") {
          pushBoth(ch);
          i++;
          if (templateBraceStack.length > 0 && templateBraceStack[templateBraceStack.length - 1] === braceDepth) {
            templateBraceStack.pop();
            braceDepth--;
            scanTemplateChunk();
          } else if (braceDepth > 0) {
            braceDepth--;
          }
          continue;
        }
      }
      pushBoth(ch);
      i++;
    }
  } else {
    const cleanLines = src.split("\n");
    return { clean: src, codeOnly: src, cleanLines, codeLines: cleanLines, lineStarts: buildLineStarts(src) };
  }

  const clean = cleanChars.join("");
  const codeOnly = codeChars.join("");
  return {
    clean,
    codeOnly,
    cleanLines: clean.split("\n"),
    codeLines: codeOnly.split("\n"),
    lineStarts: buildLineStarts(clean),
  };
}

/**
 * Extract balanced call arguments starting at `openParenIdx` (pointing at '(')
 * bounded to 600 chars / 15 lines for strict linear performance.
 */
function extractBalancedArgs(
  clean: string,
  codeOnly: string,
  openParenIdx: number,
  maxChars = 600,
  maxLines = 15,
): { args: string; codeArgs: string; endIdx: number } {
  let depth = 1;
  let newlines = 0;
  const limit = Math.min(codeOnly.length, openParenIdx + 1 + maxChars);
  let i = openParenIdx + 1;
  while (i < limit && depth > 0) {
    const ch = codeOnly[i];
    if (ch === "\n") {
      newlines++;
      if (newlines > maxLines) break;
    } else if (ch === "(") {
      depth++;
    } else if (ch === ")") {
      depth--;
      if (depth === 0) break;
    }
    i++;
  }
  return {
    args: clean.slice(openParenIdx + 1, i),
    codeArgs: codeOnly.slice(openParenIdx + 1, i),
    endIdx: i,
  };
}

/** Split call arguments on top-level commas using the string-masked `codeArgs`. */
function splitTopLevelArgs(args: string, codeArgs: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < codeArgs.length; i++) {
    const ch = codeArgs[i];
    if (ch === "(" || ch === "[" || ch === "{") depth++;
    else if (ch === ")" || ch === "]" || ch === "}") depth = Math.max(0, depth - 1);
    else if (ch === "," && depth === 0) {
      parts.push(args.slice(start, i).trim());
      start = i + 1;
    }
  }
  const tail = args.slice(start).trim();
  if (tail.length > 0) parts.push(tail);
  return parts;
}

function stripParens(text: string): string {
  let out = "";
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === "(") depth++;
    else if (ch === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0) out += ch;
  }
  return out;
}

const TYPE_CONTAINER_RE = /\b(?:class|interface|struct|record|namespace|enum|module|trait)\b/;
const CONTROL_HEADER_RE = /^\s*(?:if|else|for|foreach|while|do|try|catch|finally|switch|using|lock|fixed|checked|unchecked)\b/;
const ITERATOR_CALLBACK_RE = /\.\s*(?:forEach|map|filter|some|every|flatMap|on|once|then|catch|finally|openReadStream|each)\s*\([^;{}]*$/;
const OBJECT_LITERAL_END_RE = /(?:[=:,]|\breturn|\bexport\s+default)\s*$/;

function parseBraceBlocks(codeOnly: string, lineStarts: number[]): BraceBlock[] {
  const stack: number[] = [];
  const blocks: BraceBlock[] = [];

  for (let i = 0; i < codeOnly.length; i++) {
    const ch = codeOnly[i];
    if (ch === "{") {
      stack.push(i);
    } else if (ch === "}" && stack.length > 0) {
      const openIdx = stack.pop() as number;
      // Extract the header text preceding `{` back to the last `;`, `{`, or `}` (up to 300 chars).
      const searchStart = Math.max(0, openIdx - 300);
      let headerStart = searchStart;
      for (let k = openIdx - 1; k >= searchStart; k--) {
        if (codeOnly[k] === ";" || codeOnly[k] === "{" || codeOnly[k] === "}") {
          headerStart = k + 1;
          break;
        }
      }
      const rawHeader = codeOnly.slice(headerStart, openIdx);
      const headerNoParens = stripParens(rawHeader);
      const trimmedHeader = rawHeader.trim();
      const isTypeContainer = TYPE_CONTAINER_RE.test(headerNoParens);
      const isObjectLiteral =
        !trimmedHeader.endsWith("=>") &&
        !trimmedHeader.endsWith(")") &&
        OBJECT_LITERAL_END_RE.test(trimmedHeader);
      const isContainer = isTypeContainer || isObjectLiteral;
      const isControlOrCallback =
        !isContainer &&
        (CONTROL_HEADER_RE.test(trimmedHeader) || ITERATOR_CALLBACK_RE.test(trimmedHeader));

      blocks.push({
        openIdx,
        closeIdx: i,
        openLine: offsetToLine(lineStarts, openIdx) - 1,
        closeLine: offsetToLine(lineStarts, i) - 1,
        isContainer,
        isControlOrCallback,
      });
    }
  }
  return blocks;
}

function lineIndent(line: string): number {
  let indent = 0;
  for (let i = 0; i < line.length; i++) {
    if (line[i] === " ") indent++;
    else if (line[i] === "\t") indent += 4;
    else break;
  }
  return indent;
}

const PY_DEF_RE = /^(?:async\s+)?def\s+[A-Za-z_]\w*/;
const PY_CLASS_RE = /^class\s+[A-Za-z_]\w*/;
const PY_COMPOUND_RE = /^(?:with|async\s+with|for|async\s+for|if|elif|else|try|except|finally|while|match|case)\b/;

function exprMentionsAnyVar(expr: string, vars: Set<string>, isPhp = false): boolean {
  for (const v of vars) {
    const pattern = isPhp ? `${v.replace(/\$/g, "\\$")}\\b` : `\\b${v}\\b`;
    if (new RegExp(pattern).test(expr)) return true;
  }
  return false;
}

function makeBlockScope(prep: Preprocessed, startLine: number, endLine: number): BlockScope {
  return {
    startLine,
    endLine,
    cleanText: prep.cleanLines.slice(startLine, endLine + 1).join("\n"),
    codeText: prep.codeLines.slice(startLine, endLine + 1).join("\n"),
  };
}

function getPythonBlock(prep: Preprocessed, lineIdx: number): BlockScope {
  const { cleanLines } = prep;
  const total = cleanLines.length;
  const curIndent = lineIndent(cleanLines[lineIdx] ?? "");

  // 1. Search backward for innermost enclosing `def` / `async def`.
  let minIndent = curIndent;
  let defLine = -1;
  let defIndent = 0;
  for (let i = lineIdx - 1; i >= 0; i--) {
    const trimmed = cleanLines[i].trim();
    if (!trimmed) continue;
    const ind = lineIndent(cleanLines[i]);
    if (ind < minIndent) {
      minIndent = ind;
      if (PY_DEF_RE.test(trimmed)) {
        defLine = i;
        defIndent = ind;
        break;
      }
      if (PY_CLASS_RE.test(trimmed)) {
        break;
      }
    }
  }

  if (defLine !== -1) {
    // Collect up to 5 immediately preceding decorator lines belonging to `defLine`.
    // Only commit indented continuation lines when an `@decorator` at `defIndent` actually starts them.
    let startLine = defLine;
    for (let i = defLine - 1, scanned = 0; i >= 0 && scanned < 5; i--, scanned++) {
      const trimmed = cleanLines[i].trim();
      if (!trimmed) break;
      const ind = lineIndent(cleanLines[i]);
      if (ind < defIndent) break;
      if (ind === defIndent && trimmed.startsWith("@")) {
        startLine = i;
      } else if (ind > defIndent || (ind === defIndent && (trimmed === ")" || trimmed.startsWith(")")))) {
        continue;
      } else {
        break;
      }
    }
    let endLine = total - 1;
    for (let i = defLine + 1; i < total; i++) {
      const trimmed = cleanLines[i].trim();
      if (!trimmed) continue;
      if (lineIndent(cleanLines[i]) <= defIndent) {
        endLine = i - 1;
        break;
      }
    }
    return makeBlockScope(prep, startLine, endLine);
  }

  // 2. Module top level: indented compound block (`with`/`for`/`if`/`try`).
  if (curIndent > 0) {
    let headerLine = -1;
    for (let i = lineIdx - 1; i >= 0; i--) {
      const trimmed = cleanLines[i].trim();
      if (!trimmed) continue;
      const ind = lineIndent(cleanLines[i]);
      if (ind === 0) {
        if (PY_COMPOUND_RE.test(trimmed)) {
          headerLine = i;
        }
        break;
      }
    }
    if (headerLine !== -1) {
      let startLine = headerLine;
      // Include immediately preceding contiguous simple indent-0 lines (e.g. `f = request.files[...]`)
      // without crossing blank lines or another compound/def/class block.
      for (let i = headerLine - 1; i >= 0; i--) {
        const trimmed = cleanLines[i].trim();
        if (!trimmed) break;
        if (lineIndent(cleanLines[i]) > 0) break;
        if (PY_DEF_RE.test(trimmed) || PY_CLASS_RE.test(trimmed) || PY_COMPOUND_RE.test(trimmed)) break;
        startLine = i;
      }
      let endLine = total - 1;
      for (let i = headerLine + 1; i < total; i++) {
        const trimmed = cleanLines[i].trim();
        if (!trimmed) continue;
        if (lineIndent(cleanLines[i]) === 0) {
          endLine = i - 1;
          break;
        }
      }
      return makeBlockScope(prep, startLine, endLine);
    }
  }

  // 3. Module top level at indent 0: contiguous segment bounded by blank lines, def, or class.
  //    Avoid walking backward into the indented body of an immediately preceding `def` or `class`.
  let startLine = lineIdx;
  for (let i = lineIdx - 1; i >= 0; i--) {
    const trimmed = cleanLines[i].trim();
    if (!trimmed) break;
    const ind = lineIndent(cleanLines[i]);
    if (ind === 0 && (PY_DEF_RE.test(trimmed) || PY_CLASS_RE.test(trimmed))) break;
    if (ind > 0) {
      // Find the indent-0 header owning this indented block; stop if it is a def/class.
      let ownerHeader = "";
      for (let j = i - 1; j >= 0; j--) {
        const t = cleanLines[j].trim();
        if (!t) continue;
        if (lineIndent(cleanLines[j]) === 0) {
          ownerHeader = t;
          break;
        }
      }
      if (PY_DEF_RE.test(ownerHeader) || PY_CLASS_RE.test(ownerHeader)) break;
    }
    startLine = i;
  }
  let endLine = lineIdx;
  for (let i = lineIdx + 1; i < total; i++) {
    const trimmed = cleanLines[i].trim();
    if (!trimmed) break;
    if (lineIndent(cleanLines[i]) === 0 && (PY_DEF_RE.test(trimmed) || PY_CLASS_RE.test(trimmed))) break;
    endLine = i;
  }
  return makeBlockScope(prep, startLine, endLine);
}

function getBraceBlock(
  prep: Preprocessed,
  braceBlocks: BraceBlock[],
  offset: number,
  lineIdx: number,
): BlockScope {
  const { cleanLines, codeLines } = prep;
  const total = cleanLines.length;

  // All brace blocks enclosing `offset`, innermost first.
  const enclosing = braceBlocks
    .filter((b) => b.openIdx < offset && offset < b.closeIdx)
    .sort((a, b) => b.openIdx - a.openIdx);

  let outerBlock: BraceBlock | undefined;
  let enclosedByContainer = false;
  for (const b of enclosing) {
    if (b.isContainer) {
      enclosedByContainer = true;
      break;
    }
    outerBlock = b;
    // Stop at the innermost enclosing function/method/route-handler boundary so sibling
    // nested functions or sibling route handlers inside a factory never share guards.
    if (!b.isControlOrCallback) break;
  }

  const isTopLevelLine = (i: number): boolean =>
    cleanLines[i].trim().length > 0 &&
    !codeLines[i].includes("{") &&
    !codeLines[i].includes("}") &&
    !TYPE_CONTAINER_RE.test(stripParens(codeLines[i]));

  if (outerBlock) {
    let startLine = outerBlock.openLine;
    // Include up to 5 lines immediately above the header for decorators/attributes/route signatures,
    // stopping at previous statement/method boundaries or container headers.
    for (let i = outerBlock.openLine - 1, taken = 0; i >= 0 && taken < 5; i--, taken++) {
      const codeLine = codeLines[i];
      if (codeLine.includes("}") || codeLine.includes(";")) break;
      if (TYPE_CONTAINER_RE.test(stripParens(codeLine))) break;
      startLine = i;
    }
    // Top-level control-flow or callback block (e.g. top-level PHP `for` or JS `.on('entry', ...)`):
    // include contiguous non-blank top-level setup lines immediately above it.
    if (outerBlock.isControlOrCallback && !enclosedByContainer) {
      while (startLine > 0 && isTopLevelLine(startLine - 1)) startLine--;
    }
    return makeBlockScope(prep, startLine, outerBlock.closeLine);
  }

  // Top level (no enclosing non-container brace block): contiguous non-blank lines outside braces.
  let startLine = lineIdx;
  while (startLine > 0 && isTopLevelLine(startLine - 1)) startLine--;
  let endLine = lineIdx;
  while (endLine + 1 < total && isTopLevelLine(endLine + 1)) endLine++;
  return makeBlockScope(prep, startLine, endLine);
}

// ---------------------------------------------------------------------------
// Python detection
// ---------------------------------------------------------------------------

const PY_TAR_ARCHIVE_NAMES = new Set([
  "tar", "tf", "tarf", "tar_file", "tarfile_obj", "tarball", "archive", "arc", "pkg_tar",
]);
const PY_ZIP_ARCHIVE_NAMES = new Set([
  "zf", "zipf", "zip_file", "zip_ref", "zipfile_obj", "archive", "arc", "pkg_zip",
]);
const PY_NON_ARCHIVE_RECEIVERS = new Set(["str", "soup", "tag", "bs", "re", "regex", "pattern", "df", "series"]);
const PY_UNSAFE_FILTER_RE = /^(?:["']fully_trusted["']|(?:tarfile\.)?fully_trusted_filter|None)$/;
const PY_OPEN_WRITE_MODE_RE = /^(?:mode\s*=\s*)?[brufBRUF]*["'][rbtUxwa+]*[wxa+][rbtUxwa+]*["']$/;

const PY_GUARD_CANON_RE = /(?:(?:\bos\.path\.)|(?<![.\w]))(?:realpath|abspath)\s*\(|\.\s*resolve\s*\(/;
const PY_GUARD_CHECK_RE = /\.\s*(?:startswith|is_relative_to)\s*\(|\b(?:os\.path\.)?commonpath\s*\(/;

const PY_FRAMEWORK_UPLOAD_RE =
  /\b(?:request\.(?:files|FILES|data|body|stream|get_data|form|args|json)|req\.files|UploadFile|UploadedFile|InMemoryUploadedFile|FileStorage)\b|@(?:app|bp)\.(?:route|post|put)\b|@router\.(?:post|put|route)\b|@api_view\b/;
const PY_VAR_UPLOAD_RE =
  /\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|data|stream))?|req(?:uest)?_?(?:file|body|data|upload|archive)|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b/i;

function isSafePythonFilterValue(rawVal: string): boolean {
  const val = rawVal.trim();
  if (!val) return false;
  return !PY_UNSAFE_FILTER_RE.test(val);
}

function hasSafeFilterKwarg(args: string, codeArgs: string): boolean {
  const parts = splitTopLevelArgs(args, codeArgs);
  for (const part of parts) {
    const m = /^filter\s*=\s*([\s\S]+)$/.exec(part);
    if (m) return isSafePythonFilterValue(m[1]);
  }
  return false;
}

function hasPythonGuard(block: BlockScope): boolean {
  return PY_GUARD_CANON_RE.test(block.codeText) && PY_GUARD_CHECK_RE.test(block.codeText);
}

function isPythonUploadContext(block: BlockScope, callSnippet: string): boolean {
  return (
    PY_FRAMEWORK_UPLOAD_RE.test(block.codeText) ||
    PY_VAR_UPLOAD_RE.test(block.codeText) ||
    PY_VAR_UPLOAD_RE.test(callSnippet)
  );
}

function hasSafeExtractionFilterBefore(blockClean: string, varName: string, callLineInBlock: number): boolean {
  const lines = blockClean.split("\n");
  const escaped = varName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const re = new RegExp(`^\\s*${escaped}\\s*\\.\\s*extraction_filter\\s*=\\s*([^\\n#;]+)`);
  let safe = false;
  for (let i = 0; i < Math.min(callLineInBlock, lines.length); i++) {
    const m = re.exec(lines[i]);
    if (m) safe = isSafePythonFilterValue(m[1]);
  }
  return safe;
}

function scanPython(prep: Preprocessed): ZipSlipMatch[] {
  const { clean, codeOnly, lineStarts } = prep;
  const matches: ZipSlipMatch[] = [];

  const tarVars = new Set<string>();
  const zipVars = new Set<string>();

  // 1. Track variable bindings (`x = tarfile.open(...)`, `with tarfile.open(...) as x:`)
  //    and detect direct chained calls (`tarfile.open(...).extractall(...)`).
  const chainedExtractStarts = new Set<number>();
  const openSpecs: Array<[RegExp, Set<string>, boolean]> = [
    [/\b(?:tarfile\.(?:open|TarFile)|(?<!\.)TarFile)\s*\(/g, tarVars, true],
    [/\b(?:zipfile\.)?ZipFile\s*\(/g, zipVars, false],
  ];

  for (const [openRe, varSet, isTar] of openSpecs) {
    for (const m of codeOnly.matchAll(openRe)) {
      const openIdx = (m.index ?? 0) + m[0].length - 1;
      const { endIdx } = extractBalancedArgs(clean, codeOnly, openIdx);
      const before = codeOnly.slice(Math.max(0, (m.index ?? 0) - 80), m.index ?? 0);
      const assignM = /([A-Za-z_]\w*)\s*=\s*$/.exec(before);
      if (assignM) varSet.add(assignM[1]);

      const after = codeOnly.slice(endIdx + 1, endIdx + 120);
      const asM = /^\s*as\s+([A-Za-z_]\w*)\b/.exec(after);
      if (asM) varSet.add(asM[1]);

      const chainM = /^(?:[ \t\n]|\\[ \t]*\n)*\.\s*(extractall|extract)\s*\(/.exec(after);
      if (chainM) {
        const chainCallOffset = endIdx + 1 + chainM[0].length - 1;
        const callStart = endIdx + 1 + chainM[0].indexOf(chainM[1]);
        chainedExtractStarts.add(callStart);
        const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, chainCallOffset);
        if (chainM[1] === "extract" && args.trim().length === 0) continue;
        if (isTar && hasSafeFilterKwarg(args, codeArgs)) continue;
        const line = offsetToLine(lineStarts, callStart);
        const block = getPythonBlock(prep, line - 1);
        if (hasPythonGuard(block)) continue;
        const callSnippet = codeOnly.slice(m.index ?? 0, chainCallOffset + 1 + args.length);
        pushMatch(matches, "python-zip-slip", line, isPythonUploadContext(block, callSnippet));
      }
    }
  }

  const hasTarfileInFile = /\btarfile\b/.test(codeOnly);
  const hasZipfileInFile = /\bzipfile\b|\bZipFile\b/.test(codeOnly);

  // 2. Variable calls: `<var>.extractall(...)` and `<var>.extract(<non-empty>)`.
  const varExtractRe = /\b([A-Za-z_]\w*)\s*\.\s*(extractall|extract)\s*\(/g;
  for (const m of codeOnly.matchAll(varExtractRe)) {
    const varName = m[1];
    const method = m[2];
    const methodOffset = (m.index ?? 0) + m[0].lastIndexOf(method);
    if (chainedExtractStarts.has(methodOffset)) continue;
    if (PY_NON_ARCHIVE_RECEIVERS.has(varName)) continue;

    const openIdx = (m.index ?? 0) + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    if (method === "extract" && args.trim().length === 0) continue;

    // For `.extract()`, require an opened archive var or narrow archive receiver allowlist
    // so unrelated calls like `el.extract("foo")` are never flagged even if tarfile/zipfile is imported.
    const isTar =
      tarVars.has(varName) ||
      (PY_TAR_ARCHIVE_NAMES.has(varName) && !zipVars.has(varName)) ||
      (method === "extractall" && hasTarfileInFile && !zipVars.has(varName));
    const isZip =
      zipVars.has(varName) ||
      (PY_ZIP_ARCHIVE_NAMES.has(varName) && !tarVars.has(varName)) ||
      (method === "extractall" && hasZipfileInFile && !tarVars.has(varName));

    if (!isTar && !isZip) continue;

    const line = offsetToLine(lineStarts, methodOffset);
    const block = getPythonBlock(prep, line - 1);
    if (isTar && hasSafeFilterKwarg(args, codeArgs)) continue;
    if (isTar && hasSafeExtractionFilterBefore(block.cleanText, varName, line - 1 - block.startLine)) continue;
    if (hasPythonGuard(block)) continue;

    const isHigh = isPythonUploadContext(block, codeOnly.slice(m.index ?? 0, openIdx + 1 + args.length));
    pushMatch(matches, "python-zip-slip", line, isHigh);
  }

  // 3. `shutil.unpack_archive(...)` (or imported `unpack_archive(...)`)
  const hasUnpackImport = /\bfrom\s+shutil\s+import\b[^\n]*\bunpack_archive\b/.test(codeOnly);
  const unpackRe = hasUnpackImport ? /\b(?:shutil\.)?unpack_archive\s*\(/g : /\bshutil\.unpack_archive\s*\(/g;
  for (const m of codeOnly.matchAll(unpackRe)) {
    const openIdx = (m.index ?? 0) + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    if (hasSafeFilterKwarg(args, codeArgs)) continue;
    const line = offsetToLine(lineStarts, m.index ?? 0);
    const block = getPythonBlock(prep, line - 1);
    if (hasPythonGuard(block)) continue;
    const isHigh = isPythonUploadContext(block, codeOnly.slice(m.index ?? 0, openIdx + 1 + args.length));
    pushMatch(matches, "python-zip-slip", line, isHigh);
  }

  // 4. Manual extraction when archive iteration / library context is present.
  const hasArchiveContext =
    hasTarfileInFile ||
    hasZipfileInFile ||
    /\.(?:getmembers|infolist|namelist)\s*\(/.test(codeOnly);

  if (hasArchiveContext) {
    scanPythonManualWrites(prep, matches);
  }

  return matches;
}

const PY_MEMBER_PROP_RE = /\b[A-Za-z_]\w*\.(?:name|filename)\b/;
const PY_BASENAME_RE = /\b(?:os\.path\.)?basename\s*\(/;
const PY_PATH_JOIN_RE =
  /\b(?:os\.path\.)?join\s*\(|\.\s*joinpath\s*\(|\bPath\s*\([^)\n]*,|\bPath\s*\([^)\n]*\)\s*\/|\s\/\s|[A-Za-z_]\w*\s*\/\s*[A-Za-z_]\w*|\+|\bf["'][^"'\n]*\{/;

function pythonExprUsesMemberPath(expr: string, nameVars: Set<string>, pathVars: Set<string>): boolean {
  if (PY_BASENAME_RE.test(expr)) return false;
  // Path(member.name).name strips directory components like basename().
  if (/\bPath\s*\([^)\n]*\.(?:name|filename)\s*\)\s*\.name\b/.test(expr)) return false;
  const trimmed = expr.trim();
  if (pathVars.has(trimmed)) return true;
  if (PY_PATH_JOIN_RE.test(expr)) {
    return PY_MEMBER_PROP_RE.test(expr) || exprMentionsAnyVar(expr, nameVars);
  }
  return false;
}

function collectPythonTaintedVars(blockClean: string): { nameVars: Set<string>; pathVars: Set<string> } {
  const nameVars = new Set<string>();
  const pathVars = new Set<string>();

  for (const line of blockClean.split("\n")) {
    const forName = /^\s*for\s+([A-Za-z_]\w*)\s+in\s+[^\n]*\.namelist\s*\(/.exec(line);
    if (forName) {
      nameVars.add(forName[1]);
      continue;
    }
    const assign = /^\s*([A-Za-z_]\w*)(?:\s*:\s*[^=\n]+)?\s*(?<![!=<>])=(?!=)\s*(.+)$/.exec(line);
    if (!assign) continue;
    const lhs = assign[1];
    const rhs = assign[2];
    if (PY_BASENAME_RE.test(rhs) || /\bPath\s*\([^)\n]*\)\s*\.name\b/.test(rhs)) {
      nameVars.delete(lhs);
      pathVars.delete(lhs);
      continue;
    }
    if (pythonExprUsesMemberPath(rhs, nameVars, pathVars)) {
      pathVars.add(lhs);
    } else if (PY_MEMBER_PROP_RE.test(rhs)) {
      nameVars.add(lhs);
    }
  }
  return { nameVars, pathVars };
}

function scanPythonManualWrites(prep: Preprocessed, matches: ZipSlipMatch[]): void {
  const { clean, codeOnly, lineStarts } = prep;

  // `open(target, "wb")` / `open(target, "r+")` / `open(target, mode="w")`
  const openRe = /(?<![.\w])open\s*\(/g;
  for (const m of codeOnly.matchAll(openRe)) {
    const openIdx = (m.index ?? 0) + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    const parts = splitTopLevelArgs(args, codeArgs);
    if (parts.length < 2) continue;
    const targetExpr = parts[0];
    const modeArg = (parts.slice(1).find((p) => /^mode\s*=/.test(p)) ?? parts[1]).trim();
    if (!PY_OPEN_WRITE_MODE_RE.test(modeArg)) continue;

    const line = offsetToLine(lineStarts, m.index ?? 0);
    const block = getPythonBlock(prep, line - 1);
    if (hasPythonGuard(block)) continue;
    const { nameVars, pathVars } = collectPythonTaintedVars(block.cleanText);
    if (!pythonExprUsesMemberPath(targetExpr, nameVars, pathVars)) continue;

    const isHigh = isPythonUploadContext(block, codeOnly.slice(m.index ?? 0, openIdx + 1 + args.length));
    pushMatch(matches, "python-zip-slip", line, isHigh);
  }

  // `<path>.write_bytes(...)` / `<path>.write_text(...)`
  const pathWriteRe = /\.\s*(?:write_bytes|write_text)\s*\(/g;
  for (const m of codeOnly.matchAll(pathWriteRe)) {
    const dotPos = m.index ?? 0;
    const line = offsetToLine(lineStarts, dotPos);
    const lineStart = lineStarts[line - 1];
    const receiverExpr = clean.slice(lineStart, dotPos).trim();
    const block = getPythonBlock(prep, line - 1);
    if (hasPythonGuard(block)) continue;
    const { nameVars, pathVars } = collectPythonTaintedVars(block.cleanText);
    if (!pythonExprUsesMemberPath(receiverExpr, nameVars, pathVars)) continue;

    const isHigh = isPythonUploadContext(block, codeOnly.slice(lineStart, dotPos + m[0].length));
    pushMatch(matches, "python-zip-slip", line, isHigh);
  }

  // `shutil.copyfileobj(src, dst)` when `dst` is an inline open() or handle bound to a member path
  const copyRe = /\bshutil\.copyfileobj\s*\(/g;
  for (const m of codeOnly.matchAll(copyRe)) {
    const openIdx = (m.index ?? 0) + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    const parts = splitTopLevelArgs(args, codeArgs);
    if (parts.length < 2) continue;
    const dstExpr = parts[1].trim();
    const line = offsetToLine(lineStarts, m.index ?? 0);
    const block = getPythonBlock(prep, line - 1);
    if (hasPythonGuard(block)) continue;
    const { nameVars, pathVars } = collectPythonTaintedVars(block.cleanText);
    // Check if dstExpr is a variable opened on a tainted path, e.g. `with open(target, "wb") as out:`
    // Note: if `open(target, "wb")` is already flagged above, avoid duplicating when target is plain var;
    // still catch `open(target)` opened without explicit mode literal (e.g. `mode` var) if dst is tainted.
    if (/^[A-Za-z_]\w*$/.test(dstExpr)) {
      const handleOpenRe = new RegExp(`open\\s*\\(([^,)]+)[^\\n]*\\)\\s*as\\s+${dstExpr}\\b`);
      const hm = handleOpenRe.exec(block.cleanText);
      if (!hm || !pythonExprUsesMemberPath(hm[1], nameVars, pathVars)) continue;
      // Only flag here if `open(...)` didn't already get flagged on its own line with a literal write mode.
      const alreadyFlaggedOpen = /open\s*\([^)]*["'][rbtUxwa+]*[wxa+][rbtUxwa+]*["']/.test(hm[0]);
      if (alreadyFlaggedOpen) continue;
    } else {
      continue;
    }

    const isHigh = isPythonUploadContext(block, codeOnly.slice(m.index ?? 0, openIdx + 1 + args.length));
    pushMatch(matches, "python-zip-slip", line, isHigh);
  }
}

// ---------------------------------------------------------------------------
// JS / TS detection
// ---------------------------------------------------------------------------

const JS_GUARD_CANON_RE =
  /(?:(?:\b(?:path|fs|fsp|fs\.promises)\.)|(?<![.\w$]))(?:resolve|realpathSync|realpath)\s*\(/;
const JS_GUARD_STARTS_RE = /\.\s*startsWith\s*\(/;

const JS_FRAMEWORK_UPLOAD_RE =
  /\b(?:req(?:uest)?\.(?:file|files|body|query|params)|ctx\.request\.files|formData\.get|multipart|multer|Multer|busboy|formidable|NextRequest)\b|@UploadedFiles?\b|@Post\b|\.formData\s*\(|\(\s*(?:req|request)\b[^)\n]*,\s*(?:res|response)\b|\b(?:app|router)\.(?:post|put)\s*\(/;
const JS_VAR_UPLOAD_RE =
  /\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path|buf|buffer|data))?|req(?:uest)?_?(?:file|body|data|upload|archive)|user_?(?:file|archive|zip|tar|upload)|client_?(?:file|archive|zip|tar))\b/i;

const JS_ARCHIVE_CONTEXT_RE =
  /\b(?:unzipper|yauzl|jszip|JSZip|adm-zip|AdmZip)\b|\.(?:entries|getEntries|openReadStream|autodrain)\s*\(|\.on\s*\(\s*["']entry["']/;
const JS_BASENAME_RE = /\b(?:path\.)?basename\s*\(/;
const JS_PATH_BUILD_RE = /\b(?:path\.)?(?:join|resolve)\s*\(|\+|`[^`]*\$\{/;
const JS_STRONG_ENTRY_PROP_RE = /\b[A-Za-z_$][\w$]*\.(?:entryName|fileName)\b/;
const JS_WEAK_ENTRY_PROP_RE = /\b[A-Za-z_$][\w$]*\.(?:path|name)\b/;

function hasJsGuard(block: BlockScope): boolean {
  return JS_GUARD_CANON_RE.test(block.codeText) && JS_GUARD_STARTS_RE.test(block.codeText);
}

function isJsUploadContext(block: BlockScope, callSnippet: string): boolean {
  return (
    JS_FRAMEWORK_UPLOAD_RE.test(block.codeText) ||
    JS_VAR_UPLOAD_RE.test(block.codeText) ||
    JS_VAR_UPLOAD_RE.test(callSnippet)
  );
}

function jsExprUsesEntryPath(
  expr: string,
  entryNameVars: Set<string>,
  entryPathVars: Set<string>,
  hasArchiveContext: boolean,
): boolean {
  if (JS_BASENAME_RE.test(expr)) return false;
  const trimmed = expr.trim();
  if (entryPathVars.has(trimmed)) return true;
  if (JS_PATH_BUILD_RE.test(expr)) {
    return (
      JS_STRONG_ENTRY_PROP_RE.test(expr) ||
      (hasArchiveContext && JS_WEAK_ENTRY_PROP_RE.test(expr)) ||
      exprMentionsAnyVar(expr, entryNameVars)
    );
  }
  return false;
}

function collectJsTaintedVars(
  blockClean: string,
  hasArchiveContext: boolean,
): { entryNameVars: Set<string>; entryPathVars: Set<string> } {
  const entryNameVars = new Set<string>();
  const entryPathVars = new Set<string>();
  const assignRe = /(?:^|[;{\n])\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[^=\n;]+)?\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
  for (const m of blockClean.matchAll(assignRe)) {
    const lhs = m[1];
    const rhs = m[2];
    if (JS_BASENAME_RE.test(rhs)) {
      entryNameVars.delete(lhs);
      entryPathVars.delete(lhs);
      continue;
    }
    if (jsExprUsesEntryPath(rhs, entryNameVars, entryPathVars, hasArchiveContext)) {
      entryPathVars.add(lhs);
    } else if (
      JS_STRONG_ENTRY_PROP_RE.test(rhs) ||
      (hasArchiveContext && JS_WEAK_ENTRY_PROP_RE.test(rhs))
    ) {
      entryNameVars.add(lhs);
    }
  }
  return { entryNameVars, entryPathVars };
}

function scanJsTs(prep: Preprocessed): ZipSlipMatch[] {
  const { clean, codeOnly, lineStarts } = prep;
  const braceBlocks = parseBraceBlocks(codeOnly, lineStarts);
  const matches: ZipSlipMatch[] = [];
  const fileHasArchiveContext = JS_ARCHIVE_CONTEXT_RE.test(clean);

  // 1. AdmZip: `extractAllTo(...)`, `extractAllToAsync(...)`, `extractEntryTo(...)`
  const admZipRe = /\.\s*(?:extractAllTo|extractAllToAsync|extractEntryTo)\s*\(/g;
  for (const m of codeOnly.matchAll(admZipRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args } = extractBalancedArgs(clean, codeOnly, openIdx);
    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasJsGuard(block)) continue;
    const snippetStart = Math.max(lineStarts[line - 1], offset - 80);
    const isHigh = isJsUploadContext(block, codeOnly.slice(snippetStart, openIdx + 1 + args.length));
    pushMatch(matches, "js-zip-slip", line, isHigh);
  }

  // 2. Manual entry writes: `writeFileSync`, `writeFile`, `createWriteStream`
  const writeRe =
    /(?:\b(?:fs(?:\.promises)?|fsPromises|fsp)\.|(?<![.\w$]))(?:writeFileSync|writeFile|createWriteStream)\s*\(/g;
  for (const m of codeOnly.matchAll(writeRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    const parts = splitTopLevelArgs(args, codeArgs);
    if (parts.length === 0) continue;
    const targetExpr = parts[0];

    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasJsGuard(block)) continue;
    const hasArchiveCtx = fileHasArchiveContext || JS_ARCHIVE_CONTEXT_RE.test(block.cleanText);
    const { entryNameVars, entryPathVars } = collectJsTaintedVars(block.cleanText, hasArchiveCtx);
    if (!jsExprUsesEntryPath(targetExpr, entryNameVars, entryPathVars, hasArchiveCtx)) continue;

    const isHigh = isJsUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "js-zip-slip", line, isHigh);
  }

  // 3. `unzipper.Extract(...)` (and destructured `Extract(...)` when `unzipper` is imported)
  const hasUnzipper = /\bunzipper\b/.test(clean);
  const unzipperRe = hasUnzipper
    ? /(?:\bunzipper\.|(?<![.\w$]))Extract\s*\(/g
    : /\bunzipper\.Extract\s*\(/g;
  for (const m of codeOnly.matchAll(unzipperRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args } = extractBalancedArgs(clean, codeOnly, openIdx);
    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasJsGuard(block)) continue;
    const isHigh = isJsUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "js-zip-slip", line, isHigh);
  }

  // 4. `tar.x(...)` / `tar.extract(...)` ONLY when `preservePaths: true` is passed in code (not strings)
  const tarExtractRe = /\btar\.(?:x|extract)\s*\(/g;
  for (const m of codeOnly.matchAll(tarExtractRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    if (!/\bpreservePaths\s*:\s*true\b/.test(codeArgs)) continue;
    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasJsGuard(block)) continue;
    const isHigh = isJsUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "js-zip-slip", line, isHigh);
  }

  return matches;
}

// ---------------------------------------------------------------------------
// PHP detection
// ---------------------------------------------------------------------------

const PHP_GUARD_REALPATH_RE = /(?<![->\w\\])\\?realpath\s*\(/i;
const PHP_GUARD_CHECK_RE = /(?<![->\w\\])\\?(?:str_starts_with|strpos|strncmp|substr)\s*\(/i;

const PHP_FRAMEWORK_UPLOAD_RE =
  /\$_(?:FILES|POST|GET|REQUEST)\b|\$request\s*->\s*file\s*\(|request\s*\(\s*\)\s*->\s*file\s*\(|\b(?:getUploadedFiles|UploadedFile|move_uploaded_file)\b/i;
const PHP_INPUT_STREAM_RE = /php:\/\/input/i;
const PHP_VAR_UPLOAD_RE =
  /\$(?:upload(?:ed)?(?:_?(?:file|archive|zip|tar|path))?|user_?(?:file|archive|zip|tar|upload)|req(?:uest)?_?(?:file|upload|archive))\b/i;

const PHP_ENTRY_SOURCE_RE = /(?:->\s*getNameIndex|\bzip_entry_name)\s*\(/i;
const PHP_BASENAME_RE = /\bbasename\s*\(/i;

function hasPhpGuard(block: BlockScope): boolean {
  return PHP_GUARD_REALPATH_RE.test(block.codeText) && PHP_GUARD_CHECK_RE.test(block.codeText);
}

function isPhpUploadContext(block: BlockScope, callSnippet: string): boolean {
  return (
    PHP_FRAMEWORK_UPLOAD_RE.test(block.codeText) ||
    PHP_INPUT_STREAM_RE.test(block.cleanText) ||
    PHP_VAR_UPLOAD_RE.test(block.codeText) ||
    PHP_VAR_UPLOAD_RE.test(callSnippet)
  );
}

function phpExprUsesEntry(expr: string, nameVars: Set<string>, pathVars: Set<string>): boolean {
  if (PHP_BASENAME_RE.test(expr)) return false;
  const trimmed = expr.trim();
  if (pathVars.has(trimmed)) return true;
  if (PHP_ENTRY_SOURCE_RE.test(expr)) return true;
  return exprMentionsAnyVar(expr, nameVars, true);
}

function collectPhpTaintedVars(blockClean: string): { nameVars: Set<string>; pathVars: Set<string> } {
  const nameVars = new Set<string>();
  const pathVars = new Set<string>();
  const assignRe = /(\$[A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
  for (const m of blockClean.matchAll(assignRe)) {
    const lhs = m[1];
    const rhs = m[2];
    if (PHP_BASENAME_RE.test(rhs)) {
      nameVars.delete(lhs);
      pathVars.delete(lhs);
      continue;
    }
    if (PHP_ENTRY_SOURCE_RE.test(rhs)) {
      nameVars.add(lhs);
      continue;
    }
    if (phpExprUsesEntry(rhs, nameVars, pathVars)) {
      pathVars.add(lhs);
    }
  }
  return { nameVars, pathVars };
}

function scanPhp(prep: Preprocessed): ZipSlipMatch[] {
  const { clean, codeOnly, lineStarts } = prep;
  const braceBlocks = parseBraceBlocks(codeOnly, lineStarts);
  const matches: ZipSlipMatch[] = [];

  // 1. `$zip->extractTo($dest)` / `$phar->extractTo($dest)`
  const extractToRe = /->\s*extractTo\s*\(/gi;
  for (const m of codeOnly.matchAll(extractToRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args } = extractBalancedArgs(clean, codeOnly, openIdx);
    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasPhpGuard(block)) continue;
    const isHigh = isPhpUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "php-zip-slip", line, isHigh);
  }

  // 2. Manual extraction: `file_put_contents`, `fopen` (write modes), `copy`
  const manualRe = /\b(file_put_contents|fopen|copy)\s*\(/gi;
  for (const m of codeOnly.matchAll(manualRe)) {
    const fn = m[1].toLowerCase();
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    const parts = splitTopLevelArgs(args, codeArgs);
    if (fn === "copy" && parts.length < 2) continue;
    if (parts.length === 0) continue;
    if (fn === "fopen" && parts.length >= 2) {
      // Skip strictly read-only fopen($path, 'r' / 'rb' / 'rt').
      if (/^["']r[bt]?["']$/i.test(parts[1].trim())) continue;
    }
    const targetExpr = fn === "copy" ? parts[1] : parts[0];

    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasPhpGuard(block)) continue;
    const { nameVars, pathVars } = collectPhpTaintedVars(block.cleanText);
    if (!phpExprUsesEntry(targetExpr, nameVars, pathVars)) continue;

    const isHigh = isPhpUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "php-zip-slip", line, isHigh);
  }

  return matches;
}

// ---------------------------------------------------------------------------
// C# detection + .NET .csproj TargetFramework inspection
// ---------------------------------------------------------------------------

const CS_GUARD_FULLPATH_RE = /\bPath\.GetFullPath\s*\(/;
const CS_GUARD_STARTSWITH_RE = /\.\s*StartsWith\s*\(/;
const CS_GET_FILENAME_RE = /\bPath\.GetFileName\s*\(/;
const CS_FULLNAME_RE = /\.\s*FullName\b/;
const CS_STRING_LITERAL_RE = /^(?:@?"[^"]*"|"""[\s\S]*""")$/;
const CS_ARCHIVE_CONTEXT_RE =
  /\b(?:ZipArchive|ZipArchiveEntry|ZipFile|ZipFileExtensions|System\.IO\.Compression|SharpCompress|ICSharpCode\.SharpZipLib|TarReader|TarEntry|ZipInputStream|ZipEntry)\b|\.\s*(?:Entries|ExtractToFile|ExtractToDirectory)\b/;
const CS_FILESTREAM_READONLY_RE = /\b(?:FileMode\s*\.\s*Open|FileAccess\s*\.\s*Read)\b/;
const CS_FILEACCESS_WRITE_RE = /\bFileAccess\s*\.\s*(?:Write|ReadWrite)\b/;

const CS_FRAMEWORK_UPLOAD_RE =
  /\b(?:IFormFile(?:Collection)?|Request\.Form\.Files|HttpContext\.Request|Request\.Body|MultipartFormDataContent|HttpPostedFileBase)\b|\[\s*(?:HttpPost|HttpPut|FromForm)\b|\.OpenReadStream\s*\(/;
const CS_VAR_UPLOAD_RE =
  /\b(?:upload(?:ed)?(?:_?(?:file|archive|zip|stream|path))?|user_?(?:file|archive|zip|upload)|req(?:uest)?_?(?:file|archive|zip|stream))\b/i;

const LEGACY_DOTNET_TFM_RE =
  /^(?:net[1-4]\d{1,2}(?:-(?:client|full))?$|net[1-4]\.\d+(?:-(?:client|full))?$|netcoreapp[\d.]+$|net[567]\.0(?:-|$))/i;
const TFM_TAG_RE = /<TargetFrameworks?\b[^>]*>([^<]+)<\/TargetFrameworks?>/gi;

function isLegacyDotnetProject(options?: ZipSlipScanOptions): boolean {
  if (!options?.filePath) return false;
  const cache = options.csprojCache ?? new Map<string, boolean>();
  const startDir = dirname(resolve(options.filePath));
  const stopDir = options.scanRoot ? resolve(options.scanRoot) : startDir;

  const visited: string[] = [];
  let cur = startDir;
  while (true) {
    const cached = cache.get(cur);
    if (cached !== undefined) {
      for (const d of visited) cache.set(d, cached);
      return cached;
    }
    visited.push(cur);

    let entries: string[];
    try {
      entries = readdirSync(cur);
    } catch {
      entries = [];
    }

    const projectFiles = entries.filter(
      (name) => name.toLowerCase().endsWith(".csproj") || name.toLowerCase() === "directory.build.props",
    );

    let sawTfm = false;
    let hasLegacy = false;
    for (const proj of projectFiles) {
      let xml: string;
      try {
        xml = readFileSync(join(cur, proj), "utf8").replace(/<!--[\s\S]*?-->/g, "");
      } catch {
        continue;
      }
      for (const m of xml.matchAll(TFM_TAG_RE)) {
        const tfms = m[1]
          .split(";")
          .map((t) => t.trim())
          .filter(Boolean);
        for (const tfm of tfms) {
          sawTfm = true;
          if (LEGACY_DOTNET_TFM_RE.test(tfm)) hasLegacy = true;
        }
      }
    }

    if (sawTfm) {
      for (const d of visited) cache.set(d, hasLegacy);
      return hasLegacy;
    }

    if (cur === stopDir) break;
    const parent = dirname(cur);
    if (parent === cur) break;
    const relToRoot = relative(stopDir, parent);
    if (relToRoot.startsWith("..") || isAbsolute(relToRoot)) break;
    cur = parent;
  }

  for (const d of visited) cache.set(d, false);
  return false;
}

function hasCsharpGuard(block: BlockScope): boolean {
  return CS_GUARD_FULLPATH_RE.test(block.codeText) && CS_GUARD_STARTSWITH_RE.test(block.codeText);
}

function isCsharpUploadContext(block: BlockScope, callSnippet: string): boolean {
  return (
    CS_FRAMEWORK_UPLOAD_RE.test(block.codeText) ||
    CS_VAR_UPLOAD_RE.test(block.codeText) ||
    CS_VAR_UPLOAD_RE.test(callSnippet)
  );
}

function collectCsharpVars(blockClean: string): {
  fullNameVars: Set<string>;
  taintedPathVars: Set<string>;
  safeFileNameVars: Set<string>;
} {
  const fullNameVars = new Set<string>();
  const taintedPathVars = new Set<string>();
  const safeFileNameVars = new Set<string>();

  const assignRe = /(?:^|[;{\n])\s*(?:(?:var|string\??)\s+)?([A-Za-z_]\w*)\s*(?<![!=<>])=(?![=>])\s*([^;\n]+)/g;
  for (const m of blockClean.matchAll(assignRe)) {
    const lhs = m[1];
    const rhs = m[2];
    if (CS_GET_FILENAME_RE.test(rhs)) {
      safeFileNameVars.add(lhs);
      fullNameVars.delete(lhs);
      taintedPathVars.delete(lhs);
      continue;
    }
    if (exprMentionsAnyVar(rhs, safeFileNameVars) && !CS_FULLNAME_RE.test(rhs)) {
      safeFileNameVars.add(lhs);
      continue;
    }
    if (CS_FULLNAME_RE.test(rhs)) {
      if (/\bPath\.(?:Combine|Join)\s*\(|\+|\$"/.test(rhs)) {
        taintedPathVars.add(lhs);
      } else {
        fullNameVars.add(lhs);
      }
      continue;
    }
    if (exprMentionsAnyVar(rhs, fullNameVars)) {
      taintedPathVars.add(lhs);
    }
  }
  return { fullNameVars, taintedPathVars, safeFileNameVars };
}

function csharpExprUsesFullName(
  expr: string,
  fullNameVars: Set<string>,
  taintedPathVars: Set<string>,
): boolean {
  if (CS_GET_FILENAME_RE.test(expr)) return false;
  const trimmed = expr.trim();
  if (taintedPathVars.has(trimmed) || fullNameVars.has(trimmed)) return true;
  if (CS_FULLNAME_RE.test(expr)) return true;
  return exprMentionsAnyVar(expr, fullNameVars);
}

function scanCsharp(prep: Preprocessed, options?: ZipSlipScanOptions): ZipSlipMatch[] {
  const { clean, codeOnly, lineStarts } = prep;
  const braceBlocks = parseBraceBlocks(codeOnly, lineStarts);
  const matches: ZipSlipMatch[] = [];

  // 1. `.ExtractToFile(destPath, ...)`
  const extractFileRe = /\.\s*ExtractToFile\s*\(/g;
  for (const m of codeOnly.matchAll(extractFileRe)) {
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
    const parts = splitTopLevelArgs(args, codeArgs);
    if (parts.length === 0) continue;
    const targetExpr = parts[0].trim();

    if (CS_GET_FILENAME_RE.test(targetExpr)) continue;
    if (CS_STRING_LITERAL_RE.test(targetExpr)) continue;

    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasCsharpGuard(block)) continue;

    const { safeFileNameVars } = collectCsharpVars(block.cleanText);
    if (safeFileNameVars.has(targetExpr)) continue;
    // Also safe when targetExpr combines with a var already sanitized via Path.GetFileName.
    if (!CS_FULLNAME_RE.test(targetExpr) && exprMentionsAnyVar(targetExpr, safeFileNameVars)) {
      continue;
    }

    const isHigh = isCsharpUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "csharp-zip-slip", line, isHigh);
  }

  // 2. Manual extraction: `File.WriteAllBytes`, `File.WriteAllText`, `File.Create`, `File.OpenWrite`, `new FileStream`
  //    Require archive context in the file so ordinary `FileInfo.FullName` / `DirectoryInfo.FullName` is not flagged.
  if (CS_ARCHIVE_CONTEXT_RE.test(codeOnly)) {
    const manualRe =
      /(?:\bFile\.(?:WriteAllBytes(?:Async)?|WriteAllText(?:Async)?|Create|OpenWrite)|\bnew\s+FileStream)\s*\(/g;
    for (const m of codeOnly.matchAll(manualRe)) {
      const offset = m.index ?? 0;
      const openIdx = offset + m[0].length - 1;
      const { args, codeArgs } = extractBalancedArgs(clean, codeOnly, openIdx);
      const parts = splitTopLevelArgs(args, codeArgs);
      if (parts.length === 0) continue;
      if (
        /\bnew\s+FileStream\b/.test(m[0]) &&
        CS_FILESTREAM_READONLY_RE.test(codeArgs) &&
        !CS_FILEACCESS_WRITE_RE.test(codeArgs)
      ) {
        continue;
      }
      const targetExpr = parts[0].trim();

      const line = offsetToLine(lineStarts, offset);
      const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
      if (hasCsharpGuard(block)) continue;

      const { fullNameVars, taintedPathVars } = collectCsharpVars(block.cleanText);
      if (!csharpExprUsesFullName(targetExpr, fullNameVars, taintedPathVars)) continue;

      const isHigh = isCsharpUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
      pushMatch(matches, "csharp-zip-slip", line, isHigh);
    }
  }

  // 3. `ZipFile.ExtractToDirectory(...)` ONLY when project explicitly targets < .NET 8
  const extractDirRe = /\bZipFile\.ExtractToDirectory\s*\(/g;
  for (const m of codeOnly.matchAll(extractDirRe)) {
    if (!isLegacyDotnetProject(options)) break;
    const offset = m.index ?? 0;
    const openIdx = offset + m[0].length - 1;
    const { args } = extractBalancedArgs(clean, codeOnly, openIdx);
    const line = offsetToLine(lineStarts, offset);
    const block = getBraceBlock(prep, braceBlocks, offset, line - 1);
    if (hasCsharpGuard(block)) continue;

    const isHigh = isCsharpUploadContext(block, codeOnly.slice(offset, openIdx + 1 + args.length));
    pushMatch(matches, "csharp-zip-slip", line, isHigh);
  }

  return matches;
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Scan source content for Zip Slip vulnerabilities in Python, JS/TS, PHP, and C#. */
export function scanZipSlip(
  content: string,
  lang: string,
  options?: ZipSlipScanOptions,
): ZipSlipMatch[] {
  if (
    lang !== "python" &&
    lang !== "javascript" &&
    lang !== "typescript" &&
    lang !== "php" &&
    lang !== "csharp"
  ) {
    return [];
  }

  const prep = preprocessSource(content, lang);
  let raw: ZipSlipMatch[];
  if (lang === "python") {
    raw = scanPython(prep);
  } else if (lang === "javascript" || lang === "typescript") {
    raw = scanJsTs(prep);
  } else if (lang === "php") {
    raw = scanPhp(prep);
  } else {
    raw = scanCsharp(prep, options);
  }

  // Deduplicate by (ruleId, line), keeping the highest severity if multiple patterns hit the same line.
  const byKey = new Map<string, ZipSlipMatch>();
  for (const match of raw) {
    const key = `${match.ruleId}:${match.line}`;
    const existing = byKey.get(key);
    if (!existing || (existing.severity === "moderate" && match.severity === "high")) {
      byKey.set(key, match);
    }
  }
  return [...byKey.values()].sort((a, b) => a.line - b.line);
}
