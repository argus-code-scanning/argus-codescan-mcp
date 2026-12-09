import { afterEach, describe, expect, it, vi } from "vitest";
import { buildReport, formatJunit, printScanReport } from "../src/scanners/report.js";
import type { ScanReport } from "../src/scanners/types.js";

interface XmlNode {
  tag: string;
  attrs: Record<string, string>;
  children: XmlNode[];
  text: string;
}

function unescapeXml(value: string): string {
  return value.replace(/&(lt|gt|amp|quot|apos);/g, (_, entity: string) => {
    switch (entity) {
      case "lt":
        return "<";
      case "gt":
        return ">";
      case "amp":
        return "&";
      case "quot":
        return '"';
      case "apos":
        return "'";
      default:
        throw new Error(`Unexpected entity: &${entity};`);
    }
  });
}

function parseXml(xml: string): XmlNode {
  const trimmed = xml.trim();
  if (!trimmed.startsWith("<?xml")) {
    throw new Error("Missing XML declaration");
  }
  const body = trimmed.replace(/^<\?xml[^?]*\?>\s*/, "");
  const stack: XmlNode[] = [];
  let root: XmlNode | null = null;
  let pos = 0;

  while (pos < body.length) {
    const lt = body.indexOf("<", pos);
    if (lt === -1) break;
    if (lt > pos) {
      const rawText = body.slice(pos, lt);
      if (rawText.includes("]]>")) {
        throw new Error("Unescaped ]]> in XML text");
      }
      if (/&(?!lt;|gt;|amp;|quot;|apos;)/.test(rawText)) {
        throw new Error(`Unescaped & in XML text: ${rawText}`);
      }
      if (stack.length > 0 && rawText.trim().length > 0) {
        stack[stack.length - 1].text += unescapeXml(rawText);
      }
    }

    const gt = body.indexOf(">", lt + 1);
    if (gt === -1) throw new Error("Unclosed XML tag");
    const tagContent = body.slice(lt + 1, gt).trim();

    if (tagContent.startsWith("/")) {
      const closeTag = tagContent.slice(1).trim();
      const top = stack.pop();
      if (!top || top.tag !== closeTag) {
        throw new Error(`Mismatched closing tag </${closeTag}>`);
      }
    } else {
      const selfClosing = tagContent.endsWith("/");
      const inner = selfClosing ? tagContent.slice(0, -1).trim() : tagContent;
      const spaceIdx = inner.search(/\s/);
      const tag = spaceIdx === -1 ? inner : inner.slice(0, spaceIdx);
      const attrStr = spaceIdx === -1 ? "" : inner.slice(spaceIdx + 1);
      const attrs: Record<string, string> = {};

      const attrRe = /([A-Za-z_][\w:.-]*)="([^"]*)"/g;
      let match: RegExpExecArray | null;
      while ((match = attrRe.exec(attrStr)) !== null) {
        const rawAttr = match[2];
        if (rawAttr.includes("<") || rawAttr.includes("]]>")) {
          throw new Error(`Unescaped special chars in attribute ${match[1]}`);
        }
        if (/&(?!lt;|gt;|amp;|quot;|apos;)/.test(rawAttr)) {
          throw new Error(`Unescaped & in attribute ${match[1]}`);
        }
        attrs[match[1]] = unescapeXml(rawAttr);
      }

      const node: XmlNode = { tag, attrs, children: [], text: "" };
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(node);
      } else {
        root = node;
      }
      if (!selfClosing) {
        stack.push(node);
      }
    }
    pos = gt + 1;
  }

  if (stack.length !== 0 || !root) {
    throw new Error("Malformed XML document");
  }
  return root;
}

function sampleReport(): ScanReport {
  return buildReport("/repo", "all", [
    {
      tool: "argus-languages",
      scanType: "sast",
      target: "/repo",
      findings: [
        {
          title: "SQL Injection",
          severity: "high",
          tool: "argus-languages",
          file: "src/db.ts",
          line: 12,
          ruleId: "ts.sql-injection",
          fix: "Use parameterized queries.",
        },
        {
          title: "Console log left in code",
          severity: "low",
          tool: "argus-languages",
          file: "src/app.ts",
          line: 5,
          ruleId: "ts.console-log",
          description: "Remove debug logging.",
        },
      ],
      errors: [],
    },
    {
      tool: "osv",
      scanType: "sca",
      target: "/repo",
      findings: [
        {
          title: "Prototype pollution",
          severity: "critical",
          tool: "osv",
          file: "package-lock.json",
          line: 1,
          ruleId: "GHSA-1234",
          fix: "Upgrade package to >= 2.0.0",
        },
      ],
      errors: [],
    },
    {
      tool: "gitleaks",
      scanType: "secrets",
      target: "/repo",
      findings: [],
      errors: [],
    },
  ]);
}

afterEach(() => vi.restoreAllMocks());

describe("JUnit XML formatter", () => {
  it("creates one testsuite per tool and marks below-threshold findings as skipped", () => {
    const xml = formatJunit(sampleReport(), "high");
    const root = parseXml(xml);

    expect(root.tag).toBe("testsuites");
    expect(root.attrs).toEqual({ tests: "3", failures: "2", skipped: "1" });
    expect(root.children.map((c) => c.attrs.name)).toEqual([
      "argus-languages",
      "osv",
      "gitleaks",
    ]);

    const [langSuite, osvSuite, gitleaksSuite] = root.children;
    expect(langSuite.attrs).toEqual({
      name: "argus-languages",
      tests: "2",
      failures: "1",
      skipped: "1",
    });
    expect(osvSuite.attrs).toEqual({ name: "osv", tests: "1", failures: "1", skipped: "0" });
    expect(gitleaksSuite.attrs).toEqual({
      name: "gitleaks",
      tests: "0",
      failures: "0",
      skipped: "0",
    });

    const highCase = langSuite.children[0];
    expect(highCase.attrs.name).toBe("ts.sql-injection src/db.ts:12");
    expect(highCase.children[0].tag).toBe("failure");
    expect(highCase.children[0].attrs.message).toBe("SQL Injection");
    expect(highCase.children[0].text).toBe("Use parameterized queries.");

    const lowCase = langSuite.children[1];
    expect(lowCase.attrs.name).toBe("ts.console-log src/app.ts:5");
    expect(lowCase.children[0].tag).toBe("skipped");
  });

  it("escapes <, &, and ]]> in titles, paths, and fix guidance", () => {
    const report = buildReport("/repo", "sast", [
      {
        tool: "argus-languages",
        scanType: "sast",
        target: "/repo",
        findings: [
          {
            title: "XSS <script> & ]]> payload",
            severity: "high",
            tool: "argus-languages",
            file: "src/a&b<1>.ts",
            line: 9,
            ruleId: "ts.xss",
            fix: "Escape <, &, and ]]> before rendering.",
          },
        ],
        errors: [],
      },
    ]);

    const xml = formatJunit(report, "high");
    expect(xml).not.toContain("]]>");
    const root = parseXml(xml);
    const tc = root.children[0].children[0];
    expect(tc.attrs.name).toBe("ts.xss src/a&b<1>.ts:9");
    expect(tc.children[0].attrs.message).toBe("XSS <script> & ]]> payload");
    expect(tc.children[0].text).toBe("Escape <, &, and ]]> before rendering.");
  });

  it("prints valid JUnit XML via printScanReport", () => {
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});
    vi.spyOn(console, "error").mockImplementation(() => {});

    const code = printScanReport(sampleReport(), "junit", "high", { writeCsv: false });
    expect(code).toBe(1);
    expect(logSpy).toHaveBeenCalledTimes(1);

    const root = parseXml(String(logSpy.mock.calls[0][0]));
    expect(root.tag).toBe("testsuites");
    expect(root.attrs.failures).toBe("2");
    expect(root.attrs.skipped).toBe("1");
  });

  it("treats all findings as failures when failOn is never", () => {
    const root = parseXml(formatJunit(sampleReport(), "never"));
    expect(root.attrs).toEqual({ tests: "3", failures: "3", skipped: "0" });
    const tags = root.children.flatMap((suite) => suite.children.map((tc) => tc.children[0].tag));
    expect(tags).toEqual(["failure", "failure", "failure"]);
  });

  it("marks acceptedRisk and low-confidence findings as skipped unless includeLowConfidence is set", () => {
    const report = buildReport("/repo", "sast", [
      {
        tool: "argus-languages",
        scanType: "sast",
        target: "/repo",
        findings: [
          {
            title: "Accepted risk finding",
            severity: "high",
            tool: "argus-languages",
            file: "src/a.ts",
            line: 1,
            ruleId: "ts.risk",
            acceptedRisk: { id: "AR-1", reason: "Mitigated", expires: "2099-01-01" },
          },
          {
            title: "Low-confidence SQLi",
            severity: "high",
            tool: "argus-languages",
            file: "src/b.ts",
            line: 2,
            ruleId: "ts.sqli",
            confidence: "low",
          },
        ],
        errors: [],
      },
    ]);

    const defaultRoot = parseXml(formatJunit(report, "high"));
    expect(defaultRoot.attrs).toEqual({ tests: "2", failures: "0", skipped: "2" });
    const [riskCase, lowConfCase] = defaultRoot.children[0].children;
    expect(riskCase.children[0].tag).toBe("skipped");
    expect(riskCase.children[0].attrs.message.toLowerCase()).toContain("accepted risk");
    expect(lowConfCase.children[0].tag).toBe("skipped");
    expect(lowConfCase.children[0].attrs.message.toLowerCase()).toContain("low-confidence");

    const includedRoot = parseXml(formatJunit(report, "high", true));
    expect(includedRoot.attrs).toEqual({ tests: "2", failures: "1", skipped: "1" });
    const [incRisk, incLowConf] = includedRoot.children[0].children;
    expect(incRisk.children[0].tag).toBe("skipped");
    expect(incLowConf.children[0].tag).toBe("failure");
  });
});
