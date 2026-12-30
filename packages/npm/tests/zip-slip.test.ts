import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";
import type { Finding } from "../src/scanners/types.js";

const ZIP_SLIP_RULES = new Set([
  "python-zip-slip",
  "js-zip-slip",
  "php-zip-slip",
  "csharp-zip-slip",
]);

let root: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "argus-zip-slip-"));
});

afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
});

async function put(rel: string, content: string): Promise<string> {
  const full = join(root, rel);
  await mkdir(dirname(full), { recursive: true });
  await writeFile(full, content, "utf8");
  return full;
}

async function scanZipSlipFindings(target = root): Promise<Finding[]> {
  const result = await runNativeSast(target);
  return result.findings.filter((f) => f.ruleId && ZIP_SLIP_RULES.has(f.ruleId));
}

describe("Python zip slip (python-zip-slip)", () => {
  it("flags tarfile.open(upload).extractall(dest) as high severity", async () => {
    await put("app.py", "import tarfile\ntarfile.open(upload).extractall(dest)\n");
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: "python-zip-slip",
      title: "Unsafe archive extraction (Zip Slip)",
      severity: "high",
      confidence: "high",
      line: 2,
      description: "Language: python",
    });
    expect(findings[0].fix).toContain("filter='data'");
  });

  it("flags zipfile.ZipFile(f).extractall(dest) without upload context as moderate", async () => {
    await put("local.py", "import zipfile\nzipfile.ZipFile(f).extractall(dest)\n");
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      ruleId: "python-zip-slip",
      severity: "moderate",
      confidence: "medium",
      line: 2,
    });
  });

  it("flags tarfile filter='fully_trusted', filter=None, and filter=tarfile.fully_trusted_filter", async () => {
    await put(
      "filters.py",
      [
        "import tarfile",
        "def a(path, dest):",
        '    with tarfile.open(path) as tf:',
        '        tf.extractall(dest, filter="fully_trusted")',
        "def b(path, dest):",
        "    with tarfile.open(path) as tf:",
        "        tf.extractall(dest, filter=None)",
        "def c(path, dest):",
        "    with tarfile.open(path) as tf:",
        "        tf.extractall(dest, filter=tarfile.fully_trusted_filter)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([4, 7, 10]);
    expect(findings.every((f) => f.severity === "moderate")).toBe(true);
  });

  it("does not flag tarfile with safe filter (including multiline and extraction_filter)", async () => {
    await put(
      "safe_tar.py",
      [
        "import tarfile",
        "import shutil",
        "def f1(upload, dest):",
        '    tarfile.open(upload).extractall(dest, filter="data")',
        "def f2(upload, dest):",
        "    with tarfile.open(upload) as tf:",
        "        tf.extractall(",
        "            dest,",
        "            filter='tar',",
        "        )",
        "def f3(upload, dest):",
        "    with tarfile.open(upload) as tf:",
        "        tf.extraction_filter = tarfile.data_filter",
        "        tf.extractall(dest)",
        "def f4(upload, dest):",
        '    shutil.unpack_archive(upload, dest, filter="data")',
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
  });

  it("flags unsafe extraction_filter='fully_trusted' and commented-out filter='data'", async () => {
    await put(
      "tricky_tar.py",
      [
        "import tarfile",
        "def bad_attr(path, dest):",
        "    with tarfile.open(path) as tf:",
        '        tf.extraction_filter = "fully_trusted"',
        "        tf.extractall(dest)",
        "def commented_filter(path, dest):",
        "    with tarfile.open(path) as tf:",
        "        tf.extractall(",
        "            dest,",
        '            # filter="data",',
        "        )",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([5, 8]);
  });

  it("elevates severity to high for request/upload cues and decorators", async () => {
    await put(
      "routes.py",
      [
        "import zipfile",
        "import shutil",
        "@app.post('/import')",
        "def import_zip(dest):",
        "    f = request.files['archive']",
        "    with zipfile.ZipFile(f) as zf:",
        "        zf.extractall(dest)",
        "",
        "def import_fastapi(file: UploadFile, dest: str):",
        "    shutil.unpack_archive(file.filename, dest)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.severity === "high" && f.confidence === "high")).toBe(true);
  });

  it("respects same-block guards and isolates adjacent functions", async () => {
    await put(
      "guards.py",
      [
        "import zipfile",
        "import os",
        "",
        "def safe_guarded(upload, dest):",
        "    with zipfile.ZipFile(upload) as zf:",
        "        base = os.path.realpath(dest)",
        "        for m in zf.infolist():",
        "            target = os.path.realpath(os.path.join(dest, m.filename))",
        "            if not target.startswith(base + os.sep):",
        "                raise ValueError('traversal')",
        "        zf.extractall(dest)",
        "",
        "def unrelated_unguarded(archive, dest):",
        "    with zipfile.ZipFile(archive) as zf:",
        "        zf.extractall(dest)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([15]);
  });

  it("does not leak guard across adjacent defs without a blank line while still supporting multiline decorators", async () => {
    await put(
      "adjacent_defs.py",
      [
        "import os, zipfile",
        "@app.post('/safe')",
        "def safe(zf, dest):",
        "    p = os.path.realpath(os.path.join(dest, 'a'))",
        "    assert p.startswith(os.path.realpath(dest) + os.sep)",
        "def unsafe(zf, dest):",
        "    zf.extractall(dest)",
        "@app.route(",
        "    '/upload',",
        "    methods=['POST'],",
        ")",
        "def decorated_upload(zf, dest):",
        "    zf.extractall(dest)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity }))).toEqual([
      { line: 7, severity: "moderate" },
      { line: 13, severity: "high" },
    ]);
  });

  it("does not leak guard from a preceding def with no blank line into top-level extraction", async () => {
    await put(
      "adjacent.py",
      [
        "import os, tarfile",
        "def safe_helper(dest, name):",
        "    p = os.path.realpath(os.path.join(dest, name))",
        "    assert p.startswith(os.path.realpath(dest) + os.sep)",
        "tarfile.open(local_archive).extractall(dest)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 5, severity: "moderate" });
  });

  it("does not flag BeautifulSoup tag.extract(), comments, or docstrings", async () => {
    await put(
      "benign.py",
      [
        '"""',
        "Example usage: tarfile.open(upload).extractall(dest)",
        '"""',
        "# zipfile.ZipFile(f).extractall(dest)",
        "def clean_html(soup):",
        "    for tag in soup.find_all('script'):",
        "        tag.extract()",
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
  });

  it("does not flag unrelated .extract() receivers even when tarfile/zipfile are imported, but flags known/allowlisted receivers", async () => {
    await put(
      "extract_receivers.py",
      [
        "import tarfile",
        "import zipfile",
        "",
        "def safe_unrelated(el, extractor, soup, key):",
        '    el.extract("foo")',
        "    extractor.extract(key)",
        '    soup.extract("a")',
        "",
        "def bad_opened(path, member, dest):",
        "    with tarfile.open(path) as custom:",
        "        custom.extract(member, dest)",
        "    with zipfile.ZipFile(path) as custom_zip:",
        "        custom_zip.extract(member, dest)",
        "",
        "def bad_allowlisted(tf, zf, member, dest):",
        "    tf.extract(member, dest)",
        "    zf.extract(member, dest)",
        '    tf.extract(member, dest, filter="data")',
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([11, 13, 16, 17]);
    expect(findings.every((f) => f.ruleId === "python-zip-slip" && f.severity === "moderate")).toBe(true);
  });

});

describe("JS/TS zip slip (js-zip-slip)", () => {
  it("flags AdmZip extractAllTo", async () => {
    await put("adm.js", "new AdmZip(file).extractAllTo(dest, true);\n");
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ ruleId: "js-zip-slip", severity: "moderate" });
  });

  it("assigns high severity for Express/Multer/NestJS/upload cues", async () => {
    await put(
      "upload.ts",
      [
        "import AdmZip from 'adm-zip';",
        "",
        "app.post('/upload', (req, res) => {",
        "  const zip = new AdmZip(req.file.path);",
        "  zip.extractAllTo(dest, true);",
        "});",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, confidence: f.confidence }))).toEqual([
      { line: 5, severity: "high", confidence: "high" },
    ]);
  });

  it("flags destructured unzipper Extract", async () => {
    await put(
      "destructured.js",
      [
        "const { Extract } = require('unzipper');",
        "function a(stream, dest) {",
        "  stream.pipe(Extract({ path: dest }));",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, ruleId: f.ruleId, severity: f.severity }))).toEqual([
      { line: 3, ruleId: "js-zip-slip", severity: "moderate" },
    ]);
  });

  it("flags unzipper.Extract and tar.x with preservePaths: true, but not plain tar.x, string-literal preservePaths, or extract-zip", async () => {
    await put(
      "streams.js",
      [
        "fs.createReadStream(archive).pipe(unzipper.Extract({ path: dest }));",
        "tar.x({ file: uploadFile, cwd: dest, preservePaths: true });",
        "tar.x({ file: uploadFile, cwd: dest });",
        "tar.extract({ file: uploadFile, cwd: dest, preservePaths: false });",
        'tar.x({ file: uploadFile, cwd: dest, note: "preservePaths: true" });',
        "tar.extract({ file: uploadFile, cwd: dest, note: 'preservePaths: true' });",
        "await extract(uploadFile, { dir: dest });",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity }))).toEqual([
      { line: 1, severity: "moderate" },
      { line: 2, severity: "high" },
    ]);
  });

  it("does not flag same-block guards or path.basename, and isolates sibling class methods", async () => {
    await put(
      "service.ts",
      [
        "class ArchiveService {",
        "  safeExtract(zip: AdmZip, dest: string) {",
        "    const base = path.resolve(dest);",
        "    for (const e of zip.getEntries()) {",
        "      const out = path.resolve(dest, e.entryName);",
        "      if (!out.startsWith(base + path.sep)) throw new Error('Zip Slip');",
        "      fs.writeFileSync(out, e.getData());",
        "    }",
        "  }",
        "",
        "  safeBasename(zip: AdmZip, dest: string) {",
        "    for (const e of zip.getEntries()) {",
        "      fs.writeFileSync(path.join(dest, path.basename(e.entryName)), e.getData());",
        "    }",
        "  }",
        "",
        "  unsafeExtract(file: string, dest: string) {",
        "    new AdmZip(file).extractAllTo(dest, true);",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(18);
    expect(findings[0].severity).toBe("moderate");
  });

  it("does not leak guards between sibling route handlers inside a router factory", async () => {
    await put(
      "router.js",
      [
        "export function registerRoutes(app, dest) {",
        "  app.post('/safe', (req, res) => {",
        "    const zip = new AdmZip(req.file.path);",
        "    const base = path.resolve(dest);",
        "    zip.getEntries().forEach((e) => {",
        "      const out = path.resolve(dest, e.entryName);",
        "      if (!out.startsWith(base + path.sep)) return;",
        "      fs.writeFileSync(out, e.getData());",
        "    });",
        "  });",
        "  app.post('/unsafe', (req, res) => {",
        "    new AdmZip(req.file.path).extractAllTo(dest, true);",
        "  });",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 12, severity: "high", confidence: "high" });
  });

  it("does not allow Promise.resolve() or require.resolve() to satisfy JS guard", async () => {
    await put(
      "promise_resolve.js",
      [
        "async function extract(file, dest, url) {",
        "  await Promise.resolve();",
        "  const mod = require.resolve('adm-zip');",
        "  if (url.startsWith('https://')) {",
        "    new AdmZip(file).extractAllTo(dest, true);",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({ line: 5, ruleId: "js-zip-slip", severity: "moderate" });
  });

  it("ignores JS comments and string literals", async () => {
    await put(
      "comments.js",
      [
        "// new AdmZip(upload).extractAllTo(dest, true);",
        "/* zip.entries().forEach(e => fs.writeFileSync(path.join(dest, e.entryName), e.getData())); */",
        'const sample = "new AdmZip(upload).extractAllTo(dest, true)";',
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
  });
});

describe("PHP zip slip (php-zip-slip)", () => {
  it("flags $zip->extractTo($dest) and distinguishes $_FILES upload context", async () => {
    await put(
      "extract.php",
      [
        "<?php",
        "function localExtract($zip, $dest) {",
        "    $zip->extractTo($dest);",
        "}",
        "",
        "function uploadExtract($dest) {",
        "    $zip = new ZipArchive();",
        "    $zip->open($_FILES['archive']['tmp_name']);",
        "    $zip->extractTo($dest);",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, ruleId: f.ruleId }))).toEqual([
      { line: 3, severity: "moderate", ruleId: "php-zip-slip" },
      { line: 9, severity: "high", ruleId: "php-zip-slip" },
    ]);
  });

  it("does not flag $zip->extractTo($dest) guarded by same-block realpath prefix check and flags case-insensitive ExtractTo", async () => {
    await put(
      "safe_and_case.php",
      [
        "<?php",
        "function safeExtractStrStarts($zip, $dest) {",
        "    $realDest = realpath($dest);",
        "    $target = realpath($dest . '/' . $zip->getNameIndex(0));",
        "    if (!str_starts_with($target, $realDest . DIRECTORY_SEPARATOR)) {",
        "        throw new RuntimeException('Zip Slip');",
        "    }",
        "    $zip->extractTo($dest);",
        "}",
        "",
        "function safeExtractStrpos($zip, $dest) {",
        "    if (strpos(realpath($target), realpath($dest)) !== 0) { return; }",
        "    $zip->extractTo($dest);",
        "}",
        "",
        "function unsafeCase($dest) {",
        "    $zip = new ZipArchive();",
        "    $zip->open($_FILES['archive']['tmp_name']);",
        "    $zip->ExtractTo($dest);",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, ruleId: f.ruleId }))).toEqual([
      { line: 19, severity: "high", ruleId: "php-zip-slip" },
    ]);
  });

  it("ignores PHP comments", async () => {
    await put(
      "comments.php",
      [
        "<?php",
        "// $zip->extractTo($dest);",
        "# $zip->extractTo($dest);",
        "/* $zip->extractTo($dest); */",
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
  });
});

describe("C# zip slip (csharp-zip-slip)", () => {
  it("flags entry.ExtractToFile(Path.Combine(dest, entry.FullName)) and elevates upload context", async () => {
    await put(
      "ArchiveController.cs",
      [
        "using System.IO;",
        "using System.IO.Compression;",
        "public class ArchiveController {",
        "    public void LocalExtract(ZipArchive archive, string dest) {",
        "        foreach (var entry in archive.Entries) {",
        "            entry.ExtractToFile(Path.Combine(dest, entry.FullName));",
        "        }",
        "    }",
        "",
        "    [HttpPost]",
        "    public void UploadExtract(IFormFile file, string dest) {",
        "        using var archive = new ZipArchive(file.OpenReadStream());",
        "        foreach (var entry in archive.Entries) {",
        "            entry.ExtractToFile(Path.Combine(dest, entry.FullName));",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, ruleId: f.ruleId }))).toEqual([
      { line: 6, severity: "moderate", ruleId: "csharp-zip-slip" },
      { line: 14, severity: "high", ruleId: "csharp-zip-slip" },
    ]);
  });

  it("does not flag same-block Path.GetFullPath + StartsWith guard or Path.GetFileName, and isolates methods", async () => {
    await put(
      "Safe.cs",
      [
        "public class Safe {",
        "    public void Guarded(ZipArchive archive, string dest) {",
        "        var fullDest = Path.GetFullPath(dest);",
        "        foreach (var entry in archive.Entries) {",
        "            var target = Path.GetFullPath(Path.Combine(dest, entry.FullName));",
        "            if (!target.StartsWith(fullDest + Path.DirectorySeparatorChar)) throw new Exception();",
        "            entry.ExtractToFile(target);",
        "        }",
        "    }",
        "",
        "    public void FileNameOnly(ZipArchive archive, string dest) {",
        "        foreach (var entry in archive.Entries) {",
        "            entry.ExtractToFile(Path.Combine(dest, Path.GetFileName(entry.FullName)));",
        "        }",
        "    }",
        "",
        "    public void Unguarded(ZipArchive archive, string dest) {",
        "        foreach (var entry in archive.Entries) {",
        "            entry.ExtractToFile(Path.Combine(dest, entry.FullName));",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(19);
  });

  it("does not flag FileInfo/DirectoryInfo.FullName without archive context", async () => {
    await put(
      "NormalFileOps.cs",
      [
        "using System.IO;",
        "public class NormalFileOps {",
        "    public void WriteOrdinary(FileInfo fi, DirectoryInfo d) {",
        '        File.WriteAllText(fi.FullName, "hi");',
        "        File.WriteAllBytes(fi.FullName, new byte[] { 1 });",
        '        using var created = File.Create(Path.Combine(d.FullName, "a.txt"));',
        "        using var opened = new FileStream(fi.FullName, FileMode.Open);",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
  });

  it("handles ZipFile.ExtractToDirectory based on .csproj TargetFramework (.NET 8+ safe, < .NET 8 flagged)", async () => {
    const cs = "using System.IO.Compression;\nZipFile.ExtractToDirectory(archivePath, dest);\n";

    // No .csproj -> safe by default (.NET 8+)
    await put("no-proj/Extract.cs", cs);

    // .NET 8 -> safe (even with commented-out legacy TFM)
    await put(
      "net8-app/App.csproj",
      "<Project><PropertyGroup><!-- <TargetFramework>net6.0</TargetFramework> --><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>\n",
    );
    await put("net8-app/Services/Extract.cs", cs);

    // .NET 10+ and .NET 9 -> safe (must not match legacy net1-4 pattern)
    await put(
      "net10-app/App.csproj",
      "<Project><PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup></Project>\n",
    );
    await put("net10-app/Extract.cs", cs);
    await put(
      "net10-win/App.csproj",
      "<Project><PropertyGroup><TargetFramework>net10.0-windows</TargetFramework></PropertyGroup></Project>\n",
    );
    await put("net10-win/Extract.cs", cs);
    await put(
      "net9-app/App.csproj",
      "<Project><PropertyGroup><TargetFramework>net9.0</TargetFramework></PropertyGroup></Project>\n",
    );
    await put("net9-app/Extract.cs", cs);

    // .NET 6 -> flagged
    await put(
      "net6-app/App.csproj",
      "<Project><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup></Project>\n",
    );
    await put("net6-app/Services/Extract.cs", cs);

    // Ancestor Directory.Build.props targeting net48 -> flagged
    await put(
      "legacy-suite/Directory.Build.props",
      "<Project><PropertyGroup><TargetFrameworks>net48;net8.0</TargetFrameworks></PropertyGroup></Project>\n",
    );
    await put("legacy-suite/sub/Extract.cs", cs);

    const findings = await scanZipSlipFindings();
    const files = findings.map((f) => (f.file ?? "").replace(/\\/g, "/")).sort();
    expect(files).toEqual([
      "legacy-suite/sub/Extract.cs",
      "net6-app/Services/Extract.cs",
    ]);
  });
});

describe("cross-cutting zip slip controls", () => {
  it("supports inline argus-ignore suppression with reason and hints when reason is missing", async () => {
    await put(
      "ignored.py",
      [
        "import tarfile",
        "# argus-ignore[python-zip-slip]: trusted internal build artifact",
        "tarfile.open(archive).extractall(dest)",
        "tarfile.open(other).extractall(dest)  # argus-ignore[python-zip-slip]",
      ].join("\n") + "\n",
    );
    const result = await runNativeSast(root);
    const findings = result.findings.filter((f) => f.ruleId === "python-zip-slip");
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(4);
    expect(findings[0].description).toContain("argus-ignore");
    expect(result.suppressed).toEqual([
      {
        ruleId: "python-zip-slip",
        file: "ignored.py",
        line: 3,
        reason: "trusted internal build artifact",
      },
    ]);
  });

  it("downgrades severity in test files and skips minified bundles and custom rule runs", async () => {
    await put("tests/test_extract.py", "import tarfile\ntarfile.open(upload).extractall(dest)\n");
    await put("tests/local.test.ts", "new AdmZip(file).extractAllTo(dest, true);\n");
    await put("app.min.js", "new AdmZip(upload).extractAllTo(dest, true);\n");

    const findings = await scanZipSlipFindings();
    const byFile = new Map(findings.map((f) => [(f.file ?? "").replace(/\\/g, "/"), f]));
    expect(byFile.has("app.min.js")).toBe(false);
    expect(byFile.get("tests/test_extract.py")).toMatchObject({
      severity: "moderate",
      context: "test",
    });
    expect(byFile.get("tests/local.test.ts")).toMatchObject({
      severity: "low",
      context: "test",
    });

    // Scoped rule scans (like PII/privacy) must not emit zip-slip findings.
    const scoped = await runNativeSast(root, { rules: [] });
    expect(scoped.findings).toEqual([]);
  });

  it("does not let string literals spoof guards or upload context in any language", async () => {
    await put(
      "str_guard.py",
      [
        "import tarfile",
        "def extract(path, dest):",
        '    hint = "Use os.path.realpath(p).startswith(dest) for request.files"',
        "    tarfile.open(path).extractall(dest)",
      ].join("\n") + "\n",
    );
    await put(
      "str_guard.js",
      [
        "function extract(file, dest) {",
        '  const msg = "Use path.resolve(dest, e).startsWith(dest) for req.file";',
        "  new AdmZip(file).extractAllTo(dest, true);",
        "}",
      ].join("\n") + "\n",
    );
    await put(
      "str_guard.php",
      [
        "<?php",
        "function extractArchive($zip, $dest) {",
        '    $doc = "Validate with realpath($p) and str_starts_with($p, $d) for $_FILES";',
        "    $zip->extractTo($dest);",
        "}",
      ].join("\n") + "\n",
    );
    await put(
      "str_guard.cs",
      [
        "public class Extractor {",
        "    public void Run(ZipArchiveEntry entry, string dest) {",
        '        var note = "Check Path.GetFullPath(p).StartsWith(d) for IFormFile";',
        "        entry.ExtractToFile(Path.Combine(dest, entry.FullName));",
        "    }",
        "}",
      ].join("\n") + "\n",
    );

    const findings = await scanZipSlipFindings();
    const byRule = new Map(findings.map((f) => [f.ruleId, f]));
    expect(findings).toHaveLength(4);
    expect(byRule.get("python-zip-slip")?.severity).toBe("moderate");
    expect(byRule.get("js-zip-slip")?.severity).toBe("moderate");
    expect(byRule.get("php-zip-slip")?.severity).toBe("moderate");
    expect(byRule.get("csharp-zip-slip")?.severity).toBe("moderate");
  });

  it("runs in linear time on pathological inputs without backtracking", async () => {
    const padding = " ".repeat(20_000);
    await put(
      "big.py",
      `import tarfile\n${"x = " + '"a"'.repeat(2000)}\ntarfile.open(${"(".repeat(200)}upload${")".repeat(200)}).extractall(dest${padding})\n`,
    );
    await put("redos.py", `import tarfile\ntarfile.open(upload)${"   \\\n".repeat(40)}x\n`);
    await put(
      "big.js",
      `/* ${"*".repeat(30_000)} */\n${"const a = 'x';\n".repeat(1000)}new AdmZip(upload).extractAllTo(dest, true);\n`,
    );

    const start = performance.now();
    const findings = await scanZipSlipFindings();
    const elapsedMs = performance.now() - start;

    expect(findings.map((f) => f.ruleId).sort()).toEqual(["js-zip-slip", "python-zip-slip"]);
    expect(elapsedMs).toBeLessThan(1500);
  });
});

describe("manual entry-loop zip slip (issue #415)", () => {
  it("flags Python manual open write modes (including r+, r+b, rb+, mode=) and ignores read-only", async () => {
    await put(
      "open_modes.py",
      [
        "import os",
        "import zipfile",
        "",
        "def bad_rplus(archive, dest):",
        "    with zipfile.ZipFile(archive) as zf:",
        "        for m in zf.infolist():",
        "            target = os.path.join(dest, m.filename)",
        '            with open(target, "r+") as f1:',
        "                f1.write('a')",
        '            with open(target, "r+b") as f2:',
        "                f2.write(b'b')",
        '            with open(target, "rb+") as f3:',
        "                f3.write(b'c')",
        '            with open(target, buffering=0, mode="r+b") as f4:',
        "                f4.write(b'd')",
        '            with open(target, "rb") as ro:',
        "                ro.read()",
        "            with open(target) as ro_default:",
        "                ro_default.read()",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, ruleId: f.ruleId, severity: f.severity }))).toEqual([
      { line: 8, ruleId: "python-zip-slip", severity: "moderate" },
      { line: 10, ruleId: "python-zip-slip", severity: "moderate" },
      { line: 12, ruleId: "python-zip-slip", severity: "moderate" },
      { line: 14, ruleId: "python-zip-slip", severity: "moderate" },
    ]);
  });

  it("flags Python upload, pathlib, namelist, typed, f-string, and copyfileobj manual writes", async () => {
    await put(
      "manual_variants.py",
      [
        "import os",
        "import shutil",
        "import tarfile",
        "import zipfile",
        "from pathlib import Path",
        "",
        "def unpack_upload(upload_zip, dest):",
        "    with zipfile.ZipFile(upload_zip) as zf:",
        "        for m in zf.infolist():",
        '            with open(os.path.join(dest, m.filename), "wb") as out:',
        "                out.write(zf.read(m))",
        "",
        "def unpack_pathlib(src, dest):",
        "    with tarfile.open(src) as tf:",
        "        for m in tf.getmembers():",
        "            target = Path(dest) / m.name",
        "            target.write_bytes(tf.extractfile(m).read())",
        '            Path(dest, m.name).write_text("x")',
        '            Path(dest).joinpath(m.name).write_bytes(b"x")',
        '            dest.joinpath(m.name).write_bytes(b"x")',
        '            with Path(dest, m.name).open("wb") as fh:',
        "                fh.write(b'y')",
        "",
        "def unpack_namelist_typed_fstring(src, dest):",
        "    with zipfile.ZipFile(src) as zf:",
        "        for name in zf.namelist():",
        "            target = os.path.join(dest, name)",
        '            with open(target, "wb") as out:',
        "                shutil.copyfileobj(zf.open(name), out)",
        "        for m in zf.infolist():",
        "            typed_target: str = os.path.join(dest, m.filename)",
        '            open(typed_target, "wb")',
        '            fstr_path = f"{dest}/{m.filename}"',
        '            open(fstr_path, "wb")',
        "",
        "def unpack_copyfileobj_nonliteral_mode(src, dest, mode):",
        "    with zipfile.ZipFile(src) as zf:",
        "        for m in zf.infolist():",
        "            target = os.path.join(dest, m.filename)",
        "            with open(target, mode) as out:",
        "                shutil.copyfileobj(zf.open(m), out)",
        "            out2 = open(target, mode)",
        "            shutil.copyfileobj(zf.open(m), out2)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => [f.line, f.severity])).toEqual([
      [10, "high"],
      [17, "moderate"],
      [18, "moderate"],
      [19, "moderate"],
      [20, "moderate"],
      [21, "moderate"],
      [28, "moderate"],
      [32, "moderate"],
      [34, "moderate"],
      [41, "moderate"],
      [43, "moderate"],
    ]);
  });

  it("respects Python safe forms (path check before write, basename) and isolates functions", async () => {
    await put(
      "manual_safe.py",
      [
        "import os",
        "import tarfile",
        "import zipfile",
        "from pathlib import Path",
        "",
        "def safe_realpath_guard(upload, dest):",
        "    root = os.path.realpath(dest)",
        "    with zipfile.ZipFile(upload) as zf:",
        "        for m in zf.infolist():",
        "            out = os.path.realpath(os.path.join(root, m.filename))",
        "            if not out.startswith(root + os.sep):",
        '                raise ValueError("traversal")',
        '            with open(out, "wb") as fh:',
        "                fh.write(zf.read(m))",
        "",
        "def safe_is_relative_to(upload, dest):",
        "    root = Path(dest).resolve()",
        "    with tarfile.open(upload) as tf:",
        "        for m in tf.getmembers():",
        "            out = (root / m.name).resolve()",
        "            if not out.is_relative_to(root):",
        '                raise ValueError("traversal")',
        "            out.write_bytes(tf.extractfile(m).read())",
        "",
        "def safe_commonpath(upload, dest):",
        "    root = os.path.realpath(dest)",
        "    with zipfile.ZipFile(upload) as zf:",
        "        for m in zf.infolist():",
        "            out = os.path.realpath(os.path.join(root, m.filename))",
        "            if os.path.commonpath([root, out]) != root:",
        '                raise ValueError("traversal")',
        '            with open(out, "wb") as fh:',
        "                fh.write(zf.read(m))",
        "",
        "def safe_basename_and_path_name(upload, dest):",
        "    with zipfile.ZipFile(upload) as zf:",
        "        for m in zf.infolist():",
        '            with open(os.path.join(dest, os.path.basename(m.filename)), "wb") as fh:',
        "                fh.write(zf.read(m))",
        "            name = m.filename",
        "            name = os.path.basename(name)",
        '            with open(os.path.join(dest, name), "wb") as fh:',
        "                fh.write(zf.read(m))",
        "            safe_name = Path(m.filename).name",
        '            with open(os.path.join(dest, safe_name), "wb") as fh:',
        "                fh.write(zf.read(m))",
        "",
        "def unrelated_unguarded(archive, dest):",
        "    with zipfile.ZipFile(archive) as zf:",
        "        for m in zf.infolist():",
        '            with open(os.path.join(dest, m.filename), "wb") as fh:',
        "                fh.write(zf.read(m))",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => [f.line, f.severity])).toEqual([[51, "moderate"]]);
  });

  it("flags JS/TS manual entry loops, respects guards/basename, and ignores non-archive objects", async () => {
    await put(
      "manual.js",
      "zip.entries().forEach(e => fs.writeFileSync(path.join(dest, e.entryName), e.getData()));\n",
    );
    await put(
      "manual.ts",
      [
        "import AdmZip from 'adm-zip';",
        "import fs from 'node:fs';",
        "import * as fsPromises from 'node:fs/promises';",
        "import path from 'node:path';",
        "import unzipper from 'unzipper';",
        "",
        "export async function handleUpload(req: Request, res: Response, dest: string) {",
        "  const zip = new AdmZip(req.file.buffer);",
        "  for (const e of zip.getEntries()) {",
        "    const outPath: string = path.join(dest, e.entryName);",
        "    await fs.promises.writeFile(outPath, e.getData());",
        "    await fsPromises.writeFile(`${dest}/${e.fileName}`, e.getData());",
        "    fs.writeFile(path.join(dest, e.name), e.getData(), () => {});",
        "  }",
        "}",
        "",
        "export function streamExtract(uploadedZip: string, dest: string) {",
        "  fs.createReadStream(uploadedZip)",
        "    .pipe(unzipper.Parse())",
        "    .on('entry', (entry) => {",
        "      entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));",
        "    });",
        "}",
      ].join("\n") + "\n",
    );
    await put(
      "safe_manual.js",
      [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "import AdmZip from 'adm-zip';",
        "",
        "class Extractor {",
        "  safeGuard(zip, dest) {",
        "    const root = path.resolve(dest);",
        "    for (const e of zip.getEntries()) {",
        "      const out = path.resolve(root, e.entryName);",
        "      if (!out.startsWith(root + path.sep)) throw new Error('traversal');",
        "      fs.writeFileSync(out, e.getData());",
        "    }",
        "  }",
        "  safeBasename(zip, dest) {",
        "    for (const e of zip.getEntries()) {",
        "      fs.writeFileSync(path.join(dest, path.basename(e.entryName)), e.getData());",
        "      let n = e.entryName;",
        "      n = path.basename(n);",
        "      fs.createWriteStream(path.join(dest, n));",
        "    }",
        "  }",
        "  unsafeManual(zip, dest) {",
        "    for (const e of zip.getEntries()) {",
        "      fs.writeFileSync(path.join(dest, e.entryName), e.getData());",
        "    }",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    await put(
      "non_archive.js",
      [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "function save(req, user, dest) {",
        "  fs.writeFileSync(path.join(dest, user.name), 'ok');",
        "  fs.createWriteStream(path.join(dest, req.file.path));",
        "}",
      ].join("\n") + "\n",
    );

    const findings = await scanZipSlipFindings();
    const got = findings
      .map((f) => [(f.file ?? "").replace(/\\/g, "/"), f.line, f.severity] as const)
      .sort((a, b) => a[0].localeCompare(b[0]) || a[1] - b[1]);
    expect(got).toEqual([
      ["manual.js", 1, "moderate"],
      ["manual.ts", 11, "high"],
      ["manual.ts", 12, "high"],
      ["manual.ts", 13, "high"],
      ["manual.ts", 21, "high"],
      ["safe_manual.js", 24, "moderate"],
    ]);
  });

  it("flags PHP manual entry loops, respects realpath/basename/read-only/comparisons and $name_safe", async () => {
    await put(
      "ArchiveManual.php",
      [
        "<?php",
        "class ArchiveManual {",
        "    public function safeGuard($zip, $dest) {",
        "        for ($i = 0; $i < $zip->numFiles; $i++) {",
        "            $name = $zip->getNameIndex($i);",
        "            $target = realpath($dest) . DIRECTORY_SEPARATOR . $name;",
        "            if (!str_starts_with(realpath($target), realpath($dest) . DIRECTORY_SEPARATOR)) {",
        "                throw new RuntimeException('bad');",
        "            }",
        "            file_put_contents($target, $zip->getFromIndex($i));",
        "        }",
        "    }",
        "    public function safeStrpos($zip, $dest) {",
        "        $target = realpath($dest) . '/' . $zip->getNameIndex(0);",
        "        if (strpos(realpath($target), realpath($dest)) !== 0) {",
        "            return;",
        "        }",
        "        fopen($target, 'wb');",
        "    }",
        "    public function safeBasename($zip, $dest) {",
        "        $name = basename($zip->getNameIndex(0));",
        "        file_put_contents($dest . '/' . $name, 'x');",
        "        $n2 = $zip->getNameIndex(1);",
        "        $n2 = basename($n2);",
        "        file_put_contents($dest . '/' . $n2, 'x');",
        "    }",
        "    public function safeReadonlyAndCompare($zip, $dest, $other) {",
        "        $name = $zip->getNameIndex(0);",
        "        $name_safe = 'fixed.txt';",
        "        file_put_contents($dest . '/' . $name_safe, 'x');",
        "        fopen($dest . '/' . $name, 'r');",
        "        fopen($dest . '/' . $name, 'rb');",
        "        if ($other == $zip->getNameIndex(0)) {",
        "            file_put_contents($other, 'x');",
        "        }",
        "        if ($other === $zip->getNameIndex(1)) {",
        "            file_put_contents($other, 'y');",
        "        }",
        "    }",
        "    public function unsafeManual($zip, $uploadZip, $entry, $tmp, $dest) {",
        "        $name = $zip->GetNameIndex(0);",
        "        File_Put_Contents($dest . '/' . $name, $zip->getFromIndex(0));",
        "        $target = $dest . '/' . $uploadZip->getNameIndex(0);",
        "        fopen($target, 'r+');",
        "        $entryName = zip_entry_name($entry);",
        "        copy($tmp, $dest . '/' . $entryName);",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => [f.line, f.severity])).toEqual([
      [42, "high"],
      [44, "high"],
      [46, "high"],
    ]);
  });

  it("flags C# manual entry loops, respects guards/GetFileName/FileInfo/DirectoryInfo/read-only FileStream", async () => {
    await put(
      "ManualArchive.cs",
      [
        "using System.IO;",
        "using System.IO.Compression;",
        "",
        "public class ManualArchive {",
        "    public async Task SafeGuard(ZipArchive archive, string dest) {",
        "        var root = Path.GetFullPath(dest);",
        "        foreach (var entry in archive.Entries) {",
        "            var target = Path.GetFullPath(Path.Combine(root, entry.FullName));",
        "            if (!target.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();",
        "            await File.WriteAllBytesAsync(target, bytes);",
        "        }",
        "    }",
        "    public void SafeFileNameAndReadOnly(ZipArchive archive, string dest, FileInfo fi, DirectoryInfo di) {",
        '        File.WriteAllText(fi.FullName, "ok");',
        '        File.WriteAllText(Path.Combine(dest, di.FullName), "ok");',
        '        var local = new FileInfo("a.txt");',
        "        File.WriteAllBytes(local.FullName, bytes);",
        "        foreach (var entry in archive.Entries) {",
        "            var safeName = Path.GetFileName(entry.FullName);",
        "            var safePath = Path.Combine(dest, safeName);",
        "            File.WriteAllBytes(safePath, bytes);",
        '            File.WriteAllText(Path.Combine(dest, Path.GetFileName(entry.FullName)), "x");',
        "            var target = Path.Combine(dest, entry.FullName);",
        "            using var ro1 = new FileStream(target, FileMode.Open);",
        "            using var ro2 = new FileStream(target, FileMode.Open, FileAccess.Read);",
        "        }",
        "    }",
        "    public async Task UnsafeManual(ZipArchive archive, string dest) {",
        "        foreach (var entry in archive.Entries) {",
        "            var target = Path.Join(dest, entry.FullName);",
        "            File.WriteAllBytes(target, bytes);",
        "            await File.WriteAllBytesAsync(target, bytes);",
        '            File.WriteAllText(target, "x");',
        '            await File.WriteAllTextAsync(target, "x");',
        "            using var c = File.Create(target);",
        "            using var ow = File.OpenWrite(target);",
        "            using var rw1 = new FileStream(target, FileMode.Create);",
        "            using var rw2 = new FileStream(target, FileMode.Open, FileAccess.Write);",
        "            using var rw3 = new FileStream(target, FileMode.OpenOrCreate);",
        "        }",
        "    }",
        "    public void UnsafeUpload(IFormFile file, string dest) {",
        "        using var archive = new ZipArchive(file.OpenReadStream());",
        "        foreach (var entry in archive.Entries) {",
        "            File.WriteAllBytes(Path.Combine(dest, entry.FullName), bytes);",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => [f.line, f.severity])).toEqual([
      [31, "moderate"],
      [32, "moderate"],
      [33, "moderate"],
      [34, "moderate"],
      [35, "moderate"],
      [36, "moderate"],
      [37, "moderate"],
      [38, "moderate"],
      [39, "moderate"],
      [45, "high"],
    ]);
  });

  it("applies inline argus-ignore and scoped rule filtering to manual entry-loop writes", async () => {
    await put(
      "manual_ignore.py",
      [
        "import os",
        "import zipfile",
        "def unpack(src, dest):",
        "    with zipfile.ZipFile(src) as zf:",
        "        for m in zf.infolist():",
        "            # argus-ignore[python-zip-slip]: trusted fixture archive",
        '            with open(os.path.join(dest, m.filename), "wb") as out:',
        "                out.write(zf.read(m))",
      ].join("\n") + "\n",
    );
    const result = await runNativeSast(root);
    expect(result.findings.filter((f) => ZIP_SLIP_RULES.has(f.ruleId ?? ""))).toEqual([]);
    expect(result.suppressed).toEqual([
      {
        ruleId: "python-zip-slip",
        file: "manual_ignore.py",
        line: 7,
        reason: "trusted fixture archive",
      },
    ]);

    const scoped = await runNativeSast(root, { rules: [] });
    expect(scoped.findings).toEqual([]);
  });

  it("ignores Python non-archive iterators even when zipfile/tarfile are imported", async () => {
    await put(
      "non_archive_iters.py",
      [
        "import os",
        "import tarfile",
        "import zipfile",
        "from pathlib import Path",
        "",
        "class Exporter:",
        "    def __init__(self, name: str) -> None:",
        "        self.name = name",
        "",
        "    def copy_scandir(self, src, dest):",
        "        for entry in os.scandir(src):",
        '            with open(os.path.join(dest, entry.name), "wb") as out:',
        '                out.write(b"ok")',
        "",
        "    def copy_iterdir(self, src, dest):",
        "        for p in Path(src).iterdir():",
        '            (Path(dest) / p.name).write_bytes(b"ok")',
        "            target = Path(dest) / p.name",
        '            target.write_text("ok")',
        "",
        "    def copy_listdir(self, src, dest):",
        "        for fname in os.listdir(src):",
        '            with open(os.path.join(dest, fname), "wb") as out:',
        '                out.write(b"ok")',
        "",
        "    def save_self(self, dest):",
        '        with open(os.path.join(dest, self.name), "wb") as out:',
        '            out.write(b"ok")',
        "",
        "    def mixed_reuse(self, archive, src, dest):",
        "        with zipfile.ZipFile(archive) as zf:",
        "            for name in zf.namelist():",
        "                pass",
        "        for p in Path(src).iterdir():",
        '            (Path(dest) / p.name).write_bytes(b"ok")',
        "        with tarfile.open(archive) as tf:",
        "            for m in tf.getmembers():",
        "                pass",
        "        for m in os.scandir(src):",
        '            with open(os.path.join(dest, m.name), "wb") as out:',
        '                out.write(b"ok")',
        "",
        "    def real_archive_write(self, archive, dest):",
        "        with tarfile.open(archive) as tf:",
        "            for m in tf:",
        '                (Path(dest) / m.name).write_bytes(b"bad")',
        "            members = tf.getmembers()",
        "            for i, m2 in enumerate(members):",
        '                with open(os.path.join(dest, m2.name), "wb") as out:',
        '                    out.write(b"bad")',
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => [f.line, f.severity])).toEqual([
      [46, "moderate"],
      [49, "moderate"],
    ]);
  });

  it("ignores JS Object.entries, map.entries(), and readdirSync withFileTypes even with archive imports", async () => {
    await put(
      "mixed_archive.js",
      [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "import AdmZip from 'adm-zip';",
        "import JSZip from 'jszip';",
        "import unzipper from 'unzipper';",
        "",
        "function nonArchiveLoops(files, map, src, dest, dir, req, data) {",
        "  for (const [k, file] of Object.entries(files)) {",
        "    fs.writeFileSync(path.join(dir, file.name), data);",
        "  }",
        "  for (const [k, file] of map.entries()) {",
        "    fs.writeFileSync(path.join(dir, file.name), data);",
        "    fs.writeFileSync(path.join(dir, file.path), data);",
        "  }",
        "  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {",
        "    fs.writeFileSync(path.join(dest, entry.name), data);",
        "  }",
        "  Object.entries(files).forEach(([k, file]) => {",
        "    fs.writeFileSync(path.join(dir, file.name), data);",
        "  });",
        "  fs.readdirSync(src, { withFileTypes: true }).forEach((d) => {",
        "    fs.writeFileSync(path.join(dest, d.name), data);",
        "  });",
        "  for (const [k, file] of Object.entries(req.files)) {",
        "    fs.writeFileSync(path.join(dest, file.name), data);",
        "  }",
        "}",
        "",
        "function reuseVar(zip, src, dest, data) {",
        "  for (const e of zip.getEntries()) {",
        "    void e;",
        "  }",
        "  for (const e of fs.readdirSync(src, { withFileTypes: true })) {",
        "    fs.writeFileSync(path.join(dest, e.name), data);",
        "  }",
        "}",
        "",
        "async function realArchiveLoops(buf, archivePath, dest) {",
        "  const zip = await JSZip.loadAsync(buf);",
        "  for (const [relPath, file] of Object.entries(zip.files)) {",
        "    fs.writeFileSync(path.join(dest, file.name), 'x');",
        "    fs.writeFileSync(path.join(dest, relPath), 'x');",
        "  }",
        "  zip.forEach((relPath, file) => {",
        "    fs.writeFileSync(path.join(dest, file.name), 'x');",
        "  });",
        "  const directory = await unzipper.Open.file(archivePath);",
        "  for (const entry of directory.files) {",
        "    entry.stream().pipe(fs.createWriteStream(path.join(dest, entry.path)));",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    await put(
      "plain_entries.js",
      [
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "for (const [k, file] of Object.entries(files)) {",
        "  fs.writeFileSync(path.join(dir, file.name), data);",
        "}",
        "for (const [k, file] of map.entries()) {",
        "  fs.writeFileSync(path.join(dir, file.path), data);",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    const got = findings
      .map((f) => [(f.file ?? "").replace(/\\/g, "/"), f.line, f.severity] as const)
      .sort((a, b) => a[0].localeCompare(b[0]) || a[1] - b[1]);
    expect(got).toEqual([
      ["mixed_archive.js", 41, "moderate"],
      ["mixed_archive.js", 42, "moderate"],
      ["mixed_archive.js", 45, "moderate"],
      ["mixed_archive.js", 49, "moderate"],
    ]);
  });
});
