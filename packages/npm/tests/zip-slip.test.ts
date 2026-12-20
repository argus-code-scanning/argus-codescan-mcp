import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runNativeSast } from "../src/scanners/native-sast.js";
import type { Finding } from "../src/scanners/types.js";
import { scanZipSlip } from "../src/scanners/zip-slip.js";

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

  it("flags manual extraction from archive members and respects basename/same-block guards", async () => {
    await put(
      "manual.py",
      [
        "import os",
        "import zipfile",
        "from pathlib import Path",
        "",
        "def bad_manual(archive, dest):",
        "    with zipfile.ZipFile(archive) as zf:",
        "        for m in zf.infolist():",
        '            target = os.path.join(dest, m.filename)',
        '            with open(target, "wb") as out:',
        "                out.write(zf.read(m))",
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
        "def safe_basename(upload, dest):",
        "    with zipfile.ZipFile(upload) as zf:",
        "        for m in zf.infolist():",
        "            target = os.path.join(dest, os.path.basename(m.filename))",
        '            with open(target, "wb") as out:',
        "                out.write(zf.read(m))",
        "",
        "def unrelated_unguarded(archive, dest):",
        "    with zipfile.ZipFile(archive) as zf:",
        "        zf.extractall(dest)",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([9, 30]);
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

  it("flags Path(dest, m.name) and dest.joinpath(m.name) manual writes", async () => {
    await put(
      "pathlib_manual.py",
      [
        "import tarfile",
        "from pathlib import Path",
        "",
        "def bad_path_args(archive, dest):",
        "    with tarfile.open(archive) as tf:",
        "        for m in tf.getmembers():",
        '            Path(dest, m.name).write_text("x")',
        "",
        "def bad_joinpath(archive, dest):",
        "    with tarfile.open(archive) as tf:",
        "        for m in tf.getmembers():",
        '            dest.joinpath(m.name).write_bytes(b"x")',
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([7, 12]);
    expect(findings.every((f) => f.ruleId === "python-zip-slip" && f.severity === "moderate")).toBe(true);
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

  it("flags Python manual open() in read-write modes ('r+', 'r+b', 'rb+', mode='r+') and ignores read-only 'rb'", async () => {
    await put(
      "open_rplus.py",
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
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => f.line)).toEqual([8, 10, 12, 14]);
  });
});

describe("JS/TS zip slip (js-zip-slip)", () => {
  it("flags AdmZip and manual entry-loop writes from issue #362", async () => {
    await put("adm.js", "new AdmZip(file).extractAllTo(dest, true);\n");
    await put(
      "loop.js",
      "zip.entries().forEach(e => fs.writeFileSync(path.join(dest, e.entryName), e.getData()));\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(2);
    expect(findings.every((f) => f.ruleId === "js-zip-slip" && f.severity === "moderate")).toBe(true);
  });

  it("assigns high severity for Express/Multer/NestJS/upload cues and flags TS local vars", async () => {
    await put(
      "upload.ts",
      [
        "import AdmZip from 'adm-zip';",
        "import fs from 'node:fs';",
        "import path from 'node:path';",
        "",
        "app.post('/upload', (req, res) => {",
        "  const zip = new AdmZip(req.file.path);",
        "  zip.extractAllTo(dest, true);",
        "});",
        "",
        "async function unpackUploaded(uploadedArchive: Buffer, dest: string) {",
        "  const zip = new AdmZip(uploadedArchive);",
        "  for (const e of zip.getEntries()) {",
        "    const outPath: string = path.join(dest, e.entryName);",
        "    await fs.promises.writeFile(outPath, e.getData());",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, confidence: f.confidence }))).toEqual([
      { line: 7, severity: "high", confidence: "high" },
      { line: 14, severity: "high", confidence: "high" },
    ]);
  });

  it("flags destructured unzipper Extract and fsPromises.writeFile", async () => {
    await put(
      "destructured.js",
      [
        "const { Extract } = require('unzipper');",
        "import * as fsPromises from 'node:fs/promises';",
        "import path from 'node:path';",
        "function a(stream, dest) {",
        "  stream.pipe(Extract({ path: dest }));",
        "}",
        "async function b(zip, dest) {",
        "  for (const e of zip.getEntries()) {",
        "    await fsPromises.writeFile(path.join(dest, e.entryName), e.getData());",
        "  }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, ruleId: f.ruleId, severity: f.severity }))).toEqual([
      { line: 5, ruleId: "js-zip-slip", severity: "moderate" },
      { line: 9, ruleId: "js-zip-slip", severity: "moderate" },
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

  it("flags manual PHP entry writes and respects realpath guard, basename, and method isolation", async () => {
    await put(
      "ArchiveHandler.php",
      [
        "<?php",
        "class ArchiveHandler {",
        "    public function safeManual($zip, $dest) {",
        "        for ($i = 0; $i < $zip->numFiles; $i++) {",
        "            $name = $zip->getNameIndex($i);",
        "            $target = realpath($dest) . DIRECTORY_SEPARATOR . $name;",
        "            if (!str_starts_with(realpath($target), realpath($dest) . DIRECTORY_SEPARATOR)) {",
        "                throw new RuntimeException('bad');",
        "            }",
        "            file_put_contents($target, $zip->getFromIndex($i));",
        "        }",
        "    }",
        "",
        "    public function safeBasename($zip, $dest) {",
        "        for ($i = 0; $i < $zip->numFiles; $i++) {",
        "            $name = basename($zip->getNameIndex($i));",
        "            file_put_contents($dest . '/' . $name, $zip->getFromIndex($i));",
        "        }",
        "    }",
        "",
        "    public function unsafeManual($zip, $dest) {",
        "        for ($i = 0; $i < $zip->numFiles; $i++) {",
        "            $name = $zip->getNameIndex($i);",
        "            $target = $dest . '/' . $name;",
        "            file_put_contents($target, $zip->getFromIndex($i));",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings).toHaveLength(1);
    expect(findings[0].line).toBe(25);
    expect(findings[0].severity).toBe("moderate");
  });

  it("does not treat PHP == / === comparisons as tainted assignments", async () => {
    await put(
      "compare.php",
      [
        "<?php",
        "function check($zip, $other) {",
        "    if ($other == $zip->getNameIndex(0)) {",
        '        file_put_contents($other, "x");',
        "    }",
        "    if ($other === $zip->getNameIndex(1)) {",
        '        file_put_contents($other, "y");',
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    expect(await scanZipSlipFindings()).toEqual([]);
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
        "            var target = Path.Combine(dest, entry.FullName);",
        "            File.WriteAllBytes(target, Array.Empty<byte>());",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(findings.map((f) => ({ line: f.line, severity: f.severity, ruleId: f.ruleId }))).toEqual([
      { line: 6, severity: "moderate", ruleId: "csharp-zip-slip" },
      { line: 15, severity: "high", ruleId: "csharp-zip-slip" },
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

  it("does not flag FileInfo/DirectoryInfo.FullName without archive context or read-only FileStream", async () => {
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
    await put(
      "ArchiveFileStream.cs",
      [
        "using System.IO;",
        "using System.IO.Compression;",
        "public class ArchiveFileStream {",
        "    public void ReadOnlyAndWrite(ZipArchive archive, string dest) {",
        "        foreach (var entry in archive.Entries) {",
        "            var target = Path.Combine(dest, entry.FullName);",
        "            using var ro1 = new FileStream(target, FileMode.Open);",
        "            using var ro2 = new FileStream(target, FileMode.Open, FileAccess.Read);",
        "            using var rw1 = new FileStream(target, FileMode.Create);",
        "            using var rw2 = new FileStream(target, FileMode.Open, FileAccess.Write);",
        "            using var rw3 = new FileStream(target, FileMode.OpenOrCreate);",
        "        }",
        "    }",
        "}",
      ].join("\n") + "\n",
    );
    const findings = await scanZipSlipFindings();
    expect(
      findings.map((f) => ({ file: (f.file ?? "").replace(/\\/g, "/"), line: f.line, severity: f.severity })),
    ).toEqual([
      { file: "ArchiveFileStream.cs", line: 9, severity: "moderate" },
      { file: "ArchiveFileStream.cs", line: 10, severity: "moderate" },
      { file: "ArchiveFileStream.cs", line: 11, severity: "moderate" },
    ]);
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

  it("runs in linear time on pathological inputs without backtracking", () => {
    const padding = " ".repeat(20_000);
    const bigPython = `import tarfile\n${"x = " + '"a"'.repeat(2000)}\ntarfile.open(${"(".repeat(200)}upload${")".repeat(200)}).extractall(dest${padding})\n`;
    const chainedBackslashRedos = `import tarfile\ntarfile.open(upload)${"   \\\n".repeat(40)}x\n`;
    const bigJs = `/* ${"*".repeat(30_000)} */\n${"const a = 'x';\n".repeat(1000)}new AdmZip(upload).extractAllTo(dest, true);\n`;

    const start = performance.now();
    const pyMatches = scanZipSlip(bigPython, "python");
    const redosMatches = scanZipSlip(chainedBackslashRedos, "python");
    const jsMatches = scanZipSlip(bigJs, "javascript");
    const elapsedMs = performance.now() - start;

    expect(pyMatches.length).toBeGreaterThanOrEqual(1);
    expect(redosMatches).toEqual([]);
    expect(jsMatches).toHaveLength(1);
    expect(elapsedMs).toBeLessThan(500);
  });
});
