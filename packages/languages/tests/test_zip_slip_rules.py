"""Tests for Zip Slip archive extraction detection across Python, JS/TS, PHP, and C#."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from argus_languages.models import Severity
from argus_languages.rules_loader import load_rules_from_files
from argus_languages.scanner import scan_path
from argus_languages.zip_slip import scan_zip_slip

ZIP_SLIP_RULES = frozenset({"python-zip-slip", "js-zip-slip", "php-zip-slip", "csharp-zip-slip"})


def _zip_slip_findings(target: Path):
    return [f for f in scan_path(target).findings if f.rule_id in ZIP_SLIP_RULES]


# --- Python ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected_severity"),
    [
        ("import tarfile\ntarfile.open(upload).extractall(dest)\n", Severity.HIGH),
        ("import tarfile\ntarfile.open(path).extractall(dest)\n", Severity.MEDIUM),
        (
            'import tarfile\ntarfile.open(upload).extractall(dest, filter="fully_trusted")\n',
            Severity.HIGH,
        ),
        (
            "import tarfile\ntarfile.open(path).extractall(dest, filter=None)\n",
            Severity.MEDIUM,
        ),
        (
            "import tarfile\n"
            "tarfile.open(path).extractall(dest, filter=tarfile.fully_trusted_filter)\n",
            Severity.MEDIUM,
        ),
        (
            "import tarfile\n"
            "tarfile.open(upload).extractall(\n"
            "    dest,\n"
            '    filter="fully_trusted",\n'
            ")\n",
            Severity.HIGH,
        ),
        (
            "import tarfile\nwith tarfile.open(upload_file) as tf:\n    tf.extractall(dest)\n",
            Severity.HIGH,
        ),
        (
            "import tarfile\ntf = tarfile.TarFile(archive_path)\ntf.extract(member, dest)\n",
            Severity.MEDIUM,
        ),
        (
            "import zipfile\nzipfile.ZipFile(f).extractall(dest)\n",
            Severity.MEDIUM,
        ),
        (
            "from zipfile import ZipFile\n"
            "with ZipFile(request.files['bundle']) as zf:\n"
            "    zf.extractall(dest)\n",
            Severity.HIGH,
        ),
        (
            "import shutil\nshutil.unpack_archive(uploaded_archive, dest)\n",
            Severity.HIGH,
        ),
        (
            "import shutil\nshutil.unpack_archive('release.tar.gz', dest)\n",
            Severity.MEDIUM,
        ),
        (
            "import os, zipfile\n"
            "def unpack(upload_zip, dest):\n"
            "    with zipfile.ZipFile(upload_zip) as zf:\n"
            "        for m in zf.infolist():\n"
            '            with open(os.path.join(dest, m.filename), "wb") as out:\n'
            "                out.write(zf.read(m))\n",
            Severity.HIGH,
        ),
        (
            "from pathlib import Path\n"
            "import tarfile\n"
            "def unpack(src, dest):\n"
            "    with tarfile.open(src) as tf:\n"
            "        for m in tf.getmembers():\n"
            "            target = Path(dest) / m.name\n"
            "            target.write_bytes(tf.extractfile(m).read())\n",
            Severity.MEDIUM,
        ),
        (
            "@app.post('/upload')\n"
            "def handle_bundle(f, dest):\n"
            "    import zipfile\n"
            "    zipfile.ZipFile(f).extractall(dest)\n",
            Severity.HIGH,
        ),
        (
            "import tarfile\n"
            "def handle(f: UploadFile, dest: str):\n"
            "    with tarfile.open(fileobj=f.file) as tf:\n"
            "        tf.extraction_filter = tarfile.fully_trusted_filter\n"
            "        tf.extractall(dest)\n",
            Severity.HIGH,
        ),
        (
            "import tarfile\n"
            "with tarfile.open(upload) as my_custom:\n"
            "    my_custom.extract(member, dest)\n",
            Severity.HIGH,
        ),
        (
            "def unpack_one(pkg_zip, member, dest):\n    pkg_zip.extract(member, dest)\n",
            Severity.MEDIUM,
        ),
    ],
)
def test_python_zip_slip_flagged(tmp_path: Path, source: str, expected_severity: Severity) -> None:
    target = tmp_path / "extract.py"
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "python-zip-slip"
    assert findings[0].severity == expected_severity
    assert findings[0].confidence == ("high" if expected_severity == Severity.HIGH else "medium")
    assert findings[0].title == "Unsafe archive extraction (Zip Slip)"
    assert findings[0].description == "Language: python"


@pytest.mark.parametrize(
    "source",
    [
        'import tarfile\ntarfile.open(upload).extractall(dest, filter="data")\n',
        "import tarfile\ntarfile.open(upload).extractall(dest, filter='tar')\n",
        "import tarfile\ntarfile.open(upload).extractall(dest, filter=tarfile.data_filter)\n",
        ('import tarfile\ntarfile.open(upload).extractall(\n    dest,\n    filter="data",\n)\n'),
        (
            "import tarfile\n"
            "with tarfile.open(upload) as tf:\n"
            "    tf.extraction_filter = tarfile.data_filter\n"
            "    tf.extractall(dest)\n"
        ),
        ('import shutil\nshutil.unpack_archive(upload, dest, filter="data")\n'),
        (
            "import os, zipfile\n"
            "def safe_unpack(upload, dest):\n"
            "    base = os.path.realpath(dest)\n"
            "    with zipfile.ZipFile(upload) as zf:\n"
            "        for m in zf.infolist():\n"
            "            target = os.path.realpath(os.path.join(base, m.filename))\n"
            "            if not target.startswith(base + os.sep):\n"
            "                raise ValueError('Zip Slip')\n"
            "        zf.extractall(dest)\n"
        ),
        (
            "from pathlib import Path\n"
            "import tarfile\n"
            "def safe_unpack(src, dest):\n"
            "    root = Path(dest).resolve()\n"
            "    with tarfile.open(src) as tf:\n"
            "        for m in tf.getmembers():\n"
            "            if not (root / m.name).resolve().is_relative_to(root):\n"
            "                raise ValueError('bad')\n"
            "        tf.extractall(root)\n"
        ),
        (
            "import os, zipfile\n"
            "def safe_manual(src, dest):\n"
            "    with zipfile.ZipFile(src) as zf:\n"
            "        for m in zf.infolist():\n"
            '            with open(os.path.join(dest, os.path.basename(m.filename)), "wb") as f:\n'
            "                f.write(zf.read(m))\n"
        ),
        # BeautifulSoup, pandas, and unrelated .extract() receivers are not archive extractions
        "soup.find('script').extract()\n",
        'import tarfile\ndf["col"].str.extract(r"(\\d+)")\n',
        "import tarfile\nextractor.extract(key)\n",
        "import zipfile\nextractor.extract(key)\n",
        'import tarfile\nsoup.extract("a")\n',
        'import zipfile\nel.extract("foo")\n',
        'import tarfile\nel.extract("foo")\n',
        # Comments, docstrings, and string literals
        "# tarfile.open(upload).extractall(dest)\n",
        '"""tarfile.open(upload).extractall(dest)"""\n',
        'EXAMPLE = "tarfile.open(upload).extractall(dest)"\n',
    ],
)
def test_python_zip_slip_safe_not_flagged(tmp_path: Path, source: str) -> None:
    target = tmp_path / "safe.py"
    target.write_text(source, encoding="utf-8")
    assert _zip_slip_findings(target) == []


def test_python_guard_in_other_function_does_not_suppress(tmp_path: Path) -> None:
    target = tmp_path / "mixed.py"
    target.write_text(
        "import os, tarfile\n\n"
        "def safe_extract(upload, dest):\n"
        "    base = os.path.realpath(dest)\n"
        "    with tarfile.open(upload) as tf:\n"
        "        for m in tf.getmembers():\n"
        "            if not os.path.realpath(os.path.join(base, m.name)).startswith(base):\n"
        "                raise ValueError('escape')\n"
        "        tf.extractall(dest)\n\n"
        "def unsafe_extract(path, dest):\n"
        "    with tarfile.open(path) as tf:\n"
        "        tf.extractall(dest)\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].line == 13
    assert findings[0].severity == Severity.MEDIUM


# --- JavaScript / TypeScript ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("filename", "source", "expected_severity"),
    [
        (
            "extract.js",
            "const AdmZip = require('adm-zip');\nnew AdmZip(file).extractAllTo(dest, true);\n",
            Severity.MEDIUM,
        ),
        (
            "upload.js",
            "app.post('/upload', (req, res) => {\n"
            "  const zip = new AdmZip(req.file.path);\n"
            "  zip.extractAllTo(dest, true);\n"
            "});\n",
            Severity.HIGH,
        ),
        (
            "manual.js",
            "zip.entries().forEach("
            "e => fs.writeFileSync(path.join(dest, e.entryName), e.getData()));\n",
            Severity.MEDIUM,
        ),
        (
            "manual_var.ts",
            "export function handleUpload(req: Request, res: Response) {\n"
            "  const zip = new AdmZip(req.file.buffer);\n"
            "  for (const e of zip.getEntries()) {\n"
            "    const out = path.join(dest, e.entryName);\n"
            "    fs.writeFileSync(out, e.getData());\n"
            "  }\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "template.js",
            "function unpack(uploadBuf, dest) {\n"
            "  const zip = new AdmZip(uploadBuf);\n"
            "  for (const e of zip.getEntries()) {\n"
            "    fs.writeFileSync(`${dest}/${e.entryName}`, e.getData());\n"
            "  }\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "unzipper.js",
            "const unzipper = require('unzipper');\n"
            "fs.createReadStream(archivePath).pipe(unzipper.Extract({ path: dest }));\n",
            Severity.MEDIUM,
        ),
        (
            "unzipper_stream.js",
            "const unzipper = require('unzipper');\n"
            "fs.createReadStream(uploadedZip)\n"
            "  .pipe(unzipper.Parse())\n"
            "  .on('entry', (entry) => {\n"
            "    entry.pipe(fs.createWriteStream(path.join(dest, entry.path)));\n"
            "  });\n",
            Severity.HIGH,
        ),
        (
            "tar_preserve.js",
            "const tar = require('tar');\n"
            "tar.x({\n"
            "  file: uploadFile,\n"
            "  cwd: dest,\n"
            "  preservePaths: true,\n"
            "});\n",
            Severity.HIGH,
        ),
        (
            "tar_extract_preserve.ts",
            "import * as tar from 'tar';\n"
            "await tar.extract({ file: archive, cwd: dest, preservePaths: true });\n",
            Severity.MEDIUM,
        ),
    ],
)
def test_js_ts_zip_slip_flagged(
    tmp_path: Path, filename: str, source: str, expected_severity: Severity
) -> None:
    target = tmp_path / filename
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "js-zip-slip"
    assert findings[0].severity == expected_severity


@pytest.mark.parametrize(
    ("filename", "source"),
    [
        (
            "safe_resolve.js",
            "function unpack(zip, dest) {\n"
            "  const root = path.resolve(dest);\n"
            "  for (const e of zip.getEntries()) {\n"
            "    const target = path.resolve(root, e.entryName);\n"
            "    if (!target.startsWith(root + path.sep)) throw new Error('bad');\n"
            "    fs.writeFileSync(target, e.getData());\n"
            "  }\n"
            "}\n",
        ),
        (
            "safe_relative.js",
            "function unpack(zip, dest) {\n"
            "  const root = fs.realpathSync(dest);\n"
            "  for (const e of zip.getEntries()) {\n"
            "    const target = path.resolve(root, e.entryName);\n"
            "    if (path.relative(root, target).startsWith('..')) continue;\n"
            "    fs.writeFileSync(target, e.getData());\n"
            "  }\n"
            "}\n",
        ),
        (
            "safe_basename.js",
            "zip.entries().forEach("
            "e => fs.writeFileSync(path.join(dest, path.basename(e.entryName)), e.getData()));\n",
        ),
        (
            "safe_tar.js",
            "const tar = require('tar');\ntar.x({ file: uploadFile, cwd: dest });\n",
        ),
        (
            "safe_tar_string_literal.js",
            "const tar = require('tar');\n"
            'tar.x({ file: upload, cwd: dest, note: "preservePaths: true" });\n',
        ),
        (
            "safe_extract_zip.js",
            "const extract = require('extract-zip');\nawait extract(uploadFile, { dir: dest });\n",
        ),
        (
            "safe_non_archive.js",
            "function saveUser(item, dest) {\n"
            "  fs.writeFileSync(path.join(dest, item.name), item.content);\n"
            "}\n",
        ),
        (
            "comments.js",
            "// new AdmZip(file).extractAllTo(dest, true);\n"
            "/* zip.entries().forEach("
            "e => fs.writeFileSync(path.join(dest, e.entryName), e.getData())); */\n"
            'const doc = "new AdmZip(file).extractAllTo(dest, true)";\n',
        ),
    ],
)
def test_js_ts_zip_slip_safe_not_flagged(tmp_path: Path, filename: str, source: str) -> None:
    target = tmp_path / filename
    target.write_text(source, encoding="utf-8")
    assert _zip_slip_findings(target) == []


def test_js_class_sibling_methods_do_not_share_guard_or_request_context(tmp_path: Path) -> None:
    target = tmp_path / "archive.service.ts"
    target.write_text(
        "class ArchiveService {\n"
        "  @Post('upload')\n"
        "  safeUpload(@UploadedFile() file: Express.Multer.File, dest: string) {\n"
        "    const root = path.resolve(dest);\n"
        "    const out = path.resolve(root, file.originalname);\n"
        "    if (!out.startsWith(root + path.sep)) return;\n"
        "    new AdmZip(file.path).extractAllTo(dest, true);\n"
        "  }\n\n"
        "  localExtract(filePath: string, dest: string) {\n"
        "    new AdmZip(filePath).extractAllTo(dest, true);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].line == 11
    assert findings[0].severity == Severity.MEDIUM


# --- PHP ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected_severity"),
    [
        (
            "<?php\n$zip = new ZipArchive();\n$zip->open($file);\n$zip->extractTo($dest);\n",
            Severity.MEDIUM,
        ),
        (
            "<?php\n"
            "$zip = new ZipArchive();\n"
            "$zip->open($_FILES['archive']['tmp_name']);\n"
            "$zip->extractTo($dest);\n",
            Severity.HIGH,
        ),
        (
            "<?php\n"
            "function importBundle($request, $dest) {\n"
            "    $file = $request->file('bundle');\n"
            "    $phar = new PharData($file->getRealPath());\n"
            "    $phar->extractTo($dest);\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "<?php\n"
            "for ($i = 0; $i < $zip->numFiles; $i++) {\n"
            "    $name = $zip->getNameIndex($i);\n"
            "    file_put_contents($dest . '/' . $name, $zip->getFromIndex($i));\n"
            "}\n",
            Severity.MEDIUM,
        ),
        (
            "<?php\n"
            "function unpack($uploadZip, $dest) {\n"
            "    $target = $dest . '/' . $uploadZip->getNameIndex(0);\n"
            "    $fp = fopen($target, 'wb');\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "<?php\n$entryName = zip_entry_name($entry);\ncopy($tmp, $dest . '/' . $entryName);\n",
            Severity.MEDIUM,
        ),
        (
            "<?php\n"
            "$zip = new ZipArchive();\n"
            "$zip->open($_FILES['archive']['tmp_name']);\n"
            "$zip->ExtractTo($dest);\n",
            Severity.HIGH,
        ),
        (
            "<?php\n"
            "for ($i = 0; $i < $zip->numFiles; $i++) {\n"
            "    $name = $zip->GetNameIndex($i);\n"
            "    File_Put_Contents($dest . '/' . $name, $zip->getFromIndex($i));\n"
            "}\n",
            Severity.MEDIUM,
        ),
    ],
)
def test_php_zip_slip_flagged(tmp_path: Path, source: str, expected_severity: Severity) -> None:
    target = tmp_path / "extract.php"
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "php-zip-slip"
    assert findings[0].severity == expected_severity


@pytest.mark.parametrize(
    "source",
    [
        (
            "<?php\n"
            "function safeExtract($zip, $dest) {\n"
            "    $realDest = realpath($dest);\n"
            "    $target = realpath($dest . '/' . $zip->getNameIndex(0));\n"
            "    if (!str_starts_with($target, $realDest . DIRECTORY_SEPARATOR)) {\n"
            "        throw new RuntimeException('Zip Slip');\n"
            "    }\n"
            "    $zip->extractTo($dest);\n"
            "}\n"
        ),
        (
            "<?php\n"
            "function safePos($zip, $dest) {\n"
            "    if (strpos(realpath($target), realpath($dest)) !== 0) { return; }\n"
            "    $zip->extractTo($dest);\n"
            "}\n"
        ),
        (
            "<?php\n"
            "function safeCaseInsensitive($zip, $dest) {\n"
            "    if (!Str_Starts_With(Realpath($target), Realpath($dest))) { return; }\n"
            "    $zip->ExtractTo($dest);\n"
            "}\n"
        ),
        (
            "<?php\n"
            "$name = Basename($zip->GetNameIndex($i));\n"
            "File_Put_Contents($dest . '/' . $name, $zip->getFromIndex($i));\n"
        ),
        (
            "<?php\n"
            "$name = basename($zip->getNameIndex($i));\n"
            "file_put_contents($dest . '/' . $name, $zip->getFromIndex($i));\n"
        ),
        ("<?php\n$target = $dest . '/' . $zip->getNameIndex(0);\n$fp = fopen($target, 'rb');\n"),
        (
            "<?php\n"
            "// $zip->extractTo($dest);\n"
            "# $zip->extractTo($dest);\n"
            "/* $zip->extractTo($dest); */\n"
        ),
    ],
)
def test_php_zip_slip_safe_not_flagged(tmp_path: Path, source: str) -> None:
    target = tmp_path / "safe.php"
    target.write_text(source, encoding="utf-8")
    assert _zip_slip_findings(target) == []


def test_php_class_sibling_methods_isolated(tmp_path: Path) -> None:
    target = tmp_path / "ArchiveController.php"
    target.write_text(
        "<?php\n"
        "class ArchiveController {\n"
        "    public function safe($zip, $dest) {\n"
        "        $real = realpath($dest);\n"
        "        if (str_starts_with(realpath($dest . '/a'), $real)) {\n"
        "            $zip->extractTo($dest);\n"
        "        }\n"
        "    }\n\n"
        "    public function unsafe($zip, $dest) {\n"
        "        $zip->extractTo($dest);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].line == 11
    assert findings[0].severity == Severity.MEDIUM


# --- C# / .NET ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "expected_severity"),
    [
        (
            "void Unpack(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        entry.ExtractToFile(Path.Combine(dest, entry.FullName));\n"
            "    }\n"
            "}\n",
            Severity.MEDIUM,
        ),
        (
            "public class UploadController {\n"
            '    [HttpPost("/upload")]\n'
            "    public void Upload(IFormFile file, string dest) {\n"
            "        using var archive = new ZipArchive(file.OpenReadStream());\n"
            "        foreach (var entry in archive.Entries) {\n"
            "            entry.ExtractToFile(Path.Combine(dest, entry.FullName), true);\n"
            "        }\n"
            "    }\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "void UnpackVar(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        var destPath = Path.Combine(dest, entry.FullName);\n"
            "        entry.ExtractToFile(destPath);\n"
            "    }\n"
            "}\n",
            Severity.MEDIUM,
        ),
        (
            "void ManualWrite(ZipArchive archive, string dest, Stream uploadStream) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        File.WriteAllBytes(Path.Combine(dest, entry.FullName), bytes);\n"
            "    }\n"
            "}\n",
            Severity.HIGH,
        ),
        (
            "void ManualStream(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        var target = Path.Join(dest, entry.FullName);\n"
            "        using var fs = new FileStream(target, FileMode.Create);\n"
            "    }\n"
            "}\n",
            Severity.MEDIUM,
        ),
        (
            "void ManualStreamOpenWrite(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        using var fs = new FileStream(\n"
            "            Path.Combine(dest, entry.FullName), FileMode.Open, FileAccess.Write\n"
            "        );\n"
            "    }\n"
            "}\n",
            Severity.MEDIUM,
        ),
        (
            "void ManualStreamOpenOrCreate(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        using var fs = new FileStream(\n"
            "            Path.Combine(dest, entry.FullName), FileMode.OpenOrCreate\n"
            "        );\n"
            "    }\n"
            "}\n",
            Severity.MEDIUM,
        ),
    ],
)
def test_csharp_zip_slip_flagged(tmp_path: Path, source: str, expected_severity: Severity) -> None:
    target = tmp_path / "Extractor.cs"
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "csharp-zip-slip"
    assert findings[0].severity == expected_severity


@pytest.mark.parametrize(
    "source",
    [
        (
            "void SafeUnpack(ZipArchive archive, string dest) {\n"
            "    var fullDest = Path.GetFullPath(dest) + Path.DirectorySeparatorChar;\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        var fullPath = Path.GetFullPath(Path.Combine(dest, entry.FullName));\n"
            "        if (!fullPath.StartsWith(fullDest, StringComparison.Ordinal))\n"
            "            throw new IOException();\n"
            "        entry.ExtractToFile(fullPath);\n"
            "    }\n"
            "}\n"
        ),
        (
            "void SafeGetFileName(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        entry.ExtractToFile(Path.Combine(dest, Path.GetFileName(entry.FullName)));\n"
            "    }\n"
            "}\n"
        ),
        (
            "void SafeGetFileNameVar(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        var name = Path.GetFileName(entry.FullName);\n"
            "        var target = Path.Combine(dest, name);\n"
            "        entry.ExtractToFile(target);\n"
            "    }\n"
            "}\n"
        ),
        # Non-archive FileInfo / DirectoryInfo .FullName usage must not be flagged
        ('void SaveFile(FileInfo fi) {\n    File.WriteAllText(fi.FullName, "hi");\n}\n'),
        (
            "void CreateInDir(DirectoryInfo d) {\n"
            '    File.Create(Path.Combine(d.FullName, "a.txt"));\n'
            "}\n"
        ),
        (
            "void ReadFileInfo(FileInfo fi) {\n"
            "    using var fs = new FileStream(fi.FullName, FileMode.Open);\n"
            "}\n"
        ),
        # Read-only FileStream even with archive context must not be flagged
        (
            "void ReadArchiveTarget(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        using var fs = new FileStream(\n"
            "            Path.Combine(dest, entry.FullName), FileMode.Open\n"
            "        );\n"
            "    }\n"
            "}\n"
        ),
        (
            "void ReadArchiveAccess(ZipArchive archive, string dest) {\n"
            "    foreach (var entry in archive.Entries) {\n"
            "        using var fs = new FileStream(\n"
            "            Path.Combine(dest, entry.FullName), FileMode.Open, FileAccess.Read\n"
            "        );\n"
            "    }\n"
            "}\n"
        ),
        # ZipFile.ExtractToDirectory with no .csproj defaults to safe (.NET 8+)
        "ZipFile.ExtractToDirectory(archivePath, dest);\n",
        # Comments and string literals
        "// entry.ExtractToFile(Path.Combine(dest, entry.FullName));\n",
        "/* entry.ExtractToFile(Path.Combine(dest, entry.FullName)); */\n",
    ],
)
def test_csharp_zip_slip_safe_not_flagged(tmp_path: Path, source: str) -> None:
    target = tmp_path / "Safe.cs"
    target.write_text(source, encoding="utf-8")
    assert _zip_slip_findings(target) == []


@pytest.mark.parametrize(
    ("tfm_xml", "should_flag"),
    [
        ("<TargetFramework>net8.0</TargetFramework>", False),
        ("<TargetFramework>net9.0</TargetFramework>", False),
        ("<TargetFramework>net10.0</TargetFramework>", False),
        ("<TargetFramework>net8.0-windows</TargetFramework>", False),
        ("<TargetFramework>net7.0</TargetFramework>", True),
        ("<TargetFramework>net6.0</TargetFramework>", True),
        ("<TargetFramework>net5.0</TargetFramework>", True),
        ("<TargetFramework>net48</TargetFramework>", True),
        ("<TargetFramework>netcoreapp3.1</TargetFramework>", True),
        ("<TargetFrameworks>net6.0;net8.0</TargetFrameworks>", True),
    ],
)
def test_csharp_extract_to_directory_csproj_tfm(
    tmp_path: Path, tfm_xml: str, should_flag: bool
) -> None:
    (tmp_path / "App.csproj").write_text(
        f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>{tfm_xml}</PropertyGroup></Project>\n',
        encoding="utf-8",
    )
    sub = tmp_path / "Services"
    sub.mkdir()
    (sub / "Unzip.cs").write_text(
        "public class Unzip {\n"
        "    public void Run(string uploadPath, string dest) {\n"
        "        ZipFile.ExtractToDirectory(uploadPath, dest);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(tmp_path)
    if should_flag:
        assert len(findings) == 1
        assert findings[0].rule_id == "csharp-zip-slip"
        assert findings[0].severity == Severity.HIGH
    else:
        assert findings == []


def test_csharp_directory_build_props_and_sibling_method_isolation(tmp_path: Path) -> None:
    (tmp_path / "Directory.Build.props").write_text(
        "<Project><PropertyGroup><TargetFramework>net6.0</TargetFramework></PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Controller.cs").write_text(
        "public class Controller {\n"
        "    [HttpPost]\n"
        "    public void SafeUpload(IFormFile file, string dest) {\n"
        '        var full = Path.GetFullPath(Path.Combine(dest, "a"));\n'
        "        if (!full.StartsWith(Path.GetFullPath(dest))) return;\n"
        "        ZipFile.ExtractToDirectory(file.FileName, dest);\n"
        "    }\n\n"
        "    public void LocalExtract(string archivePath, string dest) {\n"
        "        ZipFile.ExtractToDirectory(archivePath, dest);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(tmp_path)
    assert len(findings) == 1
    assert findings[0].line == 10
    assert findings[0].severity == Severity.MEDIUM


# --- Cross-cutting controls: ignore, test context, generated, scoped scan, ReDoS ------------


def test_inline_argus_ignore_with_and_without_reason(tmp_path: Path) -> None:
    target = tmp_path / "ignored.py"
    target.write_text(
        "import tarfile\n"
        "tarfile.open(upload).extractall(dest)  "
        "# argus-ignore[python-zip-slip]: signed internal bundle\n"
        "tarfile.open(upload).extractall(dest)  # argus-ignore[python-zip-slip]\n",
        encoding="utf-8",
    )
    result = scan_path(target)
    findings = [f for f in result.findings if f.rule_id == "python-zip-slip"]
    assert len(findings) == 1
    assert findings[0].line == 3
    assert "add a reason" in findings[0].description
    suppressed = result.metadata.get("suppressed", [])
    assert any(
        s["rule_id"] == "python-zip-slip"
        and s["line"] == 2
        and s["reason"] == "signed internal bundle"
        for s in suppressed
    )


def test_test_file_context_downgrades_severity(tmp_path: Path) -> None:
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_archives.py").write_text(
        "import tarfile\n\n"
        "def test_upload():\n"
        "    tarfile.open(upload).extractall(dest)\n\n"
        "def test_local():\n"
        "    tarfile.open(local_tar).extractall(dest)\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(tmp_path)
    by_line = {f.line: f for f in findings}
    assert by_line[4].severity == Severity.MEDIUM
    assert by_line[4].context == "test"
    assert by_line[7].severity == Severity.LOW
    assert by_line[7].context == "test"


def test_generated_minified_file_skipped(tmp_path: Path) -> None:
    (tmp_path / "vendor.min.js").write_text(
        "new AdmZip(file).extractAllTo(dest,true);\n", encoding="utf-8"
    )
    assert _zip_slip_findings(tmp_path) == []


def test_scoped_rule_scan_does_not_emit_zip_slip(tmp_path: Path) -> None:
    target = tmp_path / "extract.py"
    target.write_text("import tarfile\ntarfile.open(upload).extractall(dest)\n", encoding="utf-8")
    pii_rules = load_rules_from_files(("pii.yaml",))
    result = scan_path(target, rules=pii_rules)
    assert not any(f.rule_id in ZIP_SLIP_RULES for f in result.findings)


def test_linear_time_on_adversarial_inputs() -> None:
    pad = "a" * 20000
    cases = [
        ("big.py", "python", f"x = '{pad}'\n" + ("(" * 5000) + "\n"),
        ("big.js", "javascript", f"const s = '{pad}';\n" + ("/* " + "x" * 10000 + " */")),
        ("big.php", "php", f"<?php $a = '{pad}'; // " + "y" * 20000 + "\n"),
        ("big.cs", "csharp", f'var s = @"{pad}";\n' + ("{" * 1000) + ("}" * 1000)),
    ]

    started = time.monotonic()
    for name, lang, source in cases:
        assert scan_zip_slip(name, lang, source) == []
    elapsed = time.monotonic() - started
    assert elapsed < 1.0


def test_python_backslash_continuation_linear_and_detected(tmp_path: Path) -> None:
    poc_source = "import tarfile\ntarfile.open(upload)" + ("   \\\n" * 40) + "x\n"
    started = time.monotonic()
    assert scan_zip_slip("redos.py", "python", poc_source) == []
    assert time.monotonic() - started < 0.5

    chained = tmp_path / "chained.py"
    chained.write_text("import tarfile\ntarfile.open(upload) \\\n    .extractall(dest)\n")
    findings = _zip_slip_findings(chained)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_python_path_multiarg_and_joinpath_manual_writes(tmp_path: Path) -> None:
    target = tmp_path / "manual_pathlib.py"
    target.write_text(
        "from pathlib import Path\n"
        "import tarfile\n"
        "def unpack(src, dest):\n"
        "    with tarfile.open(src) as tf:\n"
        "        for m in tf.getmembers():\n"
        "            Path(dest, m.name).write_text('x')\n"
        "            Path(dest).joinpath(m.name).write_bytes(b'x')\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert [f.line for f in findings] == [6, 7]


@pytest.mark.parametrize(
    ("filename", "source", "rule_id"),
    [
        (
            "spoof.py",
            "import tarfile\n"
            "def unpack(path, dest):\n"
            '    msg = "Use os.path.realpath(p).startswith(dest) for request.files"\n'
            "    tarfile.open(path).extractall(dest)\n",
            "python-zip-slip",
        ),
        (
            "spoof.js",
            "function unpack(file, dest) {\n"
            '  console.log("hint: path.resolve(dest, e).startsWith(dest) for req.file");\n'
            "  new AdmZip(file).extractAllTo(dest, true);\n"
            "}\n",
            "js-zip-slip",
        ),
        (
            "spoof.php",
            "<?php\n"
            "function unpack($zip, $dest) {\n"
            "    $hint = 'check realpath($p) with str_starts_with for $_FILES';\n"
            "    $zip->extractTo($dest);\n"
            "}\n",
            "php-zip-slip",
        ),
        (
            "spoof.cs",
            "void Unpack(ZipArchive archive, string dest) {\n"
            '    var hint = "Path.GetFullPath(p).StartsWith(dest) for IFormFile";\n'
            "    foreach (var entry in archive.Entries) {\n"
            "        entry.ExtractToFile(Path.Combine(dest, entry.FullName));\n"
            "    }\n"
            "}\n",
            "csharp-zip-slip",
        ),
    ],
)
def test_string_literals_cannot_spoof_guards_or_escalate_severity(
    tmp_path: Path, filename: str, source: str, rule_id: str
) -> None:
    target = tmp_path / filename
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == rule_id
    assert findings[0].severity == Severity.MEDIUM


def test_js_promise_and_require_resolve_do_not_act_as_guards(tmp_path: Path) -> None:
    target = tmp_path / "promise_resolve.js"
    target.write_text(
        "async function unpack(file, dest) {\n"
        "  await Promise.resolve(true);\n"
        "  const mod = require.resolve('adm-zip');\n"
        "  if (mod.startsWith('/')) {\n"
        "    new AdmZip(file).extractAllTo(dest, true);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "js-zip-slip"


def test_php_equality_comparison_not_treated_as_assignment(tmp_path: Path) -> None:
    target = tmp_path / "compare.php"
    target.write_text(
        "<?php\nif ($other == $zip->getNameIndex(0)) {\n    file_put_contents($other, 'x');\n}\n",
        encoding="utf-8",
    )
    assert _zip_slip_findings(target) == []


def test_typescript_type_annotated_local_var_flagged(tmp_path: Path) -> None:
    target = tmp_path / "typed.ts"
    target.write_text(
        "async function unpack(zip: AdmZip, dest: string) {\n"
        "  for (const e of zip.getEntries()) {\n"
        "    const outPath: string = path.join(dest, e.entryName);\n"
        "    await fs.promises.writeFile(outPath, e.getData());\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "js-zip-slip"
    assert findings[0].line == 4


def test_js_nested_sibling_functions_do_not_leak_guards(tmp_path: Path) -> None:
    target = tmp_path / "nested.js"
    target.write_text(
        "function outerFactory(dest) {\n"
        "  function safeHelper(zip) {\n"
        "    const root = path.resolve(dest);\n"
        "    if (!path.resolve(root, 'a').startsWith(root)) return;\n"
        "    zip.extractAllTo(dest, true);\n"
        "  }\n"
        "  function unsafeHelper(file) {\n"
        "    new AdmZip(file).extractAllTo(dest, true);\n"
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].line == 8
    assert findings[0].severity == Severity.MEDIUM


def test_csproj_xml_comments_ignored_for_net8(tmp_path: Path) -> None:
    (tmp_path / "App.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>\n'
        "  <!-- <TargetFramework>net6.0</TargetFramework> -->\n"
        "  <TargetFramework>net8.0</TargetFramework>\n"
        "</PropertyGroup></Project>\n",
        encoding="utf-8",
    )
    (tmp_path / "Unzip.cs").write_text(
        "ZipFile.ExtractToDirectory(archivePath, dest);\n", encoding="utf-8"
    )
    assert _zip_slip_findings(tmp_path) == []


def test_csharp_raw_string_literal_not_flagged(tmp_path: Path) -> None:
    target = tmp_path / "Docs.cs"
    target.write_text(
        "public class Docs {\n"
        '    public string Doc = """\n'
        "        entry.ExtractToFile(Path.Combine(dest, entry.FullName));\n"
        '    """;\n'
        "}\n",
        encoding="utf-8",
    )
    assert _zip_slip_findings(target) == []


def test_csharp_async_manual_writes_flagged(tmp_path: Path) -> None:
    target = tmp_path / "AsyncWrite.cs"
    target.write_text(
        "async Task Unpack(ZipArchive archive, string dest) {\n"
        "    foreach (var entry in archive.Entries) {\n"
        "        await File.WriteAllBytesAsync(Path.Combine(dest, entry.FullName), bytes);\n"
        "        await File.WriteAllTextAsync(Path.Combine(dest, entry.FullName), text);\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert [f.line for f in findings] == [3, 4]


@pytest.mark.parametrize(
    "source",
    [
        "const re = /\\/*/g;\n"
        "function bad(upload, dest) { new AdmZip(upload).extractAllTo(dest, true); }\n",
        "const re = /foo'/; new AdmZip(upload).extractAllTo(dest, true);\n",
    ],
)
def test_js_regex_literals_do_not_corrupt_preprocessing(tmp_path: Path, source: str) -> None:
    target = tmp_path / "regex.js"
    target.write_text(source, encoding="utf-8")
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].rule_id == "js-zip-slip"
    assert findings[0].severity == Severity.HIGH


def test_python_manual_namelist_typed_fstring_and_basename_reassignment(tmp_path: Path) -> None:
    target = tmp_path / "manual_variants.py"
    target.write_text(
        "import os, zipfile\n\n"
        "def unpack_namelist(src, dest):\n"
        "    with zipfile.ZipFile(src) as zf:\n"
        "        for name in zf.namelist():\n"
        "            target = os.path.join(dest, name)\n"
        '            with open(target, "wb") as out:\n'
        "                out.write(zf.read(name))\n\n"
        "def unpack_typed_and_fstring(src, dest):\n"
        "    with zipfile.ZipFile(src) as zf:\n"
        "        for m in zf.infolist():\n"
        "            target: str = os.path.join(dest, m.filename)\n"
        '            open(target, "wb")\n'
        '            out_path = f"{dest}/{m.filename}"\n'
        '            open(out_path, "wb")\n\n'
        "def unpack_reassigned_safe(src, dest):\n"
        "    with zipfile.ZipFile(src) as zf:\n"
        "        for m in zf.infolist():\n"
        "            name = m.filename\n"
        "            name = os.path.basename(name)\n"
        "            target = os.path.join(dest, name)\n"
        '            open(target, "wb")\n',
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert [f.line for f in findings] == [7, 14, 16]


def test_python_extraction_filter_reset_to_unsafe_is_flagged(tmp_path: Path) -> None:
    target = tmp_path / "reset_filter.py"
    target.write_text(
        "import tarfile\n"
        "def unpack(upload, dest):\n"
        "    with tarfile.open(upload) as tf:\n"
        "        tf.extraction_filter = tarfile.data_filter\n"
        '        tf.extraction_filter = "fully_trusted"\n'
        "        tf.extractall(dest)\n",
        encoding="utf-8",
    )
    findings = _zip_slip_findings(target)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH


def test_severity_cue_parity_request_response_and_py_decorators(tmp_path: Path) -> None:
    js_file = tmp_path / "handler.js"
    js_file.write_text(
        "function handle(request, response) {\n  new AdmZip(file).extractAllTo(dest, true);\n}\n",
        encoding="utf-8",
    )
    js_findings = _zip_slip_findings(js_file)
    assert len(js_findings) == 1
    assert js_findings[0].severity == Severity.HIGH

    py_file = tmp_path / "routes.py"
    py_file.write_text(
        "import zipfile\n\n"
        "@router.route('/a')\n"
        "def a(f, dest):\n"
        "    zipfile.ZipFile(f).extractall(dest)\n\n"
        "@bp.post('/b')\n"
        "def b(f, dest):\n"
        "    zipfile.ZipFile(f).extractall(dest)\n\n"
        "@bp.put('/c')\n"
        "def c(f, dest):\n"
        "    zipfile.ZipFile(f).extractall(dest)\n",
        encoding="utf-8",
    )
    py_findings = _zip_slip_findings(py_file)
    assert len(py_findings) == 3
    assert all(f.severity == Severity.HIGH for f in py_findings)
