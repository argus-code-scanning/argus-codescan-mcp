"""Tests for PCI-DSS scan tool wiring."""

from __future__ import annotations

from pathlib import Path

import pytest

from argus.models import ScanType
from argus.tools import pci
from argus.tools.pci import run_pci_scan


@pytest.mark.asyncio
async def test_run_pci_scan_finds_cvv_column(tmp_path: Path):
    model = tmp_path / "models.py"
    model.write_text("cvv = Column(String(4))\n")
    result = await run_pci_scan(str(tmp_path))
    assert result.scan_type == ScanType.PCI
    assert result.tool == "argus-pci"
    assert any(f.rule_id == "pci-cvv-storage" for f in result.findings)
    assert all(f.scan_type == ScanType.PCI for f in result.findings)


@pytest.mark.asyncio
async def test_run_pci_scan_finds_card_number_in_log(tmp_path: Path):
    src = tmp_path / "pay.py"
    src.write_text('logger.info("charging %s", card_number)\n')
    result = await run_pci_scan(str(tmp_path))
    assert any(f.rule_id == "pci-pan-in-logs" for f in result.findings)


@pytest.mark.asyncio
async def test_run_pci_scan_finds_card_data_over_http(tmp_path: Path):
    src = tmp_path / "client.js"
    src.write_text('fetch("http://payments.example.com/charge?card_number=" + pan)\n')
    result = await run_pci_scan(str(tmp_path))
    assert any(f.rule_id == "pci-http-card-data" for f in result.findings)


@pytest.mark.asyncio
async def test_run_pci_scan_clean_file(tmp_path: Path):
    src = tmp_path / "clean.py"
    src.write_text('def greet(name):\n    return f"hello {name}"\n')
    result = await run_pci_scan(str(tmp_path))
    assert result.findings == []
    assert result.errors == []


@pytest.mark.asyncio
async def test_run_pci_scan_loads_rules(tmp_path: Path):
    result = await run_pci_scan(str(tmp_path))
    assert result.metadata["rule_pack"] == "pci-dss"
    assert result.metadata["rules_loaded"] > 0


@pytest.mark.asyncio
async def test_run_pci_scan_reports_missing_rule_pack(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(pci, "load_rules_from_files", lambda names: [])
    result = await run_pci_scan(str(tmp_path))
    assert result.findings == []
    assert any("no PCI-DSS rules loaded" in e for e in result.errors)


@pytest.mark.asyncio
async def test_scan_pci_mcp_tool(tmp_path: Path):
    from argus.server import call_tool, list_tools

    assert "scan_pci" in {tool.name for tool in await list_tools()}
    (tmp_path / "pay.py").write_text('logger.info("charging %s", card_number)\n')
    result = await call_tool("scan_pci", {"target": str(tmp_path), "format": "json"})
    assert "pci-pan-in-logs" in result[0].text


@pytest.mark.parametrize(
    "line",
    [
        'CARD = "4539148803436467"\n',
        'card = "4539 1488 0343 6467"\n',
        "amex = '3761-249833-04571'\n",
    ],
)
@pytest.mark.asyncio
async def test_run_pci_scan_flags_luhn_valid_pan(tmp_path: Path, line: str):
    (tmp_path / "billing.py").write_text(line)
    result = await run_pci_scan(str(tmp_path))
    pans = [f for f in result.findings if f.rule_id == "pci-pan-in-source"]
    assert len(pans) == 1
    assert pans[0].line == 1


@pytest.mark.parametrize(
    "line",
    [
        'CARD = "4539148803436468"\n',  # fails Luhn
        'CARD = "4111111111111111"\n',  # well-known test card
        "created_at = 1700000000000123\n",  # not a card prefix
        'ref = "4539-1488-0343-6467-9"\n',  # longer dashed id, not a card
    ],
)
@pytest.mark.asyncio
async def test_run_pci_scan_drops_pan_candidates(tmp_path: Path, line: str):
    (tmp_path / "billing.py").write_text(line)
    result = await run_pci_scan(str(tmp_path))
    assert not [f for f in result.findings if f.rule_id == "pci-pan-in-source"]


@pytest.mark.asyncio
async def test_run_pci_scan_ignores_pan_in_test_paths(tmp_path: Path):
    tests_dir = tmp_path / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_billing.py").write_text('CARD = "4539148803436467"\n')
    result = await run_pci_scan(str(tmp_path))
    assert not [f for f in result.findings if f.rule_id == "pci-pan-in-source"]
    assert result.metadata["pan_candidates_dropped"] == 1


@pytest.mark.asyncio
async def test_run_pci_scan_checks_pan_when_target_is_a_file(tmp_path: Path):
    src = tmp_path / "billing.py"
    src.write_text('CARD = "4539148803436467"\n')
    result = await run_pci_scan(str(src))
    assert any(f.rule_id == "pci-pan-in-source" for f in result.findings)


# --- #292: card context, not Luhn alone -------------------------------------------


@pytest.mark.asyncio
async def test_run_pci_scan_drops_luhn_passing_noise_without_card_context(tmp_path: Path):
    """#292: coordinates, long IDs, timestamps and bare Luhn-valid runs are not cards."""
    (tmp_path / "centroids.js").write_text(
        "export const CENTROIDS = [23.45678901234567, 45.67890123456789, 12.34567890123456];\n"
        "export const IDS = [4539148803436467, 4539148803436509];\n"
        'export const token = "4539148803436467";\n'
        "const created = 4539148803433;\n"
    )
    result = await run_pci_scan(str(tmp_path))
    assert not [f for f in result.findings if f.rule_id == "pci-pan-in-source"]


@pytest.mark.asyncio
async def test_run_pci_scan_keeps_pan_with_card_context(tmp_path: Path):
    """#292: a card key on the line, card-typical grouping, or a network brand keeps it."""
    (tmp_path / "billing.js").write_text(
        'const order = { cardNumber: "4539148803436467" };\n'
        'const saved = "4539 1488 0343 6467";\n'
        'const amex = "3761-249833-04571";\n'
    )
    result = await run_pci_scan(str(tmp_path))
    pans = [f for f in result.findings if f.rule_id == "pci-pan-in-source"]
    assert sorted(f.line for f in pans) == [1, 2, 3]


@pytest.mark.asyncio
async def test_run_pci_scan_card_words_in_camel_case(tmp_path: Path):
    """#292: creditCard / customerCard count as card context; discard / company do not."""
    (tmp_path / "checkout.ts").write_text(
        'const creditCard = "4539148803436467";\n'
        'const customerCard = "4539148803436467";\n'
        'const PAYMENT_PAN = "4539148803436467";\n'
        "const discardAfter = 4539148803436467;\n"
        "const companyId = 4539148803436467;\n"
    )
    result = await run_pci_scan(str(tmp_path))
    pans = [f for f in result.findings if f.rule_id == "pci-pan-in-source"]
    assert sorted(f.line for f in pans) == [1, 2, 3]


@pytest.mark.asyncio
async def test_run_pci_scan_network_lengths(tmp_path: Path):
    """#292: Visa 13/16/19 and Discover 19 are real lengths; a 15-digit Visa is not."""
    (tmp_path / "cards.py").write_text(
        'card = "4539888888883"\n'
        'card = "4539888888888888888"\n'
        'card = "6011888888888888886"\n'
        'card = "453988888888888"\n'
    )
    result = await run_pci_scan(str(tmp_path))
    pans = [f for f in result.findings if f.rule_id == "pci-pan-in-source"]
    assert sorted(f.line for f in pans) == [1, 2, 3]
