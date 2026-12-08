"""The schemas a client sees have to match what the handlers do.

An MCP client only knows the options a tool declares in its ``inputSchema``, so an
option the handler honours but the schema leaves out cannot be used by any client,
and an option the schema advertises but the handler never reads is a promise the
server does not keep.
"""

from __future__ import annotations

import ast
import pathlib

import pytest

from argus.server import list_tools

SERVER = pathlib.Path(__file__).parent.parent / "src" / "argus" / "server.py"

# Declared on purpose without a reader: these describe scanners that do not exist yet.
RESERVED = {
    "scan_malware": {"timeout"},
    "scan_ml": {"timeout"},
    "scan_pci": {"timeout"},
}


def _server_tree() -> ast.Module:
    return ast.parse(SERVER.read_text(encoding="utf-8"))


def _dispatch_table() -> dict[str, str]:
    """Tool name -> the handler function the dispatch table calls for it."""
    table: dict[str, str] = {}
    for node in ast.walk(_server_tree()):
        if not isinstance(node, ast.If) or not isinstance(node.test, ast.Compare):
            continue
        left = node.test.left
        if not (isinstance(left, ast.Name) and left.id == "name"):
            continue
        comparators = node.test.comparators
        if not comparators or not isinstance(comparators[0], ast.Constant):
            continue
        for statement in node.body:
            if not (isinstance(statement, ast.Return) and isinstance(statement.value, ast.Tuple)):
                continue
            call = statement.value.elts[0]
            if isinstance(call, ast.Await) and isinstance(call.value, ast.Call):
                handler = call.value.func
                if isinstance(handler, ast.Name):
                    table[comparators[0].value] = handler.id
    return table


def _options_read(handler: str) -> set[str]:
    """The ``args`` keys ``handler`` reads, through ``args["x"]`` or ``args.get("x")``."""
    for node in ast.walk(_server_tree()):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef) and node.name == handler:
            keys: set[str] = set()
            for inner in ast.walk(node):
                if (
                    isinstance(inner, ast.Subscript)
                    and isinstance(inner.value, ast.Name)
                    and inner.value.id == "args"
                    and isinstance(inner.slice, ast.Constant)
                    and isinstance(inner.slice.value, str)
                ):
                    keys.add(inner.slice.value)
                if (
                    isinstance(inner, ast.Call)
                    and isinstance(inner.func, ast.Attribute)
                    and inner.func.attr == "get"
                    and isinstance(inner.func.value, ast.Name)
                    and inner.func.value.id == "args"
                    and inner.args
                    and isinstance(inner.args[0], ast.Constant)
                    and isinstance(inner.args[0].value, str)
                ):
                    keys.add(inner.args[0].value)
            return keys
    raise AssertionError(f"{handler} is not defined in {SERVER}")


async def _schemas() -> dict[str, dict]:
    return {tool.name: tool.input_schema for tool in await list_tools()}


@pytest.mark.asyncio
async def test_every_option_a_handler_reads_is_declared() -> None:
    schemas = await _schemas()
    table = _dispatch_table()
    assert len(table) == len(schemas), "the dispatch table and the advertised tools disagree"
    undeclared = {}
    for tool, handler in table.items():
        missing = _options_read(handler) - set(schemas[tool].get("properties") or {})
        if missing:
            undeclared[tool] = sorted(missing)
    assert not undeclared, (
        "handlers honour options their schema does not declare, so no client can pass them: "
        f"{undeclared}"
    )


@pytest.mark.asyncio
async def test_every_declared_option_is_read() -> None:
    schemas = await _schemas()
    table = _dispatch_table()
    unread = {}
    for tool, handler in table.items():
        declared = set(schemas[tool].get("properties") or {})
        ignored = declared - _options_read(handler) - RESERVED.get(tool, set())
        if ignored:
            unread[tool] = sorted(ignored)
    assert not unread, (
        f"schemas advertise options the handler never reads, so passing them does nothing: {unread}"
    )
