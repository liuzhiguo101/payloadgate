from __future__ import annotations

from typer.testing import CliRunner

from payloadgate.cli import app
from payloadgate.mcp_server import decode_calldata, inspect_bytecode, validate_address

runner = CliRunner()

def test_cli_check_address():
    result = runner.invoke(app, ["check-address", "0x1234567890123456789012345678901234567890", "--json"])
    assert result.exit_code == 0
    assert "evm" in result.output

def test_cli_decode():
    # approve selector
    result = runner.invoke(app, ["decode", "0x095ea7b300000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001", "--json"])
    assert result.exit_code == 0
    assert "approve(address,uint256)" in result.output

def test_mcp_tools_direct():
    res_inspect = inspect_bytecode("60806040")
    assert "raw_bytecode_len" in res_inspect

    res_decode = decode_calldata("0x095ea7b300000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001")
    assert "approve(address,uint256)" in res_decode

    res_addr = validate_address("0x1234567890123456789012345678901234567890")
    assert "evm" in res_addr
