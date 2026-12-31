from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from .address_validator import AddressValidator
from .bytecode_inspector import BytecodeInspector
from .decoder import CalldataDecoder
from .typed_data_auditor import TypedDataAuditor

mcp = FastMCP("PayloadGate", instructions="Air-Gapped Smart Contract Security & Deployment Inspector")

@mcp.tool()
def inspect_bytecode(bytecode: str, creation_bytecode: str | None = None, abi_json: str | None = None) -> str:
    """Inspect EVM deployment bytecode, extract CBOR metadata and scan opcodes."""
    inspector = BytecodeInspector(bytecode, creation_bytecode, abi_json)
    report = inspector.inspect()
    return report.model_dump_json(indent=2)

@mcp.tool()
def decode_calldata(calldata: str) -> str:
    """Decode EVM transaction calldata offline using standard 4-byte registry."""
    decoder = CalldataDecoder(calldata)
    result = decoder.decode()
    return result.model_dump_json(indent=2)

@mcp.tool()
def validate_address(address: str, chain: str = "auto") -> str:
    """Validate multi-chain addresses (EVM, Bitcoin, Solana) mathematically."""
    is_valid = False
    detected_chain = chain
    if (chain == "auto" or chain == "evm") and AddressValidator.validate_evm(address):
        is_valid = True
        detected_chain = "evm"
    elif not is_valid and (chain == "auto" or chain == "btc") and AddressValidator.validate_btc(address):
        is_valid = True
        detected_chain = "btc"
    elif not is_valid and (chain == "auto" or chain == "sol") and AddressValidator.validate_sol(address):
        is_valid = True
        detected_chain = "sol"

    return json.dumps({"address": address, "chain": detected_chain, "is_valid": is_valid}, indent=2)

@mcp.tool()
def audit_typed_data(json_data: str) -> str:
    """Audit EIP-712 structured data and permit messages for risks."""
    auditor = TypedDataAuditor(json_data)
    report = auditor.audit()
    return report.model_dump_json(indent=2)

def main() -> None:
    mcp.run(transport="stdio")

if __name__ == "__main__":
    main()
