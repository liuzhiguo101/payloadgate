# PayloadGate

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)

**PayloadGate** is a **100% Air-Gapped, Zero-Key, Deterministic Smart Contract Deployment Bytecode & Transaction Payload
Security Engine**. Built for both developers and AI agents, it provides a unified CLI and MCP server to audit deployment
bytecode, strip constructor arguments, and catch malicious calldata offline—without leaking sensitive payloads to
third-party RPCs or APIs.

---



![payloadgate CLI Demo](https://raw.githubusercontent.com/liuzhiguo101/payloadgate/main/docs/demo.png)


## 📦 Installation

```bash
# Install via pip
pip install payloadgate

# Or run instantly without global installation via uvx
uvx payloadgate --help
```

---

## 🚀 Key Features

### 1. Deployment Bytecode Inspection (Pre-Deploy & Verification)

- **CBOR Metadata Fingerprinting**: Automatically parses the trailing 2-byte big-endian length prefix and `cbor2`payload
  to extract the exact `solc` compiler version (`x.y.z`) alongside `ipfs`, `bzzr0`, and `bzzr1` hashes.
- **Dual-Mode Constructor Argument Peeling**: Extracts and decodes ABI-encoded constructor arguments—supporting both
  explicit `--creation-bytecode` prefix stripping and automatic CBOR-boundary tail slicing (solving Etherscan/Blockscout
  verification headaches).
- **Instruction-Aware Opcode Scanner**: Safely skips `PUSH1`–`PUSH32` (`0x60`–`0x7f`) immediate data bytes to eliminate
  false positives while accurately flagging `SELFDESTRUCT` (`0xff`), `DELEGATECALL` (`0xf4`), and `CREATE`/`CREATE2`
  (`0xf0`/`0xf5`).

### 2. Transaction & Signature Security (Pre-Sign Guardrails)

- **Offline Calldata Decoding**: Decodes EVM calldata against a built-in offline 4-byte selector registry
  (`ERC-20/721/1155`, `permit`, `Permit2`, `upgradeTo`, `transferOwnership`) with human/agent-friendly byte-offset error
  translation.
- **Multi-Chain Address Validation**: Pure-math offline checksum validation for EVM (`EIP-55`), Bitcoin (`Base58Check` &
  `Bech32/Bech32m`), and Solana (`Base58` 32-byte pubkeys).
- **EIP-712 & Permit Risk Auditing**: Flags unlimited token approvals (`MAX_UINT256`), `setApprovalForAll`, high-risk
  `Permit` allowances, and zero-address targets.

---

## 💻 CLI Usage

PayloadGate supports rich terminal dashboards for humans and strict `--json` output for CI/CD pipelines.

```bash
# 1. Inspect deployment bytecode & detect dangerous opcodes (exits with code 1)
payloadgate inspect-bytecode 0x608060405200ff

# 2. Strip & decode constructor arguments using creation bytecode + ABI
payloadgate inspect-bytecode <full_deploy_tx_data> \
  --creation-bytecode <compiled_creation_hex> \
  --abi ./Contract.json

# 3. Decode raw EVM calldata offline
payloadgate decode 0x095ea7b30000000000000000000000001111111254fb6c44bac0bed2854e76f90643097dffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff

# 4. Validate multi-chain addresses mathematically
payloadgate check-address 0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 --chain evm

# 5. Audit EIP-712 typed data JSON
payloadgate inspect-typed-data ./permit_payload.json --json
```

---

## 🔌 MCP Server Integration

Add PayloadGate to **Claude Desktop**, **Cursor**, or any MCP-compatible agent client to give your AI offline bytecode
and transaction verification tools:

```json
{
  "mcpServers": {
    "payloadgate": {
      "command": "payloadgate",
      "args": [
        "mcp"
      ]
    }
  }
}
```

### Exposed Read-Only Tools

- `inspect_bytecode`: Extract `solc` version, peel/decode constructor args, and scan opcodes.
- `decode_calldata`: Decode EVM transaction input data offline.
- `validate_address`: Verify EVM, Bitcoin, and Solana address checksums.
- `audit_typed_data`: Inspect EIP-712 / Permit payloads for unlimited approvals.

---

## 🔒 Security & Determinism Guarantees

- **100% Air-Gapped**: Zero network calls, zero telemetry, zero RPC leaks.
- **Zero Key Handling**: No private key imports, wallet connections, or signing functions.
- **Fail-Closed Exit Contract**:
    - `0`: Safe / Validated
    - `1`: Security Risk Flagged (e.g., `SELFDESTRUCT`, `MAX_UINT256` approval, invalid checksum)
    - `2`: Decode, ABI, or Format Error

---

## 📄 License

Licensed under the [Apache License 2.0](LICENSE).

<!-- mcp-name: io.github.liuzhiguo101/payloadgate -->