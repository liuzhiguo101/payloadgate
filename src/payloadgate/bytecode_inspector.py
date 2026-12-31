from __future__ import annotations

import json
from typing import Any

import cbor2
from eth_abi import decode

from .models import BytecodeReport, CompilerMetadata, ConstructorArgsResult, RiskFlag, Severity


class BytecodeInspector:
    def __init__(self, bytecode: str, creation_bytecode: str | None = None, abi_json: str | None = None) -> None:
        self.bytecode = bytecode.removeprefix("0x")
        self.creation_bytecode = creation_bytecode.removeprefix("0x") if creation_bytecode else None
        self.abi = json.loads(abi_json) if abi_json else None

    def inspect(self) -> BytecodeReport:
        metadata, cbor_end_idx, meta_len = self._extract_cbor_metadata_full()
        constructor_args = self._extract_constructor_args(metadata, cbor_end_idx, meta_len)
        risks = self._scan_opcodes()

        return BytecodeReport(
            metadata=metadata,
            constructor_args=constructor_args,
            risks=risks,
            raw_bytecode_len=len(self.bytecode) // 2
        )

    def _extract_cbor_metadata(self) -> CompilerMetadata:
        meta, _, _ = self._extract_cbor_metadata_full()
        return meta

    def _extract_cbor_metadata_full(self) -> tuple[CompilerMetadata, int, int]:
        if len(self.bytecode) < 4:
            return CompilerMetadata(), -1, 0

        try:
            meta_len_hex = self.bytecode[-4:]
            meta_len = int(meta_len_hex, 16)
            cbor_start_idx = len(self.bytecode) - 4 - (meta_len * 2)

            if cbor_start_idx >= 0:
                cbor_data_hex = self.bytecode[cbor_start_idx : len(self.bytecode) - 4]
                cbor_data = bytes.fromhex(cbor_data_hex)
                metadata_dict = cbor2.loads(cbor_data)

                if isinstance(metadata_dict, dict) and any(k in metadata_dict for k in ["solc", "ipfs", "bzzr0", "bzzr1"]):
                    return CompilerMetadata(
                        has_cbor_metadata=True,
                        solc_version=self._format_solc(metadata_dict.get("solc")),
                        ipfs=self._to_hex_str(metadata_dict.get("ipfs")),
                        bzzr0=self._to_hex_str(metadata_dict.get("bzzr0")),
                        bzzr1=self._to_hex_str(metadata_dict.get("bzzr1"))
                    ), len(self.bytecode), meta_len
        except (ValueError, TypeError, cbor2.CBORError):
            pass

        # Mode B: Search for CBOR signature anywhere in bytecode when constructor args are appended at the end
        for try_len in range(15, 120):
            cbor_byte_len = try_len
            segment_len = cbor_byte_len * 2
            for idx in range(len(self.bytecode) - segment_len - 4 + 1):
                try:
                    cbor_hex = self.bytecode[idx : idx + segment_len]
                    len_hex = self.bytecode[idx + segment_len : idx + segment_len + 4]
                    parsed_len = int(len_hex, 16)
                    if parsed_len == cbor_byte_len:
                        cbor_data = bytes.fromhex(cbor_hex)
                        metadata_dict = cbor2.loads(cbor_data)
                        if isinstance(metadata_dict, dict) and any(k in metadata_dict for k in ["solc", "ipfs", "bzzr0", "bzzr1"]):
                            return CompilerMetadata(
                                has_cbor_metadata=True,
                                solc_version=self._format_solc(metadata_dict.get("solc")),
                                ipfs=self._to_hex_str(metadata_dict.get("ipfs")),
                                bzzr0=self._to_hex_str(metadata_dict.get("bzzr0")),
                                bzzr1=self._to_hex_str(metadata_dict.get("bzzr1"))
                            ), idx + segment_len + 4, cbor_byte_len
                except (ValueError, TypeError, cbor2.CBORError):
                    pass

        return CompilerMetadata(), -1, 0

    def _extract_constructor_args(self, metadata: CompilerMetadata, cbor_end_idx: int, meta_len: int) -> ConstructorArgsResult | None:
        args_hex = ""
        if self.creation_bytecode:
            if self.bytecode.startswith(self.creation_bytecode):
                args_hex = self.bytecode[len(self.creation_bytecode):]
        elif metadata.has_cbor_metadata and cbor_end_idx != -1 and len(self.bytecode) > cbor_end_idx:
            args_hex = self.bytecode[cbor_end_idx:]

        if not args_hex:
            return None

        decoded_params: list[Any] | None = None
        if self.abi:
            constructor_abi = next((item for item in self.abi if item.get("type") == "constructor"), None)
            if constructor_abi:
                types = [inp["type"] for inp in constructor_abi.get("inputs", [])]
                try:
                    raw_decoded = decode(types, bytes.fromhex(args_hex))
                    decoded_params = [str(d) if isinstance(d, int) else d for d in raw_decoded]
                except (ValueError, TypeError):
                    pass

        return ConstructorArgsResult(raw_hex=args_hex, decoded_params=decoded_params)

    def _scan_opcodes(self) -> list[RiskFlag]:
        risks: list[RiskFlag] = []
        try:
            b = bytes.fromhex(self.bytecode)
        except (ValueError, TypeError):
            return risks

        i = 0
        while i < len(b):
            op = b[i]
            if 0x60 <= op <= 0x7f:
                push_bytes = op - 0x60 + 1
                i += push_bytes
            elif op == 0xff:
                risks.append(RiskFlag(rule_id="BYTECODE_SELFDESTRUCT", severity=Severity.CRITICAL, description=f"Found SELFDESTRUCT opcode at offset {i}"))
            elif op == 0xf4:
                risks.append(RiskFlag(rule_id="BYTECODE_DELEGATECALL", severity=Severity.MEDIUM, description=f"Found DELEGATECALL opcode at offset {i}"))
            elif op in (0xf0, 0xf5):
                risks.append(RiskFlag(rule_id="BYTECODE_CREATE", severity=Severity.INFO, description=f"Found CREATE/CREATE2 opcode at offset {i}"))
            i += 1
        return risks

    def _format_solc(self, solc_bytes: bytes | None) -> str | None:
        if not solc_bytes or len(solc_bytes) < 3:
            return None
        return f"{solc_bytes[0]}.{solc_bytes[1]}.{solc_bytes[2]}"

    def _to_hex_str(self, val: Any) -> str | None:
        if val is None:
            return None
        if isinstance(val, bytes):
            return "0x" + val.hex()
        if isinstance(val, str):
            return val if val.startswith("0x") else "0x" + val
        return str(val)
