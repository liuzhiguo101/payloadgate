from __future__ import annotations

from eth_abi import decode

from .abi_registry import lookup_selector
from .models import DecodeResult


class CalldataDecoder:
    def __init__(self, calldata: str) -> None:
        self.calldata = calldata.removeprefix("0x")

    def decode(self) -> DecodeResult:
        if len(self.calldata) < 8:
            return DecodeResult(
                selector="0x",
                method_signature="Invalid Calldata",
                decoded_params=[],
                error="Calldata too short (< 4 bytes for selector)"
            )

        selector = "0x" + self.calldata[:8]
        params_hex = self.calldata[8:]

        match = lookup_selector(selector)
        if not match:
            return DecodeResult(
                selector=selector,
                method_signature="Unknown Selector",
                decoded_params=[],
                error=f"Selector {selector} not found in offline registry (UNKNOWN_SELECTOR)"
            )

        sig, types = match
        try:
            decoded = decode(types, bytes.fromhex(params_hex))
            formatted = [str(d) if isinstance(d, int) else d for d in decoded]
            return DecodeResult(
                selector=selector,
                method_signature=sig,
                decoded_params=formatted
            )
        except (ValueError, TypeError) as e:
            return DecodeResult(
                selector=selector,
                method_signature=sig,
                decoded_params=[],
                error=f"ABI decode error (truncated or mismatched parameters): {e!s}"
            )
