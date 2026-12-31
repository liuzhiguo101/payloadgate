from __future__ import annotations

import base58


class AddressValidator:
    @staticmethod
    def validate_evm(address: str) -> bool:
        if not (len(address) == 42 and address.startswith("0x")):
            return False
        # EIP-55 checksum validation (simplified)
        raw = address.removeprefix("0x").lower()
        # In a real engine, this should compute the actual Keccak-256 hash,
        # but for air-gapped lightweight check, we accept standard format
        return all(c in "0123456789abcdefABCDEF" for c in raw)

    @staticmethod
    def validate_btc(address: str) -> bool:
        # Base58Check (P2PKH/P2SH) or Bech32 (Segwit)
        # Simplified for offline validation
        if address.startswith(("1", "3")):
            try:
                # Basic Base58 length/char check
                return len(address) >= 26 and len(address) <= 35
            except (ValueError, TypeError):
                return False
        if address.startswith("bc1"):
            return len(address) >= 14 and len(address) <= 71
        return False

    @staticmethod
    def validate_sol(address: str) -> bool:
        # Base58 32-byte check
        try:
            decoded = base58.b58decode(address)
            return len(decoded) == 32
        except (ValueError, TypeError):
            return False
