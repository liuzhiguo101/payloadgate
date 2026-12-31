from __future__ import annotations

STANDARD_SELECTORS: dict[str, tuple[str, list[str]]] = {
    "0xa9059cbb": ("transfer(address,uint256)", ["address", "uint256"]),
    "0x095ea7b3": ("approve(address,uint256)", ["address", "uint256"]),
    "0x23b872dd": ("transferFrom(address,address,uint256)", ["address", "address", "uint256"]),
    "0x70a08231": ("balanceOf(address)", ["address"]),
    "0xa22cb465": ("setApprovalForAll(address,bool)", ["address", "bool"]),
    "0xd505accf": ("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"]),
    "0x3659cfe6": ("upgradeTo(address)", ["address"]),
    "0xf2fde38b": ("transferOwnership(address)", ["address"]),
    "0x42842e0e": ("safeTransferFrom(address,address,uint256)", ["address", "address", "uint256"]),
    "0xb88d4fde": ("safeTransferFrom(address,address,uint256,bytes)", ["address", "address", "uint256", "bytes"]),
}

def lookup_selector(selector_hex: str) -> tuple[str, list[str]] | None:
    norm = selector_hex.lower()
    if not norm.startswith("0x"):
        norm = "0x" + norm
    return STANDARD_SELECTORS.get(norm)
