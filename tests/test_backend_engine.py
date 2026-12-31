from __future__ import annotations

from payloadgate.address_validator import AddressValidator
from payloadgate.decoder import CalldataDecoder
from payloadgate.risk_engine import RiskEngine


def test_decoder():
    # approve(address,uint256)
    calldata = "0x095ea7b300000000000000000000000012345678901234567890123456789012345678900000000000000000000000000000000000000000000000000000000000000001"
    decoder = CalldataDecoder(calldata)
    result = decoder.decode()
    assert result.method_signature == "approve(address,uint256)"
    assert result.decoded_params[1] == "1"

def test_validator():
    assert AddressValidator.validate_evm("0x1234567890123456789012345678901234567890") is True
    assert AddressValidator.validate_evm("invalid") is False

def test_risk_engine():
    risks = RiskEngine.check_approval("0x1234567890123456789012345678901234567890", 2**256 - 1)
    assert any(r.rule_id == "UNLIMITED_APPROVAL" for r in risks)

    risks = RiskEngine.check_approval("0x0000000000000000000000000000000000000000", True)
    assert any(r.rule_id == "ZERO_ADDRESS_TARGET" for r in risks)
    assert any(r.rule_id == "UNLIMITED_NFT_APPROVAL" for r in risks)
