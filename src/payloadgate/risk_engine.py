from __future__ import annotations

from .models import RiskFlag, Severity


class RiskEngine:
    UNLIMITED_THRESHOLD = 2**255

    @staticmethod
    def check_approval(spender: str, amount_or_bool: int | bool) -> list[RiskFlag]:
        risks = []
        if spender == "0x0000000000000000000000000000000000000000":
            risks.append(RiskFlag(
                rule_id="ZERO_ADDRESS_TARGET",
                severity=Severity.HIGH,
                description="Target address is the zero address"
            ))

        if isinstance(amount_or_bool, int) and amount_or_bool >= RiskEngine.UNLIMITED_THRESHOLD:
            risks.append(RiskFlag(
                rule_id="UNLIMITED_APPROVAL",
                severity=Severity.HIGH,
                description="Unlimited token approval detected"
            ))
        elif isinstance(amount_or_bool, bool) and amount_or_bool is True:
            risks.append(RiskFlag(
                rule_id="UNLIMITED_NFT_APPROVAL",
                severity=Severity.HIGH,
                description="setApprovalForAll(true) grants full NFT collection control"
            ))

        return risks

    @staticmethod
    def check_ownership_or_upgrade() -> RiskFlag:
        return RiskFlag(
            rule_id="PROXY_OR_OWNERSHIP_CHANGE",
            severity=Severity.MEDIUM,
            description="Proxy upgrade or ownership transfer detected"
        )
