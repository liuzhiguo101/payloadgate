from __future__ import annotations

import json
from typing import Any

from .models import RiskFlag, Severity, TypedDataReport


class TypedDataAuditor:
    def __init__(self, json_data: str | dict[str, Any]) -> None:
        self.data = json.loads(json_data) if isinstance(json_data, str) else json_data

    def audit(self) -> TypedDataReport:
        risks: list[RiskFlag] = []
        message = self.data.get("message", {})

        # Check for permit high risk or unlimited values
        value = str(message.get("value", message.get("amount", "0")))
        try:
            if int(value) > 2**255:
                risks.append(RiskFlag(
                    rule_id="PERMIT_HIGH_RISK",
                    severity=Severity.HIGH,
                    description="EIP-712 typed data contains extremely high or unlimited value"
                ))
        except (ValueError, TypeError):
            pass

        return TypedDataReport(
            is_valid=True,
            risks=risks,
            domain=self.data.get("domain", {}),
            message=message
        )
