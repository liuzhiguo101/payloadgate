from __future__ import annotations

from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, Field


class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    INFO = "INFO"

class ExitStatus(IntEnum):
    SAFE = 0
    RISK_FLAGGED = 1
    DECODE_OR_FORMAT_ERROR = 2

class RiskFlag(BaseModel):
    rule_id: str
    severity: Severity
    description: str

class CompilerMetadata(BaseModel):
    has_cbor_metadata: bool = False
    solc_version: str | None = None
    ipfs: str | None = None
    bzzr0: str | None = None
    bzzr1: str | None = None

class ConstructorArgsResult(BaseModel):
    raw_hex: str
    decoded_params: list[Any] | None = None

class BytecodeReport(BaseModel):
    metadata: CompilerMetadata
    constructor_args: ConstructorArgsResult | None = None
    risks: list[RiskFlag] = Field(default_factory=list)
    raw_bytecode_len: int

class DecodeResult(BaseModel):
    selector: str
    method_signature: str
    decoded_params: list[Any] = Field(default_factory=list)
    risks: list[RiskFlag] = Field(default_factory=list)
    error: str | None = None

class AddressCheckResult(BaseModel):
    address: str
    chain: str
    is_valid: bool
    checksum_valid: bool | None = None
    warning: str | None = None

class TypedDataReport(BaseModel):
    is_valid: bool
    risks: list[RiskFlag] = Field(default_factory=list)
    domain: dict[str, Any] = Field(default_factory=dict)
    message: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None
