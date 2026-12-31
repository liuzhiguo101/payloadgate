from __future__ import annotations

from payloadgate.models import BytecodeReport, CompilerMetadata, ExitStatus, Severity


def test_models_serialization():
    report = BytecodeReport(
        metadata=CompilerMetadata(has_cbor_metadata=True, solc_version="0.8.20"),
        raw_bytecode_len=100
    )
    data = report.model_dump()
    assert data["metadata"]["solc_version"] == "0.8.20"
    assert data["raw_bytecode_len"] == 100

def test_severity_enum():
    assert Severity.CRITICAL.value == "CRITICAL"

def test_exit_status_enum():
    assert ExitStatus.SAFE == 0
    assert ExitStatus.RISK_FLAGGED == 1
    assert ExitStatus.DECODE_OR_FORMAT_ERROR == 2
