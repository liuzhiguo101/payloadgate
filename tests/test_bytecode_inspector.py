from __future__ import annotations

import cbor2

from payloadgate.bytecode_inspector import BytecodeInspector


def test_inspector_cbor():
    meta = {"solc": bytes([0, 8, 20]), "ipfs": b"\x12\x20\x12\x34"}
    cbor_data = cbor2.dumps(meta)
    cbor_hex = cbor_data.hex()
    meta_len = len(cbor_data)
    full_bytecode = "60806040" + cbor_hex + f"{meta_len:04x}"

    inspector = BytecodeInspector(full_bytecode)
    report = inspector.inspect()

    assert report.metadata.has_cbor_metadata is True
    assert report.metadata.solc_version == "0.8.20"
    assert report.metadata.ipfs == "0x12201234"

def test_push_opcode_masking():
    payload = "7f" + "ff" * 32 + "ff"
    inspector = BytecodeInspector(payload)
    report = inspector.inspect()

    selfdestruct_risks = [r for r in report.risks if r.rule_id == "BYTECODE_SELFDESTRUCT"]
    assert len(selfdestruct_risks) == 1

def test_constructor_args_peeling():
    creation = "60806040"
    args = "0000000000000000000000000000000000000000000000000000000000000001"
    full = creation + args

    inspector = BytecodeInspector(bytecode=full, creation_bytecode=creation)
    report = inspector.inspect()

    assert report.constructor_args is not None
    assert report.constructor_args.raw_hex == args

def test_mode_b_constructor_args_with_cbor():
    # Construct bytecode where CBOR is embedded inside, followed by constructor args at the end
    meta = {"solc": bytes([0, 8, 20]), "ipfs": b"\x12\x20\xaa\xbb"}
    cbor_data = cbor2.dumps(meta)
    cbor_hex = cbor_data.hex()
    meta_len = len(cbor_data)

    bytecode_core = "60806040" + cbor_hex + f"{meta_len:04x}"
    constructor_args = "0000000000000000000000000000000000000000000000000000000000000005"
    full_bytecode = bytecode_core + constructor_args

    inspector = BytecodeInspector(bytecode=full_bytecode)
    report = inspector.inspect()

    assert report.metadata.has_cbor_metadata is True
    assert report.metadata.solc_version == "0.8.20"
    assert report.constructor_args is not None
    assert report.constructor_args.raw_hex == constructor_args
