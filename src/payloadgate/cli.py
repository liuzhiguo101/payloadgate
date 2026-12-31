from __future__ import annotations

import json

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from payloadgate.address_validator import AddressValidator
from payloadgate.bytecode_inspector import BytecodeInspector
from payloadgate.decoder import CalldataDecoder
from payloadgate.models import ExitStatus
from payloadgate.typed_data_auditor import TypedDataAuditor

app = typer.Typer(help="PayloadGate Air-Gapped Smart Contract Security & Deployment Inspector")
console = Console()

@app.command("inspect-bytecode")
def inspect_bytecode_cmd(
    bytecode: str = typer.Argument(..., help="Deployment bytecode hex data"),
    abi: str | None = typer.Option(None, "--abi", help="Path to contract ABI JSON"),
    creation_bytecode: str | None = typer.Option(None, "--creation-bytecode", help="Creation bytecode prefix"),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON")
) -> None:
    abi_content = None
    if abi:
        try:
            with open(abi, "r", encoding="utf-8") as f:
                abi_content = f.read()
        except (OSError, UnicodeDecodeError) as e:
            console.print(f"[red]Failed to read ABI file: {e}[/red]")
            raise typer.Exit(ExitStatus.DECODE_OR_FORMAT_ERROR)

    try:
        inspector = BytecodeInspector(bytecode, creation_bytecode, abi_content)
        report = inspector.inspect()
    except (ValueError, TypeError) as e:
        if json_out:
            print(json.dumps({"error": str(e)}))
        else:
            console.print(f"[red]Bytecode inspection failed: {e}[/red]")
        raise typer.Exit(ExitStatus.DECODE_OR_FORMAT_ERROR)

    if json_out:
        print(report.model_dump_json(indent=2))
    else:
        console.print(Panel("[bold cyan]PayloadGate Deployment Bytecode Audit Report[/bold cyan]", expand=False))
        console.print(f"[bold]Raw Bytecode Length:[/bold] {report.raw_bytecode_len} bytes")

        meta = report.metadata
        console.print("\n[bold yellow]Compiler & Metadata (CBOR)[/bold yellow]")
        console.print(f"  Has CBOR Metadata: {meta.has_cbor_metadata}")
        if meta.has_cbor_metadata:
            console.print(f"  Solc Version: {meta.solc_version or 'N/A'}")
            console.print(f"  IPFS Hash: {meta.ipfs or 'N/A'}")

        if report.constructor_args:
            console.print("\n[bold green]Constructor Arguments[/bold green]")
            console.print(f"  Raw Hex: {report.constructor_args.raw_hex}")
            if report.constructor_args.decoded_params:
                console.print(f"  Decoded: {report.constructor_args.decoded_params}")

        if report.risks:
            console.print("\n[bold red]Security Risk Flags[/bold red]")
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Rule ID")
            table.add_column("Severity")
            table.add_column("Description")
            for risk in report.risks:
                table.add_row(risk.rule_id, risk.severity.value, risk.description)
            console.print(table)
        else:
            console.print("\n[green]No high-risk opcodes or vulnerabilities detected in deployment bytecode.[/green]")

    if any(r.severity.name in ("CRITICAL", "HIGH") for r in report.risks):
        raise typer.Exit(ExitStatus.RISK_FLAGGED)
    raise typer.Exit(ExitStatus.SAFE)

@app.command("decode")
def decode_cmd(
    calldata: str = typer.Argument(..., help="EVM Calldata hex"),
    abi: str | None = typer.Option(None, "--abi", help="Path to contract ABI JSON"),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON")
) -> None:
    decoder = CalldataDecoder(calldata)
    result = decoder.decode()

    if json_out:
        print(result.model_dump_json(indent=2))
    else:
        console.print(Panel(f"[bold]Method Signature:[/bold] {result.method_signature}"))
        console.print(f"[bold]Selector:[/bold] {result.selector}")
        if result.error:
            console.print(f"[red]Error:[/red] {result.error}")
        else:
            console.print(f"[green]Decoded Params:[/green] {result.decoded_params}")

    if result.error:
        raise typer.Exit(ExitStatus.DECODE_OR_FORMAT_ERROR)
    raise typer.Exit(ExitStatus.SAFE)

@app.command("check-address")
def check_address_cmd(
    address: str = typer.Argument(..., help="Address to validate"),
    chain: str = typer.Option("auto", "--chain", help="Chain type: auto|evm|btc|sol"),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON")
) -> None:
    is_valid = False
    detected_chain = chain
    if (chain == "auto" or chain == "evm") and AddressValidator.validate_evm(address):
        is_valid = True
        detected_chain = "evm"
    elif not is_valid and (chain == "auto" or chain == "btc") and AddressValidator.validate_btc(address):
        is_valid = True
        detected_chain = "btc"
    elif not is_valid and (chain == "auto" or chain == "sol") and AddressValidator.validate_sol(address):
        is_valid = True
        detected_chain = "sol"

    if json_out:
        print(json.dumps({"address": address, "chain": detected_chain, "is_valid": is_valid}, indent=2))
    else:
        status_str = "[green]VALID[/green]" if is_valid else "[red]INVALID[/red]"
        console.print(Panel(f"Address: {address}\nChain: {detected_chain}\nStatus: {status_str}"))

    if not is_valid:
        raise typer.Exit(ExitStatus.DECODE_OR_FORMAT_ERROR)
    raise typer.Exit(ExitStatus.SAFE)

@app.command("inspect-typed-data")
def inspect_typed_data_cmd(
    json_path: str = typer.Argument(..., help="Path to EIP-712 JSON file"),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON")
) -> None:
    try:
        with open(json_path, "r", encoding="utf-8") as f:
            content = f.read()
    except (OSError, UnicodeDecodeError) as e:
        console.print(f"[red]Failed to read JSON file: {e}[/red]")
        raise typer.Exit(ExitStatus.DECODE_OR_FORMAT_ERROR)

    auditor = TypedDataAuditor(content)
    report = auditor.audit()

    if json_out:
        print(report.model_dump_json(indent=2))
    else:
        console.print(Panel("[bold]EIP-712 Typed Data Audit Report[/bold]"))
        if report.risks:
            console.print("[red]Risks Flagged:[/red]")
            for r in report.risks:
                console.print(f" - [{r.severity.value}] {r.rule_id}: {r.description}")
        else:
            console.print("[green]No high risks found in EIP-712 typed data.[/green]")

    if report.risks:
        raise typer.Exit(ExitStatus.RISK_FLAGGED)
    raise typer.Exit(ExitStatus.SAFE)

@app.command("mcp")
def mcp_cmd() -> None:
    from payloadgate.mcp_server import main as mcp_main
    mcp_main()

if __name__ == "__main__":
    app()
