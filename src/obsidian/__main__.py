import json
from pathlib import Path
from typing import List, Optional

import typer
from rich.console import Console
from rich.table import Table

from obsidian.core.antiforensics import activate_shield, enable_airgap
from obsidian.core.config import load_config
from obsidian.core.memory import SecureBuffer
from obsidian.core.processor import BackupOptions, ObsidianProcessor
from obsidian.crypto.pqc import IdentityManager
from obsidian.crypto.registry import default_registry
from obsidian.storage.gdrive import GoogleDriveStorageBackend
from obsidian.storage.local import LocalStorageBackend
from obsidian.web.server import run_server

app = typer.Typer(
    name="obsidian",
    help="Obsidian Vault — Paranoid-Grade Quantum-Resistant Backup & Encryption Tool",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def _startup(
    air_gapped: bool = typer.Option(
        False, "--air-gapped", help="Strictly block all outbound non-loopback network access."
    ),
) -> None:
    cfg = load_config()
    if cfg.security.anti_forensics_enabled:
        activate_shield()
    if air_gapped or cfg.security.air_gapped:
        enable_airgap()


@app.command()
def ui(
    port: int = typer.Option(8765, "--port", "-p", help="Localhost port for Web UI."),
    no_browser: bool = typer.Option(False, "--no-browser", help="Do not auto-open browser."),
) -> None:
    """Launch the offline 127.0.0.1 Web UI console."""
    run_server(host="127.0.0.1", port=port, open_browser=not no_browser)


@app.command()
def algorithms() -> None:
    """List all encryption algorithms registered in AlgorithmRegistry."""
    table = Table(title="Registered Symmetric AEAD Engines")
    table.add_column("Algorithm", style="cyan", no_wrap=True)
    table.add_column("Standard", style="green")
    table.add_column("Key Bits", justify="right")
    table.add_column("Description")
    for algo in default_registry.list_algorithms():
        table.add_row(
            str(algo["name"]),
            str(algo["standard"]),
            str(algo["key_size_bits"]),
            str(algo["description"]),
        )
    console.print(table)


@app.command()
def keygen(
    name: str = typer.Option(..., "--name", "-n", help="Identity name (e.g. main-vault)."),
    password: str = typer.Option(
        ..., "--password", prompt=True, hide_input=True, confirmation_prompt=True
    ),
) -> None:
    """Generate a NIST Post-Quantum identity (ML-KEM-1024 + ML-DSA-87)."""
    cfg = load_config()
    with SecureBuffer(password) as pwd:
        pub, pub_path, key_path = IdentityManager.generate_identity(name, pwd, kdf_config=cfg.kdf)
    console.print(f"[bold green]Identity '{pub.name}' generated![/bold green]")
    console.print(f"Fingerprint : [cyan]{pub.fingerprint}[/cyan]")
    console.print(f"Public Key  : {pub_path}")
    console.print(f"Private Key : {key_path} (encrypted with Argon2id + AEAD)")


@app.command()
def encrypt(
    source: Path = typer.Argument(..., exists=True, help="Source file or directory."),
    output: Path = typer.Argument(..., help="Output .obsvault container file."),
    mode: str = typer.Option("hybrid_pqc", "--mode", "-m", help="hybrid_pqc or password_only"),
    identity: Optional[str] = typer.Option(None, "--identity", "-i", help="PQC identity name."),
    pipeline: Optional[List[str]] = typer.Option(
        None, "--algo", "-a", help="Repeatable cipher layer name."
    ),
    shred: bool = typer.Option(False, "--shred", help="Securely shred source after encryption."),
    no_padding: bool = typer.Option(False, "--no-padding", help="Disable size-hiding padding."),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Standalone zero-knowledge encryption of a file or folder into a single .obsvault file."""
    cfg = load_config()
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd:
        priv = IdentityManager.unlock_private_identity(identity, pwd) if (mode == "hybrid_pqc" and identity) else None
        try:
            opts = BackupOptions(
                pipeline=pipeline or list(cfg.crypto.pipeline),
                mode=mode,
                compression=cfg.backup.compression,
                enable_padding=not no_padding,
                padding_block_size=cfg.crypto.padding_block_size,
                chunk_size_bytes=cfg.backup.chunk_size_bytes,
                shred_source=shred,
                kdf=cfg.kdf,
            )
            summary = proc.encrypt_standalone(
                source, output, password=pwd, options=opts, private_identity=priv
            )
        finally:
            if priv is not None:
                priv.wipe()
    console.print(
        f"[bold green]Encrypted![/bold green] {summary.file_count} file(s), "
        f"pipeline={summary.pipeline}, PQC-signed={summary.pqc_signed}"
    )


@app.command()
def decrypt(
    vault_file: Path = typer.Argument(..., exists=True, help="Encrypted .obsvault file."),
    output: Path = typer.Argument(..., help="Destination directory or file path."),
    identity: Optional[str] = typer.Option(None, "--identity", "-i", help="PQC identity name."),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Decrypt and verify a standalone .obsvault container."""
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd:
        priv = IdentityManager.unlock_private_identity(identity, pwd) if identity else None
        try:
            restored = proc.decrypt_standalone(
                vault_file, output, password=pwd, private_identity=priv
            )
        finally:
            if priv is not None:
                priv.wipe()
    console.print(f"[bold green]Verified & decrypted to:[/bold green] {restored}")


@app.command()
def backup(
    source: Path = typer.Argument(..., exists=True, help="Source file or directory."),
    dest: str = typer.Option(..., "--dest", "-d", help="Local vault path or 'gdrive:<profile>'."),
    mode: str = typer.Option("hybrid_pqc", "--mode", "-m", help="hybrid_pqc or password_only"),
    identity: Optional[str] = typer.Option(None, "--identity", "-i", help="PQC identity name."),
    snapshot_mode: str = typer.Option("full", "--snapshot-mode", help="full or incremental"),
    gdrive_folder: str = typer.Option("ObsidianVault", "--gdrive-folder"),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Create a zero-knowledge encrypted snapshot in Local or Google Drive storage."""
    cfg = load_config()
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd:
        if dest.startswith("gdrive:"):
            storage = GoogleDriveStorageBackend(
                profile_name=dest.split(":", 1)[1], password=pwd, folder_name=gdrive_folder
            )
        else:
            storage = LocalStorageBackend(dest)

        priv = IdentityManager.unlock_private_identity(identity, pwd) if (mode == "hybrid_pqc" and identity) else None
        try:
            opts = BackupOptions(
                pipeline=list(cfg.crypto.pipeline),
                mode=mode,
                compression=cfg.backup.compression,
                enable_padding=cfg.crypto.enable_padding,
                padding_block_size=cfg.crypto.padding_block_size,
                chunk_size_bytes=cfg.backup.chunk_size_bytes,
                snapshot_mode=snapshot_mode,
                kdf=cfg.kdf,
            )
            summary = proc.backup_to_storage(
                source, storage, password=pwd, options=opts, private_identity=priv
            )
        finally:
            if priv is not None:
                priv.wipe()
    console.print(
        f"[bold green]Snapshot {summary.snapshot_id} created![/bold green] "
        f"files={summary.file_count}, uploaded_chunks={summary.uploaded_chunks}, reused={summary.reused_files}"
    )


@app.command()
def restore(
    dest: str = typer.Option(..., "--vault", "-v", help="Local vault path or 'gdrive:<profile>'."),
    output: Path = typer.Argument(..., help="Destination directory."),
    snapshot_id: Optional[str] = typer.Option(None, "--snapshot", "-s", help="Snapshot ID."),
    identity: Optional[str] = typer.Option(None, "--identity", "-i", help="PQC identity name."),
    gdrive_folder: str = typer.Option("ObsidianVault", "--gdrive-folder"),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Restore a snapshot from Local or Google Drive storage."""
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd:
        if dest.startswith("gdrive:"):
            storage = GoogleDriveStorageBackend(
                profile_name=dest.split(":", 1)[1], password=pwd, folder_name=gdrive_folder
            )
        else:
            storage = LocalStorageBackend(dest)

        priv = IdentityManager.unlock_private_identity(identity, pwd) if identity else None
        try:
            restored = proc.restore_from_storage(
                storage, output, snapshot_id=snapshot_id, password=pwd, private_identity=priv
            )
        finally:
            if priv is not None:
                priv.wipe()
    console.print(f"[bold green]Restored to:[/bold green] {restored}")


@app.command()
def verify(
    vault: str = typer.Argument(..., help="Local vault path or 'gdrive:<profile>'."),
    snapshot_id: Optional[str] = typer.Option(None, "--snapshot", "-s"),
    identity: Optional[str] = typer.Option(None, "--identity", "-i"),
    gdrive_folder: str = typer.Option("ObsidianVault", "--gdrive-folder"),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Verify HMAC, ML-DSA-87 signature, encrypted manifest, and all blob SHA-256 hashes."""
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd:
        storage = (
            GoogleDriveStorageBackend(
                profile_name=vault.split(":", 1)[1], password=pwd, folder_name=gdrive_folder
            )
            if vault.startswith("gdrive:")
            else LocalStorageBackend(vault)
        )
        sid = snapshot_id or proc.list_snapshot_ids(storage)[-1]
        priv = IdentityManager.unlock_private_identity(identity, pwd) if identity else None
        try:
            res = proc.verify_snapshot(storage, sid, password=pwd, private_identity=priv)
        finally:
            if priv is not None:
                priv.wipe()
    console.print(f"[bold green]VERIFIED ✓[/bold green] {res}")


@app.command("gdrive-auth")
def gdrive_auth(
    profile: str = typer.Option(..., "--profile", "-p", help="Profile name to save."),
    credentials_file: Path = typer.Argument(..., exists=True, help="Google OAuth credentials.json"),
    password: str = typer.Option(..., "--password", prompt=True, hide_input=True),
) -> None:
    """Authorize Google Drive OAuth and store the token encrypted in .obscred."""
    client_cfg = json.loads(credentials_file.read_text(encoding="utf-8"))
    with SecureBuffer(password) as pwd:
        out_path = GoogleDriveStorageBackend.authorize_from_client_config(
            profile, client_cfg, pwd
        )
    console.print(f"[bold green]Encrypted Google Drive profile saved:[/bold green] {out_path}")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
