import json
from pathlib import Path
from typing import Annotated, List, Optional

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
from obsidian.storage.interfaces import IStorageBackend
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
    air_gapped: Annotated[
        bool,
        typer.Option(
            "--air-gapped", help="Strictly block all outbound non-loopback network access."
        ),
    ] = False,
) -> None:
    cfg = load_config()
    if cfg.security.anti_forensics_enabled:
        activate_shield()
    if air_gapped or cfg.security.air_gapped:
        enable_airgap()


@app.command()
def ui(
    port: Annotated[int, typer.Option("--port", "-p", help="Localhost port for Web UI.")] = 8765,
    no_browser: Annotated[
        bool, typer.Option("--no-browser", help="Do not auto-open browser.")
    ] = False,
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
    name: Annotated[str, typer.Option("--name", "-n", help="Identity name (e.g. main-vault).")],
    password: Annotated[
        str, typer.Option("--password", prompt=True, hide_input=True, confirmation_prompt=True)
    ],
    overwrite: Annotated[
        bool, typer.Option("--overwrite", help="Overwrite an existing identity with the same name.")
    ] = False,
) -> None:
    """Generate a NIST Post-Quantum identity (ML-KEM-1024 + ML-DSA-87)."""
    cfg = load_config()
    with SecureBuffer(password) as pwd:
        pub, pub_path, key_path = IdentityManager.generate_identity(
            name, pwd, kdf_config=cfg.kdf, overwrite=overwrite
        )
    console.print(f"[bold green]Identity '{pub.name}' generated![/bold green]")
    console.print(f"Fingerprint : [cyan]{pub.fingerprint}[/cyan]")
    console.print(f"Public Key  : {pub_path}")
    console.print(f"Private Key : {key_path} (encrypted with Argon2id + AEAD)")


@app.command()
def encrypt(
    source: Annotated[Path, typer.Argument(exists=True, help="Source file or directory.")],
    output: Annotated[Path, typer.Argument(help="Output .obsvault container file.")],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
    mode: Annotated[
        str, typer.Option("--mode", "-m", help="hybrid_pqc or password_only")
    ] = "hybrid_pqc",
    identity: Annotated[Optional[str], typer.Option("--identity", "-i", help="PQC identity name.")] = None,
    identity_password: Annotated[
        Optional[str],
        typer.Option(
            "--identity-password",
            help="Optional separate password to unlock .obskey (defaults to --password).",
        ),
    ] = None,
    pipeline: Annotated[
        Optional[List[str]], typer.Option("--algo", "-a", help="Repeatable cipher layer name.")
    ] = None,
    shred: Annotated[
        bool, typer.Option("--shred", help="Securely shred source after encryption.")
    ] = False,
    no_padding: Annotated[
        bool, typer.Option("--no-padding", help="Disable size-hiding padding.")
    ] = False,
) -> None:
    """Standalone zero-knowledge encryption of a file or folder into a single .obsvault file."""
    cfg = load_config()
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd, SecureBuffer(identity_password or password) as id_pwd:
        priv = (
            IdentityManager.unlock_private_identity(identity, id_pwd)
            if (mode == "hybrid_pqc" and identity)
            else None
        )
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
    vault_file: Annotated[Path, typer.Argument(exists=True, help="Encrypted .obsvault file.")],
    output: Annotated[Path, typer.Argument(help="Destination directory or file path.")],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
    identity: Annotated[Optional[str], typer.Option("--identity", "-i", help="PQC identity name.")] = None,
    identity_password: Annotated[
        Optional[str],
        typer.Option("--identity-password", help="Optional separate password for .obskey."),
    ] = None,
) -> None:
    """Decrypt and verify a standalone .obsvault container."""
    proc = ObsidianProcessor()
    with SecureBuffer(password) as pwd, SecureBuffer(identity_password or password) as id_pwd:
        priv = IdentityManager.unlock_private_identity(identity, id_pwd) if identity else None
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
    source: Annotated[Path, typer.Argument(exists=True, help="Source file or directory.")],
    dest: Annotated[str, typer.Option("--dest", "-d", help="Local vault path or 'gdrive:<profile>'.")],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
    mode: Annotated[
        str, typer.Option("--mode", "-m", help="hybrid_pqc or password_only")
    ] = "hybrid_pqc",
    identity: Annotated[Optional[str], typer.Option("--identity", "-i", help="PQC identity name.")] = None,
    identity_password: Annotated[
        Optional[str],
        typer.Option("--identity-password", help="Optional separate password for .obskey."),
    ] = None,
    gdrive_password: Annotated[
        Optional[str],
        typer.Option("--gdrive-password", help="Optional separate password for .obscred."),
    ] = None,
    snapshot_mode: Annotated[
        str, typer.Option("--snapshot-mode", help="full or incremental")
    ] = "full",
    gdrive_folder: Annotated[str, typer.Option("--gdrive-folder")] = "ObsidianVault",
) -> None:
    """Create a zero-knowledge encrypted snapshot in Local or Google Drive storage."""
    cfg = load_config()
    proc = ObsidianProcessor()
    with (
        SecureBuffer(password) as pwd,
        SecureBuffer(identity_password or password) as id_pwd,
        SecureBuffer(gdrive_password or password) as gd_pwd,
    ):
        storage: IStorageBackend
        if dest.startswith("gdrive:"):
            storage = GoogleDriveStorageBackend(
                profile_name=dest.split(":", 1)[1], password=gd_pwd, folder_name=gdrive_folder
            )
        else:
            storage = LocalStorageBackend(dest)

        priv = (
            IdentityManager.unlock_private_identity(identity, id_pwd)
            if (mode == "hybrid_pqc" and identity)
            else None
        )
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
    dest: Annotated[str, typer.Option("--vault", "-v", help="Local vault path or 'gdrive:<profile>'.")],
    output: Annotated[Path, typer.Argument(help="Destination directory.")],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
    snapshot_id: Annotated[Optional[str], typer.Option("--snapshot", "-s", help="Snapshot ID.")] = None,
    identity: Annotated[Optional[str], typer.Option("--identity", "-i", help="PQC identity name.")] = None,
    identity_password: Annotated[
        Optional[str],
        typer.Option("--identity-password", help="Optional separate password for .obskey."),
    ] = None,
    gdrive_password: Annotated[
        Optional[str],
        typer.Option("--gdrive-password", help="Optional separate password for .obscred."),
    ] = None,
    gdrive_folder: Annotated[str, typer.Option("--gdrive-folder")] = "ObsidianVault",
) -> None:
    """Restore a snapshot from Local or Google Drive storage."""
    proc = ObsidianProcessor()
    with (
        SecureBuffer(password) as pwd,
        SecureBuffer(identity_password or password) as id_pwd,
        SecureBuffer(gdrive_password or password) as gd_pwd,
    ):
        storage: IStorageBackend
        if dest.startswith("gdrive:"):
            storage = GoogleDriveStorageBackend(
                profile_name=dest.split(":", 1)[1], password=gd_pwd, folder_name=gdrive_folder
            )
        else:
            storage = LocalStorageBackend(dest)

        priv = IdentityManager.unlock_private_identity(identity, id_pwd) if identity else None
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
    vault: Annotated[str, typer.Argument(help="Local vault path or 'gdrive:<profile>'.")],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
    snapshot_id: Annotated[Optional[str], typer.Option("--snapshot", "-s")] = None,
    identity: Annotated[Optional[str], typer.Option("--identity", "-i")] = None,
    identity_password: Annotated[
        Optional[str],
        typer.Option("--identity-password", help="Optional separate password for .obskey."),
    ] = None,
    gdrive_password: Annotated[
        Optional[str],
        typer.Option("--gdrive-password", help="Optional separate password for .obscred."),
    ] = None,
    gdrive_folder: Annotated[str, typer.Option("--gdrive-folder")] = "ObsidianVault",
) -> None:
    """Verify HMAC, ML-DSA-87 signature, encrypted manifest, and all blob SHA-256 hashes."""
    proc = ObsidianProcessor()
    with (
        SecureBuffer(password) as pwd,
        SecureBuffer(identity_password or password) as id_pwd,
        SecureBuffer(gdrive_password or password) as gd_pwd,
    ):
        storage: IStorageBackend = (
            GoogleDriveStorageBackend(
                profile_name=vault.split(":", 1)[1], password=gd_pwd, folder_name=gdrive_folder
            )
            if vault.startswith("gdrive:")
            else LocalStorageBackend(vault)
        )
        if snapshot_id:
            sid = snapshot_id
        else:
            ids = proc.list_snapshot_ids(storage)
            if not ids:
                raise ValueError("No snapshots found in vault.")
            sid = ids[-1]
        priv = IdentityManager.unlock_private_identity(identity, id_pwd) if identity else None
        try:
            res = proc.verify_snapshot(storage, sid, password=pwd, private_identity=priv)
        finally:
            if priv is not None:
                priv.wipe()
    console.print(f"[bold green]VERIFIED ✓[/bold green] {res}")


@app.command("gdrive-auth")
def gdrive_auth(
    profile: Annotated[str, typer.Option("--profile", "-p", help="Profile name to save.")],
    credentials_file: Annotated[
        Path, typer.Argument(exists=True, help="Google OAuth credentials.json")
    ],
    password: Annotated[str, typer.Option("--password", prompt=True, hide_input=True)],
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
