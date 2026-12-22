import hmac
import json
import secrets
import threading
import time
import webbrowser
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from obsidian.core.antiforensics import (
    AirGapViolationError,
    activate_shield,
    disable_airgap,
    enable_airgap,
    is_airgapped,
    is_shield_active,
)
from obsidian.core.config import KdfConfig, ObsidianConfig, load_config, save_config
from obsidian.core.memory import SecureBuffer, active_buffer_count, wipe_all_buffers
from obsidian.core.processor import BackupOptions, ObsidianProcessor
from obsidian.crypto.pqc import IdentityManager, PublicIdentity, UnlockedPrivateIdentity
from obsidian.crypto.registry import default_registry
from obsidian.storage.gdrive import EncryptedCredentialVault, GoogleDriveStorageBackend
from obsidian.storage.interfaces import IStorageBackend, default_storage_registry
from obsidian.storage.local import LocalStorageBackend

STATIC_DIR = Path(__file__).parent / "static"


# =============================================================================
#  Pydantic Request Models
# =============================================================================


class IdentityCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=8)


class AirGapRequest(BaseModel):
    enabled: bool


class ConfigUpdateRequest(BaseModel):
    pipeline: Optional[List[str]] = None
    default_mode: Optional[str] = None
    enable_padding: Optional[bool] = None
    padding_block_size: Optional[int] = None
    compression: Optional[str] = None
    chunk_size_bytes: Optional[int] = None
    default_snapshot_mode: Optional[str] = None
    memory_cost_kib: Optional[int] = None
    time_cost: Optional[int] = None
    parallelism: Optional[int] = None
    auto_lock_minutes: Optional[int] = None
    language: Optional[str] = None


class StandaloneEncryptRequest(BaseModel):
    source_path: str
    output_file: str
    password: Optional[str] = None
    mode: str = "hybrid_pqc"
    identity_name: Optional[str] = None
    sign_with_private: bool = True
    pipeline: Optional[List[str]] = None
    compression: str = "zlib"
    enable_padding: bool = True
    shred_source: bool = False


class StandaloneDecryptRequest(BaseModel):
    vault_file: str
    output_path: str
    password: Optional[str] = None
    identity_name: Optional[str] = None


class BackupRequest(BaseModel):
    source_path: str
    storage_type: str = "local"  # "local" or "gdrive"
    local_dir: Optional[str] = None
    gdrive_profile: Optional[str] = None
    gdrive_folder: str = "ObsidianVault"
    gdrive_password: Optional[str] = None
    password: Optional[str] = None
    mode: str = "hybrid_pqc"
    identity_name: Optional[str] = None
    sign_with_private: bool = True
    pipeline: Optional[List[str]] = None
    compression: str = "zlib"
    enable_padding: bool = True
    snapshot_mode: str = "full"
    shred_source: bool = False


class RestoreRequest(BaseModel):
    storage_type: str = "local"
    local_dir: Optional[str] = None
    gdrive_profile: Optional[str] = None
    gdrive_folder: str = "ObsidianVault"
    gdrive_password: Optional[str] = None
    output_path: str
    snapshot_id: Optional[str] = None
    password: Optional[str] = None
    identity_name: Optional[str] = None


class SnapshotQueryRequest(BaseModel):
    storage_type: str = "local"
    local_dir: Optional[str] = None
    gdrive_profile: Optional[str] = None
    gdrive_folder: str = "ObsidianVault"
    gdrive_password: Optional[str] = None
    snapshot_id: Optional[str] = None
    password: Optional[str] = None
    identity_name: Optional[str] = None


class GDriveSaveCredRequest(BaseModel):
    profile_name: str
    client_config_json: str
    password: str
    run_oauth: bool = False


# =============================================================================
#  Job Tracker for Background Operations
# =============================================================================


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}

    def create(self, kind: str) -> str:
        job_id = secrets.token_hex(8)
        with self._lock:
            self._jobs[job_id] = {
                "job_id": job_id,
                "kind": kind,
                "status": "running",
                "message": "Starting...",
                "current": 0,
                "total": 1,
                "result": None,
                "error": None,
                "started_at": time.time(),
            }
        return job_id

    def update(self, job_id: str, message: str, current: int, total: int) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["message"] = message
                self._jobs[job_id]["current"] = current
                self._jobs[job_id]["total"] = max(1, total)

    def complete(self, job_id: str, result: Any) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["status"] = "completed"
                self._jobs[job_id]["current"] = self._jobs[job_id]["total"]
                self._jobs[job_id]["result"] = result
                self._jobs[job_id]["message"] = "Completed"

    def fail(self, job_id: str, error: str) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["status"] = "failed"
                self._jobs[job_id]["error"] = error
                self._jobs[job_id]["message"] = error

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return dict(self._jobs[job_id]) if job_id in self._jobs else None


def _build_storage(
    storage_type: str,
    local_dir: Optional[str],
    gdrive_profile: Optional[str],
    gdrive_folder: str,
    gdrive_password: Optional[SecureBuffer],
) -> IStorageBackend:
    if storage_type == "local":
        if not local_dir:
            raise ValueError("local_dir is required for local storage.")
        return LocalStorageBackend(local_dir)
    if storage_type == "gdrive":
        if not gdrive_profile:
            raise ValueError("gdrive_profile is required for Google Drive storage.")
        return GoogleDriveStorageBackend(
            profile_name=gdrive_profile,
            password=gdrive_password,
            folder_name=gdrive_folder or "ObsidianVault",
        )
    raise ValueError(f"Unsupported storage_type: {storage_type}")


def create_app(
    session_token: Optional[str] = None,
    config_path: Optional[Path] = None,
) -> FastAPI:
    token = session_token or secrets.token_urlsafe(32)
    app = FastAPI(title="Obsidian Vault Local UI", docs_url=None, redoc_url=None)
    app.state.session_token = token
    app.state.last_activity = time.time()
    app.state.config_path = config_path

    processor = ObsidianProcessor()
    jobs = JobManager()

    cfg = load_config(config_path)
    if cfg.security.anti_forensics_enabled and not is_shield_active():
        activate_shield()
    if cfg.security.air_gapped:
        enable_airgap()

    @app.middleware("http")
    async def security_headers_and_autolock(request: Request, call_next):
        now = time.time()
        current_cfg = load_config(app.state.config_path)
        timeout_sec = max(1, current_cfg.security.auto_lock_minutes) * 60
        if now - app.state.last_activity > timeout_sec:
            wipe_all_buffers()
        app.state.last_activity = now

        response = await call_next(request)
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none';"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    def require_token(x_obsidian_token: Optional[str] = Header(default=None)) -> None:
        if not x_obsidian_token or not hmac.compare_digest(x_obsidian_token, app.state.session_token):
            raise HTTPException(status_code=401, detail="Invalid or missing session token.")

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def serve_index(token_param: Optional[str] = Query(default=None, alias="token")) -> HTMLResponse:
        if not token_param or not hmac.compare_digest(token_param, app.state.session_token):
            return HTMLResponse(
                content=(
                    "<!doctype html><html><body style='background:#090b10;color:#e2e8f0;"
                    "font-family:sans-serif;display:flex;align-items:center;justify-content:center;"
                    "height:100vh;margin:0'><div><h2>Obsidian Vault — Unauthorized</h2>"
                    "<p>Open the tokenized URL printed in your terminal.</p></div></body></html>"
                ),
                status_code=401,
            )
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        html = html.replace("__OBSIDIAN_TOKEN__", app.state.session_token)
        return HTMLResponse(content=html)

    @app.get("/api/status", dependencies=[Depends(require_token)])
    def api_status() -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        return {
            "version": c.version,
            "shield_active": is_shield_active(),
            "air_gapped": is_airgapped(),
            "active_secure_buffers": active_buffer_count(),
            "algorithms": default_registry.list_algorithms(),
            "storage_backends": default_storage_registry.list_backends(),
            "identities": IdentityManager.list_identities(),
            "gdrive_profiles": EncryptedCredentialVault.list_profiles(),
            "config": c.to_dict(),
        }

    @app.get("/api/config", dependencies=[Depends(require_token)])
    def api_get_config() -> Dict[str, Any]:
        return load_config(app.state.config_path).to_dict()

    @app.put("/api/config", dependencies=[Depends(require_token)])
    def api_update_config(req: ConfigUpdateRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        if req.pipeline is not None:
            default_registry.build_pipeline(req.pipeline)  # validate
            c.crypto.pipeline = req.pipeline
        if req.default_mode is not None:
            c.crypto.default_mode = req.default_mode
        if req.enable_padding is not None:
            c.crypto.enable_padding = req.enable_padding
        if req.padding_block_size is not None:
            c.crypto.padding_block_size = max(1024, req.padding_block_size)
        if req.compression is not None:
            c.backup.compression = req.compression
        if req.chunk_size_bytes is not None:
            c.backup.chunk_size_bytes = max(65536, req.chunk_size_bytes)
        if req.default_snapshot_mode is not None:
            c.backup.default_snapshot_mode = req.default_snapshot_mode
        if req.memory_cost_kib is not None:
            c.kdf.memory_cost_kib = max(16384, req.memory_cost_kib)
        if req.time_cost is not None:
            c.kdf.time_cost = max(1, req.time_cost)
        if req.parallelism is not None:
            c.kdf.parallelism = max(1, req.parallelism)
        if req.auto_lock_minutes is not None:
            c.security.auto_lock_minutes = max(1, req.auto_lock_minutes)
        if req.language is not None:
            c.web_ui.language = req.language
        save_config(c, app.state.config_path)
        return c.to_dict()

    @app.post("/api/security/panic", dependencies=[Depends(require_token)])
    def api_panic_wipe() -> Dict[str, Any]:
        wiped = wipe_all_buffers()
        return {"status": "wiped", "wiped_buffers": wiped}

    @app.post("/api/security/airgap", dependencies=[Depends(require_token)])
    def api_toggle_airgap(req: AirGapRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        if req.enabled:
            enable_airgap()
            c.security.air_gapped = True
        else:
            disable_airgap()
            c.security.air_gapped = False
        save_config(c, app.state.config_path)
        return {"air_gapped": is_airgapped()}

    @app.get("/api/identities", dependencies=[Depends(require_token)])
    def api_list_identities() -> List[Dict[str, Any]]:
        return IdentityManager.list_identities()

    @app.post("/api/identities/generate", dependencies=[Depends(require_token)])
    def api_generate_identity(req: IdentityCreateRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        with SecureBuffer(req.password) as pwd:
            pub, pub_path, key_path = IdentityManager.generate_identity(
                req.name, pwd, kdf_config=c.kdf
            )
        if not c.default_identity:
            c.default_identity = pub.name
            save_config(c, app.state.config_path)
        return {
            "name": pub.name,
            "fingerprint": pub.fingerprint,
            "kem_algorithm": pub.kem_algorithm,
            "sig_algorithm": pub.sig_algorithm,
            "public_path": str(pub_path),
            "private_path": str(key_path),
        }

    @app.post("/api/standalone/encrypt", dependencies=[Depends(require_token)])
    def api_standalone_encrypt(req: StandaloneEncryptRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        job_id = jobs.create("standalone_encrypt")

        def _worker() -> None:
            pwd_buf: Optional[SecureBuffer] = SecureBuffer(req.password) if req.password else None
            priv_id: Optional[UnlockedPrivateIdentity] = None
            pub_id: Optional[PublicIdentity] = None
            try:
                if req.mode == "hybrid_pqc":
                    if not req.identity_name:
                        raise ValueError("identity_name is required for Hybrid PQC mode.")
                    if req.sign_with_private and pwd_buf is not None:
                        priv_id = IdentityManager.unlock_private_identity(req.identity_name, pwd_buf)
                    else:
                        pub_id = IdentityManager.load_public_identity(req.identity_name)

                opts = BackupOptions(
                    pipeline=req.pipeline or list(c.crypto.pipeline),
                    mode=req.mode,
                    compression=req.compression,
                    enable_padding=req.enable_padding,
                    padding_block_size=c.crypto.padding_block_size,
                    chunk_size_bytes=c.backup.chunk_size_bytes,
                    shred_source=req.shred_source,
                    shred_passes=c.backup.shred_passes,
                    kdf=c.kdf,
                )
                summary = processor.encrypt_standalone(
                    source_path=req.source_path,
                    output_file=req.output_file,
                    password=pwd_buf,
                    options=opts,
                    public_identity=pub_id,
                    private_identity=priv_id,
                    progress=lambda m, cur, tot: jobs.update(job_id, m, cur, tot),
                )
                jobs.complete(job_id, asdict(summary))
            except Exception as exc:
                jobs.fail(job_id, str(exc))
            finally:
                if priv_id is not None:
                    priv_id.wipe()
                if pwd_buf is not None:
                    pwd_buf.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/standalone/decrypt", dependencies=[Depends(require_token)])
    def api_standalone_decrypt(req: StandaloneDecryptRequest) -> Dict[str, Any]:
        job_id = jobs.create("standalone_decrypt")

        def _worker() -> None:
            pwd_buf: Optional[SecureBuffer] = SecureBuffer(req.password) if req.password else None
            priv_id: Optional[UnlockedPrivateIdentity] = None
            try:
                if req.identity_name:
                    if pwd_buf is None:
                        raise ValueError("Password is required to unlock private identity.")
                    priv_id = IdentityManager.unlock_private_identity(req.identity_name, pwd_buf)

                out = processor.decrypt_standalone(
                    vault_file=req.vault_file,
                    output_path=req.output_path,
                    password=pwd_buf,
                    private_identity=priv_id,
                    progress=lambda m, cur, tot: jobs.update(job_id, m, cur, tot),
                )
                jobs.complete(job_id, {"restored_path": str(out)})
            except Exception as exc:
                jobs.fail(job_id, str(exc))
            finally:
                if priv_id is not None:
                    priv_id.wipe()
                if pwd_buf is not None:
                    pwd_buf.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/backup", dependencies=[Depends(require_token)])
    def api_backup(req: BackupRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        job_id = jobs.create("backup")

        def _worker() -> None:
            pwd_buf: Optional[SecureBuffer] = SecureBuffer(req.password) if req.password else None
            gd_pwd: Optional[SecureBuffer] = (
                SecureBuffer(req.gdrive_password or req.password)
                if (req.gdrive_password or req.password)
                else None
            )
            priv_id: Optional[UnlockedPrivateIdentity] = None
            pub_id: Optional[PublicIdentity] = None
            try:
                storage = _build_storage(
                    req.storage_type,
                    req.local_dir,
                    req.gdrive_profile,
                    req.gdrive_folder,
                    gd_pwd,
                )
                if req.mode == "hybrid_pqc":
                    if not req.identity_name:
                        raise ValueError("identity_name is required for Hybrid PQC mode.")
                    if req.sign_with_private and pwd_buf is not None:
                        priv_id = IdentityManager.unlock_private_identity(req.identity_name, pwd_buf)
                    else:
                        pub_id = IdentityManager.load_public_identity(req.identity_name)

                opts = BackupOptions(
                    pipeline=req.pipeline or list(c.crypto.pipeline),
                    mode=req.mode,
                    compression=req.compression,
                    enable_padding=req.enable_padding,
                    padding_block_size=c.crypto.padding_block_size,
                    chunk_size_bytes=c.backup.chunk_size_bytes,
                    snapshot_mode=req.snapshot_mode,
                    shred_source=req.shred_source,
                    shred_passes=c.backup.shred_passes,
                    kdf=c.kdf,
                )
                summary = processor.backup_to_storage(
                    source_path=req.source_path,
                    storage=storage,
                    password=pwd_buf,
                    options=opts,
                    public_identity=pub_id,
                    private_identity=priv_id,
                    progress=lambda m, cur, tot: jobs.update(job_id, m, cur, tot),
                )
                jobs.complete(job_id, asdict(summary))
            except Exception as exc:
                jobs.fail(job_id, str(exc))
            finally:
                if priv_id is not None:
                    priv_id.wipe()
                if pwd_buf is not None:
                    pwd_buf.close()
                if gd_pwd is not None:
                    gd_pwd.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/restore", dependencies=[Depends(require_token)])
    def api_restore(req: RestoreRequest) -> Dict[str, Any]:
        job_id = jobs.create("restore")

        def _worker() -> None:
            pwd_buf: Optional[SecureBuffer] = SecureBuffer(req.password) if req.password else None
            gd_pwd: Optional[SecureBuffer] = (
                SecureBuffer(req.gdrive_password or req.password)
                if (req.gdrive_password or req.password)
                else None
            )
            priv_id: Optional[UnlockedPrivateIdentity] = None
            try:
                storage = _build_storage(
                    req.storage_type,
                    req.local_dir,
                    req.gdrive_profile,
                    req.gdrive_folder,
                    gd_pwd,
                )
                if req.identity_name:
                    if pwd_buf is None:
                        raise ValueError("Password is required to unlock private identity.")
                    priv_id = IdentityManager.unlock_private_identity(req.identity_name, pwd_buf)

                out = processor.restore_from_storage(
                    storage=storage,
                    output_path=req.output_path,
                    snapshot_id=req.snapshot_id or None,
                    password=pwd_buf,
                    private_identity=priv_id,
                    progress=lambda m, cur, tot: jobs.update(job_id, m, cur, tot),
                )
                jobs.complete(job_id, {"restored_path": str(out)})
            except Exception as exc:
                jobs.fail(job_id, str(exc))
            finally:
                if priv_id is not None:
                    priv_id.wipe()
                if pwd_buf is not None:
                    pwd_buf.close()
                if gd_pwd is not None:
                    gd_pwd.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/snapshots/list", dependencies=[Depends(require_token)])
    def api_list_snapshots(req: SnapshotQueryRequest) -> Dict[str, Any]:
        gd_pwd = (
            SecureBuffer(req.gdrive_password or req.password)
            if (req.gdrive_password or req.password)
            else None
        )
        try:
            storage = _build_storage(
                req.storage_type,
                req.local_dir,
                req.gdrive_profile,
                req.gdrive_folder,
                gd_pwd,
            )
            return {"snapshots": processor.list_snapshot_ids(storage)}
        except AirGapViolationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            if gd_pwd is not None:
                gd_pwd.close()

    @app.post("/api/snapshots/verify", dependencies=[Depends(require_token)])
    def api_verify_snapshot(req: SnapshotQueryRequest) -> Dict[str, Any]:
        pwd_buf = SecureBuffer(req.password) if req.password else None
        gd_pwd = (
            SecureBuffer(req.gdrive_password or req.password)
            if (req.gdrive_password or req.password)
            else None
        )
        priv_id: Optional[UnlockedPrivateIdentity] = None
        try:
            storage = _build_storage(
                req.storage_type,
                req.local_dir,
                req.gdrive_profile,
                req.gdrive_folder,
                gd_pwd,
            )
            sid = req.snapshot_id
            if not sid:
                ids = processor.list_snapshot_ids(storage)
                if not ids:
                    raise ValueError("No snapshots found.")
                sid = ids[-1]
            if req.identity_name and pwd_buf is not None:
                priv_id = IdentityManager.unlock_private_identity(req.identity_name, pwd_buf)
            return processor.verify_snapshot(
                storage=storage,
                snapshot_id=sid,
                password=pwd_buf,
                private_identity=priv_id,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        finally:
            if priv_id is not None:
                priv_id.wipe()
            if pwd_buf is not None:
                pwd_buf.close()
            if gd_pwd is not None:
                gd_pwd.close()

    @app.get("/api/gdrive/profiles", dependencies=[Depends(require_token)])
    def api_gdrive_profiles() -> Dict[str, Any]:
        return {"profiles": EncryptedCredentialVault.list_profiles()}

    @app.post("/api/gdrive/credentials", dependencies=[Depends(require_token)])
    def api_gdrive_save_creds(req: GDriveSaveCredRequest) -> Dict[str, Any]:
        try:
            client_cfg = json.loads(req.client_config_json)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid JSON: {exc}") from exc

        with SecureBuffer(req.password) as pwd:
            if req.run_oauth:
                try:
                    path = GoogleDriveStorageBackend.authorize_from_client_config(
                        req.profile_name, client_cfg, pwd
                    )
                except AirGapViolationError as exc:
                    raise HTTPException(status_code=403, detail=str(exc)) from exc
            else:
                path = EncryptedCredentialVault.save_credentials(
                    req.profile_name, {"client_config": client_cfg}, pwd
                )
        return {"status": "saved", "profile": req.profile_name, "path": str(path)}

    @app.get("/api/jobs/{job_id}", dependencies=[Depends(require_token)])
    def api_get_job(job_id: str) -> Dict[str, Any]:
        job = jobs.get(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")
        return job

    return app


def run_server(
    host: str = "127.0.0.1",
    port: int = 8765,
    open_browser: bool = True,
) -> None:
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Security policy: Obsidian Vault UI may only bind to loopback (127.0.0.1).")

    token = secrets.token_urlsafe(32)
    app = create_app(session_token=token)
    url = f"http://{host}:{port}/?token={token}"
    print("\n" + "=" * 72)
    print("  OBSIDIAN VAULT — Paranoid-Grade Quantum-Resistant Local Console")
    print("=" * 72)
    print(f"  Local URL (one-time session token):\n  {url}")
    print("=" * 72 + "\n")

    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=host, port=port, log_level="warning")
