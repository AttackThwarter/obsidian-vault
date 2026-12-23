import hmac
import json
import secrets
import threading
import time
import webbrowser
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Annotated, Any, AsyncIterator, Dict, List, Optional
from urllib.parse import urlparse

import uvicorn
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.trustedhost import TrustedHostMiddleware

from obsidian.core.antiforensics import (
    AirGapViolationError,
    activate_shield,
    disable_airgap,
    enable_airgap,
    is_airgapped,
    is_shield_active,
)
from obsidian.core.config import ObsidianConfig, load_config, save_config
from obsidian.core.memory import SecureBuffer, active_buffer_count, wipe_all_buffers
from obsidian.core.processor import (
    VALID_COMPRESSIONS,
    VALID_MODES,
    VALID_SNAPSHOT_MODES,
    BackupOptions,
    ObsidianProcessor,
)
from obsidian.crypto.kdf import validate_kdf_params
from obsidian.crypto.pqc import IdentityManager, PublicIdentity, UnlockedPrivateIdentity
from obsidian.crypto.registry import default_registry
from obsidian.storage.gdrive import EncryptedCredentialVault, GoogleDriveStorageBackend
from obsidian.storage.interfaces import IStorageBackend, default_storage_registry
from obsidian.storage.local import LocalStorageBackend

STATIC_DIR = Path(__file__).parent / "static"
SESSION_COOKIE_NAME = "obsidian_session"
ALLOWED_LOOPBACK_HOSTS = ["127.0.0.1", "localhost", "[::1]"]


# =============================================================================
#  Pydantic Request Models
# =============================================================================


class IdentityCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=8)
    overwrite: bool = False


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
    identity_password: Optional[str] = None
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
    identity_password: Optional[str] = None
    identity_name: Optional[str] = None


class BackupRequest(BaseModel):
    source_path: str
    storage_type: str = "local"  # "local" or "gdrive"
    local_dir: Optional[str] = None
    gdrive_profile: Optional[str] = None
    gdrive_folder: str = "ObsidianVault"
    gdrive_password: Optional[str] = None
    password: Optional[str] = None
    identity_password: Optional[str] = None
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
    identity_password: Optional[str] = None
    identity_name: Optional[str] = None


class SnapshotQueryRequest(BaseModel):
    storage_type: str = "local"
    local_dir: Optional[str] = None
    gdrive_profile: Optional[str] = None
    gdrive_folder: str = "ObsidianVault"
    gdrive_password: Optional[str] = None
    snapshot_id: Optional[str] = None
    password: Optional[str] = None
    identity_password: Optional[str] = None
    identity_name: Optional[str] = None


class GDriveSaveCredRequest(BaseModel):
    profile_name: str
    client_config_json: str
    password: str
    run_oauth: bool = False


# =============================================================================
#  Bounded Job Tracker with TTL Eviction
# =============================================================================


class JobManager:
    def __init__(self, max_jobs: int = 200, ttl_seconds: float = 3600.0) -> None:
        self._lock = threading.Lock()
        self._jobs: Dict[str, Dict[str, Any]] = {}
        self._max_jobs = max_jobs
        self._ttl_seconds = ttl_seconds

    def _evict_locked(self) -> None:
        now = time.time()
        expired = [
            jid
            for jid, j in self._jobs.items()
            if j["status"] in ("completed", "failed")
            and (now - float(j.get("finished_at", j["started_at"]))) > self._ttl_seconds
        ]
        for jid in expired:
            self._jobs.pop(jid, None)

        if len(self._jobs) >= self._max_jobs:
            finished_sorted = sorted(
                (
                    (float(j.get("finished_at", j["started_at"])), jid)
                    for jid, j in self._jobs.items()
                    if j["status"] in ("completed", "failed")
                ),
            )
            excess = len(self._jobs) - self._max_jobs + 1
            for _, jid in finished_sorted[:excess]:
                self._jobs.pop(jid, None)

    def create(self, kind: str) -> str:
        job_id = secrets.token_hex(8)
        with self._lock:
            self._evict_locked()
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
                self._jobs[job_id]["finished_at"] = time.time()

    def fail(self, job_id: str, error: str) -> None:
        with self._lock:
            if job_id in self._jobs:
                self._jobs[job_id]["status"] = "failed"
                self._jobs[job_id]["error"] = error
                self._jobs[job_id]["message"] = error
                self._jobs[job_id]["finished_at"] = time.time()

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


def _make_optional_buffer(raw: Optional[str]) -> Optional[SecureBuffer]:
    return SecureBuffer(raw) if raw else None


def create_app(
    session_token: Optional[str] = None,
    config_path: Optional[Path] = None,
    allowed_hosts: Optional[List[str]] = None,
) -> FastAPI:
    token = session_token or secrets.token_urlsafe(32)
    stop_event = threading.Event()

    cfg = load_config(config_path)
    if cfg.security.anti_forensics_enabled and not is_shield_active():
        activate_shield()
    if cfg.security.air_gapped:
        enable_airgap()

    @asynccontextmanager
    async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
        def _autolock_watchdog() -> None:
            while not stop_event.wait(timeout=15.0):
                cached: ObsidianConfig = application.state.cached_config
                timeout_sec = max(1, cached.security.auto_lock_minutes) * 60
                if time.time() - float(application.state.last_activity) > timeout_sec:
                    wipe_all_buffers()

        watchdog = threading.Thread(target=_autolock_watchdog, daemon=True)
        watchdog.start()
        try:
            yield
        finally:
            stop_event.set()

    app = FastAPI(
        title="Obsidian Vault Local UI",
        docs_url=None,
        redoc_url=None,
        lifespan=_lifespan,
    )
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=allowed_hosts or ALLOWED_LOOPBACK_HOSTS,
    )

    app.state.session_token = token
    app.state.bootstrap_token = token
    app.state.bootstrap_consumed = False
    app.state.cookie_secret = secrets.token_urlsafe(32)
    app.state.last_activity = time.time()
    app.state.config_path = config_path
    app.state.cached_config = cfg

    processor = ObsidianProcessor()
    jobs = JobManager()

    def _get_cached_config() -> ObsidianConfig:
        cached: ObsidianConfig = app.state.cached_config
        return cached

    def _update_cached_config(new_cfg: ObsidianConfig) -> None:
        save_config(new_cfg, app.state.config_path)
        app.state.cached_config = new_cfg

    @app.middleware("http")
    async def security_headers_and_origin(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        # Enforce loopback Origin on state-changing requests (defense against CSRF / DNS rebinding)
        if request.method in ("POST", "PUT", "DELETE", "PATCH"):
            origin = request.headers.get("origin")
            if origin:
                parsed = urlparse(origin)
                if parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                    return Response(
                        content="Forbidden cross-origin request.",
                        status_code=403,
                    )

        cached = _get_cached_config()
        timeout_sec = max(1, cached.security.auto_lock_minutes) * 60
        if time.time() - float(app.state.last_activity) > timeout_sec:
            wipe_all_buffers()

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

    def require_token(
        x_obsidian_token: Annotated[Optional[str], Header()] = None,
    ) -> None:
        if not x_obsidian_token or not hmac.compare_digest(
            x_obsidian_token, app.state.session_token
        ):
            raise HTTPException(status_code=401, detail="Invalid or missing session token.")
        # Only authenticated requests refresh the auto-lock inactivity timer
        app.state.last_activity = time.time()

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def serve_index(
        token_param: Annotated[Optional[str], Query(alias="token")] = None,
        session_cookie: Annotated[Optional[str], Cookie(alias=SESSION_COOKIE_NAME)] = None,
    ) -> Response:
        # One-time URL bootstrap token -> exchange for HttpOnly SameSite=Strict cookie + redirect
        if token_param is not None:
            if not app.state.bootstrap_consumed and hmac.compare_digest(
                token_param, app.state.bootstrap_token
            ):
                app.state.bootstrap_consumed = True
                app.state.last_activity = time.time()
                redir = RedirectResponse(url="/", status_code=303)
                redir.set_cookie(
                    key=SESSION_COOKIE_NAME,
                    value=app.state.cookie_secret,
                    httponly=True,
                    samesite="strict",
                    path="/",
                )
                return redir
            return HTMLResponse(
                content=(
                    "<!doctype html><html><body style='background:#090b10;color:#e2e8f0;"
                    "font-family:sans-serif;display:flex;align-items:center;justify-content:center;"
                    "height:100vh;margin:0'><div><h2>Obsidian Vault — Unauthorized</h2>"
                    "<p>One-time session token is invalid or has already been redeemed.</p>"
                    "</div></body></html>"
                ),
                status_code=401,
            )

        if not session_cookie or not hmac.compare_digest(
            session_cookie, app.state.cookie_secret
        ):
            return HTMLResponse(
                content=(
                    "<!doctype html><html><body style='background:#090b10;color:#e2e8f0;"
                    "font-family:sans-serif;display:flex;align-items:center;justify-content:center;"
                    "height:100vh;margin:0'><div><h2>Obsidian Vault — Unauthorized</h2>"
                    "<p>Open the tokenized URL printed in your terminal.</p></div></body></html>"
                ),
                status_code=401,
            )

        app.state.last_activity = time.time()
        html = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        html = html.replace("__OBSIDIAN_TOKEN__", app.state.session_token)
        return HTMLResponse(content=html)

    @app.get("/api/status", dependencies=[Depends(require_token)])
    def api_status() -> Dict[str, Any]:
        c = _get_cached_config()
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
        return _get_cached_config().to_dict()

    @app.put("/api/config", dependencies=[Depends(require_token)])
    def api_update_config(req: ConfigUpdateRequest) -> Dict[str, Any]:
        c = load_config(app.state.config_path)
        try:
            if req.pipeline is not None:
                default_registry.build_pipeline(req.pipeline)
                c.crypto.pipeline = req.pipeline
            if req.default_mode is not None:
                if req.default_mode not in VALID_MODES:
                    raise ValueError(f"Invalid default_mode: {req.default_mode!r}")
                c.crypto.default_mode = req.default_mode
            if req.enable_padding is not None:
                c.crypto.enable_padding = req.enable_padding
            if req.padding_block_size is not None:
                if req.padding_block_size < 1024 or req.padding_block_size > 16 * 1024 * 1024:
                    raise ValueError("padding_block_size must be between 1024 and 16777216.")
                c.crypto.padding_block_size = req.padding_block_size
            if req.compression is not None:
                if req.compression not in VALID_COMPRESSIONS:
                    raise ValueError(f"Invalid compression: {req.compression!r}")
                c.backup.compression = req.compression
            if req.chunk_size_bytes is not None:
                if req.chunk_size_bytes < 65536 or req.chunk_size_bytes > 256 * 1024 * 1024:
                    raise ValueError("chunk_size_bytes must be between 65536 and 268435456.")
                c.backup.chunk_size_bytes = req.chunk_size_bytes
            if req.default_snapshot_mode is not None:
                if req.default_snapshot_mode not in VALID_SNAPSHOT_MODES:
                    raise ValueError(
                        f"Invalid default_snapshot_mode: {req.default_snapshot_mode!r}"
                    )
                c.backup.default_snapshot_mode = req.default_snapshot_mode

            next_mem = req.memory_cost_kib if req.memory_cost_kib is not None else c.kdf.memory_cost_kib
            next_time = req.time_cost if req.time_cost is not None else c.kdf.time_cost
            next_par = req.parallelism if req.parallelism is not None else c.kdf.parallelism
            validate_kdf_params(next_mem, next_time, next_par)
            c.kdf.memory_cost_kib = next_mem
            c.kdf.time_cost = next_time
            c.kdf.parallelism = next_par

            if req.auto_lock_minutes is not None:
                if req.auto_lock_minutes < 1 or req.auto_lock_minutes > 1440:
                    raise ValueError("auto_lock_minutes must be between 1 and 1440.")
                c.security.auto_lock_minutes = req.auto_lock_minutes
            if req.language is not None:
                if req.language not in ("fa", "en"):
                    raise ValueError("language must be 'fa' or 'en'.")
                c.web_ui.language = req.language
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        _update_cached_config(c)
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
        _update_cached_config(c)
        return {"air_gapped": is_airgapped()}

    @app.get("/api/identities", dependencies=[Depends(require_token)])
    def api_list_identities() -> List[Dict[str, Any]]:
        return IdentityManager.list_identities()

    @app.post("/api/identities/generate", dependencies=[Depends(require_token)])
    def api_generate_identity(req: IdentityCreateRequest) -> Dict[str, Any]:
        c = _get_cached_config()
        try:
            with SecureBuffer(req.password) as pwd:
                pub, pub_path, key_path = IdentityManager.generate_identity(
                    req.name, pwd, kdf_config=c.kdf, overwrite=req.overwrite
                )
        except FileExistsError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        if not c.default_identity:
            c.default_identity = pub.name
            _update_cached_config(c)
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
        c = _get_cached_config()
        job_id = jobs.create("standalone_encrypt")

        def _worker() -> None:
            pwd_buf = _make_optional_buffer(req.password)
            id_pwd_buf = _make_optional_buffer(req.identity_password or req.password)
            priv_id: Optional[UnlockedPrivateIdentity] = None
            pub_id: Optional[PublicIdentity] = None
            try:
                if req.mode == "hybrid_pqc":
                    if not req.identity_name:
                        raise ValueError("identity_name is required for Hybrid PQC mode.")
                    if req.sign_with_private and id_pwd_buf is not None:
                        priv_id = IdentityManager.unlock_private_identity(
                            req.identity_name, id_pwd_buf, allow_file_path=False
                        )
                    else:
                        pub_id = IdentityManager.load_public_identity(
                            req.identity_name, allow_file_path=False
                        )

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
                if id_pwd_buf is not None:
                    id_pwd_buf.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/standalone/decrypt", dependencies=[Depends(require_token)])
    def api_standalone_decrypt(req: StandaloneDecryptRequest) -> Dict[str, Any]:
        job_id = jobs.create("standalone_decrypt")

        def _worker() -> None:
            pwd_buf = _make_optional_buffer(req.password)
            id_pwd_buf = _make_optional_buffer(req.identity_password or req.password)
            priv_id: Optional[UnlockedPrivateIdentity] = None
            try:
                if req.identity_name:
                    if id_pwd_buf is None:
                        raise ValueError("Password is required to unlock private identity.")
                    priv_id = IdentityManager.unlock_private_identity(
                        req.identity_name, id_pwd_buf, allow_file_path=False
                    )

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
                if id_pwd_buf is not None:
                    id_pwd_buf.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/backup", dependencies=[Depends(require_token)])
    def api_backup(req: BackupRequest) -> Dict[str, Any]:
        c = _get_cached_config()
        job_id = jobs.create("backup")

        def _worker() -> None:
            pwd_buf = _make_optional_buffer(req.password)
            id_pwd_buf = _make_optional_buffer(req.identity_password or req.password)
            gd_pwd = _make_optional_buffer(req.gdrive_password or req.password)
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
                    if req.sign_with_private and id_pwd_buf is not None:
                        priv_id = IdentityManager.unlock_private_identity(
                            req.identity_name, id_pwd_buf, allow_file_path=False
                        )
                    else:
                        pub_id = IdentityManager.load_public_identity(
                            req.identity_name, allow_file_path=False
                        )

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
                if id_pwd_buf is not None:
                    id_pwd_buf.close()
                if gd_pwd is not None:
                    gd_pwd.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/restore", dependencies=[Depends(require_token)])
    def api_restore(req: RestoreRequest) -> Dict[str, Any]:
        job_id = jobs.create("restore")

        def _worker() -> None:
            pwd_buf = _make_optional_buffer(req.password)
            id_pwd_buf = _make_optional_buffer(req.identity_password or req.password)
            gd_pwd = _make_optional_buffer(req.gdrive_password or req.password)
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
                    if id_pwd_buf is None:
                        raise ValueError("Password is required to unlock private identity.")
                    priv_id = IdentityManager.unlock_private_identity(
                        req.identity_name, id_pwd_buf, allow_file_path=False
                    )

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
                if id_pwd_buf is not None:
                    id_pwd_buf.close()
                if gd_pwd is not None:
                    gd_pwd.close()

        threading.Thread(target=_worker, daemon=True).start()
        return {"job_id": job_id}

    @app.post("/api/snapshots/list", dependencies=[Depends(require_token)])
    def api_list_snapshots(req: SnapshotQueryRequest) -> Dict[str, Any]:
        gd_pwd = _make_optional_buffer(req.gdrive_password or req.password)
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
        pwd_buf = _make_optional_buffer(req.password)
        id_pwd_buf = _make_optional_buffer(req.identity_password or req.password)
        gd_pwd = _make_optional_buffer(req.gdrive_password or req.password)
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
            if req.identity_name and id_pwd_buf is not None:
                priv_id = IdentityManager.unlock_private_identity(
                    req.identity_name, id_pwd_buf, allow_file_path=False
                )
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
            if id_pwd_buf is not None:
                id_pwd_buf.close()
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

        try:
            with SecureBuffer(req.password) as pwd:
                if req.run_oauth:
                    path = GoogleDriveStorageBackend.authorize_from_client_config(
                        req.profile_name, client_cfg, pwd
                    )
                else:
                    path = EncryptedCredentialVault.save_credentials(
                        req.profile_name, {"client_config": client_cfg}, pwd
                    )
        except AirGapViolationError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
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
        raise ValueError(
            "Security policy: Obsidian Vault UI may only bind to loopback (127.0.0.1)."
        )

    token = secrets.token_urlsafe(32)
    app = create_app(session_token=token)
    url = f"http://{host}:{port}/?token={token}"
    print("\n" + "=" * 72)
    print("  OBSIDIAN VAULT — Paranoid-Grade Quantum-Resistant Local Console")
    print("=" * 72)
    print(f"  Local URL (one-time bootstrap token):\n  {url}")
    print("=" * 72 + "\n")

    if open_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=host, port=port, log_level="warning")
