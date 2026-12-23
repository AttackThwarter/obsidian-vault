import base64
import io
import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from obsidian.core.antiforensics import AirGapViolationError, is_airgapped
from obsidian.core.config import KdfConfig, get_credentials_dir
from obsidian.core.memory import SecureBuffer
from obsidian.crypto.kdf import KeyDerivationManager
from obsidian.crypto.pqc import write_restricted_file
from obsidian.crypto.registry import default_registry
from obsidian.storage.interfaces import IStorageBackend, default_storage_registry

GDRIVE_SCOPES = ["https://www.googleapis.com/auth/drive.file"]


class EncryptedCredentialVault:
    """
    Encrypts Google Drive OAuth client config & refresh tokens at rest using
    Argon2id + ChaCha20-Poly1305 -> AES-256-GCM with 0o600 permissions.
    Plaintext token.json is never saved.
    """

    DEFAULT_PIPELINE = ["ChaCha20-Poly1305", "AES-256-GCM"]

    @staticmethod
    def _vault_path(profile_name: str, cred_dir: Optional[Path] = None) -> Path:
        stripped = profile_name.strip()
        if not stripped or "/" in stripped or "\\" in stripped or ".." in stripped:
            raise ValueError("Invalid credential profile name.")
        safe = "".join(c for c in stripped if c.isalnum() or c in ("-", "_"))
        if safe != stripped or not safe:
            raise ValueError("Invalid credential profile name.")
        base = (cred_dir or get_credentials_dir()).resolve()
        base.mkdir(parents=True, exist_ok=True)
        return base / f"{safe}.obscred"

    @classmethod
    def save_credentials(
        cls,
        profile_name: str,
        payload: Dict[str, Any],
        password: SecureBuffer,
        cred_dir: Optional[Path] = None,
        kdf_config: Optional[KdfConfig] = None,
    ) -> Path:
        kdf = kdf_config or KdfConfig(memory_cost_kib=64 * 1024, time_cost=3, parallelism=2)
        salt = KeyDerivationManager.generate_salt(32)
        kdf_params = {
            "memory_cost_kib": kdf.memory_cost_kib,
            "time_cost": kdf.time_cost,
            "parallelism": kdf.parallelism,
        }
        pipeline = list(cls.DEFAULT_PIPELINE)
        engines = default_registry.build_pipeline(pipeline)
        aad = f"obsidian-obscred-v2:{profile_name}".encode("utf-8")

        raw = json.dumps(payload).encode("utf-8")
        with KeyDerivationManager.derive_pipeline_keys(
            password=password, salt=salt, pipeline=pipeline, kdf_params=kdf_params
        ) as keys:
            encrypted = raw
            for eng, kbuf in zip(engines, keys.layer_keys):
                encrypted = eng.encrypt(encrypted, kbuf.value, aad=aad)

        doc = {
            "format": "obsidian-cred-v2",
            "profile": profile_name,
            "kdf_salt_hex": salt.hex(),
            "kdf_params": kdf_params,
            "pipeline": pipeline,
            "encrypted_b64": base64.b64encode(encrypted).decode("ascii"),
        }
        out_path = cls._vault_path(profile_name, cred_dir)
        write_restricted_file(out_path, json.dumps(doc, indent=2))
        return out_path

    @classmethod
    def load_credentials(
        cls,
        profile_name: str,
        password: SecureBuffer,
        cred_dir: Optional[Path] = None,
    ) -> Dict[str, Any]:
        path = cls._vault_path(profile_name, cred_dir)
        if not path.exists():
            raise FileNotFoundError(f"Encrypted credential profile not found: {profile_name}")

        doc = json.loads(path.read_text(encoding="utf-8"))
        if doc.get("format") != "obsidian-cred-v2":
            raise ValueError(f"Unsupported credential vault format: {doc.get('format')!r}")
        salt = bytes.fromhex(doc["kdf_salt_hex"])
        kdf_params = doc["kdf_params"]
        pipeline = list(doc["pipeline"])
        encrypted = base64.b64decode(doc["encrypted_b64"])

        engines = default_registry.build_pipeline(pipeline)
        aad = f"obsidian-obscred-v2:{doc['profile']}".encode("utf-8")

        with KeyDerivationManager.derive_pipeline_keys(
            password=password, salt=salt, pipeline=pipeline, kdf_params=kdf_params
        ) as keys:
            if len(engines) != len(keys.layer_keys):
                raise ValueError("Credential pipeline engine count does not match derived keys.")
            data = encrypted
            for eng, kbuf in zip(reversed(engines), reversed(keys.layer_keys)):
                data = eng.decrypt(data, kbuf.value, aad=aad)

        return dict(json.loads(data.decode("utf-8")))

    @classmethod
    def list_profiles(cls, cred_dir: Optional[Path] = None) -> List[str]:
        base = cred_dir or get_credentials_dir()
        if not base.exists():
            return []
        return sorted(p.stem for p in base.glob("*.obscred"))


class GoogleDriveStorageBackend(IStorageBackend):
    """
    Google Drive v3 storage backend.
    - Stores only opaque encrypted blobs inside a dedicated Drive folder.
    - Enforces Air-Gapped mode (refuses any network operation when air-gapped).
    - Reads/refreshes OAuth tokens exclusively from EncryptedCredentialVault.
    """

    def __init__(
        self,
        profile_name: str,
        password: Optional[SecureBuffer] = None,
        folder_name: str = "ObsidianVault",
        cred_dir: Optional[Path] = None,
        drive_service: Any = None,
    ) -> None:
        self.profile_name = profile_name
        self.folder_name = folder_name
        self._cred_dir = cred_dir
        self._service = drive_service
        self._folder_id: Optional[str] = None
        self._password_ref = password

    @property
    def backend_name(self) -> str:
        return "gdrive"

    @property
    def is_remote(self) -> bool:
        return True

    def _check_airgap(self) -> None:
        if is_airgapped():
            raise AirGapViolationError(
                "Google Drive storage is disabled while Air-Gapped mode is active."
            )

    def _get_service(self) -> Any:
        self._check_airgap()
        if self._service is not None:
            return self._service

        if self._password_ref is None:
            raise ValueError("Password is required to unlock Google Drive encrypted credentials.")

        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
        from googleapiclient.discovery import build

        cred_payload = EncryptedCredentialVault.load_credentials(
            self.profile_name, self._password_ref, cred_dir=self._cred_dir
        )
        token_info = cred_payload.get("token")
        if not token_info:
            raise ValueError(
                f"Google Drive profile '{self.profile_name}' has no authorized OAuth token yet."
            )

        creds = Credentials.from_authorized_user_info(token_info, GDRIVE_SCOPES)  # type: ignore[no-untyped-call]
        if creds.expired and creds.refresh_token:
            creds.refresh(Request())  # type: ignore[no-untyped-call]
            cred_payload["token"] = json.loads(creds.to_json())
            EncryptedCredentialVault.save_credentials(
                self.profile_name, cred_payload, self._password_ref, cred_dir=self._cred_dir
            )

        self._service = build("drive", "v3", credentials=creds, cache_discovery=False)
        return self._service

    @classmethod
    def authorize_from_client_config(
        cls,
        profile_name: str,
        client_config: Dict[str, Any],
        password: SecureBuffer,
        cred_dir: Optional[Path] = None,
        open_browser: bool = True,
    ) -> Path:
        """Runs local OAuth2 InstalledAppFlow and saves encrypted token to EncryptedCredentialVault."""
        if is_airgapped():
            raise AirGapViolationError(
                "Cannot run Google Drive OAuth authorization while Air-Gapped mode is active."
            )
        from google_auth_oauthlib.flow import InstalledAppFlow

        flow = InstalledAppFlow.from_client_config(client_config, GDRIVE_SCOPES)
        creds = flow.run_local_server(port=0, open_browser=open_browser)
        payload = {
            "client_config": client_config,
            "token": json.loads(creds.to_json()),
        }
        return EncryptedCredentialVault.save_credentials(
            profile_name, payload, password, cred_dir=cred_dir
        )

    @staticmethod
    def _escape_drive_query_literal(value: str) -> str:
        """Escapes backslashes first, then single quotes, for Google Drive v3 query strings."""
        return value.replace("\\", "\\\\").replace("'", "\\'")

    def _ensure_folder(self) -> str:
        if self._folder_id:
            return self._folder_id
        service = self._get_service()
        safe_name = self._escape_drive_query_literal(self.folder_name)
        query = (
            f"name = '{safe_name}' and mimeType = 'application/vnd.google-apps.folder' "
            "and trashed = false"
        )
        res = service.files().list(q=query, spaces="drive", fields="files(id, name)").execute()
        files = res.get("files", [])
        if files:
            self._folder_id = str(files[0]["id"])
            return self._folder_id

        meta = {
            "name": self.folder_name,
            "mimeType": "application/vnd.google-apps.folder",
        }
        folder = service.files().create(body=meta, fields="id").execute()
        self._folder_id = str(folder["id"])
        return self._folder_id

    @staticmethod
    def _encode_key_name(key: str) -> str:
        return key.lstrip("/").replace("%", "%25").replace("/", "%2F")

    @staticmethod
    def _decode_key_name(name: str) -> str:
        return name.replace("%2F", "/").replace("%25", "%")

    def _find_file_id(self, key: str) -> Optional[str]:
        service = self._get_service()
        folder_id = self._ensure_folder()
        encoded = self._escape_drive_query_literal(self._encode_key_name(key))
        query = f"name = '{encoded}' and '{folder_id}' in parents and trashed = false"
        res = service.files().list(q=query, spaces="drive", fields="files(id, name)").execute()
        files = res.get("files", [])
        return str(files[0]["id"]) if files else None

    def put_bytes(self, key: str, data: bytes) -> None:
        self._check_airgap()
        from googleapiclient.http import MediaIoBaseUpload

        service = self._get_service()
        folder_id = self._ensure_folder()
        encoded = self._encode_key_name(key)
        media = MediaIoBaseUpload(
            io.BytesIO(data), mimetype="application/octet-stream", resumable=True
        )
        existing_id = self._find_file_id(key)
        if existing_id:
            service.files().update(fileId=existing_id, media_body=media).execute()
        else:
            meta = {"name": encoded, "parents": [folder_id]}
            service.files().create(body=meta, media_body=media, fields="id").execute()

    def get_bytes(self, key: str) -> bytes:
        self._check_airgap()
        from googleapiclient.http import MediaIoBaseDownload

        service = self._get_service()
        file_id = self._find_file_id(key)
        if not file_id:
            raise FileNotFoundError(f"Google Drive key not found: {key}")

        request = service.files().get_media(fileId=file_id)
        buf = io.BytesIO()
        downloader = MediaIoBaseDownload(buf, request)
        done = False
        while not done:
            _, done = downloader.next_chunk()
        return buf.getvalue()

    def exists(self, key: str) -> bool:
        self._check_airgap()
        return self._find_file_id(key) is not None

    def delete(self, key: str) -> None:
        self._check_airgap()
        service = self._get_service()
        file_id = self._find_file_id(key)
        if file_id:
            service.files().delete(fileId=file_id).execute()

    def list_keys(self, prefix: str = "") -> List[str]:
        self._check_airgap()
        service = self._get_service()
        folder_id = self._ensure_folder()
        query = f"'{folder_id}' in parents and trashed = false"
        keys: List[str] = []
        page_token: Optional[str] = None
        while True:
            res = (
                service.files()
                .list(
                    q=query,
                    spaces="drive",
                    fields="nextPageToken, files(id, name)",
                    pageToken=page_token,
                )
                .execute()
            )
            for item in res.get("files", []):
                decoded = self._decode_key_name(str(item["name"]))
                if not prefix or decoded.startswith(prefix):
                    keys.append(decoded)
            page_token = res.get("nextPageToken")
            if not page_token:
                break
        return sorted(keys)


default_storage_registry.register("gdrive", GoogleDriveStorageBackend)
