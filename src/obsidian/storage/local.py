import os
import secrets
from pathlib import Path
from typing import List

from obsidian.storage.interfaces import IStorageBackend, default_storage_registry


class LocalStorageBackend(IStorageBackend):
    """
    Atomic, traversal-safe local filesystem storage backend
    (local folders, external drives, USB cold storage).
    """

    def __init__(self, root_dir: str | Path) -> None:
        self.root_dir = Path(root_dir).expanduser().resolve()
        self.root_dir.mkdir(parents=True, exist_ok=True)

    @property
    def backend_name(self) -> str:
        return "local"

    @property
    def is_remote(self) -> bool:
        return False

    def _resolve_key(self, key: str) -> Path:
        clean = key.lstrip("/").replace("\\", "/")
        target = (self.root_dir / clean).resolve()
        try:
            target.relative_to(self.root_dir)
        except ValueError as exc:
            raise ValueError(f"Path traversal blocked for key: {key}") from exc
        return target

    def put_bytes(self, key: str, data: bytes) -> None:
        target = self._resolve_key(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(f".{target.name}.{secrets.token_hex(6)}.tmp")
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, target)

    def get_bytes(self, key: str) -> bytes:
        target = self._resolve_key(key)
        if not target.exists():
            raise FileNotFoundError(f"Storage key not found: {key}")
        return target.read_bytes()

    def exists(self, key: str) -> bool:
        return self._resolve_key(key).exists()

    def delete(self, key: str) -> None:
        target = self._resolve_key(key)
        if target.exists() and target.is_file():
            target.unlink()

    def list_keys(self, prefix: str = "") -> List[str]:
        keys: List[str] = []
        clean_prefix = prefix.lstrip("/").replace("\\", "/")
        for path in self.root_dir.rglob("*"):
            if path.is_file() and not path.name.endswith(".tmp"):
                rel = path.relative_to(self.root_dir).as_posix()
                if not clean_prefix or rel.startswith(clean_prefix):
                    keys.append(rel)
        return sorted(keys)


default_storage_registry.register("local", LocalStorageBackend)
