import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, Dict, List, Optional, Type, TypeVar

import yaml  # type: ignore[import-untyped]

_T = TypeVar("_T")


def _filter_dataclass_kwargs(cls: Type[_T], raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {}
    valid = {f.name for f in fields(cls)}  # type: ignore[arg-type]
    return {k: v for k, v in raw.items() if k in valid}


def get_obsidian_home() -> Path:
    """Returns the base directory for Obsidian Vault config, identities, and encrypted credentials."""
    env_home = os.environ.get("OBSIDIAN_HOME")
    if env_home:
        base = Path(env_home).expanduser().resolve()
    else:
        base = Path.home() / ".obsidian-vault"
    base.mkdir(parents=True, exist_ok=True)
    return base


@dataclass
class KdfConfig:
    # Default paranoid Argon2id settings (configurable for constrained hardware/tests)
    memory_cost_kib: int = 256 * 1024  # 256 MiB default (can be raised to 1 GiB in UI/config)
    time_cost: int = 4
    parallelism: int = 4
    hash_len: int = 64


@dataclass
class CryptoConfig:
    # Ordered list of symmetric AEAD engines applied in cascade
    pipeline: List[str] = field(
        default_factory=lambda: [
            "ChaCha20-Poly1305",
            "AES-256-GCM",
            "Camellia-256-CBC-HMAC",
        ]
    )
    # Default protection mode: "hybrid_pqc" (Argon2id + ML-KEM-1024 + ML-DSA-87) or "password_only"
    default_mode: str = "hybrid_pqc"
    pqc_kem_algorithm: str = "ML-KEM-1024"
    pqc_sig_algorithm: str = "ML-DSA-87"
    enable_padding: bool = True
    padding_block_size: int = 65536  # 64 KiB padding granularity


@dataclass
class BackupConfig:
    chunk_size_bytes: int = 16 * 1024 * 1024  # 16 MiB chunks (good balance for RAM & Drive upload)
    compression: str = "zlib"  # "none" or "zlib"
    default_snapshot_mode: str = "full"  # "full" or "incremental"
    shred_passes: int = 3


@dataclass
class SecurityConfig:
    air_gapped: bool = False
    auto_lock_minutes: int = 10
    anti_forensics_enabled: bool = True


@dataclass
class WebUiConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    language: str = "fa"  # "fa" (RTL) or "en" (LTR)
    open_browser: bool = True


@dataclass
class ObsidianConfig:
    version: str = "2.0"
    kdf: KdfConfig = field(default_factory=KdfConfig)
    crypto: CryptoConfig = field(default_factory=CryptoConfig)
    backup: BackupConfig = field(default_factory=BackupConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    web_ui: WebUiConfig = field(default_factory=WebUiConfig)
    default_identity: Optional[str] = None
    storage_profiles: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ObsidianConfig":
        return cls(
            version=str(data.get("version", "2.0")),
            kdf=KdfConfig(**_filter_dataclass_kwargs(KdfConfig, data.get("kdf"))),
            crypto=CryptoConfig(**_filter_dataclass_kwargs(CryptoConfig, data.get("crypto"))),
            backup=BackupConfig(**_filter_dataclass_kwargs(BackupConfig, data.get("backup"))),
            security=SecurityConfig(
                **_filter_dataclass_kwargs(SecurityConfig, data.get("security"))
            ),
            web_ui=WebUiConfig(**_filter_dataclass_kwargs(WebUiConfig, data.get("web_ui"))),
            default_identity=data.get("default_identity"),
            storage_profiles=dict(data.get("storage_profiles", {})),
        )


def get_config_path() -> Path:
    return get_obsidian_home() / "config.yaml"


def get_identities_dir() -> Path:
    d = get_obsidian_home() / "identities"
    d.mkdir(parents=True, exist_ok=True)
    return d


def get_credentials_dir() -> Path:
    d = get_obsidian_home() / "credentials"
    d.mkdir(parents=True, exist_ok=True)
    return d


def load_config(path: Optional[Path] = None) -> ObsidianConfig:
    cfg_path = path or get_config_path()
    if not cfg_path.exists():
        cfg = ObsidianConfig()
        save_config(cfg, cfg_path)
        return cfg

    with open(cfg_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    return ObsidianConfig.from_dict(raw)


def save_config(config: ObsidianConfig, path: Optional[Path] = None) -> Path:
    cfg_path = path or get_config_path()
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    with open(cfg_path, "w", encoding="utf-8") as f:
        yaml.safe_dump(config.to_dict(), f, sort_keys=False, allow_unicode=True)
    return cfg_path
