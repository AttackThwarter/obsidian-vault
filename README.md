# Obsidian Vault

A paranoid-grade, multi-platform, zero-knowledge secure backup & standalone encryption tool with **NIST Post-Quantum Cryptography (ML-KEM-1024 + ML-DSA-87)**, **multi-layer pluggable AEAD cascades**, **anti-forensics / Air-Gap protection**, and an **offline bilingual (Persian RTL / English LTR) Web UI**.

## Key Features
- **Hybrid Post-Quantum & Password-Only Modes:**
  - `hybrid_pqc`: Argon2id + **ML-KEM-1024** (NIST FIPS 203) key encapsulation + **ML-DSA-87** (NIST FIPS 204) digital signatures.
  - `password_only`: Argon2id + HKDF-SHA512 + multi-layer 256-bit AEAD cascade + HMAC-SHA512.
- **Pluggable Multi-Layer Cascade (`AlgorithmRegistry`):**
  - Default 3-layer vetted C-backed cascade: `ChaCha20-Poly1305` → `AES-256-GCM` → `Camellia-256-CBC-HMAC` (plus `AES-256-GCM-SIV` available out-of-the-box, and custom `ICryptoEngine` plugins).
- **Zero-Knowledge Metadata & Anti-Forensics:**
  - Encrypted manifests, random blob filenames, optional size-obfuscating padding, `mlock`/`VirtualLock` `SecureBuffer` RAM protection, Panic Wipe, Auto-Lock, Air-Gapped network guard, and multi-pass `SecureShredder`.
- **Local, Cloud (Google Drive), & Standalone Modes:**
  - Single-file & full-directory support, Full & Incremental snapshots, encrypted Google Drive OAuth credential vault (`.obscred`), and single-file `.obsvault` standalone containers.
- **Offline Local Web UI (`127.0.0.1`) & Typer CLI:**
  - Ephemeral session token, strict CSP (`default-src 'self'`), zero external CDN/font requests, bilingual Persian (RTL) & English (LTR).

## Quick Start

```bash
poetry install
poetry run obsidian ui          # Launch offline Web UI on http://127.0.0.1:8765
poetry run obsidian algorithms  # List registered encryption engines
poetry run obsidian keygen -n main-vault
poetry run obsidian encrypt ./secret-folder ./backup.obsvault --mode hybrid_pqc -i main-vault
poetry run obsidian backup ./secret-folder --dest ./local-vault --snapshot-mode full --mode hybrid_pqc -i main-vault
poetry run pytest -v
```
