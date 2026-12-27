"""Application configuration for VPhishing."""

from __future__ import annotations

import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent

# Load environment variables from .env if present (never commit .env)
load_dotenv(BASE_DIR / ".env")

_DEFAULT_SECRET_PLACEHOLDERS = {"", "replace_with_a_random_secret", "changeme"}


def _resolve_secret_key() -> str:
    """Return configured SECRET_KEY or generate an ephemeral random key."""
    env_secret = (os.getenv("SECRET_KEY") or "").strip()
    if env_secret.lower() in _DEFAULT_SECRET_PLACEHOLDERS:
        return secrets.token_hex(32)
    return env_secret


class Config:
    """Central configuration loaded from environment variables with safe defaults."""

    SECRET_KEY: str = _resolve_secret_key()
    VT_API_KEY: str = os.getenv("VT_API_KEY") or os.getenv("VIRUSTOTAL_API_KEY") or ""
    URLSCAN_API_KEY: str = os.getenv("URLSCAN_API_KEY") or ""

    UPLOAD_FOLDER: Path = Path(os.getenv("VPHISHING_UPLOAD_FOLDER", BASE_DIR / "uploads"))
    REPORTS_FOLDER: Path = Path(os.getenv("VPHISHING_REPORTS_FOLDER", BASE_DIR / "reports"))
    DATA_FOLDER: Path = Path(os.getenv("VPHISHING_DATA_FOLDER", BASE_DIR / "data"))
    DB_PATH: Path = Path(os.getenv("VPHISHING_DB_PATH", DATA_FOLDER / "vphishing_cases.db"))
    DATABASE_URL: str = (os.getenv("DATABASE_URL") or "").strip()
    IOC_CSV_PATH: Path = Path(os.getenv("VPHISHING_IOC_CSV_PATH", DATA_FOLDER / "ioc_tracker.csv"))

    MAX_CONTENT_LENGTH: int = 10 * 1024 * 1024  # 10 MB upload limit
    ALLOWED_EXTENSIONS: frozenset[str] = frozenset({".eml"})
    ALLOWED_MIME_TYPES: frozenset[str] = frozenset(
        {"message/rfc822", "text/plain", "application/octet-stream", ""}
    )
    API_TIMEOUT_SECONDS: int = 10

    @classmethod
    def ensure_directories(cls) -> None:
        """Ensure required runtime directories exist."""
        cls.UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
        cls.REPORTS_FOLDER.mkdir(parents=True, exist_ok=True)
        cls.DATA_FOLDER.mkdir(parents=True, exist_ok=True)
