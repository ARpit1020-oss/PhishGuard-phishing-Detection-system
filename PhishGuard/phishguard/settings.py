"""Central configuration. Secrets (API keys) come only from environment / .env and are never rendered."""
from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def load_dotenv(path: Path | None = None) -> None:
    path = path or (BASE_DIR / ".env")
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


@dataclass
class Settings:
    base_dir: Path
    instance_dir: Path
    database_path: Path
    report_dir: Path
    model_dir: Path
    secret_key: str
    allow_private_targets: bool = False      # ONLY for local testing; disables SSRF protection
    dns_timeout: float = 6.0
    connect_timeout: float = 5.0
    read_timeout: float = 8.0
    max_redirects: int = 8
    max_body_bytes: int = 200_000
    max_concurrent_scans: int = 4
    rate_limit_per_min: int = 12
    gsb_key: str = ""
    vt_key: str = ""
    phishtank_key: str = ""
    urlhaus_key: str = ""
    user_agent: str = "PhishGuard-Scanner/1.0 (security analysis; does not execute page scripts)"

    def intel_configured(self) -> dict:
        """Which providers have keys (booleans only - keys themselves are never exposed)."""
        return {
            "Google Safe Browsing": bool(self.gsb_key),
            "VirusTotal": bool(self.vt_key),
            "PhishTank": bool(self.phishtank_key),
            "URLhaus (abuse.ch)": bool(self.urlhaus_key),
        }


def load_settings(instance_dir: Path | str | None = None) -> Settings:
    load_dotenv()
    inst = Path(instance_dir or os.environ.get("PHISHGUARD_INSTANCE") or BASE_DIR / "instance")
    inst.mkdir(parents=True, exist_ok=True)
    (inst / "reports").mkdir(parents=True, exist_ok=True)
    secret = os.environ.get("SECRET_KEY", "")
    if not secret:
        keyfile = inst / "secret.key"
        if keyfile.exists():
            secret = keyfile.read_text().strip()
        else:
            secret = secrets.token_hex(32)
            keyfile.write_text(secret)
    return Settings(
        base_dir=BASE_DIR,
        instance_dir=inst,
        database_path=inst / "phishguard.db",
        report_dir=inst / "reports",
        model_dir=BASE_DIR / "models",
        secret_key=secret,
        allow_private_targets=os.environ.get("PHISHGUARD_ALLOW_PRIVATE") == "1",
        gsb_key=os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", ""),
        vt_key=os.environ.get("VIRUSTOTAL_API_KEY", ""),
        phishtank_key=os.environ.get("PHISHTANK_API_KEY", ""),
        urlhaus_key=os.environ.get("URLHAUS_AUTH_KEY", ""),
    )
