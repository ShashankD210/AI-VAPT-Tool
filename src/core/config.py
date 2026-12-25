"""VAPT Tool - Configuration loader."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

from src.exceptions import ConfigError


class Config:
    """Load YAML configuration and reject malformed top-level structures."""

    def __init__(self, config_path: str | os.PathLike[str] | None = None):
        if config_path is None:
            local_config = Path(__file__).parent.parent.parent / "vapt_config.yaml"
            if local_config.exists():
                config_path = local_config
            else:
                config_path = os.environ.get(
                    "VAPT_CONFIG", "/opt/vapt-tool/config/config.yaml"
                )
        self.config_path = Path(config_path)
        self._config = self._load()

    def _load(self) -> dict[str, Any]:
        if not self.config_path.exists():
            return {}
        try:
            content = self.config_path.read_text(encoding="utf-8")
            if not content.strip():
                return {}
            loaded = yaml.safe_load(content)
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            raise ConfigError(
                f"Failed to load configuration file: {self.config_path}"
            ) from exc

        if not isinstance(loaded, dict) or any(
            not isinstance(key, str) for key in loaded
        ):
            raise ConfigError(
                "Configuration file must contain a YAML mapping with string keys."
            )
        return loaded

    def get(self, key: str, default: Any = None) -> Any:
        value: Any = self._config
        for part in key.split("."):
            if isinstance(value, dict) and part in value:
                value = value[part]
            else:
                return default
        return value

    @property
    def app_name(self) -> str:
        return self.get("app.name", "VAPT Tool")

    @property
    def db_url(self) -> str:
        return self.get("database.postgresql.url") or os.environ.get(
            "DATABASE_URL", "sqlite:///vapt_default.db"
        )

    @property
    def redis_url(self) -> str:
        return self.get("database.redis.url") or os.environ.get("REDIS_URL", "")


config = Config()
