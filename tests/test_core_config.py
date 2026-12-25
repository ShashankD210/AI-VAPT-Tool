"""Regression tests for YAML configuration loading."""
import pytest

from src.core.config import Config
from src.exceptions import ConfigError


def test_config_loads_mapping_and_nested_values(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "app:\n  name: Test VAPT\ndatabase:\n  redis:\n    url: redis://localhost\n",
        encoding="utf-8",
    )

    config = Config(path)

    assert config.app_name == "Test VAPT"
    assert config.redis_url == "redis://localhost"
    assert config.get("missing.value", "fallback") == "fallback"


def test_missing_config_file_uses_empty_defaults(tmp_path):
    config = Config(tmp_path / "missing.yaml")

    assert config.app_name == "VAPT Tool"
    assert config.get("unknown") is None


def test_empty_config_file_uses_empty_defaults(tmp_path):
    path = tmp_path / "empty.yaml"
    path.write_text("  \n", encoding="utf-8")

    config = Config(path)

    assert config.app_name == "VAPT Tool"
    assert config.get("unknown") is None


@pytest.mark.parametrize(
    "document",
    ["- item\n- item2\n", "true\n", "42\n", "null\n", "1: numeric-key\n"],
)
def test_config_rejects_non_mapping_or_non_string_keys(tmp_path, document):
    path = tmp_path / "invalid.yaml"
    path.write_text(document, encoding="utf-8")

    with pytest.raises(ConfigError):
        Config(path)


def test_config_rejects_malformed_yaml(tmp_path):
    path = tmp_path / "invalid.yaml"
    path.write_text("app: [unterminated\n", encoding="utf-8")

    with pytest.raises(ConfigError):
        Config(path)
