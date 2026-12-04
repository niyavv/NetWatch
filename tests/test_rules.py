"""Configuration loading and validation."""

from __future__ import annotations

from pathlib import Path

import pytest

from netwatch.models import Severity
from netwatch.rules import RULE_CATALOG, ConfigError, NetWatchConfig, config_from_dict, load_config


def test_defaults_cover_every_rule() -> None:
    cfg = NetWatchConfig()
    assert [r.rule_id for r in RULE_CATALOG] == [f"NW-00{i}" for i in range(1, 7)]
    for r in RULE_CATALOG:
        assert cfg.rule_section(r.key).enabled is True
    d = cfg.to_dict()
    assert d["rules"]["port_scan"]["severity"] == "MEDIUM"
    assert d["rules"]["unusual_ports"]["ports"]["3389"] == "RDP"


def test_load_toml(tmp_path: Path) -> None:
    p = tmp_path / "r.toml"
    p.write_text(
        '[general]\nmin_severity = "low"\nidle_timeout = 30\n'
        '[rules.port_scan]\nmin_unique_ports = 5\nseverity = "HIGH"\n'
        '[rules.unusual_ports]\nallowed_sources = ["10.0.0.5"]\n'
        '[rules.unusual_ports.ports]\n8081 = "Admin UI"\n'
        "[rules.dns_anomaly]\nenabled = false\n"
    )
    cfg = load_config(p)
    assert cfg.general.min_severity == Severity.LOW and cfg.general.idle_timeout == 30.0
    assert cfg.port_scan.min_unique_ports == 5 and cfg.port_scan.severity == Severity.HIGH
    assert cfg.unusual_ports.ports == {8081: "Admin UI"}
    assert cfg.unusual_ports.allowed_sources == ["10.0.0.5"]
    assert cfg.dns_anomaly.enabled is False
    assert cfg.syn_pattern.min_syn_count == 50  # untouched default


def test_load_yaml(tmp_path: Path) -> None:
    p = tmp_path / "r.yaml"
    p.write_text("rules:\n  syn_pattern:\n    min_syn_count: 10\n    max_syn_ack_ratio: 0.5\n")
    cfg = load_config(p)
    assert cfg.syn_pattern.min_syn_count == 10 and cfg.syn_pattern.max_syn_ack_ratio == 0.5


@pytest.mark.parametrize(
    ("data", "msg"),
    [
        ({"rules": {"port_scna": {}}}, "Unknown rule section"),
        ({"rules": {"port_scan": {"min_ports": 3}}}, "Unknown setting"),
        ({"rules": {"port_scan": {"min_unique_ports": "many"}}}, "expected an integer"),
        ({"rules": {"port_scan": {"min_unique_ports": -1}}}, "must be >= 0"),
        ({"rules": {"port_scan": {"enabled": "yes"}}}, "expected true/false"),
        ({"rules": {"port_scan": {"severity": "EXTREME"}}}, "Unknown severity"),
        ({"general": []}, "must be a table"),
        ({"other": {}}, "Unknown top-level"),
    ],
)
def test_invalid_config(data: dict[str, object], msg: str) -> None:
    with pytest.raises(ConfigError, match=msg):
        config_from_dict(data)


def test_bad_files(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "none.toml")
    bad = tmp_path / "bad.toml"
    bad.write_text("[rules\n")
    with pytest.raises(ConfigError, match="Could not read"):
        load_config(bad)
    ini = tmp_path / "x.ini"
    ini.write_text("")
    with pytest.raises(ConfigError, match="Unsupported"):
        load_config(ini)


def test_shipped_example_configs_load() -> None:
    root = Path(__file__).resolve().parents[1] / "examples"
    for name in ("netwatch.toml", "lab-rules.toml", "netwatch.yaml"):
        load_config(root / name)


def test_severity_parse() -> None:
    assert Severity.parse("critical") is Severity.CRITICAL
    assert Severity.parse(2) is Severity.MEDIUM
    with pytest.raises(ValueError):
        Severity.parse("nope")
