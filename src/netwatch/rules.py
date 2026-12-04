"""Detection rule metadata and configurable thresholds.

Thresholds live in small dataclasses with conservative defaults. Any of them
can be overridden from a TOML or YAML file::

    [general]
    idle_timeout = 120
    min_severity = "LOW"

    [rules.port_scan]
    min_unique_ports = 30
    severity = "MEDIUM"

    [rules.unusual_ports.ports]
    8081 = "Internal admin UI"

Unknown sections or keys are rejected so a typo cannot silently disable a rule.
"""

from __future__ import annotations

import dataclasses
import tomllib
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any, get_type_hints

from netwatch.models import Severity


class ConfigError(Exception):
    """Raised for an invalid or unreadable rule configuration."""


@dataclass(frozen=True, slots=True)
class RuleInfo:
    """Static description of a detection rule, shown by ``netwatch rules``."""

    rule_id: str
    key: str
    name: str
    description: str


RULE_CATALOG: tuple[RuleInfo, ...] = (
    RuleInfo(
        "NW-001",
        "port_scan",
        "Potential port scan / host sweep",
        "One source opens connections to many distinct ports on one host (vertical) "
        "or to one port on many hosts (horizontal) within a time window.",
    ),
    RuleInfo(
        "NW-002",
        "connection_burst",
        "Connection or packet burst",
        "One source starts an unusually high number of new flows, or sends an unusually "
        "high number of packets, within a short window.",
    ),
    RuleInfo(
        "NW-003",
        "syn_pattern",
        "SYN-heavy traffic pattern",
        "Many TCP SYNs with few SYN-ACK replies, from one source or toward one destination.",
    ),
    RuleInfo(
        "NW-004",
        "unusual_ports",
        "Traffic to sensitive or uncommon ports",
        "Flows to a configurable watch-list of ports (remote admin, legacy cleartext, "
        "database, common backdoor ports).",
    ),
    RuleInfo(
        "NW-005",
        "dns_anomaly",
        "DNS anomaly",
        "High DNS query rate, unusually long or high-entropy names, many unique subdomains "
        "of one domain, many TXT queries, or a high NXDOMAIN ratio.",
    ),
    RuleInfo(
        "NW-006",
        "traffic_volume",
        "Traffic volume anomaly",
        "A source or flow transfers more bytes than the configured thresholds, in total or within a time window.",
    ),
)

RULES_BY_KEY = {r.key: r for r in RULE_CATALOG}
RULES_BY_ID = {r.rule_id: r for r in RULE_CATALOG}


@dataclass(slots=True)
class PortScanConfig:
    """NW-001 thresholds."""

    enabled: bool = True
    window_seconds: float = 60.0
    min_unique_ports: int = 20
    high_unique_ports: int = 100
    min_unique_hosts: int = 30
    high_unique_hosts: int = 200
    severity: Severity = Severity.MEDIUM
    escalated_severity: Severity = Severity.HIGH


@dataclass(slots=True)
class ConnectionBurstConfig:
    """NW-002 thresholds."""

    enabled: bool = True
    window_seconds: float = 10.0
    max_new_flows: int = 100
    max_packets: int = 5000
    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.MEDIUM
    escalation_factor: float = 5.0


@dataclass(slots=True)
class SynPatternConfig:
    """NW-003 thresholds."""

    enabled: bool = True
    min_syn_count: int = 50
    high_syn_count: int = 1000
    max_syn_ack_ratio: float = 0.25
    min_sources_for_target: int = 1
    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.MEDIUM


DEFAULT_WATCH_PORTS: dict[int, str] = {
    21: "FTP (cleartext)",
    23: "Telnet (cleartext remote shell)",
    69: "TFTP",
    135: "MS RPC endpoint mapper",
    139: "NetBIOS session",
    445: "SMB",
    1433: "MS SQL Server",
    1723: "PPTP",
    2323: "Telnet (alt, common IoT target)",
    3306: "MySQL",
    3389: "RDP",
    4444: "Common reverse-shell / Metasploit default",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM (HTTP)",
    6379: "Redis",
    6667: "IRC (historic botnet C2)",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
    31337: "Historic backdoor port",
}


@dataclass(slots=True)
class UnusualPortsConfig:
    """NW-004 thresholds."""

    enabled: bool = True
    ports: dict[int, str] = field(default_factory=lambda: dict(DEFAULT_WATCH_PORTS))
    elevated_ports: list[int] = field(default_factory=lambda: [23, 2323, 4444, 6667, 31337])
    allowed_sources: list[str] = field(default_factory=list)
    allowed_destinations: list[str] = field(default_factory=list)
    include_unanswered: bool = False
    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.MEDIUM


@dataclass(slots=True)
class DnsAnomalyConfig:
    """NW-005 thresholds."""

    enabled: bool = True
    window_seconds: float = 60.0
    max_queries_per_window: int = 200
    max_qname_length: int = 100
    max_label_length: int = 50
    entropy_min_label_length: int = 16
    entropy_threshold: float = 3.8
    min_suspicious_names: int = 5
    max_unique_subdomains: int = 100
    max_txt_queries: int = 50
    nxdomain_min_responses: int = 20
    nxdomain_ratio: float = 0.5
    include_query_examples: bool = True
    max_examples: int = 5
    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.MEDIUM


@dataclass(slots=True)
class TrafficVolumeConfig:
    """NW-006 thresholds."""

    enabled: bool = True
    window_seconds: float = 60.0
    max_bytes_per_window: int = 100_000_000
    max_bytes_per_source: int = 1_000_000_000
    max_flow_bytes: int = 500_000_000
    severity: Severity = Severity.LOW
    escalated_severity: Severity = Severity.MEDIUM
    escalation_factor: float = 5.0


@dataclass(slots=True)
class GeneralConfig:
    """Settings that are not specific to one rule."""

    idle_timeout: float = 120.0
    min_severity: Severity = Severity.INFO
    top_n: int = 10
    max_packets: int = 5_000_000
    max_file_bytes: int = 2 * 1024**3


@dataclass(slots=True)
class NetWatchConfig:
    """Complete configuration: general settings plus one section per rule."""

    general: GeneralConfig = field(default_factory=GeneralConfig)
    port_scan: PortScanConfig = field(default_factory=PortScanConfig)
    connection_burst: ConnectionBurstConfig = field(default_factory=ConnectionBurstConfig)
    syn_pattern: SynPatternConfig = field(default_factory=SynPatternConfig)
    unusual_ports: UnusualPortsConfig = field(default_factory=UnusualPortsConfig)
    dns_anomaly: DnsAnomalyConfig = field(default_factory=DnsAnomalyConfig)
    traffic_volume: TrafficVolumeConfig = field(default_factory=TrafficVolumeConfig)

    def rule_section(self, key: str) -> Any:
        """Return the config dataclass for a rule key such as ``'port_scan'``."""
        if key not in RULES_BY_KEY:
            raise KeyError(key)
        return getattr(self, key)

    def to_dict(self) -> dict[str, Any]:
        """Plain-dict view (severities as names) for display and JSON."""

        def conv(obj: Any) -> Any:
            if isinstance(obj, Severity):
                return obj.name
            if isinstance(obj, dict):
                return {str(k): conv(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [conv(v) for v in obj]
            return obj

        out: dict[str, Any] = {"general": conv(dataclasses.asdict(self.general)), "rules": {}}
        for info in RULE_CATALOG:
            out["rules"][info.key] = conv(dataclasses.asdict(self.rule_section(info.key)))
        return out


def _coerce(name: str, value: Any, target: Any) -> Any:
    """Convert a raw config value to the annotated field type."""
    origin = getattr(target, "__origin__", None)
    try:
        if target is Severity:
            return Severity.parse(value)
        if target is bool:
            if not isinstance(value, bool):
                raise TypeError("expected true/false")
            return value
        if target is int:
            if isinstance(value, bool) or not isinstance(value, int):
                raise TypeError("expected an integer")
            if value < 0:
                raise ValueError("must be >= 0")
            return value
        if target is float:
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise TypeError("expected a number")
            if value < 0:
                raise ValueError("must be >= 0")
            return float(value)
        if origin is dict:
            if not isinstance(value, dict):
                raise TypeError("expected a table/mapping")
            return {int(k): str(v) for k, v in value.items()}
        if origin is list:
            if not isinstance(value, list):
                raise TypeError("expected a list")
            (item_t,) = target.__args__
            return [item_t(v) for v in value]
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid value for {name!r}: {value!r} ({exc})") from exc
    return value


def _apply(section_name: str, obj: Any, data: dict[str, Any]) -> None:
    if not isinstance(data, dict):
        raise ConfigError(f"Section [{section_name}] must be a table/mapping")
    hints = get_type_hints(type(obj))
    known = {f.name for f in fields(obj)}
    for key, value in data.items():
        if key not in known:
            raise ConfigError(f"Unknown setting {key!r} in [{section_name}]. Known: {', '.join(sorted(known))}")
        setattr(obj, key, _coerce(f"{section_name}.{key}", value, hints[key]))


def config_from_dict(data: dict[str, Any]) -> NetWatchConfig:
    """Build a config from a parsed TOML/YAML mapping, starting from defaults."""
    cfg = NetWatchConfig()
    if not isinstance(data, dict):
        raise ConfigError("Top level of the config must be a table/mapping")
    for top_key, section in data.items():
        if top_key == "general":
            _apply("general", cfg.general, section)
        elif top_key == "rules":
            if not isinstance(section, dict):
                raise ConfigError("[rules] must be a table/mapping")
            for rule_key, rule_data in section.items():
                if rule_key not in RULES_BY_KEY:
                    raise ConfigError(f"Unknown rule section [rules.{rule_key}]. Known: {', '.join(RULES_BY_KEY)}")
                _apply(f"rules.{rule_key}", cfg.rule_section(rule_key), rule_data)
        else:
            raise ConfigError(f"Unknown top-level section [{top_key}]; use [general] or [rules.*]")
    return cfg


def load_config(path: str | Path | None) -> NetWatchConfig:
    """Load configuration from a ``.toml``, ``.yaml`` or ``.yml`` file.

    ``None`` returns the defaults.
    """
    if path is None:
        return NetWatchConfig()
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"Config file not found: {p}")
    suffix = p.suffix.lower()
    try:
        if suffix == ".toml":
            with p.open("rb") as fh:
                data = tomllib.load(fh)
        elif suffix in (".yaml", ".yml"):
            try:
                import yaml
            except ImportError as exc:  # pragma: no cover - depends on install extras
                raise ConfigError("YAML config requires PyYAML: pip install 'netwatch[yaml]'") from exc
            with p.open("r", encoding="utf-8") as fh:
                data = yaml.safe_load(fh) or {}
        else:
            raise ConfigError(f"Unsupported config format {suffix!r}; use .toml, .yaml or .yml")
    except (tomllib.TOMLDecodeError, OSError) as exc:
        raise ConfigError(f"Could not read config {p}: {exc}") from exc
    except Exception as exc:
        if type(exc).__module__.startswith("yaml"):
            raise ConfigError(f"Could not parse YAML config {p}: {exc}") from exc
        raise
    return config_from_dict(data)
