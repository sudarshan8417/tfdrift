"""Config loading for tfdrift.

Handles .tfdrift.yml parsing, .tfdriftignore rules, and
merging everything into a single TfdriftConfig object.
Env vars like ${SLACK_WEBHOOK_URL} get expanded automatically.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path

import yaml


@dataclass
class IgnoreRule:
    """A rule for ignoring expected drift."""

    resource: str
    attribute: str | None = None

    def matches(self, resource_address: str, attribute: str | None = None) -> bool:
        """Check if this rule matches a given resource and attribute."""
        if not fnmatch.fnmatch(resource_address, self.resource):
            return False
        if self.attribute and attribute:
            return fnmatch.fnmatch(attribute, self.attribute)
        # If rule has no attribute filter, it matches all attributes
        return self.attribute is None


@dataclass
class NotificationConfig:
    """Notification settings."""

    slack_webhook_url: str | None = None
    slack_channel: str | None = None
    slack_min_severity: str = "high"
    teams_webhook_url: str | None = None
    teams_min_severity: str = "high"
    opsgenie_api_key: str | None = None
    opsgenie_min_severity: str = "high"
    opsgenie_region: str = "us"
    webhook_url: str | None = None
    webhook_method: str = "POST"
    pagerduty_routing_key: str | None = None
    pagerduty_min_severity: str = "critical"
    discord_webhook_url: str | None = None
    discord_min_severity: str = "high"
    digest_mode: bool = False
    digest_hours: int = 24


@dataclass
class RemediationConfig:
    """Auto-remediation settings."""

    auto_fix: bool = False
    allowed_environments: list[str] = field(default_factory=list)
    require_approval: bool = True
    max_changes: int = 5
    pre_apply_hook: str | None = None
    post_apply_hook: str | None = None


@dataclass
class TfdriftConfig:
    """Complete tfdrift configuration."""

    scan_paths: list[str] = field(default_factory=lambda: ["."])
    exclude_patterns: list[str] = field(
        default_factory=lambda: ["**/.terraform/**", "**/test/**"]
    )
    severity_config: dict = field(default_factory=dict)
    notifications: NotificationConfig = field(default_factory=NotificationConfig)
    remediation: RemediationConfig = field(default_factory=RemediationConfig)
    ignore_rules: list[IgnoreRule] = field(default_factory=list)
    terraform_binary: str = "terraform"
    var_files: list[str] = field(default_factory=list)
    vars: dict[str, str] = field(default_factory=dict)
    auto_detect_var_files: bool = True
    max_depth: int | None = None
    exit_on_error: bool = False
    workers: int = 4
    history_db: str | None = None
    fail_on: str | None = None
    incremental: bool = False
    rescan_clean_every: int = 5

    def should_ignore(self, resource_address: str, attribute: str | None = None) -> bool:
        """Check if drift on a resource/attribute should be ignored."""
        return any(rule.matches(resource_address, attribute) for rule in self.ignore_rules)


def _expand_env_vars(value: str) -> str:
    """Expand environment variables in string values like ${VAR_NAME}."""
    return os.path.expandvars(value)


def _parse_ignore_pattern(pattern: str) -> IgnoreRule:
    """Parse a single ignore pattern string into an IgnoreRule."""
    parts = pattern.rsplit(".", 1)
    if len(parts) == 2:
        return IgnoreRule(resource=parts[0], attribute=parts[1])
    return IgnoreRule(resource=pattern)


def _parse_ignore_rules_from_config(config: dict) -> list[IgnoreRule]:
    """Parse ignore rules from .tfdrift.yml config."""
    rules = []
    for entry in config.get("ignore", []):
        if isinstance(entry, dict):
            rules.append(
                IgnoreRule(
                    resource=entry.get("resource", "*"),
                    attribute=entry.get("attribute"),
                )
            )
        elif isinstance(entry, str):
            rules.append(_parse_ignore_pattern(entry))
    return rules


def _parse_ignore_file(path: Path) -> list[IgnoreRule]:
    """Parse a .tfdriftignore file."""
    if not path.exists():
        return []

    rules: list[IgnoreRule] = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        rules.append(_parse_ignore_pattern(line))
    return rules


def load_config(config_path: str | None = None, base_dir: str = ".") -> TfdriftConfig:
    """Load tfdrift configuration from file and environment.

    Searches for .tfdrift.yml in the base directory if no explicit path given.
    Also loads .tfdriftignore if present.
    """
    base = Path(base_dir)
    raw_config: dict = {}

    # Find config file
    if config_path:
        config_file = Path(config_path)
    else:
        for name in [".tfdrift.yml", ".tfdrift.yaml", "tfdrift.yml", "tfdrift.yaml"]:
            candidate = base / name
            if candidate.exists():
                config_file = candidate
                break
        else:
            config_file = None

    # Parse YAML config
    if config_file and config_file.exists():
        with open(config_file) as f:
            raw_config = yaml.safe_load(f) or {}

    # Build config object
    scan_config = raw_config.get("scan", {})
    notif_config = raw_config.get("notifications", {})
    remed_config = raw_config.get("remediation", {})

    notifications = NotificationConfig(
        slack_webhook_url=_expand_env_vars(
            notif_config.get("slack", {}).get("webhook_url", "")
        )
        or None,
        slack_channel=notif_config.get("slack", {}).get("channel"),
        slack_min_severity=notif_config.get("slack", {}).get(
            "min_severity", "high"
        ),
        teams_webhook_url=_expand_env_vars(
            notif_config.get("teams", {}).get("webhook_url", "")
        )
        or None,
        teams_min_severity=notif_config.get("teams", {}).get(
            "min_severity", "high"
        ),
        opsgenie_api_key=_expand_env_vars(
            notif_config.get("opsgenie", {}).get("api_key", "")
        )
        or None,
        opsgenie_min_severity=notif_config.get("opsgenie", {}).get(
            "min_severity", "high"
        ),
        opsgenie_region=notif_config.get("opsgenie", {}).get("region", "us"),
        webhook_url=_expand_env_vars(
            notif_config.get("webhook", {}).get("url", "")
        )
        or None,
        webhook_method=notif_config.get("webhook", {}).get("method", "POST"),
        pagerduty_routing_key=_expand_env_vars(
            notif_config.get("pagerduty", {}).get("routing_key", "")
        )
        or None,
        pagerduty_min_severity=notif_config.get("pagerduty", {}).get(
            "min_severity", "critical"
        ),
        discord_webhook_url=_expand_env_vars(
            notif_config.get("discord", {}).get("webhook_url", "")
        )
        or None,
        discord_min_severity=notif_config.get("discord", {}).get(
            "min_severity", "high"
        ),
        digest_mode=notif_config.get("digest_mode", False),
        digest_hours=notif_config.get("digest_hours", 24),
    )

    remediation = RemediationConfig(
        auto_fix=remed_config.get("auto_fix", False),
        allowed_environments=remed_config.get("allowed_environments", []),
        require_approval=remed_config.get("require_approval", True),
        max_changes=remed_config.get("max_changes", 5),
        pre_apply_hook=remed_config.get("pre_apply_hook"),
        post_apply_hook=remed_config.get("post_apply_hook"),
    )

    # Collect ignore rules from both config and .tfdriftignore
    ignore_rules = _parse_ignore_rules_from_config(raw_config)
    ignore_rules.extend(_parse_ignore_file(base / ".tfdriftignore"))

    return TfdriftConfig(
        scan_paths=scan_config.get("paths", ["."]),
        exclude_patterns=scan_config.get(
            "exclude", ["**/.terraform/**", "**/test/**"]
        ),
        severity_config=raw_config.get("severity", {}),
        notifications=notifications,
        remediation=remediation,
        ignore_rules=ignore_rules,
        terraform_binary=raw_config.get("terraform_binary", "terraform"),
        var_files=scan_config.get("var_files", []),
        vars=scan_config.get("vars", {}),
        auto_detect_var_files=scan_config.get("auto_detect_var_files", True),
        max_depth=scan_config.get("max_depth"),
        exit_on_error=scan_config.get("exit_on_error", False),
        workers=scan_config.get("workers", 4),
        history_db=raw_config.get("history_db"),
        fail_on=scan_config.get("fail_on"),
        incremental=scan_config.get("incremental", False),
        rescan_clean_every=scan_config.get("rescan_clean_every", 5),
    )
