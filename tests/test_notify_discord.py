"""Tests for Discord webhook notification support."""
from unittest.mock import MagicMock, patch

import requests

from tfdrift.models import (
    AttributeChange,
    ChangeAction,
    DriftedResource,
    ScanReport,
    Severity,
    WorkspaceScanResult,
)
from tfdrift.reporters.output import notify_discord


def _clean_report() -> ScanReport:
    return ScanReport(
        results=[WorkspaceScanResult(workspace_path="/infra/prod", drifted_resources=[])]
    )


def _drift_report(severity: Severity = Severity.HIGH, n: int = 1) -> ScanReport:
    return ScanReport(
        results=[
            WorkspaceScanResult(
                workspace_path="/infra/prod",
                drifted_resources=[
                    DriftedResource(
                        address=f"aws_instance.web{i}",
                        resource_type="aws_instance",
                        resource_name=f"web{i}",
                        action=ChangeAction.UPDATE,
                        severity=severity,
                        changes=[
                            AttributeChange(
                                attribute="instance_type",
                                old_value="t3.micro",
                                new_value="t3.large",
                            )
                        ],
                    )
                    for i in range(n)
                ],
            )
        ]
    )


class TestNotifyDiscord:
    def test_returns_false_when_no_drift(self):
        assert notify_discord(_clean_report(), "https://discord.com/api/webhooks/x") is False

    def test_returns_false_when_drift_below_min_severity(self):
        report = _drift_report(Severity.LOW)
        result = notify_discord(
            report, "https://discord.com/api/webhooks/x", min_severity="high"
        )
        assert result is False

    def test_sends_embed_payload(self):
        report = _drift_report(Severity.HIGH)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch("tfdrift.reporters.output.requests.post", return_value=mock_resp) as mock_post:
            result = notify_discord(report, "https://discord.com/api/webhooks/x")

        assert result is True
        mock_post.assert_called_once()
        _, kwargs = mock_post.call_args
        payload = kwargs["json"]
        assert "embeds" in payload
        assert len(payload["embeds"]) == 1

    def test_embed_has_required_fields(self):
        report = _drift_report(Severity.HIGH)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch("tfdrift.reporters.output.requests.post", return_value=mock_resp) as mock_post:
            notify_discord(report, "https://discord.com/api/webhooks/x")

        embed = mock_post.call_args[1]["json"]["embeds"][0]
        assert "title" in embed
        assert "description" in embed
        assert "color" in embed
        assert "fields" in embed
        assert "footer" in embed
        assert "Terraform Drift Detected" in embed["title"]

    def test_embed_color_red_for_critical(self):
        report = _drift_report(Severity.CRITICAL)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch(
            "tfdrift.reporters.output.requests.post", return_value=mock_resp
        ) as mock_post:
            notify_discord(
                report, "https://discord.com/api/webhooks/x", min_severity="critical"
            )

        embed = mock_post.call_args[1]["json"]["embeds"][0]
        assert embed["color"] == 0xE74C3C

    def test_embed_color_orange_for_high(self):
        report = _drift_report(Severity.HIGH)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch(
            "tfdrift.reporters.output.requests.post", return_value=mock_resp
        ) as mock_post:
            notify_discord(report, "https://discord.com/api/webhooks/x")

        embed = mock_post.call_args[1]["json"]["embeds"][0]
        assert embed["color"] == 0xE67E22

    def test_embed_fields_contain_resource_address(self):
        report = _drift_report(Severity.HIGH)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch(
            "tfdrift.reporters.output.requests.post", return_value=mock_resp
        ) as mock_post:
            notify_discord(report, "https://discord.com/api/webhooks/x")

        fields = mock_post.call_args[1]["json"]["embeds"][0]["fields"]
        field_names = [f["name"] for f in fields]
        assert any("aws_instance.web0" in name for name in field_names)

    def test_caps_at_25_fields(self):
        report = _drift_report(Severity.HIGH, n=30)
        mock_resp = MagicMock()
        mock_resp.raise_for_status.return_value = None

        with patch(
            "tfdrift.reporters.output.requests.post", return_value=mock_resp
        ) as mock_post:
            notify_discord(
                report, "https://discord.com/api/webhooks/x", min_severity="low"
            )

        fields = mock_post.call_args[1]["json"]["embeds"][0]["fields"]
        assert len(fields) <= 25

    def test_returns_false_on_http_error(self):
        report = _drift_report(Severity.HIGH)

        with patch("tfdrift.reporters.output.requests.post") as mock_post:
            mock_post.return_value.raise_for_status.side_effect = requests.RequestException(
                "500"
            )
            result = notify_discord(report, "https://discord.com/api/webhooks/x")

        assert result is False

    def test_returns_false_on_connection_error(self):
        report = _drift_report(Severity.HIGH)

        with patch(
            "tfdrift.reporters.output.requests.post",
            side_effect=requests.ConnectionError(),
        ):
            result = notify_discord(report, "https://discord.com/api/webhooks/x")

        assert result is False
