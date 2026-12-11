"""End-to-end multi-cloud drift detection tests (AWS, Azure, GCP).

Exercises the full CLI pipeline — drift detection, severity classification,
and all output formats — using a mock Terraform binary. No cloud credentials
or real infrastructure needed.

Run with: pytest tests/test_e2e_multicloud.py -v
"""
from __future__ import annotations

import csv
import io
import json
import os
import stat
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path

import pytest


# ─── Plan JSON Fixtures ────────────────────────────────────────────────────────
# Each fixture has three resources covering critical / high / medium severity
# so every classification tier is exercised per cloud.

AWS_DRIFT_PLAN: dict = {
    "resource_changes": [
        {   # CRITICAL — security group ingress opened to 0.0.0.0/0
            "address": "aws_security_group.prod_api",
            "mode": "managed",
            "type": "aws_security_group",
            "name": "prod_api",
            "change": {
                "actions": ["update"],
                "before": {"ingress": [], "description": "API"},
                "after": {
                    "ingress": [
                        {"from_port": 22, "to_port": 22, "cidr_blocks": ["0.0.0.0/0"]}
                    ],
                    "description": "API",
                },
                "after_sensitive": {},
            },
        },
        {   # HIGH — instance type upscaled out-of-band
            "address": "aws_instance.web",
            "mode": "managed",
            "type": "aws_instance",
            "name": "web",
            "change": {
                "actions": ["update"],
                "before": {"instance_type": "t3.micro"},
                "after": {"instance_type": "t3.xlarge"},
                "after_sensitive": {},
            },
        },
        {   # MEDIUM — lambda timeout and memory tuned manually
            "address": "aws_lambda_function.processor",
            "mode": "managed",
            "type": "aws_lambda_function",
            "name": "processor",
            "change": {
                "actions": ["update"],
                "before": {"timeout": 30, "memory_size": 128},
                "after": {"timeout": 900, "memory_size": 3008},
                "after_sensitive": {},
            },
        },
    ]
}

AZURE_DRIFT_PLAN: dict = {
    "resource_changes": [
        {   # CRITICAL — NSG security rule opened RDP to Internet
            "address": "azurerm_network_security_group.main",
            "mode": "managed",
            "type": "azurerm_network_security_group",
            "name": "main",
            "change": {
                "actions": ["update"],
                "before": {"security_rule": [], "location": "eastus"},
                "after": {
                    "security_rule": [
                        {
                            "name": "allow_rdp",
                            "destination_port_range": "3389",
                            "access": "Allow",
                            "source_address_prefix": "*",
                        }
                    ],
                    "location": "eastus",
                },
                "after_sensitive": {},
            },
        },
        {   # HIGH — HTTPS enforcement disabled on storage account
            "address": "azurerm_storage_account.data",
            "mode": "managed",
            "type": "azurerm_storage_account",
            "name": "data",
            "change": {
                "actions": ["update"],
                "before": {
                    "https_traffic_only_enabled": True,
                    "min_tls_version": "TLS1_2",
                },
                "after": {
                    "https_traffic_only_enabled": False,
                    "min_tls_version": "TLS1_0",
                },
                "after_sensitive": {},
            },
        },
        {   # MEDIUM — VM scale set SKU changed (capacity impact)
            "address": "azurerm_linux_virtual_machine_scale_set.app",
            "mode": "managed",
            "type": "azurerm_linux_virtual_machine_scale_set",
            "name": "app",
            "change": {
                "actions": ["update"],
                "before": {"sku": "Standard_D2s_v3"},
                "after": {"sku": "Standard_D8s_v3"},
                "after_sensitive": {},
            },
        },
    ]
}

GCP_DRIFT_PLAN: dict = {
    "resource_changes": [
        {   # CRITICAL — firewall source_ranges opened to 0.0.0.0/0
            "address": "google_compute_firewall.allow_all_ssh",
            "mode": "managed",
            "type": "google_compute_firewall",
            "name": "allow_all_ssh",
            "change": {
                "actions": ["update"],
                "before": {
                    "allow": [{"protocol": "tcp", "ports": ["22"]}],
                    "source_ranges": ["10.0.0.0/8"],
                },
                "after": {
                    "allow": [{"protocol": "tcp", "ports": ["22"]}],
                    "source_ranges": ["0.0.0.0/0"],
                },
                "after_sensitive": {},
            },
        },
        {   # HIGH — public access prevention weakened on storage bucket
            "address": "google_storage_bucket.artifacts",
            "mode": "managed",
            "type": "google_storage_bucket",
            "name": "artifacts",
            "change": {
                "actions": ["update"],
                "before": {"public_access_prevention": "enforced"},
                "after": {"public_access_prevention": "inherited"},
                "after_sensitive": {},
            },
        },
        {   # MEDIUM — BigQuery dataset expiry removed (no pattern → medium default)
            "address": "google_bigquery_dataset.analytics",
            "mode": "managed",
            "type": "google_bigquery_dataset",
            "name": "analytics",
            "change": {
                "actions": ["update"],
                "before": {"default_table_expiration_ms": 86400000},
                "after": {"default_table_expiration_ms": None},
                "after_sensitive": {},
            },
        },
    ]
}


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _make_mock_terraform(directory: Path) -> Path:
    """Create a mock terraform binary that serves a plan from TFDRIFT_TEST_PLAN_FILE."""
    tf = directory / "terraform"
    tf.write_text(textwrap.dedent("""\
        #!/bin/bash
        case "$1" in
          init)    exit 0 ;;
          version) echo '{"terraform_version":"1.9.0"}'; exit 0 ;;
          plan)    touch tfdrift.tfplan; exit 2 ;;
          show)    cat "${TFDRIFT_TEST_PLAN_FILE}"; exit 0 ;;
        esac
    """))
    tf.chmod(tf.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    return tf


def _make_workspace(parent: Path, tf_body: str) -> Path:
    ws = parent / "workspace"
    ws.mkdir()
    (ws / "main.tf").write_text(tf_body)
    return ws


def _write_plan(parent: Path, plan: dict) -> Path:
    p = parent / "plan.json"
    p.write_text(json.dumps(plan))
    return p


def _run(
    ws: Path,
    tf: Path,
    plan_file: Path,
    extra_args: list[str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "TFDRIFT_TEST_PLAN_FILE": str(plan_file)}
    cmd = ["tfdrift", "scan", "--path", str(ws), "--binary", str(tf)]
    if extra_args:
        cmd.extend(extra_args)
    return subprocess.run(cmd, capture_output=True, text=True, env=env)


# ─── Per-cloud harness ─────────────────────────────────────────────────────────

@dataclass
class CloudHarness:
    ws: Path
    plan_file: Path
    tf: Path
    tmp: Path

    def scan(self, extra_args: list[str] | None = None) -> subprocess.CompletedProcess[str]:
        return _run(self.ws, self.tf, self.plan_file, extra_args)

    def scan_json(
        self,
        out_name: str = "out.json",
        extra_args: list[str] | None = None,
    ) -> dict:
        out = self.tmp / out_name
        self.scan(["--format", "json", "--output", str(out)] + (extra_args or []))
        return json.loads(out.read_text())


# ─── Fixtures ─────────────────────────────────────────────────────────────────

@pytest.fixture(scope="module")
def mock_terraform(tmp_path_factory):
    return _make_mock_terraform(tmp_path_factory.mktemp("terraform"))


@pytest.fixture
def aws(tmp_path, mock_terraform):
    return CloudHarness(
        ws=_make_workspace(
            tmp_path,
            textwrap.dedent("""\
                resource "aws_security_group" "prod_api" { name = "prod-api" }
                resource "aws_instance" "web" { instance_type = "t3.micro" }
                resource "aws_lambda_function" "processor" { function_name = "processor" }
            """),
        ),
        plan_file=_write_plan(tmp_path, AWS_DRIFT_PLAN),
        tf=mock_terraform,
        tmp=tmp_path,
    )


@pytest.fixture
def azure(tmp_path, mock_terraform):
    return CloudHarness(
        ws=_make_workspace(
            tmp_path,
            textwrap.dedent("""\
                resource "azurerm_network_security_group" "main" { name = "main" }
                resource "azurerm_storage_account" "data" { name = "data" }
                resource "azurerm_linux_virtual_machine_scale_set" "app" { name = "app" }
            """),
        ),
        plan_file=_write_plan(tmp_path, AZURE_DRIFT_PLAN),
        tf=mock_terraform,
        tmp=tmp_path,
    )


@pytest.fixture
def gcp(tmp_path, mock_terraform):
    return CloudHarness(
        ws=_make_workspace(
            tmp_path,
            textwrap.dedent("""\
                resource "google_compute_firewall" "allow_all_ssh" { name = "allow-all-ssh" }
                resource "google_storage_bucket" "artifacts" { name = "artifacts" }
                resource "google_bigquery_dataset" "analytics" { dataset_id = "analytics" }
            """),
        ),
        plan_file=_write_plan(tmp_path, GCP_DRIFT_PLAN),
        tf=mock_terraform,
        tmp=tmp_path,
    )


# ─── Cross-cloud tests ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("cloud_fixture", ["aws", "azure", "gcp"])
class TestAllCloudsE2E:
    """Core pipeline assertions that must hold for every cloud provider."""

    def test_exit_1_when_drift_detected(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        result = cloud.scan()
        assert result.returncode == 1, (
            f"[{cloud_fixture}] expected exit 1 (drift detected), "
            f"got {result.returncode}\nstderr: {result.stderr}"
        )

    def test_detects_exactly_three_resources(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        data = cloud.scan_json("count.json")
        total = data["summary"]["total_drift_count"]
        assert total == 3, f"[{cloud_fixture}] expected 3 drifted resources, got {total}"

    def test_severity_counts_include_critical_and_high(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        data = cloud.scan_json("sev_counts.json")
        counts = data["summary"]["severity_counts"]
        assert counts.get("critical", 0) >= 1, f"[{cloud_fixture}] missing critical count"
        assert counts.get("high", 0) >= 1, f"[{cloud_fixture}] missing high count"

    def test_fail_on_critical_exits_1(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        result = cloud.scan(["--fail-on", "critical", "--quiet"])
        assert result.returncode == 1, (
            f"[{cloud_fixture}] --fail-on critical should exit 1 when critical drift exists"
        )

    def test_json_output_schema(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        data = cloud.scan_json("schema.json")
        assert "summary" in data
        assert "workspaces" in data
        assert "total_drift_count" in data["summary"]
        assert "severity_counts" in data["summary"]
        for ws in data["workspaces"]:
            assert "workspace_path" in ws
            assert "drift_count" in ws
            assert "suppressed_count" in ws
            assert "skipped" in ws
            assert "drifted_resources" in ws

    def test_sarif_output_valid(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        out = cloud.tmp / "out.sarif"
        cloud.scan(["--format", "sarif", "--output", str(out)])
        sarif = json.loads(out.read_text())
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"]) == 1
        run = sarif["runs"][0]
        assert run["tool"]["driver"]["name"] == "tfdrift"
        assert len(run["results"]) == 3, (
            f"[{cloud_fixture}] SARIF should have 3 results, got {len(run['results'])}"
        )

    def test_markdown_output_non_empty_with_drift_header(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        out = cloud.tmp / "out.md"
        cloud.scan(["--format", "markdown", "--output", str(out)])
        content = out.read_text()
        assert "# Terraform Drift Report" in content
        assert "critical" in content.lower(), (
            f"[{cloud_fixture}] markdown should mention critical severity"
        )

    def test_csv_headers_and_minimum_row_count(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        out = cloud.tmp / "out.csv"
        cloud.scan(["--format", "csv", "--output", str(out)])
        rows = list(csv.DictReader(io.StringIO(out.read_text())))
        assert len(rows) >= 3, f"[{cloud_fixture}] CSV should have at least 3 data rows"
        expected_fields = {
            "scan_time", "workspace", "severity", "resource",
            "resource_type", "action", "changed_attributes",
            "changes_detail", "owner", "cost_delta_monthly",
        }
        assert expected_fields.issubset(set(rows[0].keys()))
        row_severities = {r["severity"] for r in rows}
        assert "critical" in row_severities, (
            f"[{cloud_fixture}] CSV should contain at least one critical row"
        )

    def test_min_severity_high_excludes_medium(self, cloud_fixture, request):
        cloud: CloudHarness = request.getfixturevalue(cloud_fixture)
        data = cloud.scan_json("min_sev.json", extra_args=["--min-severity", "high"])
        all_resources = [
            r
            for ws in data["workspaces"]
            for r in ws["drifted_resources"]
        ]
        severities = {r["severity"] for r in all_resources}
        assert "medium" not in severities, (
            f"[{cloud_fixture}] medium resources should be filtered out with --min-severity high, "
            f"found severities: {severities}"
        )


# ─── AWS severity tests ────────────────────────────────────────────────────────

class TestAWSSeverity:
    """AWS-specific severity classification verification."""

    def _resources(self, aws: CloudHarness) -> dict[str, dict]:
        data = aws.scan_json("aws_resources.json")
        return {r["address"]: r for ws in data["workspaces"] for r in ws["drifted_resources"]}

    def test_security_group_ingress_is_critical(self, aws):
        resources = self._resources(aws)
        assert resources["aws_security_group.prod_api"]["severity"] == "critical"

    def test_instance_type_change_is_high(self, aws):
        resources = self._resources(aws)
        assert resources["aws_instance.web"]["severity"] == "high"

    def test_lambda_timeout_memory_is_medium(self, aws):
        resources = self._resources(aws)
        assert resources["aws_lambda_function.processor"]["severity"] == "medium"

    def test_sarif_critical_maps_to_tfd001_rule(self, aws):
        out = aws.tmp / "aws_tfd001.sarif"
        aws.scan(["--format", "sarif", "--output", str(out)])
        sarif = json.loads(out.read_text())
        rule_ids = {r["ruleId"] for r in sarif["runs"][0]["results"]}
        assert "TFD001" in rule_ids  # critical → TFD001
        assert "TFD002" in rule_ids  # high → TFD002
        assert "TFD003" in rule_ids  # medium → TFD003

    def test_csv_contains_all_three_aws_resource_types(self, aws):
        out = aws.tmp / "aws_types.csv"
        aws.scan(["--format", "csv", "--output", str(out)])
        rows = list(csv.DictReader(io.StringIO(out.read_text())))
        types = {r["resource_type"] for r in rows}
        assert "aws_security_group" in types
        assert "aws_instance" in types
        assert "aws_lambda_function" in types


# ─── Azure severity tests ──────────────────────────────────────────────────────

class TestAzureSeverity:
    """AzureRM-specific severity classification verification."""

    def _resources(self, azure: CloudHarness) -> dict[str, dict]:
        data = azure.scan_json("azure_resources.json")
        return {r["address"]: r for ws in data["workspaces"] for r in ws["drifted_resources"]}

    def test_nsg_security_rule_is_critical(self, azure):
        resources = self._resources(azure)
        assert resources["azurerm_network_security_group.main"]["severity"] == "critical"

    def test_storage_https_disabled_is_high(self, azure):
        resources = self._resources(azure)
        assert resources["azurerm_storage_account.data"]["severity"] == "high"

    def test_vmss_sku_change_is_medium(self, azure):
        resources = self._resources(azure)
        assert resources["azurerm_linux_virtual_machine_scale_set.app"]["severity"] == "medium"

    def test_sarif_critical_azure_resource_has_error_level(self, azure):
        out = azure.tmp / "azure_sarif.sarif"
        azure.scan(["--format", "sarif", "--output", str(out)])
        sarif = json.loads(out.read_text())
        critical_result = next(
            (
                r for r in sarif["runs"][0]["results"]
                if "azurerm_network_security_group.main" in r["message"]["text"]
            ),
            None,
        )
        assert critical_result is not None, "NSG resource not found in SARIF results"
        assert critical_result["level"] == "error"

    def test_markdown_contains_azure_resource_names(self, azure):
        out = azure.tmp / "azure_report.md"
        azure.scan(["--format", "markdown", "--output", str(out)])
        content = out.read_text()
        assert "azurerm_network_security_group" in content
        assert "azurerm_storage_account" in content


# ─── GCP severity tests ────────────────────────────────────────────────────────

class TestGCPSeverity:
    """Google Cloud-specific severity classification verification."""

    def _resources(self, gcp: CloudHarness) -> dict[str, dict]:
        data = gcp.scan_json("gcp_resources.json")
        return {r["address"]: r for ws in data["workspaces"] for r in ws["drifted_resources"]}

    def test_compute_firewall_source_ranges_is_critical(self, gcp):
        resources = self._resources(gcp)
        assert resources["google_compute_firewall.allow_all_ssh"]["severity"] == "critical"

    def test_storage_bucket_public_access_prevention_is_high(self, gcp):
        resources = self._resources(gcp)
        assert resources["google_storage_bucket.artifacts"]["severity"] == "high"

    def test_bigquery_dataset_defaults_to_medium(self, gcp):
        resources = self._resources(gcp)
        assert resources["google_bigquery_dataset.analytics"]["severity"] == "medium"

    def test_sarif_contains_gcp_resource_addresses_in_messages(self, gcp):
        out = gcp.tmp / "gcp_sarif.sarif"
        gcp.scan(["--format", "sarif", "--output", str(out)])
        sarif = json.loads(out.read_text())
        all_messages = " ".join(r["message"]["text"] for r in sarif["runs"][0]["results"])
        assert "google_compute_firewall.allow_all_ssh" in all_messages
        assert "google_storage_bucket.artifacts" in all_messages

    def test_csv_contains_all_three_gcp_resource_types(self, gcp):
        out = gcp.tmp / "gcp_types.csv"
        gcp.scan(["--format", "csv", "--output", str(out)])
        rows = list(csv.DictReader(io.StringIO(out.read_text())))
        types = {r["resource_type"] for r in rows}
        assert "google_compute_firewall" in types
        assert "google_storage_bucket" in types
        assert "google_bigquery_dataset" in types
