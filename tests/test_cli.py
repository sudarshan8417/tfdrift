"""Tests for CLI behavior."""
import csv
import io
import json
from unittest.mock import patch

from click.testing import CliRunner

from tfdrift.cli import main
from tfdrift.models import (
    AttributeChange,
    ChangeAction,
    DriftedResource,
    ScanReport,
    Severity,
    WorkspaceScanResult,
)
from tfdrift.reporters.output import report_csv, report_github_actions, report_sarif


def test_version():
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "tfdrift" in result.output


def test_init_creates_config(tmp_path):
    runner = CliRunner()
    result = runner.invoke(main, ["init", "--path", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / ".tfdrift.yml").exists()


def test_init_wont_overwrite(tmp_path):
    (tmp_path / ".tfdrift.yml").write_text("existing: true")
    runner = CliRunner()
    result = runner.invoke(main, ["init", "--path", str(tmp_path)])
    assert "already exists" in " ".join(result.output.split())


def _make_report_with_drift() -> ScanReport:
    return ScanReport(
        results=[
            WorkspaceScanResult(
                workspace_path="/tmp/ws",
                drifted_resources=[
                    DriftedResource(
                        address="aws_instance.web",
                        resource_type="aws_instance",
                        resource_name="web",
                        action=ChangeAction.UPDATE,
                        severity=Severity.HIGH,
                        changes=[
                            AttributeChange(
                                attribute="instance_type",
                                old_value="t3.micro",
                                new_value="t3.large",
                            )
                        ],
                    ),
                    DriftedResource(
                        address="aws_s3_bucket.data",
                        resource_type="aws_s3_bucket",
                        resource_name="data",
                        action=ChangeAction.UPDATE,
                        severity=Severity.MEDIUM,
                        changes=[
                            AttributeChange(
                                attribute="acl",
                                old_value="private",
                                new_value="public-read",
                            )
                        ],
                    ),
                ],
            )
        ]
    )


class TestReportCsv:
    def test_csv_has_header(self):
        report = ScanReport(results=[])
        csv_out = report_csv(report)
        reader = csv.DictReader(io.StringIO(csv_out))
        assert reader.fieldnames == [
            "scan_time", "workspace", "severity", "resource",
            "resource_type", "action", "changed_attributes", "changes_detail",
            "owner", "cost_delta_monthly",
        ]

    def test_csv_row_per_resource(self):
        report = _make_report_with_drift()
        csv_out = report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        assert len(rows) == 2

    def test_csv_row_values(self):
        report = _make_report_with_drift()
        csv_out = report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        first = rows[0]
        assert first["workspace"] == "/tmp/ws"
        assert first["severity"] == "high"
        assert first["resource"] == "aws_instance.web"
        assert first["resource_type"] == "aws_instance"
        assert first["action"] == "update"
        assert first["changed_attributes"] == "instance_type"
        assert "t3.micro" in first["changes_detail"]
        assert "t3.large" in first["changes_detail"]

    def test_csv_min_severity_filters_rows(self):
        report = _make_report_with_drift()
        csv_out = report_csv(report, min_severity="high")
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        assert len(rows) == 1
        assert rows[0]["severity"] == "high"

    def test_csv_no_drift_only_header(self):
        report = ScanReport(results=[WorkspaceScanResult(workspace_path="/tmp/clean")])
        csv_out = report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        assert len(rows) == 0

    def test_csv_error_workspace_appears_as_row(self):
        report = ScanReport(
            results=[
                WorkspaceScanResult(
                    workspace_path="/tmp/broken",
                    error="terraform init failed",
                )
            ]
        )
        csv_out = report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        assert len(rows) == 1
        assert rows[0]["severity"] == "error"
        assert "terraform init failed" in rows[0]["changes_detail"]

    def test_csv_writes_to_file(self, tmp_path):
        report = _make_report_with_drift()
        out_file = tmp_path / "drift.csv"
        result = report_csv(report, output_path=str(out_file))
        assert result == str(out_file)
        assert out_file.exists()
        rows = list(csv.DictReader(out_file.open()))
        assert len(rows) == 2

    def test_csv_multiple_changes_pipe_separated(self):
        report = ScanReport(
            results=[
                WorkspaceScanResult(
                    workspace_path="/tmp/ws",
                    drifted_resources=[
                        DriftedResource(
                            address="aws_instance.web",
                            resource_type="aws_instance",
                            resource_name="web",
                            action=ChangeAction.UPDATE,
                            severity=Severity.HIGH,
                            changes=[
                                AttributeChange("instance_type", "t3.micro", "t3.large"),
                                AttributeChange("ami", "ami-old", "ami-new"),
                            ],
                        )
                    ],
                )
            ]
        )
        csv_out = report_csv(report)
        rows = list(csv.DictReader(io.StringIO(csv_out)))
        attrs = rows[0]["changed_attributes"].split("|")
        assert "instance_type" in attrs
        assert "ami" in attrs


def _make_high_and_medium_report() -> ScanReport:
    """Report with one HIGH and one MEDIUM resource."""
    return ScanReport(
        results=[
            WorkspaceScanResult(
                workspace_path="/tmp/ws",
                drifted_resources=[
                    DriftedResource(
                        address="aws_instance.web",
                        resource_type="aws_instance",
                        resource_name="web",
                        action=ChangeAction.UPDATE,
                        severity=Severity.HIGH,
                        changes=[AttributeChange("instance_type", "t3.micro", "t3.large")],
                    ),
                    DriftedResource(
                        address="aws_s3_bucket.data",
                        resource_type="aws_s3_bucket",
                        resource_name="data",
                        action=ChangeAction.UPDATE,
                        severity=Severity.MEDIUM,
                        changes=[AttributeChange("acl", "private", "public-read")],
                    ),
                ],
            )
        ]
    )


class TestFailOnSeverityCLI:
    """Exit-code and messaging behaviour for --fail-on."""

    def _invoke_scan(self, report: ScanReport, extra_args: list):  # type: ignore[return]
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            return runner.invoke(main, ["scan", "--path", "/tmp"] + extra_args)

    def test_exit_1_when_drift_above_threshold(self):
        report = _make_high_and_medium_report()
        result = self._invoke_scan(report, ["--fail-on", "high"])
        assert result.exit_code == 1

    def test_exit_0_when_drift_below_threshold(self):
        report = _make_high_and_medium_report()
        # Threshold is critical — drift is only HIGH/MEDIUM, so exit 0
        result = self._invoke_scan(report, ["--fail-on", "critical"])
        assert result.exit_code == 0

    def test_exit_1_without_fail_on_flag(self):
        report = _make_high_and_medium_report()
        result = self._invoke_scan(report, [])
        assert result.exit_code == 1

    def test_prints_threshold_reached_message(self):
        report = _make_high_and_medium_report()
        result = self._invoke_scan(report, ["--fail-on", "high"])
        assert "Fail threshold reached" in result.output

    def test_prints_below_threshold_message(self):
        report = _make_high_and_medium_report()
        result = self._invoke_scan(report, ["--fail-on", "critical"])
        assert "below" in result.output.lower() or "exit 0" in result.output

    def test_exact_severity_at_boundary_triggers(self):
        report = _make_high_and_medium_report()
        # HIGH drift with --fail-on high → should trigger
        result = self._invoke_scan(report, ["--fail-on", "high"])
        assert result.exit_code == 1

    def test_medium_drift_does_not_trigger_high_threshold(self):
        # Report with only MEDIUM drift
        report = ScanReport(
            results=[
                WorkspaceScanResult(
                    workspace_path="/tmp/ws",
                    drifted_resources=[
                        DriftedResource(
                            address="aws_s3_bucket.data",
                            resource_type="aws_s3_bucket",
                            resource_name="data",
                            action=ChangeAction.UPDATE,
                            severity=Severity.MEDIUM,
                            changes=[AttributeChange("acl", "private", "public")],
                        )
                    ],
                )
            ]
        )
        result = self._invoke_scan(report, ["--fail-on", "high"])
        assert result.exit_code == 0

    def test_no_drift_exits_0_regardless_of_fail_on(self):
        report = ScanReport(results=[WorkspaceScanResult(workspace_path="/tmp/clean")])
        result = self._invoke_scan(report, ["--fail-on", "low"])
        assert result.exit_code == 0


class TestFailOnSeverityGHA:
    """GHA annotation emitted when fail-on threshold is breached."""

    def test_emits_error_annotation_when_threshold_breached(self, capsys):
        report = _make_high_and_medium_report()
        report_github_actions(report, fail_on_severity="high")
        out = capsys.readouterr().out
        assert "::error" in out
        assert "fail-on-severity" in out

    def test_no_error_annotation_when_below_threshold(self, capsys):
        report = _make_high_and_medium_report()
        report_github_actions(report, fail_on_severity="critical")
        out = capsys.readouterr().out
        # Should not have the top-level fail-on error annotation
        assert "fail-on-severity" not in out

    def test_no_error_annotation_when_no_drift(self, capsys):
        report = ScanReport(results=[WorkspaceScanResult(workspace_path="/tmp/clean")])
        report_github_actions(report, fail_on_severity="low")
        out = capsys.readouterr().out
        assert "fail-on-severity" not in out


class TestExcludeResource:
    def _invoke_scan(self, report: ScanReport, extra_args: list):
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            return runner.invoke(main, ["scan", "--path", "/tmp"] + extra_args)

    def test_excludes_matching_resource(self):
        report = _make_report_with_drift()
        result = self._invoke_scan(report, ["--exclude-resource", "aws_instance*"])
        assert result.exit_code == 1
        assert "aws_instance.web" not in result.output

    def test_keeps_non_matching_resources(self):
        report = _make_report_with_drift()
        result = self._invoke_scan(report, ["--exclude-resource", "aws_instance*"])
        assert "aws_s3_bucket.data" in result.output

    def test_excludes_all_resources_exits_0(self):
        report = _make_report_with_drift()
        result = self._invoke_scan(report, ["--exclude-resource", "*"])
        assert result.exit_code == 0

    def test_no_exclude_shows_all_resources(self):
        report = _make_report_with_drift()
        result = self._invoke_scan(report, [])
        assert result.exit_code == 1
        assert "aws_instance.web" in result.output


class TestDiffCLI:
    def test_diff_identical_reports_exits_0(self, tmp_path):
        import json as _json
        report = {
            "summary": {},
            "workspaces": [{
                "workspace_path": "/infra/prod",
                "drifted_resources": [
                    {"address": "aws_instance.web", "action": "update",
                     "severity": "high", "changes": []}
                ],
            }],
        }
        baseline = tmp_path / "baseline.json"
        current = tmp_path / "current.json"
        baseline.write_text(_json.dumps(report))
        current.write_text(_json.dumps(report))

        runner = CliRunner()
        result = runner.invoke(main, ["diff", str(baseline), str(current)])
        assert result.exit_code == 0
        assert "persisting" in result.output.lower()

    def test_diff_new_drift_detected(self, tmp_path):
        import json as _json
        baseline = {"summary": {}, "workspaces": [
            {"workspace_path": "/p", "drifted_resources": []}
        ]}
        current = {
            "summary": {},
            "workspaces": [{
                "workspace_path": "/p",
                "drifted_resources": [
                    {"address": "aws_instance.web", "action": "update",
                     "severity": "high", "changes": []}
                ],
            }],
        }
        b = tmp_path / "b.json"
        c = tmp_path / "c.json"
        b.write_text(_json.dumps(baseline))
        c.write_text(_json.dumps(current))

        runner = CliRunner()
        result = runner.invoke(main, ["diff", str(b), str(c)])
        assert result.exit_code == 0
        assert "new" in result.output.lower()

    def test_diff_fail_on_new_exits_1(self, tmp_path):
        import json as _json
        baseline = {"summary": {}, "workspaces": [
            {"workspace_path": "/p", "drifted_resources": []}
        ]}
        current = {
            "summary": {},
            "workspaces": [{
                "workspace_path": "/p",
                "drifted_resources": [
                    {"address": "aws_instance.web", "action": "update",
                     "severity": "high", "changes": []}
                ],
            }],
        }
        b = tmp_path / "b.json"
        c = tmp_path / "c.json"
        b.write_text(_json.dumps(baseline))
        c.write_text(_json.dumps(current))

        runner = CliRunner()
        result = runner.invoke(main, ["diff", str(b), str(c), "--fail-on-new"])
        assert result.exit_code == 1

    def test_diff_json_output(self, tmp_path):
        import json as _json
        report = {"summary": {}, "workspaces": [{"workspace_path": "/p", "drifted_resources": []}]}
        b = tmp_path / "b.json"
        c = tmp_path / "c.json"
        b.write_text(_json.dumps(report))
        c.write_text(_json.dumps(report))

        runner = CliRunner()
        result = runner.invoke(main, ["diff", str(b), str(c), "--format", "json"])
        assert result.exit_code == 0
        parsed = _json.loads(result.output)
        assert "summary" in parsed
        assert "new_drift" in parsed


class TestReportSarif:
    """Unit tests for the SARIF 2.1.0 reporter."""

    def test_sarif_valid_structure(self):
        report = _make_report_with_drift()
        sarif_str = report_sarif(report)
        doc = json.loads(sarif_str)
        assert doc["version"] == "2.1.0"
        assert len(doc["runs"]) == 1
        run = doc["runs"][0]
        assert run["tool"]["driver"]["name"] == "tfdrift"
        assert isinstance(run["results"], list)
        assert isinstance(run["tool"]["driver"]["rules"], list)

    def test_sarif_result_count_matches_resources(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        assert len(doc["runs"][0]["results"]) == 2

    def test_sarif_high_severity_maps_to_error_level(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        results = doc["runs"][0]["results"]
        high_result = next(
            r for r in results if "aws_instance.web" in r["message"]["text"]
        )
        assert high_result["level"] == "error"
        assert high_result["ruleId"] == "TFD002"

    def test_sarif_medium_severity_maps_to_warning_level(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        results = doc["runs"][0]["results"]
        medium_result = next(
            r for r in results if "aws_s3_bucket.data" in r["message"]["text"]
        )
        assert medium_result["level"] == "warning"
        assert medium_result["ruleId"] == "TFD003"

    def test_sarif_message_contains_attribute_change(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        results = doc["runs"][0]["results"]
        instance_result = next(
            r for r in results if "aws_instance.web" in r["message"]["text"]
        )
        assert "instance_type" in instance_result["message"]["text"]
        assert "t3.micro" in instance_result["message"]["text"]
        assert "t3.large" in instance_result["message"]["text"]

    def test_sarif_location_points_to_main_tf(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        loc = doc["runs"][0]["results"][0]["locations"][0]
        assert loc["physicalLocation"]["artifactLocation"]["uri"].endswith("main.tf")
        assert loc["physicalLocation"]["artifactLocation"]["uriBaseId"] == "%SRCROOT%"
        assert loc["physicalLocation"]["region"]["startLine"] == 1

    def test_sarif_has_partial_fingerprints(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        for result in doc["runs"][0]["results"]:
            assert "resourceAddress/v1" in result["partialFingerprints"]

    def test_sarif_five_rules_defined(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        rules = doc["runs"][0]["tool"]["driver"]["rules"]
        assert len(rules) == 5
        rule_ids = {r["id"] for r in rules}
        assert rule_ids == {"TFD001", "TFD002", "TFD003", "TFD004", "TFD005"}

    def test_sarif_min_severity_filters_results(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report, min_severity="high"))
        results = doc["runs"][0]["results"]
        assert len(results) == 1
        assert "aws_instance.web" in results[0]["message"]["text"]

    def test_sarif_no_drift_empty_results(self):
        report = ScanReport(results=[WorkspaceScanResult(workspace_path="/tmp/clean")])
        doc = json.loads(report_sarif(report))
        assert doc["runs"][0]["results"] == []

    def test_sarif_writes_to_file(self, tmp_path):
        report = _make_report_with_drift()
        out = tmp_path / "results.sarif"
        ret = report_sarif(report, output_path=str(out))
        assert ret == str(out)
        assert out.exists()
        doc = json.loads(out.read_text())
        assert doc["version"] == "2.1.0"

    def test_sarif_errors_skipped(self):
        report = ScanReport(
            results=[
                WorkspaceScanResult(
                    workspace_path="/tmp/broken",
                    error="terraform init failed",
                )
            ]
        )
        doc = json.loads(report_sarif(report))
        assert doc["runs"][0]["results"] == []

    def test_sarif_properties_bag(self):
        report = _make_report_with_drift()
        doc = json.loads(report_sarif(report))
        props = doc["runs"][0]["results"][0]["properties"]
        assert props["resource_type"] == "aws_instance"
        assert props["action"] == "update"
        assert props["severity"] == "high"

    def test_sarif_cli_flag(self):
        report = _make_report_with_drift()
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            result = runner.invoke(
                main,
                ["scan", "--path", "/tmp", "--format", "sarif"],
                env={"GITHUB_ACTIONS": ""},
            )
        doc = json.loads(result.output)
        assert doc["version"] == "2.1.0"
        assert len(doc["runs"][0]["results"]) == 2

    def test_sarif_cli_writes_to_file(self, tmp_path):
        report = _make_report_with_drift()
        out = tmp_path / "results.sarif"
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            runner.invoke(
                main,
                ["scan", "--path", "/tmp", "--format", "sarif", "--output", str(out)],
            )
        assert out.exists()
        doc = json.loads(out.read_text())
        assert doc["version"] == "2.1.0"


class TestReportJunitCli:
    def test_junit_format_produces_xml(self, tmp_path):
        report = _make_report_with_drift()
        out = tmp_path / "results.xml"
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            runner.invoke(
                main,
                ["scan", "--path", "/tmp", "--format", "junit", "--output", str(out)],
            )
        assert out.exists()
        content = out.read_text()
        assert "<?xml" in content
        assert "testsuites" in content

    def test_junit_failures_match_drift_count(self, tmp_path):
        import xml.etree.ElementTree as ET
        report = _make_report_with_drift()
        out = tmp_path / "results.xml"
        runner = CliRunner()
        with patch("tfdrift.cli.run_scan", return_value=report), \
             patch("tfdrift.cli._save_history"):
            runner.invoke(
                main,
                ["scan", "--path", "/tmp", "--format", "junit", "--output", str(out)],
            )
        root = ET.parse(str(out)).getroot()
        assert root.attrib["failures"] == "2"
        assert root.attrib["tests"] == "2"


class TestValidateCommand:
    def test_valid_config_exits_0(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("scan:\n  paths:\n    - .\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 0
        assert "valid" in result.output.lower()

    def test_no_config_file_exits_0_with_message(self, tmp_path):
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 0
        assert "No config file found" in result.output

    def test_bad_yaml_exits_1(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("scan: [\nbad yaml")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 1
        assert "YAML syntax error" in result.output or "error" in result.output.lower()

    def test_unknown_top_level_key_warns(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("mystery_key: oops\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert "mystery_key" in result.output

    def test_invalid_fail_on_exits_1(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("scan:\n  fail_on: extreme\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 1
        assert "fail_on" in result.output

    def test_invalid_severity_regex_exits_1(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("severity:\n  critical:\n    - 'regex:[invalid'\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 1
        assert "regex" in result.output.lower()

    def test_explicit_config_path(self, tmp_path):
        cfg = tmp_path / "custom.yml"
        cfg.write_text("scan:\n  workers: 2\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--config", str(cfg)])
        assert result.exit_code == 0

    def test_ignore_missing_resource_key_errors(self, tmp_path):
        cfg = tmp_path / ".tfdrift.yml"
        cfg.write_text("ignore:\n  - attribute: tags\n")
        runner = CliRunner()
        result = runner.invoke(main, ["validate", "--path", str(tmp_path)])
        assert result.exit_code == 1
        assert "resource" in result.output
