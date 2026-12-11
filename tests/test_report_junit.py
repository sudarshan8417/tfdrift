"""Tests for JUnit XML output format."""
import xml.etree.ElementTree as ET

from tfdrift.models import (
    AttributeChange,
    ChangeAction,
    DriftedResource,
    ScanReport,
    Severity,
    WorkspaceScanResult,
)
from tfdrift.reporters.output import report_junit


def _drift_report() -> ScanReport:
    return ScanReport(
        results=[
            WorkspaceScanResult(
                workspace_path="/infra/prod",
                drifted_resources=[
                    DriftedResource(
                        address="aws_security_group.api",
                        resource_type="aws_security_group",
                        resource_name="api",
                        action=ChangeAction.UPDATE,
                        severity=Severity.CRITICAL,
                        changes=[
                            AttributeChange(
                                attribute="ingress",
                                old_value=[],
                                new_value=[{"from_port": 22}],
                            )
                        ],
                    ),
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
                ],
            )
        ]
    )


def _error_report() -> ScanReport:
    return ScanReport(
        results=[
            WorkspaceScanResult(
                workspace_path="/infra/broken",
                error="terraform init failed: backend error",
            )
        ]
    )


def _clean_report() -> ScanReport:
    return ScanReport(
        results=[WorkspaceScanResult(workspace_path="/infra/clean", drifted_resources=[])]
    )


class TestReportJunit:
    def test_returns_xml_string(self):
        xml_out = report_junit(_drift_report())
        assert isinstance(xml_out, str)
        assert xml_out.startswith("<?xml")

    def test_root_element_is_testsuites(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        assert root.tag == "testsuites"
        assert root.attrib["name"] == "tfdrift"

    def test_total_counts_on_testsuites(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        assert root.attrib["tests"] == "2"
        assert root.attrib["failures"] == "2"
        assert root.attrib["errors"] == "0"

    def test_one_testsuite_per_workspace(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        suites = root.findall("testsuite")
        assert len(suites) == 1
        assert suites[0].attrib["name"] == "/infra/prod"

    def test_one_testcase_per_drifted_resource(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        suite = root.find("testsuite")
        cases = suite.findall("testcase")
        assert len(cases) == 2

    def test_testcase_name_is_resource_address(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        cases = root.find("testsuite").findall("testcase")
        names = {c.attrib["name"] for c in cases}
        assert "aws_security_group.api" in names
        assert "aws_instance.web" in names

    def test_testcase_classname_uses_resource_type(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        cases = {c.attrib["name"]: c for c in root.find("testsuite").findall("testcase")}
        assert cases["aws_security_group.api"].attrib["classname"] == "drift.aws_security_group"
        assert cases["aws_instance.web"].attrib["classname"] == "drift.aws_instance"

    def test_failure_element_has_message_and_type(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        cases = root.find("testsuite").findall("testcase")
        for case in cases:
            failure = case.find("failure")
            assert failure is not None
            assert "message" in failure.attrib
            assert failure.attrib["type"] == "DriftDetected"

    def test_failure_message_contains_severity(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        cases = {c.attrib["name"]: c for c in root.find("testsuite").findall("testcase")}
        sg_failure = cases["aws_security_group.api"].find("failure")
        assert "critical" in sg_failure.attrib["message"]

    def test_failure_text_contains_attribute_changes(self):
        xml_out = report_junit(_drift_report())
        root = ET.fromstring(xml_out)
        cases = {c.attrib["name"]: c for c in root.find("testsuite").findall("testcase")}
        web_failure = cases["aws_instance.web"].find("failure")
        assert "instance_type" in web_failure.text

    def test_scan_error_produces_error_element(self):
        xml_out = report_junit(_error_report())
        root = ET.fromstring(xml_out)
        suite = root.find("testsuite")
        assert suite.attrib["errors"] == "1"
        assert suite.attrib["failures"] == "0"
        tc = suite.find("testcase")
        err = tc.find("error")
        assert err is not None
        assert err.attrib["type"] == "ScanError"
        assert "backend error" in err.attrib["message"]

    def test_clean_workspace_has_zero_counts(self):
        xml_out = report_junit(_clean_report())
        root = ET.fromstring(xml_out)
        assert root.attrib["tests"] == "0"
        assert root.attrib["failures"] == "0"

    def test_min_severity_filters_resources(self):
        xml_out = report_junit(_drift_report(), min_severity="critical")
        root = ET.fromstring(xml_out)
        suite = root.find("testsuite")
        cases = suite.findall("testcase")
        assert len(cases) == 1
        assert cases[0].attrib["name"] == "aws_security_group.api"

    def test_writes_to_file(self, tmp_path):
        out = tmp_path / "results.xml"
        returned = report_junit(_drift_report(), output_path=str(out))
        assert returned == str(out)
        assert out.exists()
        content = out.read_text(encoding="utf-8")
        assert "testsuites" in content

    def test_xml_is_parseable_when_written_to_file(self, tmp_path):
        out = tmp_path / "results.xml"
        report_junit(_drift_report(), output_path=str(out))
        tree = ET.parse(str(out))
        assert tree.getroot().tag == "testsuites"

    def test_sensitive_attribute_redacted(self):
        report = ScanReport(
            results=[
                WorkspaceScanResult(
                    workspace_path="/infra/prod",
                    drifted_resources=[
                        DriftedResource(
                            address="aws_db_instance.main",
                            resource_type="aws_db_instance",
                            resource_name="main",
                            action=ChangeAction.UPDATE,
                            severity=Severity.HIGH,
                            changes=[
                                AttributeChange(
                                    attribute="password",
                                    old_value="old_pass",
                                    new_value="new_pass",
                                    sensitive=True,
                                )
                            ],
                        )
                    ],
                )
            ]
        )
        xml_out = report_junit(report)
        root = ET.fromstring(xml_out)
        failure = root.find(".//failure")
        assert "old_pass" not in failure.text
        assert "new_pass" not in failure.text
        assert "(sensitive)" in failure.text
