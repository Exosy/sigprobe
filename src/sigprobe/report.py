"""Text, JSON and JUnit output. None of them contain the secret or a valid signature."""
import json
from typing import Sized
from xml.etree import ElementTree

from .runner import FAIL, PASS, Report

LABEL = {"pass": "ok", "fail": "FAIL", "warn": "warn"}


def _count(items: Sized, word: str) -> str:
    return f"{len(items)} {word}" + ("" if len(items) == 1 else "s")


def as_text(report: Report) -> str:
    width = max(len(f.case.id) for f in report.findings)
    lines = [f"{report.url}  ({report.scheme})", ""]
    for finding in report.findings:
        status = str(finding.status or "-")
        lines.append(f"  {LABEL[finding.result]:<4}  {finding.case.id:<{width}}  {status:<3}  {finding.case.title}")
        if finding.result != PASS:
            lines.append(" " * (width + 15) + finding.detail)
    passed = sum(f.result == PASS for f in report.findings)
    lines += ["", f"{passed} ok, {_count(report.warnings, 'warning')}, {_count(report.failures, 'failure')}"]
    return "\n".join(lines)


def as_json(report: Report) -> str:
    return json.dumps({
        "url": report.url, "scheme": report.scheme, "ok": report.ok,
        "cases": [{"id": f.case.id, "title": f.case.title, "expect": f.case.expect, "status": f.status,
                   "result": f.result, "detail": f.detail} for f in report.findings],
    }, indent=2)


def as_junit(report: Report) -> str:
    suite = ElementTree.Element("testsuite", name=f"sigprobe {report.scheme}",
                                tests=str(len(report.findings)), failures=str(len(report.failures)))
    for finding in report.findings:
        case = ElementTree.SubElement(suite, "testcase", classname=f"sigprobe.{report.scheme}", name=finding.case.id)
        if finding.result == FAIL:
            ElementTree.SubElement(case, "failure", message=finding.case.title).text = finding.detail
        elif finding.result != PASS:
            ElementTree.SubElement(case, "system-out").text = "warning: " + finding.detail
    return ElementTree.tostring(suite, encoding="unicode")


FORMATS = {"text": as_text, "json": as_json, "junit": as_junit}
