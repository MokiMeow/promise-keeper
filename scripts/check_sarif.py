"""Fail CI when a security analysis is absent, unsuccessful or has findings."""
import json
from pathlib import Path
import sys


def check(directory):
    reports = sorted(Path(directory).glob("*.sarif"))
    if not reports:
        raise ValueError("No SARIF security reports were produced")
    findings = []
    runs = 0
    for report in reports:
        data = json.loads(report.read_text(encoding="utf-8"))
        if data.get("version") != "2.1.0" or not data.get("runs"):
            raise ValueError(f"Invalid or empty security report: {report.name}")
        for run in data["runs"]:
            runs += 1
            for invocation in run.get("invocations", []):
                if invocation.get("executionSuccessful") is False:
                    raise ValueError(f"Security analysis failed: {report.name}")
            for result in run.get("results", []):
                findings.append((report.name, result.get("ruleId"), result.get("locations", [])))
    if findings:
        print(json.dumps(findings, indent=2))
        raise ValueError(f"{len(findings)} security findings require review")
    print(f"PASS {len(reports)} SARIF reports, {runs} analysis runs, no findings")


if __name__ == "__main__":
    check(sys.argv[1])
