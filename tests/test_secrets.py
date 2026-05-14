from pathlib import Path

from secure_ai.scanners.secrets import scan_secrets


def test_detects_and_masks_openai_key(tmp_path: Path) -> None:
    secret = "sk-abcdefghijklmnopqrstuvwxyz123456"
    (tmp_path / ".env").write_text(f"OPENAI_API_KEY={secret}\n", encoding="utf-8")

    findings = scan_secrets(tmp_path)

    assert len(findings) == 1
    assert findings[0].scanner_source.value == "secrets"
    assert secret not in findings[0].evidence_preview
    assert "sk-abc" in findings[0].evidence_preview


def test_ignores_node_modules(tmp_path: Path) -> None:
    nested = tmp_path / "node_modules" / "pkg"
    nested.mkdir(parents=True)
    (nested / "index.js").write_text("const token='ghp_abcdefghijklmnopqrstuvwxyz123456';", encoding="utf-8")

    assert scan_secrets(tmp_path) == []
