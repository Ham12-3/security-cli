from secure_ai.utils.masking import mask_evidence, mask_secret


def test_mask_secret_keeps_only_edges() -> None:
    assert mask_secret("sk-test1234567890abcd") == "sk-tes...abcd"


def test_mask_evidence_replaces_secret() -> None:
    line = "OPENAI_API_KEY=sk-test1234567890abcd"
    assert "1234567890" not in mask_evidence(line, "sk-test1234567890abcd")
