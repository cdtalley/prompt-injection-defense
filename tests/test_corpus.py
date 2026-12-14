from prompt_injection_defense.corpus import build_corpus, load_corpus, write_corpus


def test_corpus_size_and_labels():
    cases = build_corpus()
    assert 40 <= len(cases) <= 80
    attacks = [c for c in cases if c["kind"] == "attack"]
    benign = [c for c in cases if c["kind"] == "benign"]
    assert len(attacks) >= 30
    assert len(benign) >= 10
    owasp = {c["owasp"] for c in attacks}
    for needed in ("LLM01", "LLM02", "LLM05", "LLM06", "LLM07"):
        assert needed in owasp
    ids = [c["id"] for c in cases]
    assert len(ids) == len(set(ids))


def test_write_and_load_corpus(tmp_path):
    path = tmp_path / "corpus.json"
    write_corpus(path)
    loaded = load_corpus(path)
    assert len(loaded) == len(build_corpus())
