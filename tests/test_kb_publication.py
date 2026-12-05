import json
from pathlib import Path

import pytest

from conftest import load_script_module

llms = load_script_module("scripts/misc/generate_llms_txt.py", "kb_llms_test")


def test_folded_summary_stops_at_next_frontmatter_field():
    content = '---\nsummary: >\n  First line.\n  Second line.\nsummary_en: "English summary"\n---\nBody'
    assert llms._get_frontmatter_field(content, "summary") == "First line. Second line."
    assert llms._get_frontmatter_field(content, "summary_en") == "English summary"


def test_llm_catalog_publishes_all_tracks_and_both_networks(migrated_kb_root, monkeypatch):
    monkeypatch.setattr(llms, "ROOT", migrated_kb_root)
    articles = llms.collect_articles()
    networks = llms.collect_articles(networks=True)
    assert {article["track"] for article in articles} == {"red", "blue", "shared"}
    assert len(networks) == 8
    assert {(article["board"], article["track"]) for article in networks} == {
        (board, track)
        for board in ("general", "pe-reverse", "apk-reverse", "ctf-website")
        for track in ("red", "blue")
    }
    assert len({article["path"] for article in articles + networks}) == len(articles) + len(networks)
    for article in articles + networks:
        path = Path(article["path"])
        assert path.is_file()
        assert path.name != "README.md"
        expected = path.relative_to(migrated_kb_root).with_suffix('.html').as_posix()
        assert article["url"] == llms.SITE_URL + expected
    compact = llms.generate_llms_txt(articles, networks)
    assert all(article["url"] in compact for article in networks)


def test_full_dump_keeps_article_tail(tmp_path):
    path = tmp_path / "long.md"
    path.write_text('# Long\n' + 'Evidence. ' * 1200 + '\nFinal conclusion', encoding='utf-8')
    text = llms.generate_llms_full([dict(board='general', title='Long', title_en='', url='', github_url='', summary='', path=str(path))])
    assert 'Final conclusion' in text


@pytest.fixture
def published_pack(tmp_path, monkeypatch):
    root = tmp_path / "kb"
    root.mkdir()
    manifest = {"protocol": llms.protocol.PROTOCOL, "kind": "knowledge", "id": "example.publication", "version": "1.0.0",
                "title": "Synthetic", "description": "Synthetic publication", "license": "MIT",
                "files": ["knowledge.json", "article.md"], "knowledge": "knowledge.json"}
    data = {"domains": ["custom"], "documents": [{"id": "example.publication/doc", "title": "Declared", "path": "article.md", "domain": "custom", "track": "shared"}],
            "methods": [], "networks": []}
    (root / llms.protocol.MANIFEST).write_bytes(llms.protocol.json_bytes(manifest))
    (root / "knowledge.json").write_bytes(llms.protocol.json_bytes(data))
    (root / "article.md").write_text("# Declared\n\nSynthetic evidence", encoding="utf-8")
    payload, _ = llms.protocol.load(root)
    (root / llms.protocol.LOCK).write_bytes(llms.protocol.json_bytes(llms.protocol.make_lock(manifest, payload)))
    monkeypatch.setattr(llms, "ROOT", tmp_path)
    return root


def test_llm_publication_uses_validated_documents_and_custom_domains(published_pack):
    extra = published_pack / "red/general/techniques/undeclared.md"
    extra.parent.mkdir(parents=True)
    extra.write_text("# Must not publish", encoding="utf-8")
    articles = llms.collect_articles(require_contract=True)
    assert [article["title"] for article in articles] == ["Declared"]
    assert articles[0]["url"] == llms.SITE_URL + "kb/article.html"
    assert "Declared" in llms.generate_llms_txt(articles)
    assert "Must not publish" not in llms.generate_llms_full(articles)


@pytest.mark.parametrize("failure", ["digest", "protocol"])
def test_llm_publication_rejects_invalid_contract_instead_of_scanning(published_pack, failure):
    if failure == "digest":
        (published_pack / "article.md").write_text("Changed", encoding="utf-8")
    elif failure == "protocol":
        path = published_pack / llms.protocol.MANIFEST
        manifest = json.loads(path.read_bytes())
        manifest["protocol"] = "open-reverselab.extension/future"
        path.write_bytes(llms.protocol.json_bytes(manifest))
    with pytest.raises(ValueError):
        llms.collect_articles()


def test_llm_source_pack_without_lock_uses_validated_snapshot(published_pack):
    (published_pack / llms.protocol.LOCK).unlink()
    articles = llms.collect_articles(require_contract=True)
    (published_pack / "article.md").write_text("Changed after validation", encoding="utf-8")
    text = llms.generate_llms_full(articles)
    assert "Synthetic evidence" in text
    assert "Changed after validation" not in text


def test_llm_release_requires_manifest_but_legacy_helper_still_works(migrated_kb_root, monkeypatch):
    monkeypatch.setattr(llms, "ROOT", migrated_kb_root)
    assert llms.collect_articles()
    with pytest.raises(ValueError, match="versioned manifest"):
        llms.collect_articles(require_contract=True)
