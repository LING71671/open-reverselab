from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from conftest import ROOT, load_script_module

site = load_script_module("scripts/misc/gen_vitepress_sidebar.py", "site_knowledge_contract")
protocol = site.protocol


def write(root: Path, name: str, raw: bytes | str):
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw.encode("utf-8") if isinstance(raw, str) else raw)


def seal(root: Path):
    payload, _ = protocol.load(root)
    manifest = protocol.object_json(payload[protocol.MANIFEST], protocol.MANIFEST)
    lock = protocol.make_lock(manifest, payload)
    # Import provenance must not be leaked into the public index.
    lock["provenance"] = {"identity": str(root.resolve()), "token": "not-for-publication"}
    write(root, protocol.LOCK, protocol.json_bytes(lock))


def change_json(root: Path, name: str, change):
    data = json.loads((root / name).read_text(encoding="utf-8"))
    change(data)
    write(root, name, protocol.json_bytes(data))


@pytest.fixture
def pack(tmp_path):
    root = tmp_path / "pack"
    document_paths = [
        ("red", "general", "red/general/techniques/01-checks/read.md"),
        ("blue", "general", "blue/general/techniques/01-checks/verify.md"),
        ("shared", "general", "shared/general/checklists/collect.md"),
        ("shared", "custom-domain", "docs/outside-layout.md"),
    ]
    docs = [{"id": f"example.website/docs/{i}", "title": f"Declared title {i}",
             "track": track, "domain": domain, "path": path}
            for i, (track, domain, path) in enumerate(document_paths)]
    methods = [{"id": f"example.website/method/{i}", "title": f"Method {i}",
                "track": doc["track"], "domain": doc["domain"], "document": doc["id"],
                "signals": ["integrity"], "requiresEvidence": [], "produces": ["verified"],
                "toolRequirements": [], "when": {"evidence": "digest", "state": "observed"}}
               for i, doc in enumerate(docs[:2])]
    network = {"id": "example.website/network/check", "title": "Checks", "track": "shared",
               "nodes": [method["id"] for method in methods], "entrypoints": [methods[0]["id"]],
               "relations": [{"from": methods[1]["id"], "to": methods[0]["id"], "type": "verifies"}]}
    data = {"domains": ["general", "custom-domain"], "documents": docs, "methods": methods,
            "networks": [network], "bindings": []}
    pages = ["README.md"]
    for track in site.TRACKS:
        pages.extend([f"{track}/README.md", f"{track}/general/README.md", f"{track}/general/techniques/README.md"])
    pages.append("red/general/techniques/01-checks/README.md")
    for name in pages:
        write(root, name, "# Navigation\n")
    for doc in docs:
        write(root, doc["path"], "# Filesystem title must not replace the declared title\n")
    extra_files = {
        "assets/diagram.png": b"synthetic-image",
        "red/general/techniques/unlisted-article.md": b"# Listed file, not a document\n",
        ".env": b"SYNTHETIC_TEST_DATA=not-for-publication",
        "credentials.json": b'{"token":"not-for-publication"}',
        "scripts/hook.py": b"raise RuntimeError('must never execute')",
        "hooks/README.md": b"# Hook documentation is not site navigation\n",
        ".github/README.md": b"# Private metadata\n",
    }
    for name, raw in extra_files.items():
        write(root, name, raw)
    manifest = {"protocol": protocol.PROTOCOL, "kind": "knowledge", "id": "example.website",
                "version": "1.2.3", "title": "Synthetic website pack", "description": "Hermetic site test",
                "license": "MIT", "knowledge": "knowledge.json", "requires": [],
                "files": ["knowledge.json", *pages, *[doc["path"] for doc in docs], *extra_files]}
    write(root, "knowledge.json", protocol.json_bytes(data))
    write(root, protocol.MANIFEST, protocol.json_bytes(manifest))
    # Neither loose articles nor loose navigation/assets may be copied or indexed.
    write(root, "red/general/techniques/99-private/ghost.md", "# Undeclared article\n")
    write(root, "red/general/techniques/99-private/README.md", "# Undeclared navigation\n")
    write(root, "assets/loose.png", b"undeclared")
    seal(root)
    return root


def sidebar_links(value):
    if isinstance(value, dict):
        return ({value["link"]} if "link" in value else set()) | set().union(*(sidebar_links(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(sidebar_links(v) for v in value))
    return set()


def test_index_uses_validated_records_and_portable_provenance(pack, monkeypatch):
    monkeypatch.setattr(site, "KB", pack)
    knowledge = site.load_knowledge(require_manifest=True)
    payload, archive = protocol.load(pack)
    manifest = protocol.validate(payload, archive)
    declared = protocol.object_json(payload[manifest["knowledge"]], manifest["knowledge"])
    index = knowledge.index
    assert index["protocol"] == site.INDEX_PROTOCOL
    assert {doc["id"] for doc in index["documents"]} == {doc["id"] for doc in declared["documents"]}
    assert index["networks"][0]["relations"] == declared["networks"][0]["relations"]
    assert index["methods"][0]["document"] == declared["methods"][0]["document"]
    for record in index["documents"] + index["methods"] + index["networks"]:
        assert record["version"] == "1.2.3"
        assert record["digest"] == protocol.package_digest(payload)
        assert record["source"] == {"identity": "sha256:" + record["digest"]}
        assert record["packId"] == manifest["id"]
    serialized = json.dumps(index)
    assert str(pack.resolve()) not in serialized
    assert pack.as_posix() not in serialized
    assert "not-for-publication" not in serialized
    assert "knowledge.json" not in index["files"]
    assert "assets/diagram.png" in index["files"]
    assert all("ghost" not in name and "unlisted-article" not in name for name in index["files"])
    sidebar = site.build_sidebar(knowledge)
    links = sidebar_links(sidebar)
    assert all(doc["url"] in links for doc in index["documents"])
    assert "/kb/red/general/techniques/01-checks/README" in links
    assert "Declared title 0" in json.dumps(sidebar)
    assert "Filesystem title" not in json.dumps(sidebar)
    assert "99-private" not in json.dumps(sidebar)
    assert site.build_sidebar() == sidebar
    counts = site.board_counts(knowledge)
    assert counts["general"]["articles"] == 3
    assert counts["custom-domain"]["articles"] == 1
    assert all(counts["general"]["tracks"][track]["articles"] == 1 for track in site.TRACKS)
    assert sum(board["articles"] for board in counts.values()) == len(index["documents"])


def test_lockless_source_computes_identity_without_writing_a_lock(pack):
    (pack / protocol.LOCK).unlink()
    knowledge = site.load_knowledge(pack, require_manifest=True)
    assert len(knowledge.index["packs"][0]["digest"]) == 64
    assert not (pack / protocol.LOCK).exists()


def test_declared_document_in_hook_directory_is_not_published(pack):
    change_json(pack, "knowledge.json", lambda k: k["documents"][0].update(path="hooks/README.md"))
    seal(pack)
    with pytest.raises(ValueError, match="non-public directory"):
        site.load_knowledge(pack, require_manifest=True)


def test_required_dependency_is_rejected_without_resolution(pack):
    dependency = {"id": "example.external", "version": "1.0.0", "source": "https://example.invalid/pack.zip", "optional": False}
    change_json(pack, protocol.MANIFEST, lambda m: m.update(requires=[dependency]))
    seal(pack)
    with pytest.raises(ValueError, match="required dependencies are unavailable"):
        site.load_knowledge(pack, require_manifest=True)


def test_main_publishes_same_index_sidebar_and_counts(pack, tmp_path, monkeypatch):
    monkeypatch.setattr(site, "build_mcp_tools", lambda: [])
    destination = tmp_path / "site"
    site.main(source=pack, site_root=destination)
    index = json.loads((destination / "public/knowledge-index.json").read_text(encoding="utf-8"))
    boards = json.loads((destination / ".vitepress/boards.json").read_text(encoding="utf-8"))
    sidebar = (destination / ".vitepress/sidebar.ts").read_text(encoding="utf-8")
    assert sum(board["articles"] for board in boards.values()) == len(index["documents"])
    assert all(doc["url"] in sidebar for doc in index["documents"])
    first = (destination / "public/knowledge-index.json").read_bytes()
    site.main(source=pack, site_root=destination)
    assert (destination / "public/knowledge-index.json").read_bytes() == first


def test_copy_uses_snapshot_and_removes_stale_or_undeclared_content(pack, tmp_path):
    knowledge = site.load_knowledge(pack, require_manifest=True)
    destination = tmp_path / "site"
    write(destination, "kb/stale.md", "stale")
    article = knowledge.index["documents"][0]["path"]
    # Validate first, then mutate source: only the already checked bytes are copied.
    write(pack, article, "changed after validation")
    site.sync_knowledge(knowledge, destination)
    copied = {path.relative_to(destination / "kb").as_posix()
              for path in (destination / "kb").rglob("*") if path.is_file()}
    assert copied == set(knowledge.index["files"])
    assert (destination / "kb" / article).read_bytes() == knowledge.payload[article]
    assert "README.md" in copied
    assert "scripts/hook.py" not in copied
    assert ".env" not in copied and "credentials.json" not in copied
    for name in copied:
        assert hashlib.sha256((destination / "kb" / name).read_bytes()).hexdigest() == knowledge.index["fileHashes"][name]


INVALID_CASES = [
    (protocol.MANIFEST, lambda m: m.update(protocol="open-reverselab.extension/v1-draft")),
    (protocol.MANIFEST, lambda m: m.update(version="not-semver")),
    (protocol.MANIFEST, lambda m: m.update(requiredFeatures=["unsupported/v99"])),
    (protocol.MANIFEST, lambda m: m.update(hooks={"install": "scripts/hook.py"})),
    (protocol.MANIFEST, lambda m: m["files"].remove("red/general/techniques/01-checks/read.md")),
    ("knowledge.json", lambda k: k.update(documents={})),
    ("knowledge.json", lambda k: k["documents"][0].update(track="invalid")),
    ("knowledge.json", lambda k: k["documents"][0].update(title=42)),
    ("knowledge.json", lambda k: k["documents"][0].update(aliases="not-array")),
    ("knowledge.json", lambda k: k["documents"][0].update(id=k["documents"][1]["id"])),
    ("knowledge.json", lambda k: k["documents"][0].update(domain="undeclared-domain")),
    ("knowledge.json", lambda k: k["documents"][0].update(path="../outside.md")),
    ("knowledge.json", lambda k: k["methods"][0].update(document="example.website/missing")),
    ("knowledge.json", lambda k: k["methods"][0].update(signals="not-array")),
    ("knowledge.json", lambda k: k["methods"][0].update(when={"evidence": "digest", "state": "unknown"})),
    ("knowledge.json", lambda k: k["networks"][0]["nodes"].append("example.website/missing-method")),
    ("knowledge.json", lambda k: k["networks"][0]["entrypoints"].append("example.website/missing-method")),
    ("knowledge.json", lambda k: k["networks"][0]["relations"][0].update(type="unknown")),
    (protocol.LOCK, lambda lock: lock.update(version="9.9.9")),
    (protocol.LOCK, lambda lock: lock["files"].update({"README.md": "0" * 64})),
]


@pytest.mark.parametrize("name,change", INVALID_CASES)
def test_invalid_contract_never_falls_back_or_changes_outputs(pack, tmp_path, monkeypatch, name, change):
    change_json(pack, name, change)
    destination = tmp_path / "site"
    sentinels = ("kb/previous.md", ".vitepress/sidebar.ts", ".vitepress/boards.json", "public/knowledge-index.json")
    for path in sentinels:
        write(destination, path, "previous output")
    monkeypatch.setattr(site, "KB", pack)
    for operation in (site.build_sidebar, site.board_counts, site.build_navigation,
                      lambda: site.article_groups(pack / "red/general/techniques")):
        with pytest.raises(ValueError):
            operation()
    for sync_only in (False, True):
        with pytest.raises(ValueError):
            site.main(source=pack, site_root=destination, sync_only=sync_only)
    assert all((destination / path).read_text() == "previous output" for path in sentinels)
    assert not list(destination.glob(".kb-*"))


def test_changed_bytes_and_malformed_manifest_rejected(pack):
    write(pack, "README.md", "tampered")
    with pytest.raises(ValueError, match="digest mismatch"):
        site.load_knowledge(pack, require_manifest=True)
    write(pack, protocol.MANIFEST, '{"protocol":')
    with pytest.raises(ValueError):
        site.load_knowledge(pack)


@pytest.mark.parametrize("reference", ["document", "network", "binding"])
def test_external_dangling_references_rejected_without_install_or_network(pack, reference):
    dependency = {"id": "example.external", "version": "1.0.0", "source": "https://example.invalid/pack.zip", "optional": True}
    change_json(pack, protocol.MANIFEST, lambda m: m.update(requires=[dependency]))
    def change(data):
        if reference == "document":
            data["methods"][0]["document"] = "example.external/docs/missing"
        elif reference == "network":
            data["networks"][0]["nodes"].append("example.external/missing")
        else:
            data["bindings"] = [{"method": "example.external/missing", "capability": "test", "server": "test", "tool": "test", "inputMapping": {}}]
    change_json(pack, "knowledge.json", change)
    seal(pack)
    with pytest.raises(ValueError, match="Unresolved site"):
        site.load_knowledge(pack, require_manifest=True)


def test_missing_manifest_only_legacy_helper_api_is_compatible(tmp_path, monkeypatch):
    root = tmp_path / "legacy"
    for name in ("README.md", "red/README.md", "red/general/README.md", "red/general/techniques/README.md",
                 "red/general/techniques/attack-network.md", "red/general/techniques/01-checks/README.md",
                 "red/general/techniques/01-checks/article.md"):
        write(root, name, "# Legacy\n")
    monkeypatch.setattr(site, "KB", root)
    assert site.load_knowledge().index is None
    assert site.board_counts()["general"]["articles"] == 1
    assert "/kb/red/general/techniques/attack-network" in sidebar_links(site.build_sidebar())
    assert site.article_groups(root / "red/general/techniques")[0]["text"] == "checks（1）"
    for sync_only in (False, True):
        with pytest.raises(ValueError, match="manifest is missing"):
            site.main(source=root, site_root=tmp_path / "output", sync_only=sync_only)
    assert not (tmp_path / "output").exists()


def test_existing_migration_fixture_counts_stay_compatible(migrated_kb_root, monkeypatch):
    root = migrated_kb_root / "kb"
    monkeypatch.setattr(site, "KB", root)
    expected = [path for path in root.rglob("*.md") if path.stem not in {"README", "attack-network", "defense-network"}]
    assert sum(board["articles"] for board in site.board_counts().values()) == len(expected)


def run_node(script: str, invocation: str):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    url = (ROOT / "site/scripts" / script).as_uri()
    return subprocess.run([node, "--input-type=module", "-e", f"import * as module from {json.dumps(url)}; {invocation}"],
                          capture_output=True, text=True, encoding="utf-8", timeout=30)


def test_existing_site_link_suite_with_synthetic_migration_data(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("Node.js is not installed")
    scripts = tmp_path / "site/scripts"
    scripts.mkdir(parents=True)
    for name in ("links.mjs", "links.test.mjs", "legacy-routes.json"):
        shutil.copyfile(ROOT / "site/scripts" / name, scripts / name)
    aliases = {
        "kb/general/techniques/attack-network.md": "kb/red/general/techniques/attack-network.md",
        "kb/general/techniques/defense-network.md": "kb/blue/general/techniques/defense-network.md",
        "kb/general/README.md": "kb/shared/general/README.md",
        "kb/ctf-website/README.md": "kb/shared/ctf-website/README.md",
        "kb/windows/techniques/README.md": "kb/shared/windows/techniques/README.md",
        "kb/windows/techniques/notepadpp-config-injection.md": "kb/red/windows/techniques/notepadpp-config-injection.md",
    }
    write(tmp_path, "kb/path-aliases.json", json.dumps(aliases))
    for name in ("kb/red/general/README.md", "kb/LICENSE", ".github/CONTRIBUTING.md",
                 "kb/shared/general/techniques/crypto/04-rsa-attack-family.selftest.py"):
        write(tmp_path, name, "Synthetic route fixture\n")
    result = subprocess.run([node, "--test", str(scripts / "links.test.mjs")],
                            capture_output=True, text=True, encoding="utf-8", timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "# pass 5" in result.stdout


def test_node_copy_and_english_stubs_use_the_same_index(pack, tmp_path):
    destination = tmp_path / "site"
    options = json.dumps({"siteRoot": str(destination), "kbSource": str(pack), "python": sys.executable})
    result = run_node("ensure-kb.mjs", f"module.ensureKnowledge({options})")
    assert result.returncode == 0, result.stderr
    index = json.loads((destination / "public/knowledge-index.json").read_text(encoding="utf-8"))
    write(destination, "kb/loose.md", "not in index")
    write(destination, "en/kb/loose.md", "stale undeclared stub")
    invocation = f"module.generateEnglishStubs({json.dumps(str(destination))})"
    result = run_node("gen-en-kb-stubs.mjs", invocation)
    assert result.returncode == 0, result.stderr
    stubs = {p.relative_to(destination / "en/kb").as_posix() for p in (destination / "en/kb").rglob("*.md")}
    assert stubs == {name for name in index["files"] if name.endswith(".md")}
    for name in stubs:
        assert (destination / "en/kb" / name).read_text(encoding="utf-8") == f"<!-- @include: @/kb/{name} -->\n"
    # A modified copied article cannot be included under the validated digest.
    article = index["documents"][0]["path"]
    write(destination, "kb/" + article, "tampered")
    result = run_node("gen-en-kb-stubs.mjs", invocation)
    assert result.returncode != 0 and "digest mismatch" in result.stderr
    # The Node entrypoint must also fail closed, without wiping the previous copy.
    write(pack, "README.md", "tampered")
    result = run_node("ensure-kb.mjs", f"module.ensureKnowledge({options})")
    assert result.returncode != 0 and "validation/publication failed" in result.stderr
    assert (destination / "kb/loose.md").read_text() == "not in index"
