from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]


def load_script_module(rel_path: str, module_name: str):
    spec = importlib.util.spec_from_file_location(module_name, ROOT / rel_path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def migrated_kb_root(tmp_path_factory) -> Path:
    """Build source KB files without relying on the external knowledge repository."""
    root = tmp_path_factory.mktemp("migrated-kb")
    boards = ("general", "pe-reverse", "apk-reverse", "ctf-website")
    indexes = {board: [] for board in boards}
    aliases = {}

    def add_entry(board, entry_id, track, documents, **metadata):
        layer = "shared" if track == "both" else track
        files = []
        for technique, title in documents.items():
            relative = f"kb/{layer}/{board}/techniques/{technique}"
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(
                "---\n"
                f"title: {json.dumps(title, ensure_ascii=False)}\n"
                'summary: "Synthetic compatibility fixture."\n'
                "---\n"
                f"# {title}\n\n"
                "Representative Markdown for catalog and publication tests.\n",
                encoding="utf-8",
            )
            files.append(relative)
            aliases[f"kb/{board}/techniques/{technique}"] = relative
        indexes[board].append({
            "id": entry_id, "track": track, "files": files, **metadata,
        })

    for board in boards:
        # Network names are not -defense siblings: their index relation is required.
        add_entry(board, "attack-network", "red", {
            "attack-network.md": f"{board} attack network",
        }, defended_by="defense-network")
        add_entry(board, "defense-network", "blue", {
            "defense-network.md": f"{board} defense network",
        })
        (root / "kb" / "red" / board / "techniques" / "README.md").write_text(
            "# Technique directory\n\nNot a catalog article.\n", encoding="utf-8",
        )

    # Multiple files per group distinguish exact siblings from coarse index relations.
    add_entry("ctf-website", "jwt", "red", {
        "02-auth/jwt/00-overview.md": "JWT 攻击全景",
        "02-auth/jwt/09-toolchain-operations.md": "JWT toolchain operations",
    }, signals=["jwt", "authorization header"], mcp_tools=["kb_router"])
    add_entry("ctf-website", "jwt-defense", "blue", {
        "02-auth/jwt/00-overview-defense.md": "JWT 防御全景",
        "02-auth/jwt/09-toolchain-operations-defense.md": "JWT toolchain defense",
    }, defends="jwt")
    add_entry("ctf-website", "sql-injection", "red", {
        "01-injection/sql-injection.md": "SQL injection",
    }, signals=["sql injection"])
    add_entry("general", "rsa-attack", "red", {
        "crypto/04-rsa-attack-family.md": "RSA attack family",
    }, signals=["rsa"])
    add_entry("general", "crypto-id", "both", {
        "crypto/01-algorithm-identification.md": "Algorithm identification",
    })
    add_entry("apk-reverse", "native", "both", {
        "02-native/06-jni-register-natives-tracing.md": "JNI RegisterNatives tracing",
    }, signals=["JNI_OnLoad", "RegisterNatives", "native method"])
    add_entry("general", "evidence-notes", "both", {
        "evidence-notes.md": "Shared evidence notes",
    })

    for board, technique in (
        ("general", "ai-security/01-indirect-prompt-injection"),
        ("general", "ai-security/02-mcp-trust-boundary"),
        ("general", "ai-security/03-rag-authorization-poisoning"),
        ("ctf-website", "02-auth/webauthn-passkey"),
        ("ctf-website", "10-cloud/presigned-object-storage"),
        ("ctf-website", "11-supply-chain/artifact-provenance-verification"),
    ):
        entry_id = technique.split("/")[-1]
        signals = ["prompt injection"] if entry_id == "01-indirect-prompt-injection" else []
        add_entry(board, entry_id, "red", {f"{technique}.md": entry_id}, signals=signals)
        add_entry(board, f"{entry_id}-defense", "blue", {
            f"{technique}-defense.md": f"{entry_id} defense",
        }, defends=entry_id, signals=signals)

    catalog_dir = root / "kb" / "catalog"
    catalog_dir.mkdir()
    for board, entries in indexes.items():
        (catalog_dir / f"{board}.json").write_text(
            json.dumps({"entries": entries}, ensure_ascii=False), encoding="utf-8",
        )
    (root / "kb" / "path-aliases.json").write_text(
        json.dumps(aliases, ensure_ascii=False), encoding="utf-8",
    )
    return root
