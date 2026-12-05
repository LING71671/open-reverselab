#!/usr/bin/env python3
"""
Generate VitePress sidebar + board data for the ReverseLab site.

Validates the declared knowledge package and emits:
  site/.vitepress/sidebar.ts      - navigation by track, board and category
  site/.vitepress/boards.json     - board metadata (name, counts, blurb, hue)
  site/public/knowledge-index.json - portable records and content provenance

--sync-kb copies only declared documents, navigation READMEs and static assets.
Only the Python helper API supports manifest-free legacy Markdown fixtures;
CLI builds always require a valid manifest. No installation or hooks are run.

Run from the repository root:  python scripts/misc/gen_vitepress_sidebar.py
The site/ build expects these files to exist; re-run after kb/ changes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

# Also support importlib callers that do not put scripts/misc on sys.path.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import extension_protocol as protocol

ROOT = Path(__file__).resolve().parents[2]
KB = ROOT / "kb"
OUT_DIR = ROOT / "site" / ".vitepress"

# Board order + display metadata. Blurbs are short one-liners for the homepage.
BOARDS: dict[str, dict] = {
    "ctf-website": {
        "name": "CTF Website",
        "zh": "Web 攻击全表面",
        "hue": "278",
        "blurb": "JWT / SQLi / SSRF / XSS / CORS / OAuth / CVE / 支付攻击，信号到闭环的攻击网。",
    },
    "apk-reverse": {
        "name": "APK Reverse",
        "zh": "Android 逆向",
        "hue": "190",
        "blurb": "DEX / Native / IL2CPP / Frida Hook / 脱壳 / 加密破解，从 APK 到内存。",
    },
    "pe-reverse": {
        "name": "PE Reverse",
        "zh": "Windows 二进制分析",
        "hue": "65",
        "blurb": "Ghidra / x64dbg / Triage / IOC / YARA / Patch / 免杀，二进制全流程。",
    },
    "general": {
        "name": "General",
        "zh": "跨领域",
        "hue": "150",
        "blurb": "密码学 / 协议逆向 / 内核利用 / 游戏作弊 / 固件 / SDR / AI 安全。",
    },
    "windows": {
        "name": "Windows",
        "zh": "Windows 专项",
        "hue": "280",
        "blurb": "配置注入 / 权限提升 / 进程注入等 Windows 平台专项。",
    },
}

CATEGORY_RE = re.compile(r"^(\d{2})-(.+)$")
FILE_RE = re.compile(r"^(\d{2})-?(.+)?\.md$")
TRACKS = {"red": "Red", "blue": "Blue", "shared": "共享方法"}


def title_of(path: Path) -> str:
    """Best-effort title: frontmatter title, first # heading, else filename."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")[:2000]
    except OSError:
        return path.stem
    m = re.search(r"^title:\s*(.+)$", text, re.M)
    if m:
        return m.group(1).strip().strip("\"'")
    m = re.search(r"^#\s+(.+)$", text, re.M)
    if m:
        return m.group(1).strip()
    return path.stem


def sort_key(name: str) -> tuple[int, str]:
    m = FILE_RE.match(name)
    if m and m.group(1).isdigit():
        return (int(m.group(1)), m.group(2) or "")
    return (10_000, name)


# Positive asset allowlist: never publish package metadata, credentials or code.
ASSET_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".svg", ".ico",
                  ".pdf", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".ogg", ".wav"}
PRIVATE_DIRS = {"scripts", "hooks", "__pycache__", "node_modules"}
INDEX_PROTOCOL = "open-reverselab.site-knowledge/v1"


def public_path(name: str) -> bool:
    return not any(part.startswith(".") or part.casefold() in PRIVATE_DIRS for part in Path(name).parts)


class Knowledge:
    """One validated, in-memory snapshot for publication and navigation."""

    def __init__(self, root: Path, index: dict | None, payload: dict[str, bytes]):
        self.root, self.index, self.payload = root, index, payload
        if index is None:
            self.pages = {path for path in root.rglob("*.md") if path.is_file()}
            self.titles = {}
        else:
            self.pages = {root / name for name in index["files"] if name.endswith(".md")}
            self.titles = {root / item["path"]: item["title"] for item in index["documents"]}

    def item(self, md: Path, text: str | None = None) -> dict:
        return {"text": text or self.titles.get(md) or title_of(md),
                "link": "/kb/" + md.relative_to(self.root).with_suffix("").as_posix()}

    def boards(self) -> dict:
        extra = {} if self.index is None else {
            domain: {"name": domain, "zh": domain, "hue": "150", "blurb": ""}
            for domain in self.index["packs"][0]["domains"] if domain not in BOARDS
        }
        return {**BOARDS, **extra}


def load_knowledge(root: Path | None = None, *, require_manifest: bool = False) -> Knowledge:
    root = KB if root is None else Path(root)
    manifest_path = root / protocol.MANIFEST
    # A present but malformed/unsupported manifest must never take the legacy path.
    if not manifest_path.exists() and not manifest_path.is_symlink():
        if require_manifest:
            raise ValueError("Knowledge manifest is missing; initialize the knowledge submodule before building")
        return Knowledge(root, None, {})
    payload, archive = protocol.load(root)
    manifest = protocol.validate(payload, archive)
    protocol.require(manifest["kind"] == "knowledge", "Site requires a knowledge package")
    data = protocol.object_json(payload[manifest["knowledge"]], manifest["knowledge"])

    # The static site cannot resolve or install dependency packages. Reject external
    # references even when their namespace is declared in requires (the runtime
    # store normally performs this second, graph-level resolution step).
    document_ids = {item["id"] for item in data["documents"]}
    method_ids = {item["id"] for item in data["methods"]}
    for method in data["methods"]:
        protocol.require(method["document"] in document_ids, "Unresolved site document reference: " + method["document"])
    for network in data["networks"]:
        protocol.require(set(network["nodes"]).issubset(method_ids), "Unresolved site network reference: " + network["id"])
    for binding in data.get("bindings", []):
        protocol.require(binding["method"] in method_ids, "Unresolved site binding reference: " + binding["method"])
    protocol.require(not any(not dep["optional"] for dep in manifest.get("requires", [])),
                     "Site requires a self-contained knowledge package; required dependencies are unavailable")

    documents = {item["path"] for item in data["documents"]}
    protocol.require(all(public_path(name) for name in documents), "Knowledge document is in a non-public directory")
    files = sorted(name for name in manifest["files"] if public_path(name) and (
        name in documents or Path(name).name == "README.md" or Path(name).suffix.lower() in ASSET_SUFFIXES))
    digest = protocol.package_digest(payload)
    # Do not export lock provenance or arbitrary extension fields: they can contain
    # the importing machine's paths. Content identity is portable and reproducible.
    provenance = {"packId": manifest["id"], "version": manifest["version"], "digest": digest,
                  "source": {"identity": "sha256:" + digest}}
    index = {"protocol": INDEX_PROTOCOL,
             "packs": [{"id": manifest["id"], "domains": data["domains"], **provenance}],
             "files": files,
             "fileHashes": {name: hashlib.sha256(payload[name]).hexdigest() for name in files}}
    fields = {
        "documents": ("id", "title", "track", "domain", "path", "aliases"),
        "methods": ("id", "title", "track", "domain", "document", "signals", "requiresEvidence", "produces", "toolRequirements", "when"),
        "networks": ("id", "title", "track", "nodes", "entrypoints"),
    }
    for group, names in fields.items():
        index[group] = []
        for item in sorted(data[group], key=lambda record: record["id"]):
            record = {name: item[name] for name in names if name in item}
            record.update(provenance)
            if group == "documents":
                record["url"] = "/kb/" + Path(item["path"]).with_suffix("").as_posix()
                record["sha256"] = index["fileHashes"][item["path"]]
            elif group == "networks":
                record["relations"] = [{key: edge[key] for key in ("from", "to", "type", "when") if key in edge}
                                       for edge in item["relations"]]
            index[group].append(record)
    return Knowledge(root, index, payload)


def document_item(md: Path, text: str | None = None) -> dict:
    return load_knowledge().item(md, text)


def build_navigation(knowledge: Knowledge | None = None) -> list[dict]:
    """Only publish domains that have a declared landing page in that track."""
    kb = knowledge if knowledge is not None else load_knowledge()
    groups = []
    for track, title in TRACKS.items():
        landing = kb.root / track / "README.md"
        if landing not in kb.pages:
            continue
        items = [kb.item(landing, "策略总览")]
        for board, meta in kb.boards().items():
            board_landing = kb.root / track / board / "README.md"
            if board_landing in kb.pages:
                items.append(kb.item(board_landing, meta["name"]))
        groups.append({"text": title, "items": items})
    return groups


def article_groups(directory: Path, knowledge: Knowledge | None = None) -> list[dict]:
    kb = knowledge if knowledge is not None else load_knowledge()
    groups = []
    categories = {directory / md.relative_to(directory).parts[0] for md in kb.pages
                  if md.is_relative_to(directory) and md.parent != directory}
    for category in sorted(categories, key=lambda p: p.name):
        articles = [md for md in sorted(kb.pages, key=lambda p: (p.parent.as_posix(), sort_key(p.name)))
                    if md.is_relative_to(category) and md.name != "README.md"]
        items = [kb.item(md) for md in articles]
        if (category / "README.md") in kb.pages:
            items.insert(0, kb.item(category / "README.md", "分类索引"))
        if items:
            match = CATEGORY_RE.match(category.name)
            label = match.group(2) if match else category.name
            groups.append({"text": f"{label}（{len(articles)}）", "collapsed": True, "items": items})
    return groups


def build_sidebar(knowledge: Knowledge | None = None) -> dict[str, list]:
    kb = knowledge if knowledge is not None else load_knowledge()
    navigation = build_navigation(kb)
    overview = [{"text": "知识库总览", "link": "/kb/README"}] if kb.index is None or kb.root / "README.md" in kb.pages else []
    sidebar = {"/kb/": [*overview, *navigation]}
    for track, title in TRACKS.items():
        track_nav = next((group for group in navigation if group["text"] == title), None)
        if not track_nav:
            continue
        sidebar[f"/kb/{track}/"] = [*overview, *navigation]
        for board, meta in kb.boards().items():
            directory = kb.root / track / board
            landing = directory / "README.md"
            if landing not in kb.pages:
                continue
            techniques = directory / "techniques"
            items = [kb.item(landing, "板块总览")]
            for filename, label in (("attack-network", "攻击网"), ("defense-network", "防御网"), ("README", "技术索引")):
                md = techniques / f"{filename}.md"
                if md in kb.pages:
                    items.append(kb.item(md, label))
            for md in sorted(kb.pages, key=lambda p: sort_key(p.name)):
                if md.parent == directory and md.name != "README.md":
                    items.append(kb.item(md))
            bare = [kb.item(md) for md in sorted(kb.pages, key=lambda p: sort_key(p.name))
                    if md.parent == techniques and md.stem not in {"README", "attack-network", "defense-network"}]
            if bare:
                items.append({"text": "板块文章", "items": bare})
            # Shared checklists, methodology and reference directories are also browsable.
            extra_groups = [group for group in article_groups(directory, kb) if not group["text"].startswith("techniques（")]
            sidebar[f"/kb/{track}/{board}/"] = [
                *overview,
                {**track_nav, "collapsed": True},
                {"text": f"{title} / {meta['name']}", "items": items},
                *article_groups(techniques, kb),
                *extra_groups,
            ]
    if kb.index is not None:
        # v1 permits documents outside the historical track/board directory layout.
        # Keep their routes intact and make them discoverable without inventing a README.
        def links(groups):
            return {item["link"] for item in groups if "link" in item} | {
                link for item in groups for link in links(item.get("items", []))}
        listed = set().union(*(links(groups) for groups in sidebar.values()))
        remaining = [kb.item(kb.root / item["path"]) for item in kb.index["documents"] if item["url"] not in listed]
        if remaining:
            group = {"text": "板块文章", "items": remaining}
            for groups in sidebar.values():
                groups.append(group)
    return sidebar


def board_counts(knowledge: Knowledge | None = None) -> dict:
    """Count declared document records, not directory contents or navigation pages."""
    kb = knowledge if knowledge is not None else load_knowledge()
    out = {}
    for board in kb.boards():
        tracks = {}
        for track in TRACKS:
            techniques = kb.root / track / board / "techniques"
            if kb.index is None:
                articles = [md for md in kb.pages if md.is_relative_to(techniques)
                            and md.stem not in {"README", "attack-network", "defense-network"}]
                categories = {md.relative_to(techniques).parts[0] for md in articles if md.parent != techniques}
            else:
                articles = [item for item in kb.index["documents"] if item["domain"] == board and item["track"] == track]
                categories = {Path(item["path"]).parent.as_posix() for item in articles
                              if Path(item["path"]).parent != Path(".")}
            tracks[track] = {"articles": len(articles), "categories": len(categories)}
        out[board] = {"articles": sum(item["articles"] for item in tracks.values()), "categories": sum(item["categories"] for item in tracks.values()), "tracks": tracks}
    return out


def build_mcp_tools() -> list[dict]:
    """Group ai-tool-registry.json tools by board with full metadata for the tools page."""
    registry = json.loads((ROOT / "tools" / "ai-tool-registry.json").read_text(encoding="utf-8"))
    grouped: dict[str, list[dict]] = {}
    for tool in registry.get("tools") or []:
        board = str(tool.get("board") or "misc")
        grouped.setdefault(board, []).append(
            {
                "id": str(tool.get("id") or ""),
                "name": str(tool.get("name") or ""),
                "launch_mode": str(tool.get("launch_mode") or "cli"),
                "ai_callable": bool(tool.get("ai_callable")),
                "notes": str(tool.get("notes") or ""),
            }
        )
    return [
        {"board": board, "tools": sorted(ids, key=lambda t: t["id"])}
        for board, ids in grouped.items()
        if ids
    ]


def write_index(knowledge: Knowledge, site_root: Path) -> None:
    protocol.require(knowledge.index is not None, "Cannot publish legacy knowledge")
    public = site_root / "public"
    protocol.require(not public.is_symlink() and not getattr(public, "is_junction", lambda: False)(),
                     "Generated public directory must not be a link")
    public.mkdir(parents=True, exist_ok=True)
    destination = public / "knowledge-index.json"
    protocol.require(not destination.is_symlink(), "Generated knowledge index must not be a link")
    destination.write_bytes(protocol.json_bytes(knowledge.index))


def sync_knowledge(knowledge: Knowledge, site_root: Path) -> None:
    """Copy the validated bytes, never re-read mutable source files after validation."""
    protocol.require(knowledge.index is not None, "Cannot publish legacy knowledge")
    protocol.require(not site_root.resolve().is_relative_to(knowledge.root.resolve()), "Site must be outside the knowledge source")
    site_root.mkdir(parents=True, exist_ok=True)
    destination = site_root / "kb"
    protocol.require(destination.absolute() != knowledge.root.absolute(), "Invalid generated KB directory")
    with tempfile.TemporaryDirectory(prefix=".kb-", dir=site_root) as staging:
        staged = Path(staging) / "kb"
        staged.mkdir()
        for name in knowledge.index["files"]:
            target = staged / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(knowledge.payload[name])
        # Old Windows junctions must be removed themselves, never traversed.
        if destination.is_symlink():
            destination.unlink()
        elif getattr(destination, "is_junction", lambda: False)():
            destination.rmdir()
        elif destination.exists():
            shutil.rmtree(destination)
        staged.replace(destination)
    write_index(knowledge, site_root)


def main(*, source: Path | None = None, site_root: Path | None = None, sync_only: bool = False) -> None:
    # Validate everything before creating or replacing any generated output.
    knowledge = load_knowledge(source, require_manifest=True)
    out_dir = OUT_DIR if site_root is None else site_root / ".vitepress"
    site_root = out_dir.parent
    if sync_only:
        sync_knowledge(knowledge, site_root)
        print(f"synced validated kb/ -> {site_root / 'kb'}")
        return
    sidebar = build_sidebar(knowledge)
    counts = board_counts(knowledge)
    tools = build_mcp_tools()
    boards_out = {board: {**meta, **counts[board]} for board, meta in knowledge.boards().items()}
    ts_lines = ["// Auto-generated by scripts/misc/gen_vitepress_sidebar.py. Do not edit.", "// Regenerate with: python scripts/misc/gen_vitepress_sidebar.py", ""]
    ts_lines.append("export const sidebar: Record<string, any> = " + json.dumps(sidebar, ensure_ascii=False, indent=2) + ";")
    ts_lines.append("export const knowledgeNav = " + json.dumps(build_navigation(knowledge), ensure_ascii=False, indent=2) + ";")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "sidebar.ts").write_text("\n".join(ts_lines) + "\n", encoding="utf-8")
    (out_dir / "boards.json").write_bytes(protocol.json_bytes(boards_out))
    (out_dir / "mcp-tools.json").write_bytes(protocol.json_bytes(tools))
    write_index(knowledge, site_root)
    total_articles = sum(c["articles"] for c in counts.values())
    print(f"boards={len(boards_out)} articles={total_articles} -> {out_dir}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sync-kb", action="store_true", help="Publish validated documents and static assets only")
    parser.add_argument("--kb-source", type=Path, default=KB)
    parser.add_argument("--site-root", type=Path, default=ROOT / "site")
    args = parser.parse_args()
    try:
        main(source=args.kb_source, site_root=args.site_root, sync_only=args.sync_kb)
    except (ValueError, OSError, KeyError, TypeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        raise SystemExit(1)
