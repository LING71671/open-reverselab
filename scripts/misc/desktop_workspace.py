"""Local desktop workspaces. JSON request on stdin, JSON response on stdout."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time
import uuid
from contextlib import contextmanager


def data_root() -> Path:
    return Path(os.environ.get("REVERSELAB_DATA_DIR", str(Path.home() / ".open-reverselab"))).expanduser().absolute()


def default_workspace_root() -> Path:
    return Path(os.environ.get("REVERSELAB_WORKSPACE_DIR", str(data_root() / "workspaces" / "Default"))).expanduser().absolute()


@contextmanager
def atomic_text_writer(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def atomic_json(path: Path, value: object) -> None:
    with atomic_text_writer(path) as stream:
        json.dump(value, stream, ensure_ascii=True)


@contextmanager
def lock(path: Path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+b") as stream:
        stream.seek(0, 2)
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        deadline = time.monotonic() + 10
        while True:
            stream.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt
                    msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Workspace is busy")
                time.sleep(.025)
        try:
            yield
        finally:
            stream.seek(0)
            if os.name == "nt":
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream, fcntl.LOCK_UN)


def managed_path(root: Path, *parts: str) -> Path:
    managed = root / ".reverselab"
    path = managed.joinpath(*parts)
    if not path.is_relative_to(managed) or ".." in path.parts:
        raise ValueError("Workspace path cannot contain links or escape the managed directory")
    # Check each existing entry directly. Resolving a partially created path on
    # Windows can misidentify a normal path during concurrent workspace creation.
    current = root
    for part in path.relative_to(root).parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            continue
        # The Windows name-surrogate bit includes junctions and volume mount points.
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0) & 0x20000000:
            raise ValueError("Workspace path cannot contain links or escape the managed directory")
    return path


def metadata(root: Path) -> dict:
    value = json.loads(managed_path(root, "workspace.json").read_text(encoding="utf-8"))
    if (not isinstance(value, dict) or value.get("version") != 1
            or not isinstance(value.get("id"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["id"])):
        raise ValueError("Unsupported workspace format")
    return {**value, "root": str(root), "isDefault": root == default_workspace_root().resolve()}


def register(workspace: dict) -> None:
    registry = data_root() / "workspaces.json"
    with lock(data_root() / "workspaces.lock"):
        items = json.loads(registry.read_text(encoding="utf-8")) if registry.exists() else []
        atomic_json(registry, [workspace, *[item for item in items if item["root"] != workspace["root"]]][:30])


def open_workspace(root_value: str, create: bool = False, name: str = "") -> dict:
    location = Path(root_value).expanduser()
    if create:
        location.mkdir(parents=True, exist_ok=True)
    root = location.resolve()
    marker = managed_path(root, "workspace.json")
    if create:
        with lock(managed_path(root, "workspace.lock")):
            if not marker.exists():
                atomic_json(marker, {"version": 1, "id": uuid.uuid4().hex, "name": name.strip() or root.name, "createdAt": int(time.time() * 1000)})
            for folder in ("samples", "goals", "reports", "exports"):
                managed_path(root, folder).mkdir(exist_ok=True)
    workspace = metadata(root)
    register(workspace)
    return workspace


def identifier(value: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:_-]{0,180}", value):
        raise ValueError("Invalid record identifier")
    return value.replace(":", "_")


def import_sample(root: Path, source_value: str) -> dict:
    source = Path(source_value).expanduser().absolute()
    if source.is_symlink() or not source.exists():
        raise ValueError("Sample must be an existing regular file or directory")
    source = source.resolve()
    managed = managed_path(root)
    if source.is_relative_to(managed) or managed.is_relative_to(source):
        raise ValueError("Cannot import a workspace into itself")
    files = [source] if source.is_file() else sorted(source.rglob("*"))
    total = 0
    for path in files:
        if path.is_symlink() or not path.resolve().is_relative_to(source if source.is_dir() else source.parent):
            raise ValueError("Linked sample entries are not supported")
        if not path.is_file() and not path.is_dir():
            raise ValueError("Sample contains an unsupported entry")
        if path.is_file():
            total += path.stat().st_size
        if total > 2 * 1024**3 or len(files) > 10000:
            raise ValueError("Sample import exceeds 2 GiB or 10,000 entries")
    sample_id = uuid.uuid4().hex
    samples = managed_path(root, "samples")
    staging = Path(tempfile.mkdtemp(prefix=".import-", dir=samples))
    try:
        original = staging / "original"
        if source.is_dir():
            shutil.copytree(source, original)
        else:
            original.mkdir()
            shutil.copy2(source, original / source.name)
        copied = sorted(p for p in original.rglob("*") if p.is_file())
        manifest = []
        for path in copied:
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            manifest.append({"path": path.relative_to(original).as_posix(), "sha256": digest, "sizeBytes": path.stat().st_size})
        identity = manifest[0]["sha256"] if source.is_file() else hashlib.sha256(json.dumps(manifest, sort_keys=True).encode()).hexdigest()
        destination = samples / sample_id
        shutil.copytree(original, staging / "working")
        target = destination / "working" if source.is_dir() else destination / "working" / source.name
        record = {"id": sample_id, "name": source.name, "kind": "directory" if source.is_dir() else "file", "sha256": identity, "sizeBytes": total, "target": str(target), "importedAt": int(time.time() * 1000), "files": manifest}
        atomic_json(staging / "sample.json", record)
        os.replace(staging, destination)
        return record
    finally:
        if staging.exists():
            shutil.rmtree(staging)


def dispatch(request: dict) -> object:
    action = request.get("action")
    if action == "list":
        registry = data_root() / "workspaces.json"
        items = json.loads(registry.read_text(encoding="utf-8")) if registry.exists() else []
        return items
    if action == "default":
        return open_workspace(str(default_workspace_root()), create=True, name="默认工作区")
    if action in ("open", "create"):
        return open_workspace(request["root"], create=action == "create", name=request.get("name", ""))
    if action == "legacy-report" and not request.get("root"):
        default = open_workspace(str(default_workspace_root()), create=True, name="默认工作区")
        root = Path(default["root"])
    else:
        root = Path(request["root"]).resolve()
        metadata(root)
    if action == "samples":
        samples = managed_path(root, "samples")
        return [json.loads(managed_path(root, "samples", path.parent.name, "sample.json").read_text(encoding="utf-8"))
                for path in samples.glob("*/sample.json") if not path.parent.name.startswith(".")]
    if action == "import":
        return import_sample(root, request["source"])
    if action == "load":
        snapshot = managed_path(root, "goals.json")
        if not snapshot.exists():
            return None
        value = json.loads(snapshot.read_text(encoding="utf-8"))
        validate_snapshot(value)
        return value
    if action == "save":
        snapshot = request["snapshot"]
        validate_snapshot(snapshot)
        with lock(managed_path(root, "goals.lock")):
            atomic_json(managed_path(root, "goals.json"), snapshot)
        return {"status": "saved"}
    if action in ("report", "legacy-report"):
        report = request["report"]
        if not isinstance(report, dict):
            raise ValueError("Invalid report")
        script = report.get("script", "")
        if not isinstance(script, str):
            raise ValueError("Report script must be a string")
        legacy = action == "legacy-report"
        if legacy:
            scope = "legacy"
            directory = managed_path(root, "reports", scope)
            directory.mkdir(parents=True, exist_ok=True)
            route = Path(tempfile.mkdtemp(prefix="report-", dir=directory)).name
        else:
            scope = identifier(report["goalId"])
            route = identifier(f'{report.get("track", "blue")}-{int(report.get("attempt", 1))}')
        report_path = managed_path(root, "reports", scope, route, "analysis.md")
        script_path = managed_path(root, "exports", scope, route, "observation.py")
        verification = report.get("goalVerification")
        status = verification.get("status") if isinstance(verification, dict) else None
        verification_labels = {"verified": "Verified", "failed": "Failed", "in_progress": "Not verified"}
        verdict = verification_labels.get(status if isinstance(status, str) else "", "No verification result recorded")
        text = "# Goal Report\n\n## Goal verification\n\n" + verdict
        text += "\n\n## Target\n\n" + str(report.get("target", ""))
        summary = str(report.get("summary", ""))
        if summary:
            text += "\n\n## " + ("Submitted summary" if legacy else "Agent output") + "\n\n"
            text += "\n".join("> " + line for line in summary.splitlines())
        if legacy:
            labels = (("goalId", "Goal"), ("track", "Track"), ("attempt", "Attempt"), ("key", "Recovered Key"), ("flag", "Flag"))
            fields = [f"- {label}: {report[field]}" for field, label in labels if report.get(field) is not None]
            if fields:
                text += "\n\n## Artifacts\n\n" + "\n".join(fields)
            text += "\n\n## Script\n\n```python\n" + script + "\n```\n"
        text += "\n\n## Execution\n\n```json\n" + json.dumps(report.get("executionOutput"), ensure_ascii=False, indent=2) + "\n```\n"
        text += "\n\n## Verification details\n\n```json\n" + json.dumps(verification, ensure_ascii=False, indent=2) + "\n```\n"
        with atomic_text_writer(report_path) as report_file, atomic_text_writer(script_path) as script_file:
            report_file.write(text)
            script_file.write(script)
        return {"status": "saved", "report_path": str(report_path), "script_path": str(script_path)}
    raise ValueError("Unknown workspace operation")


def validate_snapshot(snapshot: object) -> None:
    if not isinstance(snapshot, dict) or not isinstance(snapshot.get("sessions"), list) or not isinstance(snapshot.get("records"), dict):
        raise ValueError("Invalid goal snapshot")
    def entries(value, expected, field):
        if not isinstance(value, expected):
            raise ValueError(f"Invalid goal snapshot: {field}")
        items = value.values() if isinstance(value, dict) else value
        if any(not isinstance(item, dict) for item in items):
            raise ValueError(f"Invalid goal snapshot: {field}")
        return items

    entries(snapshot["sessions"], list, "sessions")
    for record in entries(snapshot["records"], dict, "records"):
        for name in ("steps", "logs", "samples", "healthEvents"):
            if name in record:
                entries(record[name], list, name)
        entries(record.get("diagnostics", {}), dict, "diagnostics")
        for message in entries(record.get("messages", []), list, "messages"):
            entries(message.get("toolCalls", []), list, "toolCalls")
            entries(message.get("diagnostics", {}), dict, "message diagnostics")
        progress = record.get("progress")
        if progress is not None and (not isinstance(progress, dict) or not isinstance(progress.get("tokensUsed"), (int, float))):
            raise ValueError("Invalid goal snapshot: progress")


if __name__ == "__main__":
    try:
        print(json.dumps(dispatch(json.load(sys.stdin.buffer)), ensure_ascii=True))
    except (OSError, ValueError, KeyError, TypeError) as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True))
        sys.exit(1)
