import hashlib
import io
import json
from pathlib import Path
import subprocess
import zipfile

import pytest

from conftest import load_script_module


release = load_script_module("scripts/misc/package_desktop_release.py", "desktop_release_test")


@pytest.fixture
def release_inputs(tmp_path, monkeypatch):
    output = tmp_path / "dist" / "release"
    stage = tmp_path / "stage"
    stage.mkdir()
    monkeypatch.setattr(release, "ROOT", tmp_path)
    monkeypatch.setattr(release, "STAGE", stage)
    monkeypatch.setattr(release, "OUTPUT", output)
    monkeypatch.setattr(release, "version", lambda: "1.0.0")
    monkeypatch.setattr(release, "git", lambda cmd, *args: b"fixture-commit" if cmd == "rev-parse" else b"")
    manifest = json.dumps({"version": "1.0.0", "commit": "fixture-commit"})
    (stage / "RELEASE.json").write_text(manifest)
    binary = tmp_path / "desktop/src-tauri/target/release/desktop.exe"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"portable fixture")
    installer = tmp_path / "input.exe"
    installer.write_bytes(b"installer fixture")
    (tmp_path / "input.exe.sig").write_text("fixture-signature")
    notes = tmp_path / "notes.md"
    notes.write_text("fixture notes")
    monkeypatch.setattr(release.shutil, "which", lambda command: "fixture-extractor")
    source = io.BytesIO()
    with zipfile.ZipFile(source, "w") as archive:
        archive.writestr("desktop/src-tauri/tauri.conf.json", '{"fixture":"committed config"}')
        archive.writestr("LICENSE", "fixture license")
    monkeypatch.setattr(release, "source_archive", lambda: zipfile.ZipFile(io.BytesIO(source.getvalue())))
    monkeypatch.setattr(release, "RUNTIME_FILES", {"LICENSE"})
    return installer, notes, output, manifest


def test_signature_rejection_preserves_previous_release_before_extraction(release_inputs, monkeypatch):
    installer, notes, output, _ = release_inputs
    output.mkdir(parents=True)
    (output / "latest.json").write_text("previous release")

    def reject(args, check):
        assert check and "verify_update_artifact" in args
        raise subprocess.CalledProcessError(1, "fixture verifier")

    monkeypatch.setattr(release.subprocess, "run", reject)
    monkeypatch.setattr(release.subprocess, "check_output", lambda args: pytest.fail("unverified installer was inspected"))
    with pytest.raises(subprocess.CalledProcessError):
        release.package(installer, notes)
    assert [p.name for p in output.iterdir()] == ["latest.json"]
    assert (output / "latest.json").read_text() == "previous release"


def test_packager_publishes_exact_verified_copy_and_hashes(release_inputs, monkeypatch):
    installer, notes, output, manifest = release_inputs
    verified = []

    def verify(args, check):
        assert check and "verify_update_artifact" in args
        bundle, sig, config = map(Path, args[-4:-1])
        assert args[-1] == "1.0.0" and bundle != installer
        assert json.loads(config.read_text()) == {"fixture": "committed config"}
        assert sig.read_text() == "fixture-signature" and bundle.read_bytes() == b"installer fixture"
        verified.append(bundle)
        installer.write_bytes(b"source changed after verification")
        (installer.parent / "input.exe.sig").write_text("changed source signature")

    def inspect(args):
        assert verified == [Path(args[-2])]
        return manifest.encode()

    monkeypatch.setattr(release.subprocess, "run", verify)
    monkeypatch.setattr(release.subprocess, "check_output", inspect)
    release.package(installer, notes)
    assert next(output.glob("*.exe")).read_bytes() == b"installer fixture"
    assert json.loads((output / "latest.json").read_text())["platforms"]["windows-x86_64"]["signature"] == "fixture-signature"
    checksums = (output / "SHA256SUMS").read_text().splitlines()
    assert len(checksums) == 4
    for line in checksums:
        digest, name = line.split("  ")
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest


def test_failed_replacement_rolls_back_assets_and_preserves_unrelated_files(tmp_path, monkeypatch):
    output = tmp_path / "release"
    stage = tmp_path / "stage"
    output.mkdir()
    stage.mkdir()
    monkeypatch.setattr(release, "OUTPUT", output)
    for name in ("installer", "latest.json", "unrelated"):
        (output / name).write_text("old " + name)
    for name in ("installer", "extra", "latest.json"):
        (stage / name).write_text("new " + name)
    replace = Path.replace

    def fail_at_manifest(path, destination):
        if path == stage / "latest.json":
            raise PermissionError("fixture reader holds manifest")
        return replace(path, destination)

    monkeypatch.setattr(Path, "replace", fail_at_manifest)
    with pytest.raises(PermissionError):
        release.install_artifacts(stage, ["installer", "extra", "latest.json"])
    assert {p.name: p.read_text() for p in output.iterdir()} == {
        name: "old " + name for name in ("installer", "latest.json", "unrelated")
    }
