#!/usr/bin/env python3
"""Stage committed runtime resources or package a signed Windows desktop release."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
STAGE = ROOT / 'desktop/src-tauri/release-resources'
OUTPUT = ROOT / 'dist/release'
RUNTIME_FILES = frozenset({
    'LICENSE', 'DISCLAIMER.md', 'DISCLAIMER.zh.md',
    'scripts/misc/desktop_workspace.py', 'scripts/misc/triage_target.py',
    'scripts/misc/desktop_kb.py', 'scripts/misc/kb_layout.py', 'scripts/misc/kb_router.py',
    'scripts/misc/extension_protocol.py', 'scripts/misc/extension_store.py',
    'scripts/misc/desktop_extensions.py', 'scripts/misc/desktop_mcp.py', 'scripts/misc/mcp_client.py',
})


def runtime_entries(archive: zipfile.ZipFile):
    """Both distributions use the same explicit runtime file set."""
    available = set(archive.namelist())
    missing = RUNTIME_FILES - available
    if missing:
        raise ValueError('Missing runtime files: ' + ', '.join(sorted(missing)))
    for name in sorted(RUNTIME_FILES):
        yield name, archive.read(name)


def git(*args: str) -> bytes:
    return subprocess.check_output(['git', '-C', str(ROOT), *args])


def source_archive() -> zipfile.ZipFile:
    if git('status', '--porcelain', '--untracked-files=normal').strip():
        raise SystemExit('Commit the reviewed release sources before staging or packaging.')
    return zipfile.ZipFile(io.BytesIO(git('archive', '--format=zip', 'HEAD')))


def version() -> str:
    config = json.loads((ROOT / 'desktop/src-tauri/tauri.conf.json').read_text(encoding='utf-8'))
    package = json.loads((ROOT / 'desktop/package.json').read_text(encoding='utf-8'))
    if config['version'] != package['version']:
        raise SystemExit('Desktop package and Tauri versions differ.')
    return config['version']


def stage() -> None:
    with source_archive() as archive:
        # This fixed generated directory never contains user workspaces.
        destination = STAGE.resolve()
        if destination != ROOT.resolve() / 'desktop/src-tauri/release-resources':
            raise SystemExit('Unexpected runtime staging directory.')
        if destination.exists():
            shutil.rmtree(destination)
        destination.mkdir(parents=True)
        for name, raw in runtime_entries(archive):
            path = PurePosixPath(name)
            if path.is_absolute() or '..' in path.parts:
                raise SystemExit('Invalid path in Git archive.')
            out = destination.joinpath(*path.parts)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(raw)
    (destination / 'RELEASE.json').write_text(json.dumps({
        'version': version(), 'commit': git('rev-parse', 'HEAD').decode().strip(),
        'platform': 'windows-x86_64', 'distribution': 'desktop-runtime',
        'extensions': 'external',
    }, indent=2) + '\n', encoding='utf-8')
    print('Staged committed runtime resources.')


def package(installer: Path, notes: Path) -> None:
    release_version = version()
    manifest = json.loads((STAGE / 'RELEASE.json').read_text(encoding='utf-8'))
    commit = git('rev-parse', 'HEAD').decode().strip()
    if manifest['commit'] != commit or manifest['version'] != release_version:
        raise SystemExit('Runtime staging does not match HEAD/version. Stage and rebuild first.')
    binary = ROOT / 'desktop/src-tauri/target/release/desktop.exe'
    signature = Path(str(installer) + '.sig')
    if not binary.is_file() or not installer.is_file() or not signature.is_file():
        raise SystemExit('Build the signed NSIS installer before packaging.')
    source_extensions = {'.ts', '.tsx', '.rs', '.css', '.html', '.json', '.toml', '.lock', '.svg', '.png', '.ico'}
    sources = [ROOT / name for name in git('ls-files', '-z', '--', 'desktop').decode().split('\0') if name]
    if any(path.suffix in source_extensions and path.stat().st_mtime > binary.stat().st_mtime for path in sources):
        raise SystemExit('Desktop source is newer than the binary. Rebuild before packaging.')
    # Tauri restores the original binary after patching an installer-specific copy,
    # so desktop.exe can legitimately have a later mtime than the installer.
    if installer.stat().st_mtime < (STAGE / 'RELEASE.json').stat().st_mtime or signature.stat().st_mtime < installer.stat().st_mtime:
        raise SystemExit('Installer or signature predates its input. Rebuild and sign together.')
    extractor = shutil.which('7z') or shutil.which('7zz')
    if not extractor:
        raise SystemExit('7-Zip is required to verify the installer runtime manifest.')
    filename = f'OpenReverseLab-v{release_version}-windows-x64-setup.exe'
    portable_name = f'OpenReverseLab-v{release_version}-windows-x64.zip'
    artifacts = [filename, filename + '.sig', portable_name, 'latest.json']
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with source_archive() as source, tempfile.TemporaryDirectory(dir=OUTPUT.parent) as temp:
        staging = Path(temp)
        bundle = staging / filename
        sig = staging / (filename + '.sig')
        shutil.copy2(installer, bundle)
        shutil.copy2(signature, sig)
        config = staging / 'tauri.conf.json'
        config.write_bytes(source.read('desktop/src-tauri/tauri.conf.json'))
        # Verify the exact bytes that will be published before inspecting the installer.
        subprocess.run([
            'cargo', 'run', '--quiet', '--locked', '--manifest-path', str(ROOT / 'desktop/src-tauri/Cargo.toml'),
            '--example', 'verify_update_artifact', '--', str(bundle), str(sig), str(config), release_version,
        ], check=True)
        bundled_manifest = json.loads(subprocess.check_output([extractor, 'e', '-so', str(bundle), 'runtime/RELEASE.json']))
        if bundled_manifest != manifest:
            raise SystemExit('Installer runtime manifest does not match the staged release.')

        prefix = f'OpenReverseLab-{release_version}/'
        with zipfile.ZipFile(staging / portable_name, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as dest:
            for name, raw in runtime_entries(source):
                dest.writestr(prefix + 'runtime/' + name, raw)
            dest.write(binary, prefix + 'OpenReverseLab.exe')
            dest.writestr(prefix + 'runtime/RELEASE.json', json.dumps(manifest, indent=2) + '\n')
        latest = {
            'version': release_version,
            'notes': notes.read_text(encoding='utf-8').strip(),
            'pub_date': datetime.now(timezone.utc).isoformat(),
            'platforms': {'windows-x86_64': {
                'signature': sig.read_text(encoding='utf-8').strip(),
                'url': f'https://github.com/LING71671/open-reverselab/releases/download/v{release_version}/{filename}',
            }},
        }
        (staging / 'latest.json').write_text(json.dumps(latest, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
        sums = []
        for name in artifacts:
            with (staging / name).open('rb') as stream:
                sums.append(f'{hashlib.file_digest(stream, "sha256").hexdigest()}  {name}\n')
        (staging / 'SHA256SUMS').write_text(''.join(sums), encoding='utf-8')
        install_artifacts(staging, [filename, sig.name, portable_name, 'SHA256SUMS', 'latest.json'])
    print(json.dumps({'version': release_version, 'commit': commit, 'artifacts': artifacts + ['SHA256SUMS']}, indent=2))


def install_artifacts(staging: Path, names: list[str]) -> None:
    # The lock is released by the OS even when a packaging process exits early.
    with (OUTPUT.parent / '.desktop-package.lock').open('a+b') as lock:
        lock.seek(0)
        try:
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise SystemExit('Another process is publishing desktop artifacts.') from exc
        replace_artifacts(staging, names)


def replace_artifacts(staging: Path, names: list[str]) -> None:
    # Preserve unrelated releases. Replace the discovery manifest after its assets.
    OUTPUT.mkdir(parents=True, exist_ok=True)
    backup = staging / 'previous'
    backup.mkdir()
    installed = []
    try:
        for name in names:
            destination = OUTPUT / name
            if destination.exists():
                shutil.copy2(destination, backup / name)
            (staging / name).replace(destination)
            installed.append(name)
    except OSError:
        for name in reversed(installed):
            if (backup / name).exists():
                (backup / name).replace(OUTPUT / name)
            else:
                (OUTPUT / name).unlink()
        raise


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('stage')
    pack = commands.add_parser('package')
    pack.add_argument('--installer', required=True, type=Path)
    pack.add_argument('--notes', required=True, type=Path)
    args = parser.parse_args()
    stage() if args.command == 'stage' else package(args.installer, args.notes)


if __name__ == '__main__':
    main()
