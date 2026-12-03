"""Workspace isolation, import integrity, and persistence tests with synthetic data."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

MODULE = Path(__file__).resolve().parents[1] / 'scripts/misc/desktop_workspace.py'
spec = importlib.util.spec_from_file_location('desktop_workspace', MODULE)
workspace = importlib.util.module_from_spec(spec)
spec.loader.exec_module(workspace)

@pytest.fixture
def roots(tmp_path, monkeypatch):
    monkeypatch.setenv('REVERSELAB_DATA_DIR', str(tmp_path / 'data'))
    a = workspace.dispatch({'action': 'create', 'root': str(tmp_path / 'one')})
    b = workspace.dispatch({'action': 'create', 'root': str(tmp_path / 'two')})
    return a, b

def test_default_is_stable_and_open_does_not_initialize_arbitrary_folders(tmp_path, monkeypatch):
    monkeypatch.setenv('REVERSELAB_DATA_DIR', str(tmp_path / 'data'))
    a = workspace.dispatch({'action': 'default'})
    b = workspace.dispatch({'action': 'default'})
    assert a['id'] == b['id']
    with pytest.raises(FileNotFoundError):
        workspace.dispatch({'action': 'open', 'root': str(tmp_path / 'unknown')})
    assert not (tmp_path / 'unknown').exists()

def test_goal_and_report_storage_stays_with_its_workspace(roots):
    a, b = roots
    snapshot = {'sessions': [{'id': 'goal-a', 'track': 'red'}], 'records': {'goal-a': {'messages': []}}}
    workspace.dispatch({'action': 'save', 'root': a['root'], 'snapshot': snapshot})
    assert workspace.dispatch({'action': 'load', 'root': a['root']}) == snapshot
    assert workspace.dispatch({'action': 'load', 'root': b['root']}) is None
    for root in (a['root'], b['root']):
        result = workspace.dispatch({'action': 'report', 'root': root, 'report': {'goalId': 'goal-a:red', 'summary': root, 'track': 'red', 'script': 'print(1)', 'goalVerification': {'status': 'in_progress'}}})
        assert Path(result['report_path']).is_relative_to(Path(root))
        assert 'in_progress' in Path(result['report_path']).read_text()


@pytest.mark.parametrize(("status", "label"), [
    ("verified", "Verified"), ("failed", "Failed"), ("in_progress", "Not verified"),
    (None, "No verification result recorded"),
])
def test_report_distinguishes_recorded_verification_from_agent_output(roots, status, label):
    report = {"goalId": "fixture", "summary": "## Conclusion\n\nProposed count: 3"}
    if status is not None:
        report["goalVerification"] = {"status": status}
    saved = workspace.dispatch({"action": "report", "root": roots[0]["root"], "report": report})
    text = Path(saved["report_path"]).read_text(encoding="utf-8")
    assert text.startswith("# Goal Report\n\n## Goal verification\n\n" + label + "\n")
    assert "## Agent output\n\n> ## Conclusion\n> \n> Proposed count: 3" in text
    assert "## Verification details" in text

def test_import_keeps_original_and_working_copy_independent(roots, tmp_path):
    source = tmp_path / 'fixture.txt'
    source.write_text('synthetic specimen')
    record = workspace.dispatch({'action': 'import', 'root': roots[0]['root'], 'source': str(source)})
    target = Path(record['target'])
    assert target.read_text() == source.read_text()
    original = target.parent.parent / 'original' / source.name
    target.write_text('analysis changes')
    assert original.read_text() == source.read_text() == 'synthetic specimen'
    assert len(record['sha256']) == 64
    assert workspace.dispatch({'action': 'samples', 'root': roots[1]['root']}) == []

def test_directory_import_and_no_self_import(roots, tmp_path):
    source = tmp_path / 'source'
    source.mkdir()
    (source / 'a.txt').write_text('a')
    (source / 'b.txt').write_text('b')
    record = workspace.dispatch({'action': 'import', 'root': roots[0]['root'], 'source': str(source)})
    assert Path(record['target']).is_dir()
    assert len(record['files']) == 2
    with pytest.raises(ValueError, match='itself'):
        workspace.dispatch({'action': 'import', 'root': roots[0]['root'], 'source': roots[0]['root']})

def test_report_identifier_cannot_escape_workspace(roots):
    with pytest.raises(ValueError):
        workspace.dispatch({'action': 'report', 'root': roots[0]['root'], 'report': {'goalId': '../outside'}})

def test_open_rejects_invalid_manifest(roots):
    root = Path(roots[0]['root'])
    (root / '.reverselab/workspace.json').write_text(json.dumps({'version': 999, 'id': 'bogus'}))
    with pytest.raises(ValueError, match='format'):
        workspace.dispatch({'action': 'open', 'root': str(root)})


def test_default_identity_uses_the_configured_root_even_when_names_match(tmp_path, monkeypatch):
    monkeypatch.setenv('REVERSELAB_DATA_DIR', str(tmp_path / 'data'))
    monkeypatch.setenv('REVERSELAB_WORKSPACE_DIR', str(tmp_path / 'configured'))
    default = workspace.dispatch({'action': 'default'})
    other = workspace.dispatch({'action': 'create', 'root': str(tmp_path / 'other'), 'name': default['name']})
    assert default['isDefault'] and not other['isDefault']
    assert workspace.dispatch({'action': 'open', 'root': default['root']})['isDefault']


def test_workspace_cli_reads_utf8_json_regardless_of_console_encoding(tmp_path):
    request = {'action': 'create', 'root': str(tmp_path / '测试'), 'name': '验证 🧪'}
    response = subprocess.run(
        [sys.executable, str(MODULE)], input=json.dumps(request, ensure_ascii=False).encode('utf-8'),
        env={**os.environ, 'REVERSELAB_DATA_DIR': str(tmp_path / 'data'), 'PYTHONIOENCODING': 'ascii'},
        capture_output=True, check=True,
    )
    assert json.loads(response.stdout)['name'] == request['name']


def test_unreadable_snapshot_shape_is_not_treated_as_empty_history(roots):
    history = Path(roots[0]['root']) / '.reverselab/goals.json'
    history.write_text('{"records": {"goal": {}}}', encoding='utf-8')
    with pytest.raises(ValueError, match='Invalid goal snapshot'):
        workspace.dispatch({'action': 'load', 'root': roots[0]['root']})
    assert json.loads(history.read_text()) == {'records': {'goal': {}}}


@pytest.mark.parametrize('record', [{'messages': {}}, {'steps': [None]}, {'messages': [{'toolCalls': {}}]}, {'progress': {}}])
def test_malformed_goal_records_preserve_the_previous_snapshot(roots, record):
    root = roots[0]['root']
    history = Path(root) / '.reverselab/goals.json'
    snapshot = {'sessions': [{'id': 'x', 'track': 'blue'}], 'records': {'x': {}}}
    workspace.dispatch({'action': 'save', 'root': root, 'snapshot': snapshot})
    previous = history.read_bytes()
    snapshot['records']['x'] = record
    with pytest.raises(ValueError, match='Invalid goal snapshot'):
        workspace.dispatch({'action': 'save', 'root': root, 'snapshot': snapshot})
    assert history.read_bytes() == previous
    damaged = json.dumps(snapshot).encode('utf-8')
    history.write_bytes(damaged)
    with pytest.raises(ValueError, match='Invalid goal snapshot'):
        workspace.dispatch({'action': 'load', 'root': root})
    assert history.read_bytes() == damaged


@pytest.mark.parametrize('leaf', ['analysis.md', 'observation.py', 'sample.json'])
def test_artifact_and_sample_operations_reject_linked_files(roots, tmp_path, leaf):
    root = Path(roots[0]['root'])
    external = tmp_path / 'external.json'
    external.write_text('{"fixture": true}', encoding='utf-8')
    if leaf == 'sample.json':
        parent = root / '.reverselab/samples/fixture'
        request = {'action': 'samples', 'root': str(root)}
    else:
        parent = root / '.reverselab' / ('reports' if leaf == 'analysis.md' else 'exports') / 'goal' / 'blue-1'
        request = {'action': 'report', 'root': str(root), 'report': {'goalId': 'goal'}}
    parent.mkdir(parents=True)
    try:
        (parent / leaf).symlink_to(external)
    except OSError as error:
        pytest.skip(f'Symlinks unavailable: {error}')
    with pytest.raises(ValueError, match='links'):
        workspace.dispatch(request)
    assert external.read_text(encoding='utf-8') == '{"fixture": true}'
