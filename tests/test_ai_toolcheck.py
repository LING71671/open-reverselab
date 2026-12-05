from __future__ import annotations

import sys
from io import StringIO
from pathlib import Path

import pytest

from conftest import load_script_module


ai_toolcheck = load_script_module("scripts/misc/ai_toolcheck.py", "ai_toolcheck_test")
ai_tool = load_script_module("scripts/misc/ai_tool.py", "ai_tool_test")


def test_sanitize_payload_removes_machine_paths(monkeypatch, tmp_path):
    private_root = r"E:\ReverseLab"
    monkeypatch.setenv("REVERSELAB_PRIVATE_ROOTS", private_root)
    report = tmp_path / "reports" / "misc" / "toolcheck.json"
    report.parent.mkdir(parents=True)
    report.write_text("{}", encoding="utf-8")

    payload = {
        "registry": str(report),
        "results": [
            {
                "path": "C:" + r"\Users\alice\.cursor\secret.txt",
                "detail": rf"created under {private_root}\reports\misc",
            }
        ],
    }

    sanitized = ai_toolcheck.sanitize_payload(payload, tmp_path)

    assert sanitized["registry"] == "reports/misc/toolcheck.json"
    assert "<user>" in sanitized["results"][0]["path"]
    assert "<private-root>" in sanitized["results"][0]["detail"]


@pytest.mark.parametrize("expectations", [{}, {"expected_exit_codes": [1]}])
def test_allow_nonzero_command_is_warning_not_failure(expectations):
    result = ai_toolcheck.check_command(
        {"command": sys.executable, "args": ["-c", "import sys; print('allowed'); sys.exit(2)"]},
        {
            "type": "command",
            "timeout_ms": 5000,
            "allow_nonzero": True,
            "output_contains": "allowed",
            **expectations,
        },
    )

    assert result["status"] == "FOUND_WITH_WARN"
    assert "exit=2 (nonzero allowed)" in result["detail"]


@pytest.mark.parametrize(
    ("exit_code", "expectations", "status"),
    [
        (0, {}, "FOUND"),
        (2, {}, "FAIL"),
        (0, {"allow_nonzero": True}, "FOUND"),
        (2, {"expected_exit_codes": [2]}, "FOUND"),
        (2, {"expected_exit_codes": [0, 2]}, "FOUND"),
        (2, {"expected_exit_codes": [2], "allow_nonzero": True}, "FOUND"),
        (1, {"expected_exit_codes": [2]}, "FAIL"),
        (0, {"expected_exit_codes": [2]}, "FAIL"),
        (0, {"expected_exit_codes": [2], "allow_nonzero": True}, "FAIL"),
    ],
)
def test_command_expected_exit_codes_preserve_default_policy(exit_code, expectations, status):
    result = ai_toolcheck.check_command(
        {"command": sys.executable, "args": ["-c", f"raise SystemExit({exit_code})"]},
        {"type": "command", "timeout_ms": 5000, **expectations},
    )

    assert result["status"] == status
    assert f"exit={exit_code}" in result["detail"]
    assert "nonzero allowed" not in result["detail"]


@pytest.mark.parametrize(
    ("exit_code", "expectations"),
    [(0, {}), (2, {"expected_exit_codes": [2]}), (2, {"allow_nonzero": True})],
)
@pytest.mark.parametrize(
    ("markers", "detail"),
    [
        ({"output_contains": "missing banner"}, "expected output missing: missing banner"),
        (
            {"output_contains": "probe ready", "output_not_contains": "engine failed"},
            "rejected output found: engine failed",
        ),
    ],
)
def test_command_output_requirements_cannot_be_bypassed(exit_code, expectations, markers, detail):
    result = ai_toolcheck.check_command(
        {
            "command": sys.executable,
            "args": [
                "-c",
                "import sys; print('probe ready', flush=True); "
                f"print('engine failed', file=sys.stderr); sys.exit({exit_code})",
            ],
        },
        {"type": "command", "timeout_ms": 5000, **expectations, **markers},
    )

    assert result["status"] == "FAIL"
    assert detail in result["detail"]
    assert f"exit={exit_code}" in result["detail"]


@pytest.mark.parametrize(
    ("marker_field", "status"),
    [("output_contains", "FOUND"), ("output_not_contains", "FAIL")],
)
def test_command_normalizes_multiline_markers_and_merged_output(marker_field, status):
    result = ai_toolcheck.check_command(
        {
            "command": sys.executable,
            "args": [
                "-c",
                r"import sys; sys.stdout.write('probe\r\n\t ready\n'); sys.stdout.flush(); "
                r"sys.stderr.write('v1.0\r\n')",
            ],
        },
        {
            "type": "command",
            "timeout_ms": 5000,
            marker_field: " \tprobe \r\n  ready\n\t v1.0 \r\n",
        },
    )

    assert result["status"] == status
    assert "probe ready v1.0" in result["detail"]
    if status == "FAIL":
        assert "rejected output found: probe ready v1.0" in result["detail"]


@pytest.mark.parametrize("probe_args", [None, [], ["--version"]])
def test_command_probe_args_override_tool_args_including_empty(monkeypatch, probe_args):
    tool_args = ["--tool-default"]
    launches = []

    class CompletedProbe:
        def wait(self, timeout):
            assert timeout == 5.0
            return 0

    def fake_popen(argv, **kwargs):
        launches.append(argv)
        assert kwargs["stdin"] == ai_toolcheck.subprocess.DEVNULL
        assert kwargs["stderr"] == ai_toolcheck.subprocess.STDOUT
        assert kwargs["shell"] is False
        kwargs["stdout"].write("probe ready\n")
        return CompletedProbe()

    monkeypatch.setattr(ai_toolcheck.subprocess, "Popen", fake_popen)
    probe = {"type": "command", "timeout_ms": 5000, "output_contains": "probe ready"}
    if probe_args is not None:
        probe["args"] = probe_args

    result = ai_toolcheck.check_command({"command": sys.executable, "args": tool_args}, probe)

    expected_args = tool_args if probe_args is None else probe_args
    assert launches == [[str(Path(sys.executable)), *expected_args]]
    assert result["status"] == "FOUND"
    assert tool_args == ["--tool-default"]


@pytest.mark.parametrize("prefix_size", [0, 65530, 65534])
@pytest.mark.parametrize(
    ("rejected", "mismatch"),
    [("", ""), (" \tbroken\r\n install\n", "rejected output found: broken install")],
)
def test_probe_output_normalizes_markers_across_chunks_and_bounds_diagnostics(prefix_size, rejected, mismatch):
    sink = StringIO("x" * prefix_size + "probe\r\n\t ready\nbroken\r\n install\n" + "z" * 70000)

    output, actual_mismatch = ai_toolcheck._probe_output(sink, " \tprobe\r\n ready\n", rejected)

    assert actual_mismatch == mismatch
    assert output == "z" * 1497 + "..."


def test_optional_tool_policy_skips_missing_by_default_but_fails_in_strict_mode():
    tools = [{"id": "misc.wabt", "optional": True}]
    default_result = {"status": "MISSING", "detail": "not found"}
    strict_result = {"status": "MISSING", "detail": "not found"}

    ai_toolcheck.apply_optional_policy(tools, [default_result], strict=False)
    ai_toolcheck.apply_optional_policy(tools, [strict_result], strict=True)

    assert default_result["status"] == "SKIPPED"
    assert strict_result["status"] == "MISSING"


def test_render_md_includes_board_summary():
    payload = {
        "time": "2026-01-01T00:00:00+00:00",
        "registry": "tools/ai-tool-registry.json",
        "overall": "PASS",
        "found": 2,
        "warn": 1,
        "bad": 0,
        "boards": {"misc": {"FOUND": 1, "FOUND_WITH_WARN": 1}},
        "results": [
            {
                "status": "FOUND_WITH_WARN",
                "board": "misc",
                "id": "misc.proxy_test",
                "launch_mode": "cli",
                "ai_callable": True,
                "detail": "exit=1 (nonzero allowed)",
                "path": "python",
            }
        ],
    }

    markdown = ai_toolcheck.render_md(payload)

    assert "## Board Summary" in markdown
    assert "FOUND_WITH_WARN" in markdown
    assert "| misc | 1 | 1 |" in markdown


def test_backslash_file_probe_is_normalized(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_toolcheck, "ROOT", tmp_path)
    target = tmp_path / "tools" / "bin" / "ai_tool.bat"
    target.parent.mkdir(parents=True)
    target.write_text("@echo off\n", encoding="utf-8")

    result = ai_toolcheck.check_file({}, {"path": "tools\\bin\\ai_tool.bat"})

    assert result["status"] == "FOUND"
    assert Path(result["path"]) == target


def test_windows_wrapper_command_uses_posix_sibling_on_unix(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_toolcheck, "ROOT", tmp_path)
    wrapper = tmp_path / "tools" / "bin" / "sample_tool"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_text("#!/usr/bin/env sh\necho wrapper\n", encoding="utf-8")

    argv = ai_toolcheck.command_argv("tools\\bin\\sample_tool.bat", ["--version"])

    if sys.platform.startswith("win"):
        assert argv[:2] == [ai_toolcheck.os.environ.get("COMSPEC", "cmd.exe"), "/c"]
    else:
        assert argv[-2:] == [str(wrapper), "--version"] or argv[-3:] == [
            ai_toolcheck.os.environ.get("SHELL", "sh"),
            str(wrapper),
            "--version",
        ]


def test_platform_limited_tool_is_skipped_on_other_platform(monkeypatch):
    monkeypatch.setattr(ai_toolcheck, "current_platform", lambda: "linux")

    result = ai_toolcheck.check_tool(
        {
            "id": "windows.procmon",
            "board": "windows",
            "name": "Procmon",
            "platforms": ["windows"],
            "launch_mode": "gui",
            "command": "tools\\windows\\ProcessMonitor\\Procmon64.exe",
            "safe_probe": {"type": "file", "path": "tools\\windows\\ProcessMonitor\\Procmon64.exe"},
        }
    )

    assert result["status"] == "SKIPPED"
    assert "not supported on linux" in result["detail"]


def test_ai_tool_cmd_for_uses_posix_sibling_on_unix(monkeypatch, tmp_path):
    monkeypatch.setattr(ai_tool, "ROOT", tmp_path)
    wrapper = tmp_path / "tools" / "bin" / "ai_tool"
    wrapper.parent.mkdir(parents=True)
    wrapper.write_text("#!/usr/bin/env sh\necho ok\n", encoding="utf-8")

    argv = ai_tool.cmd_for({"command": "tools\\bin\\ai_tool.bat"}, ["list"])

    if sys.platform.startswith("win"):
        assert argv[:2] == [ai_tool.os.environ.get("COMSPEC", "cmd.exe"), "/c"]
    else:
        assert str(wrapper) in argv
