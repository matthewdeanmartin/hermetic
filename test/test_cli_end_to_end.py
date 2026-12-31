"""Run the real CLI in real processes, in both execution modes."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from hermetic.resolver import _script_shebang, resolve, shebang_args
from hermetic.runner import _interpreter_options

CONNECT = "import socket; socket.create_connection(('192.0.2.1', 80), 1)"
SWALLOW = f"try:\n  {CONNECT}\nexcept Exception: print('carried on')"


@pytest.fixture
def cli(tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setenv("TEMP", str(tmp_path))
    monkeypatch.setenv("TMP", str(tmp_path))
    monkeypatch.setenv("PYTHONPATH", str(tmp_path))

    def run(*args):
        done = subprocess.run(
            [sys.executable, "-m", "hermetic", *args],
            capture_output=True,
            text=True,
            timeout=60,
        )
        leftovers = [
            p for p in tmp_path.iterdir() if p.name.startswith("hermetic_site")
        ]
        assert not leftovers
        return done

    return run


def test_uncaught_violation_exits_2(cli):
    done = cli("--no-network", "--", sys.executable, "-c", CONNECT)
    assert done.returncode == 2
    assert "192.0.2.1" in done.stderr


def test_swallowed_violation_exits_2_without_losing_output(cli, tmp_path):
    out = tmp_path / "out.txt"
    code = f"f = open({str(out)!r}, 'w'); f.write('kept')\n{SWALLOW}"
    done = cli("--no-network", "--", sys.executable, "-c", code)
    assert done.returncode == 2
    assert "carried on" in done.stdout
    assert out.read_text() == "kept"


def test_lenient_keeps_the_targets_status(cli):
    code = SWALLOW + "\nimport sys; sys.exit(5)"
    done = cli("--no-network", "--lenient", "--", sys.executable, "-c", code)
    assert done.returncode == 5


@pytest.mark.parametrize("option", ["-I", "-E", "-S", "-BE"])
def test_options_that_skip_the_guards_are_refused(cli, option):
    done = cli("--no-network", "--", sys.executable, option, "-c", "print('ran')")
    assert done.returncode == 1
    assert "ran\n" not in done.stdout
    assert "refusing" in done.stderr


def test_version_still_works(cli):
    done = cli("--no-network", "--", sys.executable, "--version")
    assert done.returncode == 0


def test_guard_failure_stops_the_target(tmp_path):
    from hermetic.bootstrap import write_sitecustomize

    site_dir = write_sitecustomize({"no_such_flag": True})
    try:
        done = subprocess.run(
            [sys.executable, "-c", "print('ran')"],
            env={**os.environ, "PYTHONPATH": site_dir},
            capture_output=True,
            text=True,
        )
    finally:
        shutil.rmtree(site_dir, ignore_errors=True)
    assert done.returncode == 1
    assert done.stdout == ""
    assert "could not install guards" in done.stderr


def test_block_all_runs_a_plain_program(cli):
    done = cli("--profile", "block-all", "--", sys.executable, "-c", "print(1)")
    assert (done.returncode, done.stdout.strip(), done.stderr) == (0, "1", "")


def test_script_outside_the_read_root_still_starts(cli, tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    script = tmp_path / "script.py"
    script.write_text("import json; print('ok')")
    done = cli(f"--fs-readonly={root}", "--", sys.executable, str(script))
    assert (done.returncode, done.stdout.strip()) == (0, "ok")


def test_children_get_the_original_pythonpath(cli, tmp_path):
    code = "import os; print(os.environ['PYTHONPATH'])"
    done = cli("--no-network", "--", sys.executable, "-c", code)
    assert done.stdout.strip() == str(tmp_path)


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ("return 'fatal'", 1),
        ("return None", 0),
        ("return 3", 3),
        (SWALLOW.replace("\n", "\n    "), 2),
        (
            "import hermetic\n    with hermetic.hermetic_blocker(): pass\n    "
            + CONNECT,
            2,
        ),
    ],
)
def test_inprocess_exit_status(cli, tmp_path, body, status):
    (tmp_path / "hermetic_probe.py").write_text(f"def main():\n    {body}\n")
    assert cli("--no-network", "--", "hermetic_probe:main").returncode == status


def test_module_runs_inprocess_without_code_exec(cli):
    done = cli("--no-code-exec", "--", "json.tool", "--help")
    assert done.returncode == 0


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (["-c", "x", "-I"], ("", False)),
        (["script.py", "-S"], ("", False)),
        (["-W", "ignore", "-I", "x.py"], ("I", False)),
        (["-Wignore", "x.py"], ("", False)),
        (["-X", "dev", "-sE", "-m", "x"], ("E", False)),
        (["-VV"], ("", True)),
        (["-V:3.13", "-I", "x.py"], ("I", False)),
    ],
)
def test_interpreter_options(args, expected):
    assert _interpreter_options(args) == expected


def test_shebang_through_env(tmp_path):
    script = tmp_path / "tool"
    script.write_text("#!/usr/bin/env -S python-hermetic-test -E\n")
    assert _script_shebang(str(script)) == "python-hermetic-test"
    assert shebang_args(str(script)) == ["-E"]


def test_windows_path_is_not_a_module_attr():
    assert resolve(r"C:\Python\python.exe").module != "C"
