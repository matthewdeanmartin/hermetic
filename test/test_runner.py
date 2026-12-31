# tests/test_runner.py

from hermetic.profiles import GuardConfig
from hermetic.runner import config_to_flags, run


def test_config_to_flags(default_guard_config):
    cfg = GuardConfig(
        no_network=True,
        allow_domains=["example.com"],
        trace=True,
        sealed=True,
    )
    flags = config_to_flags(cfg)
    assert flags == {
        "no_network": True,
        "no_subprocess": False,
        "fs_readonly": False,
        "fs_root": None,
        "no_environment": False,
        "no_code_exec": False,
        "no_interpreter_mutation": False,
        "block_native": False,
        "allow_localhost": False,
        "allow_domains": ["example.com"],
        "deny_imports": [],
        "trace": True,
        "sealed": True,
        "lenient": False,
    }


def test_run_inprocess(mocker):
    # Mock invoke_inprocess to avoid actual module execution
    mocker.patch("hermetic.runner.invoke_inprocess", return_value=0)
    cfg = GuardConfig(no_network=True)
    exit_code = run("mymodule", ["mymodule", "--arg"], cfg)
    assert exit_code == 0


def test_run_inprocess_passes_no_code_exec_to_import_guard(mocker):
    """CLI-style in-process runs must activate serialization import denial."""
    mocker.patch("hermetic.runner.resolve")
    mocker.patch("hermetic.runner.invoke_inprocess", return_value=0)
    install_all = mocker.patch("hermetic.blocker.install_all")
    mocker.patch("hermetic.blocker.uninstall_all")

    cfg = GuardConfig(no_code_exec=True)
    assert run("mymodule", ["mymodule"], cfg) == 0

    imports = install_all.call_args.kwargs["imports"]
    assert imports["block_pickle"] is True
