"""Where the plugin's directory is (req-grype-data-directory): core's accessor, and nothing else."""

from pathlib import Path

import pytest

from tap_plugin.grype.home import SLUG, resolve_home

from tap_plugins import PluginDataDirectoryError
from tap_plugins.manifest import load_manifest

PACKAGE = Path(__file__).resolve().parents[1]


class TestResolveHome:
    def test_it_is_the_directory_core_provisioned_under_its_root(self, data_home, settings) -> None:
        assert resolve_home() == data_home == (Path(settings.TAP_PLUGIN_DATA_ROOT) / SLUG).resolve()
        first, second = resolve_home(), resolve_home()
        assert first == second  # one canonical spelling, every time

    def test_the_retired_environment_variable_is_ignored(self, data_home, monkeypatch, tmp_path) -> None:
        monkeypatch.setenv("GRYPE_TAP_HOME", str(tmp_path / "elsewhere"))
        assert resolve_home() == data_home
        assert not (tmp_path / "elsewhere").exists()

    def test_a_directory_core_has_not_provisioned_is_refused_and_not_created(self, data_home) -> None:
        data_home.rmdir()
        with pytest.raises(PluginDataDirectoryError, match="has not been provisioned"):
            resolve_home()
        assert not data_home.exists()

    def test_state_is_refused_where_no_volume_is_enabled(self, data_home, settings) -> None:
        settings.TAP_PLUGIN_DATA_ROOT = ""
        with pytest.raises(PluginDataDirectoryError, match="TAP_PLUGIN_DATA_ROOT is unset"):
            resolve_home()


class TestTheDeclaration:
    def test_the_manifest_declares_a_state_directory_it_runs_programs_from(self) -> None:
        declared = load_manifest(PACKAGE).data_directory
        assert declared is not None
        assert declared.durability == "state" and declared.executes is True
        assert declared.max_bytes == 16 * 1024**3 and declared.purpose

    def test_no_module_reads_an_environment_variable_or_builds_a_default_for_the_directory(self) -> None:
        source = (PACKAGE / "home.py").read_text(encoding="utf-8")
        assert "os.environ" not in source and "getenv" not in source
        assert "Path.home" not in source and "TAP_PLUGIN_DATA_ROOT" not in source
        for module in PACKAGE.rglob("*.py"):
            if "tests" not in module.parts:
                assert "GRYPE_TAP_HOME" not in module.read_text(encoding="utf-8"), module
