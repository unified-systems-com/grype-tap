"""The database refresh collector and its schedule (req-grype-database-1, req-grype-database-5 in part).

``install`` and ``database.refresh`` are replaced, so no network, no Grype binary and no database are involved: what
is under test is the collector's own orchestration, the order it does things in, and what it records.
"""

from __future__ import annotations

import json
import tomllib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tap_plugin.grype import database
from tap_plugin.grype.binary_pin import PinError
from tap_plugin.grype.collectors import refresh as mod
from tap_plugin.grype.installer import InstallError

from tap_cares.run_context import CollectionContext, RunContext
from tap_cares.tests.fakes import fake_config

PACKAGE = Path(mod.__file__).parent.parent
BINARY = Path("/var/lib/tap/plugin-data/grype/bin/grype-v0.120.1")


def status(built: datetime) -> database.DbStatus:
    return database.DbStatus(schema_version="v6.1.10", built=built, source="https://grype.anchore.io/")


class Harness:
    """One collector and the run context core would hand it (req-tap-cares-run-report): run it, read the report.

    The context has no run row behind it (``run=None``, tap#1737), so core would refuse it scratch; the autouse
    ``run_scratch`` fixture stands in for a run's ``scratch_env()``. ``test_collector.py`` runs through
    ``run_collection``, where the scratch is core's own.
    """

    def __init__(self) -> None:
        self.collector = mod.GrypeDatabaseRefreshCollector(fake_config())
        self.ctx = CollectionContext(
            self.collector.config,
            collector_class=mod.GrypeDatabaseRefreshCollector,
            registry_key="grype:database_refresh",
            run=None,
        )

    def run(self) -> None:
        self.collector.run(self.ctx)

    @property
    def summary(self) -> str:
        return self.ctx.report.summary


def make() -> Harness:
    return Harness()


@pytest.fixture
def home(data_home: Path) -> Path:
    return data_home


@pytest.fixture(autouse=True)
def run_scratch(tmp_path: Path, monkeypatch) -> dict[str, str]:
    """What core's ``ctx.scratch_env()`` gives a run, built by core's own ``scratch_env`` over a temporary run directory."""
    from tap_plugins.datadir import scratch_env

    path = tmp_path / "run-scratch"
    path.mkdir(mode=0o700)
    env = scratch_env(path)
    monkeypatch.setattr(CollectionContext, "scratch_env", lambda self: dict(env))
    return env


@pytest.fixture
def handed() -> dict:
    """What the collector handed ``database.refresh`` besides the home, settings and binary."""
    return {}


@pytest.fixture
def calls(monkeypatch, handed) -> list[str]:
    """Replace the two outside effects; record the order they were reached in, and what the refresh was handed."""
    seen: list[str] = []
    fresh = datetime.now(UTC) - timedelta(hours=6)

    def fake_install(home, pin, *, platform):
        seen.append("install")
        return BINARY

    def fake_refresh(home, settings, binary, *, run_env, stage):
        seen.append("refresh")
        handed.update({"run_env": run_env, "stage": stage})
        return database.RefreshResult(outcome="installed", status=status(fresh))

    monkeypatch.setattr(mod, "install", fake_install)
    monkeypatch.setattr(mod.database, "refresh", fake_refresh)
    return seen


def codes(instance: Harness, level: str) -> list[str]:
    return [entry["message_code"] for entry in instance.ctx.report.entries(level)]


class TestRun:
    def test_it_places_the_binary_then_refreshes_and_lands_no_batch(self, home, calls) -> None:
        instance = make()
        instance.run()
        assert calls == ["install", "refresh"]
        assert instance.ctx.produced_batches == [] and instance.ctx.surfaces_declared is True
        assert instance.ctx.report.declared == "none"
        assert codes(instance, "info") == ["RUN_STARTED", "RUN_FINISHED"]
        assert instance.summary.startswith("Database installed: v6.1.10@")
        assert (home / "settings.json").exists()  # the operator's defaults are written once, never over a choice

    def test_an_existing_settings_file_is_not_overwritten(self, home, calls) -> None:
        (home / "settings.json").write_text('{"database_max_age_days": 7, "database_mirror": null}')
        make().run()
        assert json.loads((home / "settings.json").read_text())["database_max_age_days"] == 7

    def test_a_current_database_older_than_the_limit_is_a_warning_not_a_failure(self, home, monkeypatch, calls) -> None:
        old = datetime.now(UTC) - timedelta(days=9)
        monkeypatch.setattr(
            mod.database, "refresh", lambda *a, **k: database.RefreshResult(outcome="current", status=status(old))
        )
        instance = make()
        instance.run()
        assert "DATABASE_STALE" in codes(instance, "warn") and codes(instance, "error") == []
        assert "db-stale" in instance.summary

    def test_a_refresh_warning_is_carried_to_the_job(self, home, monkeypatch, calls) -> None:
        fresh = datetime.now(UTC)
        monkeypatch.setattr(
            mod.database,
            "refresh",
            lambda *a, **k: database.RefreshResult("installed", status(fresh), warnings=("could not prune old builds: x",)),
        )
        instance = make()
        instance.run()
        assert codes(instance, "warn") == ["REFRESH_WARNING"]

    def test_grype_runs_with_the_run_scratch_environment(self, home, calls, handed, run_scratch) -> None:
        make().run()
        assert handed["run_env"] == run_scratch  # the run's ctx.scratch_env(), not the database directory
        assert all(not value.startswith(str(home)) for value in handed["run_env"].values())
        # The stage is core's, inside the plugin's data directory, and is entered by the refresh itself.
        with handed["stage"]() as staging:
            assert staging.parent == home / ".tap-staging"
        assert [p for p in (home / ".tap-staging").iterdir()] == []

    def test_a_superseded_binary_is_pruned_after_the_install(self, home, monkeypatch, calls) -> None:
        bin_dir = home / "bin"
        bin_dir.mkdir()
        (bin_dir / "grype-v9.9.8").write_bytes(b"old")
        current = bin_dir / "grype-v9.9.9"

        def install_new(_home, pin, *, platform):
            calls.append("install")
            current.write_bytes(b"new")
            current.chmod(0o755)
            database.repoint(bin_dir / "grype", current.name)
            return current

        monkeypatch.setattr(mod, "install", install_new)
        instance = make()
        instance.run()
        assert sorted(p.name for p in bin_dir.iterdir()) == ["grype", "grype-v9.9.9"]
        assert codes(instance, "warn") == [] and calls == ["install", "refresh"]

    def test_a_scan_holding_the_database_defers_the_prune(self, home, monkeypatch, calls) -> None:
        bin_dir = home / "bin"
        bin_dir.mkdir()
        old = bin_dir / "grype-v9.9.8"
        old.write_bytes(b"old")
        current = bin_dir / "grype-v9.9.9"
        current.write_bytes(b"new")
        database.repoint(bin_dir / "grype", current.name)
        monkeypatch.setattr(mod, "install", lambda _home, pin, *, platform: calls.append("install") or current)
        instance = make()
        with database.lock(home, exclusive=False):  # a scan attempt is running the binary it resolved at its start
            instance.run()
        assert old.exists(), "never removed while a scan holds the database"
        assert codes(instance, "warn") == ["BINARY_PRUNE_DEFERRED"] and calls == ["install", "refresh"]

    def test_a_prune_failure_is_a_warning_not_a_failed_refresh(self, home, monkeypatch, calls) -> None:
        def cannot(_home, _binary):
            raise PermissionError("read-only bin")

        monkeypatch.setattr(mod, "prune_superseded", cannot)
        instance = make()
        instance.run()
        assert calls == ["install", "refresh"]
        assert codes(instance, "warn") == ["BINARY_PRUNE_FAILED"] and codes(instance, "error") == []


class TestFailures:
    def test_invalid_settings_fetch_nothing(self, home, calls) -> None:
        (home / "settings.json").write_text('{"nope": 1}')
        instance = make()
        with pytest.raises(mod.GrypeRefreshError):
            instance.run()
        assert calls == [] and codes(instance, "error") == ["SETTINGS_INVALID"]
        assert instance.summary.startswith("settings.json is not usable")

    def test_an_unwritable_home_fetches_nothing(self, home, monkeypatch, calls) -> None:
        def read_only(_home):
            raise OSError(30, "Read-only file system")

        monkeypatch.setattr(mod, "write_default_settings", read_only)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError):
            instance.run()
        assert calls == [] and codes(instance, "error") == ["HOME_UNWRITABLE"]

    def test_a_run_with_no_scratch_fetches_nothing(self, home, monkeypatch, calls) -> None:
        # Core's own scratch_env, on a context with no run behind it: core refuses it scratch (ScratchUnavailable).
        monkeypatch.setattr(CollectionContext, "scratch_env", RunContext.scratch_env)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError) as exc:
            instance.run()
        assert calls == [] and codes(instance, "error") == ["SCRATCH_UNAVAILABLE"]
        assert "scratch" in str(exc.value)
        assert not (home / "bin").exists()

    def test_a_directory_core_has_not_provisioned_fetches_nothing(self, home, calls) -> None:
        home.rmdir()  # the volume is there; this plugin's directory is not (req-grype-data-directory-3)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError) as exc:
            instance.run()
        assert calls == [] and codes(instance, "error") == ["HOME_UNWRITABLE"]
        assert "has not been provisioned" in str(exc.value)
        assert not home.exists()  # the collector does not create what core provisions

    @pytest.mark.parametrize("error", [InstallError("sha256 differs"), PinError("bad pin"), OSError("disk full")])
    def test_a_binary_that_cannot_be_placed_stops_before_the_database(self, home, monkeypatch, calls, error) -> None:
        def broken(*a, **k):
            raise error

        monkeypatch.setattr(mod, "install", broken)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError):
            instance.run()
        assert calls == [] and codes(instance, "error") == ["BINARY_INSTALL_FAILED"]
        assert str(error) in instance.summary

    def test_a_scan_holding_the_database_is_reported_as_blocked(self, home, monkeypatch, calls) -> None:
        def busy(*a, **k):
            raise database.Busy("a scan holds the database")

        monkeypatch.setattr(mod.database, "refresh", busy)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError):
            instance.run()
        assert codes(instance, "error") == ["REFRESH_BLOCKED"]

    def test_a_failed_refresh_says_the_installed_database_is_untouched(self, home, monkeypatch, calls) -> None:
        def failed(*a, **k):
            raise database.DatabaseError("`db update` exited 1")

        monkeypatch.setattr(mod.database, "refresh", failed)
        instance = make()
        with pytest.raises(mod.GrypeRefreshError) as exc:
            instance.run()
        assert codes(instance, "error") == ["DATABASE_REFRESH_FAILED"]
        assert "untouched" in str(exc.value) and "db update" in instance.summary


class TestSelfTest:
    def test_a_healthy_home_passes(self, home) -> None:
        result = mod.GrypeDatabaseRefreshCollector.self_test(fake_config())
        assert not [c for c in result.checks if c.is_failure], result
        assert {c.code for c in result.checks} >= {"HOME_WRITABLE", "SETTINGS_VALID", "BINARY_PIN_VALID", "BINARY_EGRESS_HOSTS", "DATABASE_EGRESS_HOSTS"}

    def test_a_directory_core_has_not_provisioned_is_named_and_not_created(self, home) -> None:
        home.rmdir()
        failed = {c.code: c for c in mod.GrypeDatabaseRefreshCollector.self_test(fake_config()).checks if c.is_failure}
        assert set(failed) == {"HOME_UNWRITABLE"}  # the settings check is not attempted without a directory
        assert not home.exists()

    def test_the_probe_never_touches_a_file_an_operator_keeps_in_the_home(self, home, tmp_path) -> None:
        (home / ".self-test").write_text("an operator's file")
        victim = tmp_path / "victim"
        victim.write_text("keep me")
        (home / ".self-test-link").symlink_to(victim)
        result = mod.GrypeDatabaseRefreshCollector.self_test(fake_config())
        assert "HOME_WRITABLE" in {c.code for c in result.checks}
        assert (home / ".self-test").read_text() == "an operator's file" and victim.read_text() == "keep me"
        assert sorted(p.name for p in home.iterdir()) == [".self-test", ".self-test-link"]  # and it left nothing behind

    def test_the_named_egress_hosts_are_the_ones_the_downloads_use(self) -> None:
        from urllib.parse import urlparse

        from tap_plugin.grype.binary_pin import load_pin

        assert urlparse(load_pin().assets["linux/amd64"].url).hostname in mod.EGRESS_HOSTS  # the first hop
        # GitHub sends the archive to release-assets.githubusercontent.com (traced 2026-10-25), and the database is served by Anchore.
        assert set(mod.EGRESS_HOSTS) == {"github.com", "release-assets.githubusercontent.com", "grype.anchore.io"}

    def test_bad_settings_are_named(self, home) -> None:
        (home / "settings.json").write_text('{"nope": 1}')
        failed = {c.code for c in mod.GrypeDatabaseRefreshCollector.self_test(fake_config()).checks if c.is_failure}
        assert "SETTINGS_INVALID" in failed

    def test_a_mirror_removes_the_database_egress_but_not_the_binary_egress(self, home) -> None:
        (home / "settings.json").write_text(json.dumps({"database_mirror": "/srv/grype-mirror"}))
        codes_ = {c.code for c in mod.GrypeDatabaseRefreshCollector.self_test(fake_config()).checks}
        assert "DATABASE_MIRROR" in codes_ and "DATABASE_EGRESS_HOSTS" not in codes_
        assert "BINARY_EGRESS_HOSTS" in codes_  # the binary is still fetched from GitHub when it is missing, mirror or not


class TestRegistrationAndSchedule:
    def test_registered_with_literal_scope_and_key(self) -> None:
        source = (PACKAGE / "apps.py").read_text()
        assert 'scope="grype"' in source and 'key="database_refresh"' in source

    def test_the_manifest_ships_the_schedule(self) -> None:
        manifest = tomllib.loads((PACKAGE / "tap-plugin.toml").read_text())
        assert manifest["grift"]["schedule"] == "grift/schedule.grift.json"

    def test_the_schedule_targets_the_refresh_run_configuration_daily_and_off_the_hour(self) -> None:
        document = json.loads((PACKAGE / "grift" / "schedule.grift.json").read_text())
        batch = document["batches"][0]
        (schedule,) = batch["nodes"]
        (edge,) = batch["edges"]
        assert edge["edge"]["edge_type"] == "SCHEDULED_TARGET"
        assert edge["edge"]["from_entity_id"] == schedule["entity"]["entity_id"]
        # tap 0.6.0: a schedule targets a run configuration, never the collector (req-tap-cares-runconfig-selection-1).
        assert edge["edge"]["to_entity_id"] == seeded_configuration("grype:database_refresh")
        assert schedule["node"]["cron_expression"] == "17 2 * * *" and schedule["node"]["max_active_runs"] == 1
        data = batch["batch_node"]["description_json"]["data"]
        assert data["collector"] == "grype:database_refresh" and data["run_configuration"] == edge["edge"]["to_entity_id"]

    def test_the_collector_declares_it_has_nothing_to_configure_and_never_overlaps(self) -> None:
        from tap_cares import NOT_CONFIGURABLE
        from tap_cares.run_configuration import check_declaration

        cls = mod.GrypeDatabaseRefreshCollector
        assert cls.RUN_CONFIGURATION is NOT_CONFIGURABLE and not hasattr(cls, "CONFIG_SCHEMA")
        assert cls.OVERLAP_WITHIN_CONFIGURATION is False and cls.OVERLAP_ACROSS_CONFIGURATIONS is False
        assert not check_declaration(cls).configurable


def seeded_configuration(registry_key: str) -> str:
    """The id of the one not-configurable run configuration the plugin's seed ships for ``registry_key``."""
    batch = json.loads((PACKAGE / "grift" / "run_configuration.grift.json").read_text())["batches"][0]
    (edge,) = [e for e in batch["edges"] if e["edge"]["to_key"]["key"]["collector_registry"] == registry_key]
    (node,) = [n for n in batch["nodes"] if n["entity"]["entity_id"] == edge["edge"]["from_entity_id"]]
    assert node["node"]["configurability"] == "not_configurable" and node["node"]["settings"] == {}
    assert edge["edge"]["edge_type"] == "CONFIGURES" and edge["edge"]["to_key"]["entity_type"] == "collector"
    return node["entity"]["entity_id"]
