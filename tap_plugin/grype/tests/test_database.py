"""The Grype database: status parsing, the age rule, the lock, the mirror and the atomic refresh.

Plain ``unittest`` and stdlib only; no Grype, no network. A ``FakeGrype`` plays the binary's three
commands (``db update``, ``db import``, ``db status -o json``) over a real directory, so the swap, prune
and rollback logic runs against real files. The two JSON status fixtures are copied from a real Grype
v0.120.1 run (2026-10-15). The unittest classes hand ``refresh`` a stage of their own shaped like core's;
``TestCoreStaging`` (pytest, core's settings) runs it through core's real ``data_dir_stage``.
"""

import hashlib
import json
import os
import shutil
import tempfile
import unittest
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from tap_plugin.grype import database, mirror
from tap_plugin.grype.database import RUN_ENV_KEYS, Busy, DatabaseError, RunResult
from tap_plugin.grype.settings import Settings

OBSERVED_VALID = """{
 "schemaVersion": "v6.1.10",
 "from": "https://grype.anchore.io/databases/v6/vulnerability-db_v6.1.10_2026-10-15T00:29:08Z_1792045836.tar.zst?checksum=sha256%3A2f1597f2",
 "built": "2026-10-15T06:30:36Z",
 "path": "/cache/6/vulnerability.db",
 "valid": true
}"""
OBSERVED_EMPTY = """{
 "schemaVersion": "",
 "path": "/cache/6/vulnerability.db",
 "valid": false,
 "error": "database does not exist"
}"""
NOW = datetime(2026, 10, 16, 12, 0, 0, tzinfo=UTC)
BINARY = Path("/opt/grype/bin/grype")


def stamp(when: datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


class FakeGrype:
    """Plays ``grype db update|import|status`` over real directories."""

    def __init__(self, build: datetime, *, fail: str | None = None, status_text: str | None = None) -> None:
        self.build = build
        self.fail = fail
        self.status_text = status_text
        self.calls: list[list[str]] = []
        self.envs: list[dict[str, str]] = []

    def __call__(self, argv, env) -> RunResult:
        argv = list(argv)
        self.calls.append(argv)
        self.envs.append(dict(env))
        cache = Path(env["GRYPE_DB_CACHE_DIR"])
        verb = argv[2]
        if verb in ("update", "import"):
            if self.fail == verb:
                return RunResult(1, "", f"{verb} failed")
            (cache / "6").mkdir(parents=True, exist_ok=True)
            (cache / "6" / "vulnerability.db").write_text(stamp(self.build), encoding="utf-8")
            return RunResult(0, "", "")
        if verb == "status":
            if self.status_text is not None and self.fail == "status":
                return RunResult(0, self.status_text, "")
            db = cache / "6" / "vulnerability.db"
            if not db.exists():
                return RunResult(1, OBSERVED_EMPTY, "database does not exist")
            built = db.read_text(encoding="utf-8")
            return RunResult(0, json.dumps({"schemaVersion": "v6.1.10", "from": "x", "built": built, "path": str(db), "valid": True}), "")
        raise AssertionError(f"unexpected grype call {argv}")


class TempHome(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        # The shape of core's ctx.scratch_env(): each directory inside the run's scratch, outside the home.
        self.run_env = {key: str(self.root / "run-scratch" / key.lower()) for key in RUN_ENV_KEYS}
        self.stages: list[Path] = []

    @contextmanager
    def stage(self) -> Iterator[Path]:
        """A stage shaped like core's ``data_dir_stage``: a fresh ``<home>/.tap-staging/<id>/``, removed on exit."""
        path = self.home / ".tap-staging" / uuid.uuid4().hex
        path.mkdir(parents=True, mode=0o700)
        self.stages.append(path)
        try:
            yield path
        finally:
            shutil.rmtree(path, ignore_errors=True)

    def refresh(self, build: datetime, settings: Settings | None = None, **kwargs):
        fake = FakeGrype(build, **kwargs)
        result = database.refresh(
            self.home, settings or Settings(), BINARY, run_env=self.run_env, stage=self.stage, now=lambda: NOW, run=fake
        )
        return result, fake

    def staging_left(self) -> list[str]:
        staging = self.home / ".tap-staging"
        return sorted(p.name for p in staging.iterdir()) if staging.is_dir() else []

    def builds(self) -> list[str]:
        return sorted(
            p.name for p in (self.home / "db").iterdir() if p.is_dir() and not p.is_symlink() and not p.name.startswith(".")
        )

    def current_build(self) -> str:
        return os.readlink(self.home / "db" / "current")


class TestStatus(unittest.TestCase):
    def test_the_observed_valid_status_parses(self) -> None:
        status = database.parse_status(OBSERVED_VALID)
        assert status is not None
        self.assertEqual(status.schema_version, "v6.1.10")
        self.assertEqual(status.built, datetime(2026, 10, 15, 6, 30, 36, tzinfo=UTC))
        self.assertEqual(status.data_version, "v6.1.10@2026-10-15T06:30:36Z")
        self.assertEqual(status.build_id, "6.1.10-20261015T063036Z")

    def test_the_observed_empty_cache_is_no_database_not_an_error(self) -> None:
        self.assertIsNone(database.parse_status(OBSERVED_EMPTY))

    def test_anything_else_is_refused_not_read_as_healthy(self) -> None:
        for label, text in {
            "not json": "Vulnerability database...",
            "not an object": "[]",
            "unknown key": json.dumps({"schemaVersion": "v6", "path": "p", "valid": False, "surprise": 1}),
            "missing valid": json.dumps({"schemaVersion": "v6", "path": "p"}),
            "valid is a string": json.dumps({"schemaVersion": "v6", "path": "p", "valid": "yes"}),
            "valid with no built": json.dumps({"schemaVersion": "v6.1.10", "path": "p", "valid": True}),
            "valid with a bad built": json.dumps({"schemaVersion": "v6.1.10", "path": "p", "valid": True, "built": "yesterday"}),
            "valid with a bad schema": json.dumps({"schemaVersion": "6", "path": "p", "valid": True, "built": "2026-10-15T06:30:36Z"}),
        }.items():
            with self.subTest(label), self.assertRaises(DatabaseError):
                database.parse_status(text)


    def test_a_schema_version_that_is_not_a_plain_version_is_refused(self) -> None:
        # The schema version becomes part of a directory name, so path-like values must not parse.
        for schema in ("v6/../../x", "v", "v6.1.10.4", "v6.1.10-rc1", "V6", "../v6", "v6\x00", "v" + "9" * 9):
            with self.subTest(schema):
                text = json.dumps({"schemaVersion": schema, "path": "p", "valid": True, "built": "2026-10-15T06:30:36Z"})
                with self.assertRaises(DatabaseError):
                    database.parse_status(text)

    def test_a_failed_status_command_cannot_pass_with_valid_looking_output(self) -> None:
        def contradictory(argv, env):
            return RunResult(2, OBSERVED_VALID, "boom")

        with self.assertRaises(DatabaseError):
            database.read_status(BINARY, Path("/nonexistent"), contradictory, run_env=None)

    def test_a_failed_status_command_on_an_empty_cache_is_no_database(self) -> None:
        def empty(argv, env):
            return RunResult(1, OBSERVED_EMPTY, "ERROR database does not exist")

        self.assertIsNone(database.read_status(BINARY, Path("/nonexistent"), empty, run_env=None))


class TestAgeRule(unittest.TestCase):
    def status(self, age: timedelta):
        return database.DbStatus("v6.1.10", NOW - age, None)

    def test_the_rule(self) -> None:
        self.assertEqual(database.age_outcome(self.status(timedelta(hours=5)), NOW, 3), database.OK)
        self.assertEqual(database.age_outcome(self.status(timedelta(days=3)), NOW, 3), database.OK, "exactly at the limit is ok")
        self.assertEqual(database.age_outcome(self.status(timedelta(days=3, seconds=1)), NOW, 3), database.STALE)
        self.assertEqual(database.age_outcome(None, NOW, 3), database.UNAVAILABLE)

    def test_age_is_the_build_time_not_the_install_time(self) -> None:
        # A build Anchore made five days ago, installed a minute ago, is still stale.
        self.assertEqual(database.age_outcome(self.status(timedelta(days=5)), NOW, 3), database.STALE)


class TestRefresh(TempHome):
    def test_a_first_install_stages_validates_and_swaps_in(self) -> None:
        build = NOW - timedelta(hours=6)
        result, fake = self.refresh(build)
        self.assertEqual(result.outcome, "installed")
        self.assertEqual(self.current_build(), "6.1.10-20261016T060000Z")
        self.assertEqual(self.builds(), ["6.1.10-20261016T060000Z"])
        self.assertTrue((self.home / "db" / "current" / "6" / "vulnerability.db").is_file())
        self.assertEqual(fake.calls[0][2], "update")
        self.assertEqual(self.staging_left(), [])
        self.assertEqual([p.name for p in (self.home / "db").iterdir() if p.name.startswith(".")], [".lock"])

    def test_the_update_runs_in_the_stage_with_the_run_scratch_as_its_home(self) -> None:
        _, fake = self.refresh(NOW - timedelta(hours=6))
        update, staged_status = fake.envs[0], fake.envs[1]
        (stage,) = self.stages
        self.assertEqual(update["GRYPE_DB_CACHE_DIR"], str(stage))
        self.assertEqual(staged_status["GRYPE_DB_CACHE_DIR"], str(stage))
        for env in fake.envs:
            self.assertEqual({key: env[key] for key in RUN_ENV_KEYS}, self.run_env)
        # Published by moving the stage itself: the build directory is the stage's former contents.
        self.assertFalse(stage.exists())
        self.assertTrue((self.home / "db" / "6.1.10-20261016T060000Z" / "6" / "vulnerability.db").is_file())

    def test_a_newer_build_replaces_current_and_the_two_newest_are_kept(self) -> None:
        for hours in (72, 48, 24):
            self.refresh(NOW - timedelta(hours=hours))
        self.assertEqual(self.builds(), ["6.1.10-20261014T120000Z", "6.1.10-20261015T120000Z"])
        self.assertEqual(self.current_build(), "6.1.10-20261015T120000Z")

    def test_the_same_build_leaves_the_installed_one_current(self) -> None:
        self.refresh(NOW - timedelta(hours=6))
        result, _ = self.refresh(NOW - timedelta(hours=6))
        self.assertEqual(result.outcome, "current")
        self.assertEqual(len(self.builds()), 1)

    def test_an_older_build_is_refused_as_a_rollback(self) -> None:
        self.refresh(NOW - timedelta(hours=6))
        with self.assertRaises(DatabaseError):
            self.refresh(NOW - timedelta(hours=30))
        self.assertEqual(self.current_build(), "6.1.10-20261016T060000Z")

    def test_a_build_stamped_in_the_future_is_refused(self) -> None:
        with self.assertRaises(DatabaseError):
            self.refresh(NOW + timedelta(days=1))
        self.assertFalse((self.home / "db" / "current").exists())

    def test_a_failure_at_any_step_leaves_the_installed_database_serving(self) -> None:
        self.refresh(NOW - timedelta(hours=48))
        before = self.current_build()
        for fail in ("update", "status"):
            with self.subTest(fail), self.assertRaises(DatabaseError):
                self.refresh(NOW - timedelta(hours=6), fail=fail, status_text="not json" if fail == "status" else None)
            self.assertEqual(self.current_build(), before)
            self.assertEqual(self.builds(), [before])
            self.assertEqual(self.staging_left(), [])
            self.assertFalse(self.stages[-1].exists())

    def test_a_prune_failure_does_not_turn_a_completed_swap_into_a_failed_refresh(self) -> None:
        self.refresh(NOW - timedelta(hours=72))
        self.refresh(NOW - timedelta(hours=48))
        real = database._prune

        def failing(home, keep):
            raise PermissionError("read-only volume")

        database._prune = failing
        try:
            result, _ = self.refresh(NOW - timedelta(hours=24))
        finally:
            database._prune = real
        self.assertEqual(result.outcome, "installed")
        self.assertTrue(result.warnings and "prune" in result.warnings[0])
        self.assertEqual(self.current_build(), "6.1.10-20261015T120000Z", "the new build is serving")

    def test_a_refresh_that_does_not_validate_is_refused(self) -> None:
        class NoDb(FakeGrype):
            def __call__(self, argv, env):
                if list(argv)[2] == "update":
                    return RunResult(0, "", "")  # succeeds but writes nothing
                return super().__call__(argv, env)

        with self.assertRaises(DatabaseError):
            database.refresh(self.home, Settings(), BINARY, run_env=self.run_env, stage=self.stage, now=lambda: NOW, run=NoDb(NOW))
        self.assertFalse((self.home / "db" / "current").exists())


class TestLock(TempHome):
    def test_a_scan_blocks_a_refresh_and_a_refresh_blocks_a_scan(self) -> None:
        with database.lock(self.home, exclusive=False), self.assertRaises(Busy):
            self.refresh(NOW - timedelta(hours=6))
        with database.lock(self.home, exclusive=True), self.assertRaises(Busy), database.lock(self.home, exclusive=False):
            pass

    def test_two_scans_may_overlap(self) -> None:
        with database.lock(self.home, exclusive=False), database.lock(self.home, exclusive=False):
            pass

    def test_a_scan_keeps_the_build_it_resolved_across_a_swap(self) -> None:
        self.refresh(NOW - timedelta(hours=48))
        resolved = database.resolve_current(self.home)
        with database.lock(self.home, exclusive=False):
            pass  # the scan finished; a refresh may now swap
        self.refresh(NOW - timedelta(hours=6))
        self.assertTrue(resolved.is_dir(), "the older build is kept, so a path resolved earlier is not pulled away")
        self.assertNotEqual(database.resolve_current(self.home), resolved)

    def test_no_database_installed_is_an_error_not_a_guess(self) -> None:
        with self.assertRaises(DatabaseError):
            database.resolve_current(self.home)


class TestMirror(TempHome):
    def make_mirror(self, name: str, payload: bytes, built: datetime, *, digest: str | None = None) -> Path:
        directory = self.root / "mirror"
        directory.mkdir(exist_ok=True)
        (directory / name).write_bytes(payload)
        manifest = {"archive": name, "sha256": digest or hashlib.sha256(payload).hexdigest(), "built": stamp(built)}
        (directory / f"{name}.manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        return directory

    def test_the_newest_by_manifest_is_chosen_not_by_modification_time(self) -> None:
        directory = self.make_mirror("old.tar.zst", b"old", NOW - timedelta(days=2))
        self.make_mirror("new.tar.zst", b"new", NOW - timedelta(hours=3))
        os.utime(directory / "new.tar.zst", (1, 1))  # make the genuinely newer file look ancient
        self.assertEqual(mirror.select_archive(directory, now=NOW).path.name, "new.tar.zst")

    def test_each_defect_is_refused(self) -> None:
        cases = {
            "digest differs": lambda: self.make_mirror("a.tar.zst", b"data", NOW - timedelta(hours=1), digest="0" * 64),
            "built in the future": lambda: self.make_mirror("a.tar.zst", b"data", NOW + timedelta(days=1)),
            "no manifests": lambda: (self.root / "mirror").mkdir(),
        }
        for label, build in cases.items():
            with self.subTest(label):
                import shutil

                shutil.rmtree(self.root / "mirror", ignore_errors=True)
                build()
                with self.assertRaises(mirror.MirrorError):
                    mirror.select_archive(self.root / "mirror", now=NOW)

    def test_the_archive_digest_is_computed_in_chunks_not_by_reading_it_whole(self) -> None:
        directory = self.make_mirror("big.tar.zst", b"x" * (3 * 1024 * 1024 + 7), NOW - timedelta(hours=1))
        original = Path.read_bytes

        def forbidden(self):  # pragma: no cover - failing is the point
            raise AssertionError("the archive must not be read into memory whole")

        Path.read_bytes = forbidden
        try:
            chosen = mirror.select_archive(directory, now=NOW)
        finally:
            Path.read_bytes = original
        self.assertEqual(chosen.path.name, "big.tar.zst")

    def test_a_symlinked_archive_and_a_malformed_manifest_are_refused(self) -> None:
        directory = self.make_mirror("real.tar.zst", b"data", NOW - timedelta(hours=1))
        (directory / "real.tar.zst").rename(directory / "elsewhere.bin")
        (directory / "real.tar.zst").symlink_to("elsewhere.bin")
        with self.assertRaises(mirror.MirrorError):
            mirror.select_archive(directory, now=NOW)
        for bad in (
            {"archive": "../x.tar.zst", "sha256": "0" * 64, "built": stamp(NOW)},
            {"archive": "x.tar.zst", "sha256": "abc", "built": stamp(NOW)},
            {"archive": "x.tar.zst", "sha256": "0" * 64, "built": "yesterday"},
            {"archive": "x.tar.zst", "sha256": "0" * 64, "built": stamp(NOW), "extra": 1},
        ):
            with self.subTest(bad):
                folder = self.root / f"m{abs(hash(str(bad)))}"
                folder.mkdir()
                (folder / "x.tar.zst.manifest.json").write_text(json.dumps(bad), encoding="utf-8")
                with self.assertRaises(mirror.MirrorError):
                    mirror.select_archive(folder, now=NOW)

    def test_a_mirror_refresh_imports_and_never_runs_an_update(self) -> None:
        directory = self.make_mirror("db.tar.zst", b"archive", NOW - timedelta(hours=6))
        result, fake = self.refresh(NOW - timedelta(hours=6), Settings(database_mirror=str(directory)))
        self.assertEqual(result.outcome, "installed")
        verbs = [call[2] for call in fake.calls]
        self.assertIn("import", verbs)
        self.assertNotIn("update", verbs)
        self.assertEqual(fake.calls[0][3], str(directory / "db.tar.zst"))

    def test_a_tampered_mirror_archive_is_refused_and_the_installed_database_stays(self) -> None:
        self.refresh(NOW - timedelta(hours=48))
        before = self.current_build()
        directory = self.make_mirror("db.tar.zst", b"archive", NOW - timedelta(hours=6), digest="1" * 64)
        with self.assertRaises(DatabaseError):
            self.refresh(NOW - timedelta(hours=6), Settings(database_mirror=str(directory)))
        self.assertEqual(self.current_build(), before)

    def test_a_mirror_older_than_the_installed_database_is_refused_as_a_rollback(self) -> None:
        self.refresh(NOW - timedelta(hours=6))
        directory = self.make_mirror("db.tar.zst", b"archive", NOW - timedelta(days=2))
        with self.assertRaises(DatabaseError):
            self.refresh(NOW - timedelta(days=2), Settings(database_mirror=str(directory)))


class TestCoreStaging:
    """The refresh through core's real stage (``home.stage``, tap's ``data_dir_stage``) in the plugin's data directory.

    pytest with core's settings (the ``data_home`` fixture), not ``unittest``: the stage is core's, so this is where it is
    shown that the refresh stages only there and that nothing is left there after a success or a failure.
    """

    @pytest.fixture(autouse=True)
    def _home(self, data_home: Path, tmp_path: Path) -> None:
        self.home = data_home
        self.run_env = {key: str(tmp_path / "run-scratch" / key.lower()) for key in RUN_ENV_KEYS}

    def refresh(self, build: datetime, runner=None, **kwargs):
        from tap_plugin.grype.home import stage

        fake = runner or FakeGrype(build, **kwargs)
        result = database.refresh(
            self.home, Settings(), BINARY, run_env=self.run_env, stage=lambda: stage(self.home), now=lambda: NOW, run=fake
        )
        return result, fake

    def staging(self) -> list[str]:
        """Everything in core's staging directory: a stage, or the lock file core keeps beside one."""
        root = self.home / ".tap-staging"
        return sorted(p.name for p in root.iterdir()) if root.is_dir() else []

    def current(self) -> str:
        return os.readlink(self.home / "db" / "current")

    def test_a_refresh_stages_in_cores_staging_and_leaves_nothing_there_on_success(self) -> None:
        result, fake = self.refresh(NOW - timedelta(hours=6))
        assert result.outcome == "installed"
        stage = Path(fake.envs[0]["GRYPE_DB_CACHE_DIR"])
        assert stage.parent == self.home / ".tap-staging"  # core's stage, inside the plugin's data directory
        assert not stage.exists() and self.staging() == []  # moved out by os.replace; its lock removed by core
        assert self.current() == "6.1.10-20261016T060000Z"
        assert (self.home / "db" / "current" / "6" / "vulnerability.db").is_file()
        assert not [p for p in (self.home / "db").iterdir() if p.name.startswith(".staging")]  # the old place is unused

    def test_a_refresh_that_finds_the_same_build_leaves_no_stage(self) -> None:
        self.refresh(NOW - timedelta(hours=6))
        result, _ = self.refresh(NOW - timedelta(hours=6))
        assert result.outcome == "current" and self.staging() == []

    @pytest.mark.parametrize("failure", ["update fails", "does not validate", "rollback", "runner raises"])
    def test_a_failed_refresh_leaves_no_stage_and_the_installed_database_serving(self, failure: str) -> None:
        self.refresh(NOW - timedelta(hours=48))
        before = self.current()

        class NoDb(FakeGrype):
            def __call__(self, argv, env):
                if list(argv)[2] == "update":
                    self.calls.append(list(argv))
                    self.envs.append(dict(env))
                    (Path(env["GRYPE_DB_CACHE_DIR"]) / "partial.download").write_bytes(b"x" * 1024)
                    return RunResult(0, "", "")  # succeeds but leaves only a partial file, no database
                return super().__call__(argv, env)

        class Raises(FakeGrype):
            def __call__(self, argv, env):
                if list(argv)[2] == "update":
                    (Path(env["GRYPE_DB_CACHE_DIR"]) / "partial.download").write_bytes(b"x")
                    raise OSError("killed mid-download")
                return super().__call__(argv, env)

        runners = {
            "update fails": FakeGrype(NOW - timedelta(hours=6), fail="update"),
            "does not validate": NoDb(NOW),
            "rollback": FakeGrype(NOW - timedelta(hours=72)),
            "runner raises": Raises(NOW),
        }
        with pytest.raises((DatabaseError, OSError)):
            self.refresh(NOW, runner=runners[failure])
        assert self.staging() == [], f"core's stage was left behind after: {failure}"
        assert self.current() == before

    def test_a_stage_core_makes_outside_the_home_is_refused_before_anything_is_written(self, tmp_path: Path) -> None:
        from tap_plugin.grype.home import StagingError, stage

        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        with pytest.raises(StagingError), stage(elsewhere):
            pytest.fail("the block must not run")
        assert self.staging() == []


if __name__ == "__main__":
    unittest.main()
