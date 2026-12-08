"""GrypeDatabaseRefreshCollector: place the pinned Grype binary and keep its advisory database current (req-grype-database).

Registered as ``grype:database_refresh``. It lands NO GRIFT batch: its only grid footprint is the collection job
record. It first makes sure the pinned binary is in place (a new or purged data directory starts empty, so the
refresh is also what fills it) and removes any binary of a superseded pin, then installs a newer database build or
reports that the installed one is current. A refresh that cannot finish ends as a failed job naming why, and the
previously installed database keeps serving scans (``database.refresh`` stages in core's ``data_dir_stage`` and swaps).
Grype runs with the run's own scratch as its home and temporary directory (``ctx.scratch_env()``).
"""

from __future__ import annotations

import os
import tempfile
from datetime import UTC, datetime
from typing import TYPE_CHECKING, ClassVar, NoReturn

from tap_plugin.grype import database
from tap_plugin.grype.binary_pin import PinError, load_pin
from tap_plugin.grype.home import StagingError, resolve_home, stage
from tap_plugin.grype.installer import InstallError, host_platform, install, prune_superseded
from tap_plugin.grype.settings import SettingsError, load_settings, write_default_settings

from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors.base import CollectorBase
from tap_cares.collectors.readiness import (
    CollectorReadinessStatus,
    CollectorSelfTestResult,
    check_fail,
    check_pass,
)
from tap_plugins import PluginDataDirectoryError

if TYPE_CHECKING:
    from tap_cares.collectors.config import CollectorConfig
    from tap_cares.run_context import CollectionContext

# record_* call-site tokens (minted via scripts/log-site-id; unique within this file).
_SITE_STARTED = "1308"
_SITE_HOME = "a827"
_SITE_SCRATCH = "5b98"
_SITE_SETTINGS = "3a4d"
_SITE_BINARY = "d45e"
_SITE_BINARY_PRUNE = "b426"
_SITE_BINARY_PRUNE_DEFERRED = "50c9"
_SITE_BUSY = "ee3e"
_SITE_DATABASE = "7879"
_SITE_WARNING = "db10"
_SITE_STALE = "bcc1"
_SITE_FINISHED = "a1a8"

#: The hosts the refresh reaches, named in the self-test so an operator can open egress for them. Traced 2026-10-25 with
#: `curl -I`: the pinned archive URL on github.com answers 302 to release-assets.githubusercontent.com; the database
#: listing (`/databases/v6/latest.json`) and the database archive are both served by grype.anchore.io with no redirect (200).
BINARY_HOSTS = ("github.com", "release-assets.githubusercontent.com")
DATABASE_HOSTS = ("grype.anchore.io",)
EGRESS_HOSTS = BINARY_HOSTS + DATABASE_HOSTS


class GrypeRefreshError(RuntimeError):
    """The refresh could not finish; ``str(exc)`` says why."""


class GrypeDatabaseRefreshCollector(CollectorBase):
    #: Nothing to configure on the grid (req-grype-run-configuration): the database's maximum age and mirror decide which
    #: database is trusted, so they stay in the operator's ``<home>/settings.json`` and never become a grid value a user
    #: can edit (req-grype-database-3). Its one configuration is seeded in ``grift/run_configuration.grift.json``.
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    #: One refresh at a time: two would race to stage and swap the same database (``database.refresh`` also holds the
    #: exclusive lock, so a second one ends REFRESH_BLOCKED rather than corrupting it).
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False

    def run(self, ctx: CollectionContext) -> None:
        # It writes nothing to the grid and reads no listing surface: no scopes, no surfaces (req-tap-cares-run-conclusion-2).
        ctx.report.declare_no_scopes()
        ctx.declare_no_surfaces()
        ctx.report.info(_SITE_STARTED, "RUN_STARTED", "Refreshing the pinned Grype binary and its advisory database.")
        try:
            home = resolve_home()
            write_default_settings(home)
            settings = load_settings(home)
        except SettingsError as exc:
            self._fail(ctx, _SITE_SETTINGS, "SETTINGS_INVALID", f"settings.json is not usable; nothing was fetched: {exc}")
        except (PluginDataDirectoryError, OSError) as exc:
            # Core's accessor names the directory and what is wrong with it; an OSError names the file it could not write.
            self._fail(ctx, _SITE_HOME, "HOME_UNWRITABLE", f"the plugin data directory cannot be used; nothing was fetched: {exc}")
        try:
            # Grype's home, temporary and XDG directories are the run's own scratch (req-tap-plugin-datadir-scratch-env),
            # so a download's temporary file or a tool cache goes with the run, never into the database or the image.
            run_env = ctx.scratch_env()
        except PluginDataDirectoryError as exc:  # core's ScratchUnavailable is one
            self._fail(ctx, _SITE_SCRATCH, "SCRATCH_UNAVAILABLE", f"core could not hand this run its scratch directory; nothing was fetched: {exc}")
        try:
            binary = install(home, load_pin(), platform=host_platform())
        except (PinError, InstallError, OSError) as exc:
            self._fail(ctx, _SITE_BINARY, "BINARY_INSTALL_FAILED", f"the pinned Grype binary could not be placed: {exc}")
        # Once the pinned binary is in place, a binary of any other version is removed (grype-tap#49): only the file that
        # is run keeps an executable bit. It is removed under the exclusive database lock, so never while a scan attempt
        # holds the shared one (a scan runs the versioned file it resolved at its start). A scan holding the lock defers
        # the removal to a later refresh, and a failure is a warning: the pinned binary is placed and the refresh goes on.
        try:
            with database.lock(home, exclusive=True):
                prune_superseded(home, binary)
        except database.Busy:
            ctx.report.warn(_SITE_BINARY_PRUNE_DEFERRED, "BINARY_PRUNE_DEFERRED", "a scan holds the database, so a superseded binary is removed by a later refresh")
        except OSError as exc:
            ctx.report.warn(_SITE_BINARY_PRUNE, "BINARY_PRUNE_FAILED", f"{binary.name} is in place, but a superseded binary could not be removed: {exc}")
        try:
            result = database.refresh(home, settings, binary, run_env=run_env, stage=lambda: stage(home))
        except database.Busy as exc:
            self._fail(ctx, _SITE_BUSY, "REFRESH_BLOCKED", f"the database is in use, so it was not refreshed: {exc}")
        except (database.DatabaseError, StagingError, PluginDataDirectoryError, OSError) as exc:
            self._fail(ctx, _SITE_DATABASE, "DATABASE_REFRESH_FAILED", f"the database was not refreshed; the installed one is untouched: {exc}")
        for warning in result.warnings:
            ctx.report.warn(_SITE_WARNING, "REFRESH_WARNING", warning)
        age = database.age_outcome(result.status, datetime.now(UTC), settings.database_max_age_days)
        built = result.status.built.isoformat()
        summary = f"Database {result.outcome}: {result.status.data_version}, built {built}."[:400]
        if age != database.OK:
            summary = f"{summary[:300]} It is older than {settings.database_max_age_days} days, so scans will end db-stale."
            ctx.report.warn(
                _SITE_STALE,
                "DATABASE_STALE",
                summary,
                message_data={"data_version": result.status.data_version, "built": built, "max_age_days": settings.database_max_age_days},
            )
        ctx.report.info(
            _SITE_FINISHED,
            "RUN_FINISHED",
            summary,
            message_data={"outcome": result.outcome, "data_version": result.status.data_version, "built": built},
        )
        ctx.report.set_summary(summary)

    def _fail(self, ctx: CollectionContext, site: str, code: str, message: str) -> NoReturn:
        """Record the error, set the summary, and end the run as failed."""
        ctx.report.set_summary(message[:400])
        ctx.report.error(site, code, message)
        raise GrypeRefreshError(message)

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        # The configuration is the not-configurable one (settings {}, no secret): nothing in it to check.
        checks = []
        home = None
        try:
            # Core provisions the directory at boot; the accessor creates nothing, so a missing one is reported here.
            home = resolve_home()
            # A randomly named file created exclusively, never a fixed name: a fixed one would overwrite and delete a
            # file an operator keeps there, or write through a symlink planted at that name.
            handle, probe = tempfile.mkstemp(prefix=".self-test-", dir=home)
            os.close(handle)
            os.unlink(probe)
            checks.append(check_pass("HOME_WRITABLE", f"{home} is writable."))
        except PluginDataDirectoryError as exc:
            checks.append(check_fail("HOME_UNWRITABLE", f"the plugin data directory is not available: {exc}", readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        except OSError as exc:
            checks.append(check_fail("HOME_UNWRITABLE", f"{home} is not writable: {exc}", readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        settings = None
        if home is not None:
            try:
                settings = load_settings(home)
                checks.append(check_pass("SETTINGS_VALID", "settings.json is valid (or absent: defaults apply)."))
            except SettingsError as exc:
                checks.append(check_fail("SETTINGS_INVALID", str(exc), readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        try:
            pin = load_pin()
            platform = host_platform()
            if platform in pin.assets:
                checks.append(check_pass("BINARY_PIN_VALID", f"Grype {pin.version} is pinned for {platform}."))
            else:
                checks.append(check_fail("BINARY_PIN_PLATFORM", f"the pin has no archive for {platform}.", readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        except (PinError, InstallError) as exc:
            checks.append(check_fail("BINARY_PIN_INVALID", str(exc), readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        # A mirror replaces only the database download: an empty or wrong binary is still fetched from GitHub.
        checks.append(check_pass("BINARY_EGRESS_HOSTS", f"egress hosts to place the pinned binary when it is missing: {', '.join(BINARY_HOSTS)}."))
        if settings is not None and settings.database_mirror:
            checks.append(check_pass("DATABASE_MIRROR", f"the database imports from {settings.database_mirror}; no database egress."))
        else:
            checks.append(check_pass("DATABASE_EGRESS_HOSTS", f"egress hosts for the database: {', '.join(DATABASE_HOSTS)}."))
        return CollectorSelfTestResult.from_checks(checks, summary="grype database refresh self-test")
