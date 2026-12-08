"""GrypeCollector: scan the packages and libraries on the grid and land the findings (req-grype-collector).

Registered as ``grype:grype``. It reads every live package and library, builds one CycloneDX document per operating
system, runs the pinned Grype over each against the installed database (a scan never fetches), plans every write as
plain data (``plan``), builds one GRIFT document (``document``) and submits it as the collector role. The run, its
findings, vulnerabilities and per-target coverage land in one batch or not at all.

The collector is the orchestration only; every decision lives in a pure module so it can be tested without a database:
``plan.plan_scan`` decides, ``document.build_document`` shapes, ``reader`` reads. What is here is the order of things,
the guards around them (another collection job running, the binary's version, the database's age, the lock) and the
retry when the grid moved between the read and the write.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar, NoReturn
from uuid import uuid7

from tap_plugin.computing_core.sbom.builder import build_cyclonedx
from tap_plugin.grype import database, document, plan, reader
from tap_plugin.grype.binary_pin import PinError, load_pin
from tap_plugin.grype.database import Runner, run_command
from tap_plugin.grype.home import resolve_home
from tap_plugin.grype.scan import ScanError, attempt_dir, scan_document
from tap_plugin.grype.settings import Settings, SettingsError, load_settings

from tap_cares import NOT_CONFIGURABLE
from tap_cares.collectors.base import CollectorBase
from tap_cares.collectors.readiness import (
    CollectorReadinessStatus,
    CollectorSelfTestResult,
    check_fail,
    check_pass,
    check_warn,
)
from tap_cares.exceptions import GriftRejectedError
from tap_cares.models import CollectionJob
from tap_cares.run_report import Scope
from tap_cares.runs import RunStatus
from tap_plugins import PluginDataDirectoryError

if TYPE_CHECKING:
    from tap_cares.collectors.config import CollectorConfig
    from tap_cares.run_context import CollectionContext

# record_* call-site tokens (minted via scripts/log-site-id; unique within this file).
_SITE_STARTED = "483e"
_SITE_SKIPPED = "4287"
_SITE_HOME = "9b1f"
_SITE_SCRATCH = "5dbf"
_SITE_SETTINGS = "4fa6"
_SITE_BINARY = "5967"
_SITE_SCANNER = "6d75"
_SITE_BUSY = "c82c"
_SITE_DOCUMENT = "0c72"
_SITE_REJECTED = "c523"
_SITE_RETRY = "55ce"
_SITE_UNMAPPED = "6e24"
_SITE_NOT_CLEAN = "3e5d"
_SITE_FINISHED = "3833"
_SITE_KEPT_MOVING = "bc1a"

#: How many times a run re-reads the grid and starts over when another writer got there first.
MAX_ATTEMPTS = 3
#: GRIFT error codes that mean the grid moved between this run's read and its write; anything else is a defect and fails
#: at once, so a deterministic refusal is not scanned three times.
RETRYABLE_CODES = frozenset({"entity_version_conflict"})
#: Run outcomes that leave the collection job failed: the run node exists (the evidence a scan was attempted) but the
#: job must not read as a success.
FAILED_OUTCOMES = frozenset({"failed", "db-stale", "db-unavailable"})

#: The one unit of work a scan run declares (req-tap-cares-run-conclusion): the packages and libraries on the grid. It ends
#: `complete` for a run of outcome `ok`, `partial` (reason `scan_partial`) for `partial`; a failed outcome raises. A fire
#: that skips because another job runs declares no scopes: it was asked to do nothing, and it ends `complete` on purpose
#: (Q25a: a job that fails daily for a benign overlap trains its readers to ignore failures).
INVENTORY_SCOPE = Scope("surface", "grid-inventory")

_VERSION = re.compile(r"(\d+\.\d+\.\d+)")


class GrypeScanError(RuntimeError):
    """The run could not finish; ``str(exc)`` says why."""


@dataclass(frozen=True)
class Landed:
    """What one attempt wrote."""

    outcome: str
    plan: plan.Plan


def reported_version(binary: Path, run: Runner = run_command, *, env: Mapping[str, str]) -> str | None:
    """The version ``grype --version`` prints (``grype 0.120.1`` gives ``0.120.1``), or ``None`` if it cannot be read.

    ``env`` is all the process is given: in a run, the run's ``ctx.scratch_env()`` (its home and temporary
    directories inside the run's scratch); in a self-test, which has no run, nothing at all.
    """
    try:
        result = run([str(binary), "--version"], dict(env))
    except OSError:
        return None
    if result.returncode != 0:
        return None
    found = _VERSION.search(result.stdout)
    return found.group(1) if found else None


def retryable(codes: Sequence[str]) -> bool:
    """True when every refusal means the grid moved, so reading again and planning again can succeed."""
    return bool(codes) and all(code in RETRYABLE_CODES for code in codes)


def other_running_job(own_job_id: Any) -> CollectionJob | None:
    """Another collection job that is running now (Q25a, 2026-10-25), or ``None``.

    Status alone decides, however long the row has been running. Under the run convention `running` covers a job from
    kickoff to close, so one still queued counts too: it may start writing at any moment (req-tap-cares-run-collection-job).
    A row left `running` by a dead worker is core's to close (the run mop-up abandons it); this plugin does not
    second-guess it with an age of its own, because an age would let a scan run beside a genuinely long inventory
    collection.
    """
    return CollectionJob.objects.filter(status=RunStatus.RUNNING.value).exclude(entity_id=own_job_id).first()


def target_signature(
    rows: Sequence[tuple[plan.GridTarget, dict[str, Any]]],
    systems: dict[str, list[str | None]],
    operating_systems: dict[str, dict[str, Any]],
) -> frozenset[tuple[Any, ...]]:
    """What a scan was made from: each target's identity and facts, the operating systems it is under, and their properties."""
    return frozenset(
        [
            ("operating_system", os_id, repr(sorted((key, repr(value)) for key, value in props.items())))
            for os_id, props in operating_systems.items()
        ]
        + [
            (
            grid_target.target.id,
            grid_target.entity_type,
            grid_target.natural_key,
            grid_target.target.purl,
            tuple(sorted(str(os_id) for os_id in systems.get(grid_target.target.id, [None]))),
            repr(sorted((key, repr(value)) for key, value in props.items())),
        )
        for grid_target, props in rows
        ]
    )


class GrypeCollector(CollectorBase):
    #: Nothing to configure on the grid (req-grype-run-configuration): a scan covers every live package and library, and
    #: the settings it reads are the operator's file (req-grype-database-3). Its one configuration is seeded in
    #: ``grift/run_configuration.grift.json``.
    RUN_CONFIGURATION = NOT_CONFIGURABLE
    #: One scan at a time: two scans over the same grid would plan the same findings and race to write them.
    OVERLAP_WITHIN_CONFIGURATION: ClassVar[bool] = False
    OVERLAP_ACROSS_CONFIGURATIONS: ClassVar[bool] = False
    #: The seam tests replace with a fake Grype; production runs the real binary.
    runner: Runner = staticmethod(run_command)  # type: ignore[assignment]

    def run(self, ctx: CollectionContext) -> None:
        ctx.declare_no_surfaces()
        ctx.report.info(_SITE_STARTED, "RUN_STARTED", "Scanning the packages and libraries on the grid with the pinned Grype.")
        blocker = other_running_job(self.config.collection_job_entity_id)
        if blocker is not None:
            summary = f"Skipped: collection job {blocker.entity_id} is running; no scan was made and no run was written."
            ctx.report.set_summary(summary)
            ctx.report.warn(_SITE_SKIPPED, "SKIPPED_OTHER_JOB_RUNNING", summary, message_data={"job": str(blocker.entity_id)})
            ctx.report.declare_no_scopes()
            return
        ctx.report.declare_scopes([INVENTORY_SCOPE])
        try:
            home = resolve_home()
        except PluginDataDirectoryError as exc:
            self._fail(ctx, _SITE_HOME, "HOME_UNAVAILABLE", f"the plugin data directory is not available; nothing was scanned and no run was written: {exc}")
        try:
            # The run's own scratch, from core (req-tap-plugin-datadir-scratch): the SBOMs and Grype's output go in it,
            # and Grype's home and temporary directories are inside it. Core removes it when the run ends.
            run_scratch = Path(ctx.scratch_dir())
            run_env = ctx.scratch_env()
        except PluginDataDirectoryError as exc:  # core's ScratchUnavailable is one
            self._fail(ctx, _SITE_SCRATCH, "SCRATCH_UNAVAILABLE", f"core could not hand this run its scratch directory; nothing was scanned and no run was written: {exc}")
        try:
            settings = load_settings(home)
            pin = load_pin()
        except (SettingsError, PinError) as exc:
            self._fail(ctx, _SITE_SETTINGS, "SETTINGS_INVALID", f"the settings or the pin are not usable; nothing was scanned: {exc}")
        # The link is read once, here: the run checks and runs the one versioned file it points at now, so a refresh
        # that places a newly pinned binary and repoints the link mid-run cannot give this run two Grype versions. If
        # that refresh also removes this file as superseded (only possible between attempts, when no shared lock is
        # held), the next invocation fails closed as a document failure; it never runs a different binary.
        binary = (home / "bin" / "grype").resolve()
        version = reported_version(binary, self.runner, env=run_env)
        wanted = pin.version.lstrip("v")
        if version != wanted:
            self._fail(
                ctx,
                _SITE_BINARY,
                "BINARY_VERSION_MISMATCH",
                f"the installed Grype reports {version or 'nothing'}, the pin is {wanted}; nothing was scanned and no run was written.",
            )
        scanner_id = reader.read_scanner_id()
        if scanner_id is None:
            self._fail(ctx, _SITE_SCANNER, "SCANNER_MISSING", "the grype scanner node is not on the grid (its seed was not applied); nothing was scanned.")

        last = ""
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                with database.lock(home, exclusive=False):
                    landed = self._attempt(ctx, home, binary, settings, version, scanner_id, run_scratch, run_env)
            except database.Busy as exc:
                self._fail(ctx, _SITE_BUSY, "REFRESH_RUNNING", f"the database is being refreshed, so nothing was scanned: {exc}")
            if isinstance(landed, str):  # the grid moved: read it again
                last = landed
                ctx.report.warn(_SITE_RETRY, "GRID_MOVED_RETRYING", f"attempt {attempt} of {MAX_ATTEMPTS}: {landed}")
                continue
            self._finish(ctx, landed)
            return
        self._fail(ctx, _SITE_KEPT_MOVING, "GRID_KEPT_MOVING", f"the grid changed under {MAX_ATTEMPTS} attempts in a row; nothing was written. Last: {last}")

    def _attempt(
        self,
        ctx: CollectionContext,
        home: Path,
        binary: Path,
        settings: Settings,
        version: str,
        scanner_id: str,
        run_scratch: Path,
        run_env: Mapping[str, str],
    ) -> Landed | str:
        """One read, scan, plan and write. Returns what landed, or (as text) why the grid moved and it must be redone."""
        run_key = str(uuid7())
        observed_at = datetime.now(UTC)
        db_dir: Path | None = None
        try:
            db_dir = database.resolve_current(home)
            status = database.read_status(binary, db_dir, self.runner, run_env=run_env)
        except database.DatabaseError:
            status = None
        verdict = database.age_outcome(status, observed_at, settings.database_max_age_days)
        if verdict != database.OK or db_dir is None:
            return self._submit(ctx, plan.plan_unscanned(outcome=verdict, run_key=run_key, observed_at=observed_at, tool_version=version), scanner_id)

        rows = reader.read_targets()
        systems = reader.read_operating_systems()
        grouped = reader.documents_by_operating_system(rows, systems)
        # Read once, used to build the documents and compared after the scan: an operating system's properties go into
        # the SBOM, so a change to one is a change to what was scanned.
        os_props = {os_id: reader.read_operating_system(os_id) for os_id in grouped if os_id}
        scanned_from = target_signature(rows, systems, os_props)
        results: list[plan.DocumentResult] = []
        with attempt_dir(run_scratch, run_key) as scratch:
            for index, (os_id, members) in enumerate(sorted(grouped.items(), key=lambda item: item[0] or "")):
                label = f"os:{os_id or 'none'}"
                target_ids = tuple(grid_target.target.id for grid_target, _ in members)
                sbom = build_cyclonedx(
                    [props for grid_target, props in members if grid_target.target.kind == "package"],
                    [props for grid_target, props in members if grid_target.target.kind == "library"],
                    os_props[os_id] if os_id else None,
                )
                try:
                    parsed = scan_document(
                        binary, db_dir, sbom, scratch, expected_version=version, index=index, run=self.runner, run_env=run_env
                    )
                except ScanError as exc:
                    ctx.report.warn(_SITE_DOCUMENT, "DOCUMENT_FAILED", f"{label}: {exc}", message_data={"document": label, "targets": len(target_ids)})
                    parsed = None
                results.append(plan.DocumentResult(label, target_ids, parsed))

        # The grid is read again after the scan, not before it, so the window in which it can move is as short as it can be.
        # An inventory collector that started after the guard at the top of the run could have changed what was scanned: if
        # the targets are not the ones the documents were made from, the results are not trusted and the run starts again.
        after = target_signature(reader.read_targets(), reader.read_operating_systems(), {os_id: reader.read_operating_system(os_id) for os_id in os_props})
        if after != scanned_from:
            return f"the packages or libraries on the grid changed while Grype was scanning ({len(after ^ scanned_from)} differ)"
        targets = [grid_target for grid_target, _ in rows]
        findings = reader.read_existing_findings()
        vulnerabilities = reader.read_existing_vulnerabilities()
        planned = plan.plan_scan(
            targets=targets,
            results=results,
            existing_findings=findings,
            existing_vulnerabilities=vulnerabilities,
            run_key=run_key,
            observed_at=observed_at,
            tool_version=version,
        )
        return self._submit(ctx, planned, scanner_id, targets, findings, vulnerabilities)

    def _submit(
        self,
        ctx: CollectionContext,
        planned: plan.Plan,
        scanner_id: str,
        targets: Sequence[plan.GridTarget] = (),
        findings: Sequence[plan.ExistingFinding] = (),
        vulnerabilities: Sequence[plan.ExistingVulnerability] = (),
    ) -> Landed | str:
        try:
            doc_context = document.Context(
                scanner_id=scanner_id,
                field_names=reader.field_names(),
                known_ids=reader.known_ids(targets, findings, vulnerabilities),
                existing_nodes=reader.read_nodes(planned),
            )
            batch = document.build_document(planned, doc_context)
        except document.StaleNodeError as exc:  # a node moved between the plan and reading it whole: read and plan again
            return str(exc)
        result = ctx.submit_grift(batch, on_rejection="return")
        if result.errors:
            codes = [str(getattr(issue, "code", "?")) for issue in result.errors]
            detail = "; ".join(f"{getattr(issue, 'code', '?')}: {getattr(issue, 'message', '')}" for issue in result.errors[:5])
            if retryable(codes):
                return detail
            ctx.report.error(_SITE_REJECTED, "GRIFT_BATCH_REJECTED", detail)
            raise GriftRejectedError(detail)
        return Landed(planned.run["outcome"], planned)

    def _finish(self, ctx: CollectionContext, landed: Landed) -> None:
        planned = landed.plan
        coverage = Counter(item.outcome for item in planned.coverage)
        resolved = sum(1 for patch in planned.patch_findings if patch.fields.get("status") == "resolved")
        summary = (
            f"Run {landed.outcome}: {coverage.get('scanned', 0)} scanned, {coverage.get('not-scanned', 0)} not scanned, "
            f"{coverage.get('failed', 0)} failed; {len(planned.mint_findings)} findings opened, {resolved} resolved, "
            f"{len(planned.mint_vulnerabilities)} vulnerabilities minted, {len(planned.unmapped)} unmapped matches."
        )[:400]
        ctx.report.set_summary(summary)
        for unmapped in planned.unmapped[:20]:
            ctx.report.warn(_SITE_UNMAPPED, "MATCH_UNMAPPED", f"{unmapped.vuln_id} on {unmapped.purl}: {unmapped.reason}")
        if landed.outcome != "ok":
            ctx.report.warn(_SITE_NOT_CLEAN, "RUN_NOT_CLEAN", summary, message_data={"outcome": landed.outcome, "unmapped": len(planned.unmapped)})
        ctx.report.info(
            _SITE_FINISHED,
            "RUN_FINISHED",
            summary,
            message_data={"outcome": landed.outcome, "run_key": planned.run["run_key"], "data_version": planned.run.get("data_version")},
        )
        if landed.outcome in FAILED_OUTCOMES:
            raise GrypeScanError(summary)
        if landed.outcome == "ok":
            ctx.report.scope_done(INVENTORY_SCOPE, "complete")
        else:
            ctx.report.scope_done(INVENTORY_SCOPE, "partial", reason="scan_partial", message=summary)

    def _fail(self, ctx: CollectionContext, site: str, code: str, message: str) -> NoReturn:
        """Record the error, set the summary, and end the run as failed."""
        ctx.report.set_summary(message[:400])
        ctx.report.error(site, code, message)
        raise GrypeScanError(message)

    @classmethod
    def self_test(cls, config: CollectorConfig) -> CollectorSelfTestResult:
        # The configuration is the not-configurable one (settings {}, no secret): nothing in it to check.
        checks = []
        try:
            home = resolve_home()
        except PluginDataDirectoryError as exc:
            checks.append(check_fail("HOME_UNAVAILABLE", f"the plugin data directory is not available: {exc}", readiness_status=CollectorReadinessStatus.MISCONFIGURED))
            return CollectorSelfTestResult.from_checks(checks, summary="grype scan self-test")
        settings: Settings | None = None
        try:
            settings = load_settings(home)
            checks.append(check_pass("SETTINGS_VALID", "settings.json is valid (or absent: defaults apply)."))
        except SettingsError as exc:
            checks.append(check_fail("SETTINGS_INVALID", str(exc), readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        binary = home / "bin" / "grype"
        try:
            wanted = load_pin().version.lstrip("v")
            version = reported_version(binary, cls.runner, env={})  # a self-test has no run, so no run scratch
            if version == wanted:
                checks.append(check_pass("BINARY_VERSION", f"Grype {version} is installed, as pinned."))
            else:
                checks.append(
                    check_fail(
                        "BINARY_VERSION_MISMATCH",
                        f"the installed Grype reports {version or 'nothing'}, the pin is {wanted}; the database refresh places the pinned binary.",
                        readiness_status=CollectorReadinessStatus.MISCONFIGURED,
                    )
                )
        except PinError as exc:
            checks.append(check_fail("BINARY_PIN_INVALID", str(exc), readiness_status=CollectorReadinessStatus.MISCONFIGURED))
        if settings is not None:
            try:
                status = database.read_status(binary, database.resolve_current(home), cls.runner, run_env=None)
            except (database.DatabaseError, OSError):
                status = None
            verdict = database.age_outcome(status, datetime.now(UTC), settings.database_max_age_days)
            if verdict == database.OK and status is not None:
                checks.append(check_pass("DATABASE_CURRENT", f"the installed database ({status.data_version}) is within {settings.database_max_age_days} days."))
            else:
                # A warning, not a failure: a run on a stale or missing database is still made and recorded as
                # `db-stale` or `db-unavailable` (the evidence a scan was attempted), which a failed self-test would prevent.
                checks.append(
                    check_warn(
                        "DATABASE_" + verdict.upper().replace("-", "_"),
                        f"a scan now would end {verdict}: the database refresh installs a current build.",
                    )
                )
        if reader.read_scanner_id():
            checks.append(check_pass("SCANNER_SEEDED", "the grype scanner node is on the grid."))
        else:
            checks.append(
                check_fail("SCANNER_MISSING", "the grype scanner node is not on the grid; its seed has not been applied.", readiness_status=CollectorReadinessStatus.MISCONFIGURED)
            )
        return CollectorSelfTestResult.from_checks(checks, summary="grype scan self-test")
