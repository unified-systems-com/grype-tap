# grype-tap

A TAP plugin that runs Grype against the packages and libraries already on the grid, on a schedule,
and writes the answer back: scan runs, findings, vulnerabilities with their KEV and EPSS facts, and
per-target coverage so that "not scanned" never reads as "clean". Software deployed in the field does
not pass through a CI deploy, so new CVEs accumulate against it; this is the loop that rescans it.

**What it owns.** The collector, its schedules, its pinned Grype binary and database refresh, and the
lifecycle of the findings it writes. **What lives elsewhere.** The package, library and operating-system
types and the SBOM builder are computing_core's; the vulnerability, scanner, scan-run and finding types
are compliance_core's. It ships no pages and no types of its own.

**Requires.** TAP v0.10.0-rc.1 or later (`requires_tap = ">=0.10.0-rc.1"`), with compliance_core v0.10.0 and
computing_core v0.17.0 (their releases on tap 0.10, tap#1760) as the declared minimums and in the `ci` boot
record. tap 0.10 is a breaking release that boots fresh grids only; it requires `install.offline` in boot
records, and the `ci` record states `false`, the behaviour before the key existed. Per-run scratch
(`ctx.scratch_dir()`, `ctx.scratch_env()`) and core-swept staging (`tap_plugins.data_dir_stage`), which both
collectors use, first shipped in 0.7.1. Both collectors report only through the run context
core hands to `run(self, ctx)` (0.6.4's run report) and declare that they have nothing to configure
(`NOT_CONFIGURABLE`, 0.6.0's run configurations). Each one's configuration is seeded by
`grift/run_configuration.grift.json`, and the two schedules target those configurations. Each seeded
configuration states `reconcile_authority` `false` and `reconcile_budget` `0`, as tap 0.10 requires, so a run
never ends records through reconcile. The operator
settings stay in `<home>/settings.json`, never on the grid. The plugin has no migrations.

**Where it keeps things.** `<home>` is the plugin's data directory, which core owns (`[data_directory]` in the
manifest, `req-grype-data-directory`): the pinned binary (a superseded one is removed when the pin moves), the
database builds and `settings.json`. A database refresh stages in core's `.tap-staging/` inside it, which core
removes even after a killed refresh. A run's scratch (the SBOMs, Grype's output, and Grype's home and temporary
directory) is core's run scratch, outside `<home>`, removed when the run ends. The directory is declared
`durability = "state"` because of the settings file, so the instance must have a plugin
data volume (`TAP_PLUGIN_DATA_ROOT`; TAP's own compose files enable one) or boot refuses, naming this plugin.
There is no `GRYPE_TAP_HOME` any more.

**Read first.** `specs/spec-grype-v0.md` is the canon; the code is checked against it. Status of each
requirement is in its table; nothing is built until it is marked.

**Stand it up.** Develop it in a TAP session. Everything below was run on 2026-10-16 (Docker Desktop, macOS).

```sh
scripts/spawn-session.sh <label> cli --from 'git+https://github.com/unified-systems-com/grype-tap@main#ci' --dev-plugins grype
```

Two things the spawn will not tell you until it fails:

- `--from` clones a **branch or tag name**. A commit sha fails at the stage-0 fetch (`Remote branch <sha> not found`). Use a release tag, `main`, or the name of your own branch when the work you are testing lives on one; `@main` reads `main`'s `ci` record and nothing about your branch.
- The `ci` record pins this plugin at a commit, and the spawn clones `_dev-plugins/grype` at **that** commit, which can predate the package. Pre-boot then aborts with `/app/_dev-plugins/grype does not appear to be a Python project`. Move the clone to the code under test and bring the stack up again:

  ```sh
  git -C _dev-plugins/grype checkout main        # or your branch
  scripts/dc up -d
  ```

Then run the whole suite in the `web` container, one pytest at a time per stack:

```sh
scripts/dc exec -T web uv run --no-sync pytest -p no:cacheprovider --pyargs tap_plugin.grype
```

The modules that import no Django (binary, database, mirror, output, facts, targets, scan) also run on the host with the standard library only:
`PYTHONPATH=. python3 -m unittest tap_plugin.grype.tests.test_output tap_plugin.grype.tests.test_scan tap_plugin.grype.tests.test_database tap_plugin.grype.tests.test_binary`.

Grype is not a Python dependency; see `req-grype-binary` for how the pinned release binary is placed.
