"""Where the pinned binary, the advisory database and the settings file live (req-grype-data-directory).

The directory is core's plugin data directory for this plugin (tap's ``spec-tap-plugin-data-directory.md``): the
manifest declares it in ``[data_directory]``, core creates ``<root>/grype/`` at boot, and this module asks core's
accessor for the path. There is no environment variable and no default path here: an instance that has not
provisioned the directory is told so by the accessor (``tap_plugins.PluginDataDirectoryError``), and the collectors
report that as a failed run or a failed self-test.

Two things that used to be the plugin's own are core's since TAP 0.7.1 (tap#1728): a run's scratch tree is the run's
``ctx.scratch_dir()``, outside this directory, and a database refresh stages in ``.tap-staging/<id>/`` through
:func:`stage`, which core sweeps once its holder is gone.

The accessors are imported inside the functions, so importing this module needs no Django.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SLUG = "grype"


class StagingError(RuntimeError):
    """The stage core handed out is not inside ``home``, so a build in it could not be published there."""


def resolve_home() -> Path:
    """The canonical path of this plugin's data directory, from ``tap_plugins.data_dir``; creates nothing.

    Raises ``tap_plugins.PluginDataDirectoryError`` when core cannot hand the directory out.
    """
    from tap_plugins import data_dir

    return data_dir(SLUG)


@contextmanager
def stage(home: Path) -> Iterator[Path]:
    """An empty stage from core (``tap_plugins.data_dir_stage``) inside ``home``, for the ``with`` block.

    ``home`` must be this plugin's data directory, where core makes the stage: a build is published by renaming the
    stage into ``home/db/`` with ``os.replace``, which has to stay on one filesystem. Any other ``home`` is refused
    before anything is written, never staged somewhere else. Core removes what is left of the stage when the block
    exits, however it exits, and its sweep removes the stage of a process that was killed. Raises
    ``tap_plugins.PluginDataDirectoryError`` when core cannot hand the data directory out.
    """
    from tap_plugins import data_dir_stage

    with data_dir_stage(SLUG) as path:
        if path.resolve().parent.parent != Path(home).resolve():
            raise StagingError(f"core staged in {path.parent}, which is not inside {home}; nothing was staged")
        yield path
