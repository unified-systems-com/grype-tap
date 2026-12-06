"""Where the pinned binary, the advisory database, the settings file and the scratch trees live (req-grype-data-directory).

The directory is core's plugin data directory for this plugin (tap's ``spec-tap-plugin-data-directory.md``): the
manifest declares it in ``[data_directory]``, core creates ``<root>/grype/`` at boot, and this module asks core's
accessor for the path. There is no environment variable and no default path here: an instance that has not
provisioned the directory is told so by the accessor (``tap_plugins.PluginDataDirectoryError``), and the collectors
report that as a failed run or a failed self-test.

The accessor is imported inside the function, so importing this module needs no Django.
"""

from __future__ import annotations

from pathlib import Path

SLUG = "grype"


def resolve_home() -> Path:
    """The canonical path of this plugin's data directory, from ``tap_plugins.data_dir``; creates nothing.

    Raises ``tap_plugins.PluginDataDirectoryError`` when core cannot hand the directory out.
    """
    from tap_plugins import data_dir

    return data_dir(SLUG)
