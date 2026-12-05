"""Shared test scaffolding for the grype plugin's suite."""

from pathlib import Path

import pytest


@pytest.fixture
def data_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, settings) -> Path:
    """This plugin's data directory on a temporary plugin data volume, as core's accessor hands it out.

    Core's root is an ordinary setting, overridden here with a temporary directory, and the device comparison in
    the mount test is the one seam a test replaces (tap's spec-tap-plugin-data-directory.md, "The Accessor"): a
    temporary directory is on the same device as ``/`` and would otherwise read as unmounted. The accessor creates
    nothing, so the directory is made here the way boot provisions it, mode 0700.
    """
    from tap import volume_mount

    from tap_plugin.grype.home import SLUG

    root = tmp_path / "plugin-data"
    home = root / SLUG
    home.mkdir(parents=True, mode=0o700)
    settings.TAP_PLUGIN_DATA_ROOT = str(root)
    monkeypatch.setattr(volume_mount, "root_device", lambda: -1)
    return home.resolve()


def dimension_view(entity) -> dict:
    """An entity's dimensions as ``{name: value}``, whichever way the grid under test stores them.

    A grid from tap 0.3.4 or earlier stores that map directly. A later one keys it by Dimension
    node and wraps each value; its own ``view`` turns that back into names and values.
    """
    try:
        from tap_grid.dimension_names import view
    except ImportError:
        return dict(entity.dimensions or {})
    return view(entity.dimensions)
