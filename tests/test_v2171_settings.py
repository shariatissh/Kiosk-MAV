"""2.17.1: settings changed by two threads at the same moment."""

from __future__ import annotations

import threading

import pytest

from backend.app import config
from backend.app.config import ConfigManager, get_config_manager, reset_config_manager


@pytest.fixture
def cm(tmp_path, monkeypatch):
    monkeypatch.setenv("KIOSK_MAV_CONFIG", str(tmp_path / "config.yaml"))
    monkeypatch.setenv("KIOSK_MAV_SECRETS", str(tmp_path / "secrets.json"))
    monkeypatch.setenv("KIOSK_MAV_DEV_MODE", "1")
    reset_config_manager()
    yield get_config_manager()
    reset_config_manager()


def _together(*jobs):
    start, errors = threading.Barrier(len(jobs)), []

    def run(job):
        start.wait()
        try:
            job()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=run, args=(j,)) for j in jobs]
    for t in threads:
        t.start()
    for t in threads:
        t.join(20)
    assert not errors


def test_two_changes_at_once_are_both_kept(cm):
    from backend.app.central.agent import _apply_settings

    for n in range(1, 16):
        _together(lambda n=n: _apply_settings({"policy": {"scratch_max_usage_percent": 60 + n}}),
                  lambda n=n: cm.update_section("ui", {"allow_mock_usb": bool(n % 2)}),
                  lambda n=n: cm.set_secret(f"a{n}", "x"), lambda n=n: cm.set_secret(f"b{n}", "y"))
        for c in (cm, ConfigManager(cm.config_path)):  # in memory and in the file
            assert (c.config.policy.scratch_max_usage_percent, c.config.ui.allow_mock_usb) == (60 + n, bool(n % 2))
            assert c.get_secret(f"a{n}") == "x" and c.get_secret(f"b{n}") == "y"


def test_the_first_two_users_get_the_same_manager(cm):
    for _ in range(20):
        reset_config_manager()
        got = []
        _together(*[lambda: got.append(get_config_manager())] * 4)
        assert len({id(m) for m in got}) == 1


def test_a_setting_that_was_not_written_is_not_in_use(cm, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(config, "write_file_safely", full)
    before = cm.config.ui.allow_mock_usb
    with pytest.raises(OSError):
        cm.update_section("ui", {"allow_mock_usb": not before})
    assert cm.config.ui.allow_mock_usb is before
