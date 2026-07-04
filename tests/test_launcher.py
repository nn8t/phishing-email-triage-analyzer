from pathlib import Path

import pytest

from phishing_triage import launcher


def temp_paths(tmp_path: Path) -> launcher.LauncherPaths:
    return launcher.build_paths(tmp_path)


def test_launcher_detects_project_root_from_source_file() -> None:
    source_file = Path("src/phishing_triage/launcher.py")

    root = launcher.discover_project_root(source_file)

    assert (root / "pyproject.toml").exists()
    assert (root / "analyze_email.py").exists()


def test_pid_file_handling(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)

    assert launcher.read_pid(paths.pid_file) is None
    launcher.write_pid(paths.pid_file, 12345)
    assert launcher.read_pid(paths.pid_file) == 12345
    launcher.clear_pid(paths.pid_file)
    assert launcher.read_pid(paths.pid_file) is None


def test_start_uses_existing_server_without_spawning(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    opened: list[str] = []

    monkeypatch.setattr(launcher, "is_analyzer_responding", lambda: True)
    monkeypatch.setattr(launcher, "open_browser", lambda url=launcher.URL: opened.append(url) or True)
    monkeypatch.setattr(
        launcher,
        "ensure_environment",
        lambda _: (_ for _ in ()).throw(AssertionError("environment check should not run")),
    )

    assert launcher.start_server(paths) == 0
    assert opened == [launcher.URL]


def test_start_rejects_foreign_process_on_port(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)

    monkeypatch.setattr(launcher, "is_analyzer_responding", lambda: False)
    monkeypatch.setattr(launcher, "is_port_open", lambda: True)

    with pytest.raises(launcher.LauncherUserError, match="Port 8000"):
        launcher.start_server(paths)


def test_stop_does_not_crash_without_pid_file(tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)

    assert launcher.stop_server(paths) == 0


def test_stop_refuses_pid_mismatch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    paths = temp_paths(tmp_path)
    launcher.write_pid(paths.pid_file, 111)
    monkeypatch.setattr(launcher, "find_pid_listening_on_port", lambda port=launcher.PORT: 222)

    with pytest.raises(launcher.LauncherUserError, match="PID file does not match"):
        launcher.stop_server(paths)
