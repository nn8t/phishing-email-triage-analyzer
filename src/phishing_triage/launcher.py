# Phishing Email Triage Analyzer
# Created by Abdullah Asiri
# Instagram: @0nl
# GitHub: nn8t

"""Windows-friendly launcher for the local Web UI."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import ctypes
import logging
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser


HOST = "127.0.0.1"
PORT = 8000
URL = f"http://{HOST}:{PORT}"
PID_FILE_NAME = "phishing_analyzer.pid"
LAUNCHER_LOG_NAME = "launcher.log"
SERVER_LOG_NAME = "web_server.log"

FRIENDLY_ENV_MISSING = "Python environment was not found. Please run the setup commands from README first."
FRIENDLY_DEPS_MISSING = (
    r"Required packages are missing. Please run: .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
)
FRIENDLY_PORT_IN_USE = "Port 8000 is already in use by another application."


@dataclass(frozen=True)
class LauncherPaths:
    project_root: Path
    runtime_dir: Path
    logs_dir: Path
    pid_file: Path
    launcher_log: Path
    server_log: Path


def discover_project_root(start_path: Path | None = None) -> Path:
    """Find the project root by walking upward from this module or caller path."""
    current = (start_path or Path(__file__)).resolve()
    if current.is_file():
        current = current.parent
    for candidate in [current, *current.parents]:
        if (candidate / "pyproject.toml").is_file() and (candidate / "analyze_email.py").is_file():
            return candidate
    raise RuntimeError("Could not locate the Phishing Email Triage Analyzer project root.")


def build_paths(project_root: Path | None = None) -> LauncherPaths:
    root = (project_root or discover_project_root()).resolve()
    runtime_dir = root / "runtime"
    logs_dir = root / "logs"
    return LauncherPaths(
        project_root=root,
        runtime_dir=runtime_dir,
        logs_dir=logs_dir,
        pid_file=runtime_dir / PID_FILE_NAME,
        launcher_log=logs_dir / LAUNCHER_LOG_NAME,
        server_log=logs_dir / SERVER_LOG_NAME,
    )


def configure_launcher_logging(paths: LauncherPaths) -> None:
    paths.logs_dir.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=paths.launcher_log,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


def venv_python(project_root: Path, prefer_windowed: bool = False) -> Path:
    scripts_dir = project_root / ".venv" / "Scripts"
    if prefer_windowed:
        pythonw = scripts_dir / "pythonw.exe"
        if pythonw.is_file():
            return pythonw
    return scripts_dir / "python.exe"


def ensure_environment(paths: LauncherPaths) -> Path:
    python_path = venv_python(paths.project_root)
    if not python_path.is_file():
        logging.error("Missing virtual environment Python at %s", python_path)
        raise LauncherUserError(FRIENDLY_ENV_MISSING)
    return python_path


def ensure_dependencies(python_path: Path, paths: LauncherPaths) -> None:
    command = [
        str(python_path),
        "-c",
        "import fastapi, uvicorn, jinja2, bs4, dns, markdown, multipart",
    ]
    result = subprocess.run(command, cwd=paths.project_root, capture_output=True, text=True, timeout=20)
    if result.returncode != 0:
        logging.error("Dependency check failed. stdout=%s stderr=%s", result.stdout, result.stderr)
        raise LauncherUserError(FRIENDLY_DEPS_MISSING)


class LauncherUserError(RuntimeError):
    """An expected launcher error safe to show to users."""


def is_port_open(host: str = HOST, port: int = PORT, timeout: float = 0.4) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def is_analyzer_responding(url: str = URL, timeout: float = 1.0) -> bool:
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            body = response.read(4096).decode("utf-8", errors="replace")
            return response.status == 200 and "Phishing Email Triage Analyzer" in body
    except (OSError, urllib.error.URLError, TimeoutError):
        return False


def wait_for_analyzer(url: str = URL, timeout_seconds: float = 25.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if is_analyzer_responding(url):
            return True
        time.sleep(0.3)
    return False


def open_browser(url: str = URL) -> bool:
    try:
        return bool(webbrowser.open(url, new=2))
    except Exception:
        logging.exception("Failed to open browser at %s", url)
        return False


def read_pid(pid_file: Path) -> int | None:
    try:
        raw = pid_file.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not raw.isdigit():
        return None
    return int(raw)


def write_pid(pid_file: Path, pid: int) -> None:
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    pid_file.write_text(str(pid), encoding="utf-8")


def clear_pid(pid_file: Path) -> None:
    try:
        pid_file.unlink()
    except FileNotFoundError:
        return


def is_pid_running(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def find_pid_listening_on_port(port: int = PORT) -> int | None:
    if os.name != "nt":
        return None
    try:
        result = subprocess.run(["netstat", "-ano"], capture_output=True, text=True, timeout=10)
    except Exception:
        logging.exception("Unable to inspect listening ports.")
        return None
    if result.returncode != 0:
        logging.error("netstat failed: %s", result.stderr)
        return None
    markers = (f"127.0.0.1:{port}", f"0.0.0.0:{port}", f"[::1]:{port}", f"[::]:{port}")
    for line in result.stdout.splitlines():
        if "LISTENING" not in line:
            continue
        if any(marker in line for marker in markers):
            parts = line.split()
            if parts and parts[-1].isdigit():
                return int(parts[-1])
    return None


def start_server(paths: LauncherPaths, open_after_start: bool = True) -> int:
    configure_launcher_logging(paths)
    paths.runtime_dir.mkdir(parents=True, exist_ok=True)
    logging.info("Launcher start requested.")

    if is_analyzer_responding():
        logging.info("Analyzer already responding at %s.", URL)
        if open_after_start:
            open_browser(URL)
        print(f"Analyzer is already running at {URL}")
        return 0

    if is_port_open():
        logging.error("Port %s is in use but analyzer did not respond.", PORT)
        raise LauncherUserError(FRIENDLY_PORT_IN_USE)

    python_path = ensure_environment(paths)
    ensure_dependencies(python_path, paths)

    server_log = paths.server_log.open("a", encoding="utf-8")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    command = [str(python_path), "-m", "phishing_triage.web"]
    try:
        process = subprocess.Popen(
            command,
            cwd=paths.project_root,
            stdout=server_log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=creationflags,
        )
    except Exception as exc:
        server_log.close()
        logging.exception("Failed to start server process.")
        raise LauncherUserError("The analyzer server could not be started. See logs/launcher.log for details.") from exc

    logging.info("Started server command with initial PID %s.", process.pid)
    if not wait_for_analyzer():
        exit_code = process.poll()
        logging.error("Server failed to respond. initial_pid=%s exit_code=%s", process.pid, exit_code)
        try:
            process.terminate()
        except Exception:
            logging.exception("Failed to terminate unresponsive server process.")
        raise LauncherUserError("The analyzer server failed to start. See logs/launcher.log for details.")

    listener_pid = find_pid_listening_on_port() or process.pid
    write_pid(paths.pid_file, listener_pid)
    logging.info("Analyzer responding at %s with listener PID %s.", URL, listener_pid)
    if open_after_start:
        open_browser(URL)
    print(f"Analyzer started at {URL}")
    return 0


def stop_server(paths: LauncherPaths) -> int:
    configure_launcher_logging(paths)
    logging.info("Launcher stop requested.")
    pid = read_pid(paths.pid_file)
    if pid is None:
        logging.info("No PID file found.")
        print("No launcher-managed server is running.")
        return 0

    listener_pid = find_pid_listening_on_port()
    if listener_pid is None:
        clear_pid(paths.pid_file)
        print("No launcher-managed server is running.")
        return 0

    if listener_pid != pid:
        logging.error("PID file mismatch. pid_file=%s listener_pid=%s", pid, listener_pid)
        raise LauncherUserError("The PID file does not match the process using port 8000. No process was stopped.")

    if os.name == "nt":
        result = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, text=True, timeout=15)
        if result.returncode != 0:
            logging.error("taskkill failed. stdout=%s stderr=%s", result.stdout, result.stderr)
            raise LauncherUserError("The analyzer server could not be stopped. See logs/launcher.log for details.")
    else:
        os.kill(pid, 15)

    clear_pid(paths.pid_file)
    print("Analyzer server stopped.")
    logging.info("Stopped analyzer server PID %s.", pid)
    return 0


def status_server(paths: LauncherPaths) -> int:
    configure_launcher_logging(paths)
    pid = read_pid(paths.pid_file)
    if is_analyzer_responding():
        detail = f" PID {pid}" if pid else ""
        print(f"Analyzer is running at {URL}.{detail}")
        return 0
    if is_port_open():
        print(FRIENDLY_PORT_IN_USE)
        return 1
    if pid:
        print("Analyzer is stopped. Removing stale PID file.")
        clear_pid(paths.pid_file)
    else:
        print("Analyzer is stopped.")
    return 0


def open_existing(paths: LauncherPaths) -> int:
    configure_launcher_logging(paths)
    if is_analyzer_responding():
        open_browser(URL)
        print(f"Opened {URL}")
        return 0
    if is_port_open():
        raise LauncherUserError(FRIENDLY_PORT_IN_USE)
    raise LauncherUserError("The analyzer server is not running.")


def show_user_error(message: str) -> None:
    print(message, file=sys.stderr)
    if os.name == "nt" and Path(sys.executable).name.lower() == "pythonw.exe":
        try:
            ctypes.windll.user32.MessageBoxW(None, message, "Phishing Email Triage Analyzer", 0x10)
        except Exception:
            logging.exception("Failed to show Windows message box.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Start, stop, or inspect the local Phishing Email Triage Analyzer Web UI.")
    actions = parser.add_mutually_exclusive_group(required=True)
    actions.add_argument("--start", action="store_true", help="Start the local Web UI and open the browser.")
    actions.add_argument("--stop", action="store_true", help="Stop the launcher-managed local Web UI.")
    actions.add_argument("--status", action="store_true", help="Show whether the local Web UI is running.")
    actions.add_argument("--open", action="store_true", help="Open the browser if the local Web UI is already running.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        paths = build_paths()
        if args.start:
            return start_server(paths)
        if args.stop:
            return stop_server(paths)
        if args.status:
            return status_server(paths)
        if args.open:
            return open_existing(paths)
    except LauncherUserError as exc:
        paths = build_paths()
        configure_launcher_logging(paths)
        logging.error("%s", exc)
        show_user_error(str(exc))
        return 1
    except Exception as exc:
        paths = build_paths()
        configure_launcher_logging(paths)
        logging.exception("Unexpected launcher failure.")
        show_user_error("The analyzer launcher failed. See logs/launcher.log for details.")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
