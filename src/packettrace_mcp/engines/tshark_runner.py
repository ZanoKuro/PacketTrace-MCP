"""Safe subprocess wrapper for tshark and capinfos (shell=False, bounded output)."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

from packettrace_mcp.config import Settings
from packettrace_mcp.security.guards import SecurityGuardError

MAX_STDERR_BYTES = 65_536


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str
    returncode: int
    truncated: bool


class TsharkRunner:
    """Executes tshark/capinfos safely with timeout, argument checks, and byte caps."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def run_tshark(self, args: list[str]) -> CommandResult:
        self._validate_args(args, is_capinfos=False)
        return self._run([self.settings.tshark_path, *args])

    def run_capinfos(self, args: list[str]) -> CommandResult:
        self._validate_args(args, is_capinfos=True)
        return self._run([self.settings.capinfos_path, *args])

    def _validate_args(self, args: list[str], *, is_capinfos: bool) -> None:
        """Defense-in-depth validation against NUL bytes and leading-dash evidence paths."""
        for idx, arg in enumerate(args):
            if "\x00" in arg:
                raise SecurityGuardError(
                    "INVALID_PATH",
                    "Command arguments must not contain NUL bytes.",
                )
            if arg == "-r" and idx + 1 < len(args):
                target = args[idx + 1]
                self._reject_leading_dash_filename(target)

        if is_capinfos and args:
            # The last non-flag argument in capinfos is typically the evidence path;
            # reject any path whose basename starts with '-'.
            last = args[-1]
            if not last.startswith("-"):
                self._reject_leading_dash_filename(last)

    @staticmethod
    def _reject_leading_dash_filename(target: str) -> None:
        if not target or target.startswith("-") or target.lstrip().startswith("-"):
            raise SecurityGuardError(
                "INVALID_PATH",
                "Evidence filename must not start with '-'.",
            )
        if Path(target).name.startswith("-"):
            raise SecurityGuardError(
                "INVALID_PATH",
                "Resolved evidence filename must not start with '-'.",
            )

    def _sanitize_stderr(self, text: str) -> str:
        """Strip configured host directory prefixes so internal paths are not leaked."""
        sanitized = text
        for host_dir in (
            self.settings.resolved_evidence_dir(),
            self.settings.resolved_quarantine_dir(),
        ):
            host_str = str(host_dir)
            if host_str:
                sanitized = sanitized.replace(host_str, "<sandbox>")
                sanitized = sanitized.replace(host_str.replace("\\", "/"), "<sandbox>")
        return sanitized.strip()[:300]

    def _run(self, argv: list[str]) -> CommandResult:
        try:
            completed = subprocess.run(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                timeout=self.settings.timeout_sec,
                check=False,
            )
        except FileNotFoundError as exc:
            binary_name = Path(argv[0]).name if argv else "tshark"
            raise SecurityGuardError(
                "TSHARK_NOT_FOUND",
                f"Required binary not found on PATH: {binary_name}",
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise SecurityGuardError(
                "TIMEOUT",
                f"Command exceeded timeout of {self.settings.timeout_sec}s.",
            ) from exc
        except OSError as exc:
            raise SecurityGuardError(
                "TSHARK_ERROR",
                f"Failed to execute analysis binary: {exc.strerror or 'OS error'}",
            ) from exc

        raw_stdout = completed.stdout or b""
        truncated = len(raw_stdout) > self.settings.max_output_bytes
        if truncated:
            raw_stdout = raw_stdout[: self.settings.max_output_bytes]

        raw_stderr = (completed.stderr or b"")[:MAX_STDERR_BYTES]
        stdout_text = raw_stdout.decode("utf-8", errors="replace")
        stderr_text = raw_stderr.decode("utf-8", errors="replace")

        if completed.returncode != 0:
            safe_stderr = self._sanitize_stderr(stderr_text)
            raise SecurityGuardError(
                "TSHARK_ERROR",
                f"Command failed with exit code {completed.returncode}: {safe_stderr}",
            )

        return CommandResult(
            stdout=stdout_text,
            stderr=stderr_text,
            returncode=completed.returncode,
            truncated=truncated,
        )
