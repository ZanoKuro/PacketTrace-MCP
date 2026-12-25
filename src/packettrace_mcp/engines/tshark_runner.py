"""Safe subprocess wrapper for tshark and capinfos (shell=False, streaming byte caps)."""

from __future__ import annotations

import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import IO

from packettrace_mcp.config import Settings
from packettrace_mcp.security.guards import SecurityGuardError

MAX_STDERR_BYTES = 65_536
_STREAM_CHUNK_BYTES = 16_384

_TSHARK_BOOL_FLAGS = frozenset({"-n", "-Q", "-q"})
_TSHARK_VALUE_FLAGS = frozenset({"-r", "-Y", "-T", "-E", "-e", "-z", "-c", "--export-objects"})
_CAPINFOS_ALLOWED_FLAGS = frozenset({"-T", "-Tm", "-m", "-c", "-u", "-a", "-e", "-S"})
_ALLOWED_EXPORT_PROTOCOLS = frozenset({"http", "imf", "smb"})


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str
    returncode: int
    truncated: bool


class TsharkRunner:
    """Executes tshark/capinfos safely with timeout, flag allowlists, and streaming byte caps."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings

    def run_tshark(self, args: list[str]) -> CommandResult:
        self._validate_binary_path(self.settings.tshark_path)
        self._validate_tshark_args(args)
        # Always enforce `-n` (disable network/MAC/transport name resolution) to prevent
        # live DNS OPSEC leaks and resolution hangs during offline DFIR analysis.
        effective_args = args if "-n" in args else ["-n", *args]
        return self._run([self.settings.tshark_path, *effective_args])

    def run_capinfos(self, args: list[str]) -> CommandResult:
        self._validate_binary_path(self.settings.capinfos_path)
        effective_args = self._validate_and_normalize_capinfos_args(args)
        return self._run([self.settings.capinfos_path, *effective_args])

    @staticmethod
    def _validate_binary_path(binary: str) -> None:
        if not binary or "\x00" in binary or any(ord(ch) < 32 for ch in binary):
            raise SecurityGuardError(
                "TSHARK_NOT_FOUND",
                "Configured analysis binary path is invalid.",
            )

    def _validate_tshark_args(self, args: list[str]) -> None:
        """Enforce a strict allowlist of offline tshark flags and evidence path checks."""
        for arg in args:
            if "\x00" in arg:
                raise SecurityGuardError(
                    "INVALID_PATH",
                    "Command arguments must not contain NUL bytes.",
                )

        idx = 0
        saw_input_file = False
        while idx < len(args):
            flag = args[idx]
            if flag in _TSHARK_BOOL_FLAGS:
                idx += 1
                continue

            if flag in _TSHARK_VALUE_FLAGS:
                if idx + 1 >= len(args):
                    raise SecurityGuardError(
                        "INVALID_FILTER",
                        f"Missing value for tshark flag: {flag}",
                    )
                value = args[idx + 1]
                if flag == "-r":
                    self._reject_leading_dash_filename(value)
                    self._assert_in_evidence_jail(value)
                    saw_input_file = True
                elif flag == "--export-objects":
                    self._validate_export_objects_arg(value)
                elif flag == "-c":
                    if not value.isdigit() or int(value) < 1:
                        raise SecurityGuardError(
                            "INVALID_FILTER",
                            "Packet count (-c) must be a positive integer.",
                        )
                idx += 2
                continue

            raise SecurityGuardError(
                "INVALID_FILTER",
                f"Disallowed tshark argument: {flag}",
            )

        if not saw_input_file:
            raise SecurityGuardError(
                "INVALID_PATH",
                "tshark invocation must specify a read-only input file via -r.",
            )

    def _validate_and_normalize_capinfos_args(self, args: list[str]) -> list[str]:
        """Validate capinfos flags and ensure `--` separates flags from the evidence path."""
        if not args:
            raise SecurityGuardError("INVALID_PATH", "capinfos requires an evidence file path.")

        for arg in args:
            if "\x00" in arg:
                raise SecurityGuardError(
                    "INVALID_PATH",
                    "Command arguments must not contain NUL bytes.",
                )

        flags: list[str] = []
        target: str | None = None
        idx = 0
        while idx < len(args):
            flag = args[idx]
            if flag == "--":
                if idx + 2 != len(args):
                    raise SecurityGuardError(
                        "INVALID_PATH",
                        "capinfos expects exactly one evidence path after '--'.",
                    )
                target = args[idx + 1]
                break
            if idx == len(args) - 1:
                target = flag
                break
            if flag in _CAPINFOS_ALLOWED_FLAGS:
                flags.append(flag)
                idx += 1
                continue
            raise SecurityGuardError(
                "INVALID_FILTER",
                f"Disallowed capinfos argument: {flag}",
            )

        if target is None:
            raise SecurityGuardError("INVALID_PATH", "capinfos requires an evidence file path.")

        self._reject_leading_dash_filename(target)
        self._assert_in_evidence_jail(target)
        return [*flags, "--", target]

    @staticmethod
    def _validate_export_objects_arg(value: str) -> None:
        if "," not in value:
            raise SecurityGuardError(
                "INVALID_PATH",
                "Invalid --export-objects specification.",
            )
        proto, dest_dir = value.split(",", 1)
        if proto not in _ALLOWED_EXPORT_PROTOCOLS:
            raise SecurityGuardError(
                "INVALID_FILTER",
                f"Disallowed export-objects protocol: {proto}",
            )
        if (
            not dest_dir
            or "," in dest_dir
            or "\x00" in dest_dir
            or dest_dir.startswith("-")
            or any(ord(ch) < 32 for ch in dest_dir)
        ):
            raise SecurityGuardError(
                "INVALID_PATH",
                "Invalid export-objects destination directory.",
            )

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

    def _assert_in_evidence_jail(self, target: str) -> None:
        jail = self.settings.resolved_evidence_dir()
        try:
            resolved = Path(target).expanduser().resolve(strict=False)
            resolved.relative_to(jail)
        except (OSError, ValueError) as exc:
            raise SecurityGuardError(
                "INVALID_PATH",
                "Evidence file path escapes the configured evidence directory.",
            ) from exc

    def _sanitize_stderr(self, text: str) -> str:
        """Strip configured host directory prefixes so internal paths are not leaked."""
        sanitized = text
        host_dirs: list[Path] = [
            self.settings.resolved_evidence_dir(),
            self.settings.resolved_quarantine_dir(),
            self.settings.resolved_audit_log().parent,
            Path(tempfile.gettempdir()).resolve(),
        ]
        try:
            host_dirs.append(Path.home().resolve())
        except OSError:
            pass

        # Replace longer paths first so subdirectories are masked cleanly.
        unique_strs = sorted({str(p) for p in host_dirs if str(p)}, key=len, reverse=True)
        for host_str in unique_strs:
            sanitized = sanitized.replace(host_str, "<sandbox>")
            sanitized = sanitized.replace(host_str.replace("\\", "/"), "<sandbox>")
        return sanitized.strip()[:300]

    @staticmethod
    def _terminate_process(proc: subprocess.Popen[bytes]) -> None:
        """Reliably terminate and reap a subprocess without leaving zombies."""
        if proc.poll() is not None:
            return
        try:
            proc.terminate()
        except OSError:
            return
        try:
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
            except OSError:
                pass
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                pass

    @staticmethod
    def _drain_bounded_stream(
        stream: IO[bytes] | None,
        limit: int,
        buf: bytearray,
        truncated_flag: list[bool],
        on_limit_exceeded: Callable[[], None] | None,
    ) -> None:
        """Read from a pipe with a strict RAM cap; optionally kill child on overflow."""
        if stream is None:
            return
        try:
            while True:
                chunk = stream.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                remaining = limit - len(buf)
                if remaining > 0:
                    if len(chunk) <= remaining:
                        buf.extend(chunk)
                        continue
                    buf.extend(chunk[:remaining])
                    truncated_flag[0] = True
                else:
                    truncated_flag[0] = True

                if on_limit_exceeded is not None:
                    on_limit_exceeded()
                    break
        except (OSError, ValueError):
            pass
        finally:
            try:
                stream.close()
            except OSError:
                pass

    def _run(self, argv: list[str]) -> CommandResult:
        try:
            proc = subprocess.Popen(
                argv,
                shell=False,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError as exc:
            binary_name = Path(argv[0]).name if argv else "tshark"
            raise SecurityGuardError(
                "TSHARK_NOT_FOUND",
                f"Required binary not found on PATH: {binary_name}",
            ) from exc
        except OSError as exc:
            raise SecurityGuardError(
                "TSHARK_ERROR",
                f"Failed to execute analysis binary: {exc.strerror or 'OS error'}",
            ) from exc

        stdout_buf = bytearray()
        stderr_buf = bytearray()
        stdout_truncated = [False]
        stderr_truncated = [False]
        stop_event = threading.Event()

        def _stop_on_stdout_cap() -> None:
            stop_event.set()
            self._terminate_process(proc)

        t_out = threading.Thread(
            target=self._drain_bounded_stream,
            args=(
                proc.stdout,
                self.settings.max_output_bytes,
                stdout_buf,
                stdout_truncated,
                _stop_on_stdout_cap,
            ),
            daemon=True,
        )
        t_err = threading.Thread(
            target=self._drain_bounded_stream,
            args=(
                proc.stderr,
                MAX_STDERR_BYTES,
                stderr_buf,
                stderr_truncated,
                None,
            ),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        timed_out = False
        deadline = time.monotonic() + self.settings.timeout_sec
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    self._terminate_process(proc)
                    break
                try:
                    proc.wait(timeout=min(0.25, remaining))
                    break
                except subprocess.TimeoutExpired:
                    if stop_event.is_set() and proc.poll() is not None:
                        break
        finally:
            if proc.poll() is None:
                self._terminate_process(proc)
            t_out.join(timeout=2.0)
            t_err.join(timeout=2.0)

        if timed_out:
            raise SecurityGuardError(
                "TIMEOUT",
                f"Command exceeded timeout of {self.settings.timeout_sec}s.",
            )

        truncated = stdout_truncated[0]
        returncode = proc.returncode if proc.returncode is not None else 0
        stdout_text = bytes(stdout_buf).decode("utf-8", errors="replace")
        stderr_text = bytes(stderr_buf).decode("utf-8", errors="replace")

        # If we intentionally terminated the child because stdout reached max_output_bytes,
        # treat the result as a clean bounded truncation rather than an execution failure.
        if returncode != 0 and not truncated:
            safe_stderr = self._sanitize_stderr(stderr_text)
            raise SecurityGuardError(
                "TSHARK_ERROR",
                f"Command failed with exit code {returncode}: {safe_stderr}",
            )

        return CommandResult(
            stdout=stdout_text,
            stderr=stderr_text,
            returncode=0 if truncated else returncode,
            truncated=truncated,
        )
