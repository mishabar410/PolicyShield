"""Trace recorder for PolicyShield — JSONL audit logging."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from policyshield.core.models import Verdict

logger = logging.getLogger(__name__)


def _stable_default(obj: Any) -> Any:
    """Deterministic serialization for non-JSON types (Issue #139)."""
    if isinstance(obj, datetime):
        return obj.isoformat()
    if isinstance(obj, (set, frozenset)):
        return sorted(obj, key=str)
    if hasattr(obj, "__dict__"):
        return {k: v for k, v in sorted(obj.__dict__.items())}
    return repr(obj)  # More stable than str()


def compute_args_hash(args: dict) -> str:
    """Compute a SHA-256 hash of arguments for privacy mode.

    Args:
        args: Argument dictionary to hash.

    Returns:
        Hex string of SHA-256 hash.
    """
    serialized = json.dumps(args, sort_keys=True, default=_stable_default)
    return hashlib.sha256(serialized.encode()).hexdigest()


class TraceRecorder:
    """Records audit logs in JSONL format.

    Features:
        - Batched writes for performance
        - Privacy mode (args hashing)
        - Context manager support
        - Auto-named trace files
    """

    def __init__(
        self,
        output_dir: str | Path,
        batch_size: int = 100,
        privacy_mode: bool = False,
        max_file_size: int = 100 * 1024 * 1024,  # 100MB
        rotation: str = "size",  # "size" | "daily" | "none"
        retention_days: int = 30,
        on_buffer_overflow: Any | None = None,  # Issue #73: Callback(dropped_count)
    ):
        import atexit

        self._output_dir = Path(output_dir).resolve()
        self._batch_size = batch_size
        self._privacy_mode = privacy_mode
        self._max_file_size = max_file_size
        self._rotation = rotation
        self._retention_days = retention_days
        self._on_buffer_overflow = on_buffer_overflow  # Issue #73
        self._current_date = datetime.now(timezone.utc).strftime("%Y%m%d")
        self._buffer: list[dict] = []
        self._file_path: Path | None = None
        self._file_handle: Any = None  # persistent file handle
        self._record_count = 0
        self._flush_count = 0  # Issue #98: Track flushes for periodic cleanup
        self._lock = threading.Lock()
        self._closed = False

        # Ensure output directory exists
        self._output_dir.mkdir(parents=True, exist_ok=True)
        self._file_path = self._generate_file_path()

        # Register atexit handler for crash safety
        atexit.register(self._atexit_flush)

    def close(self) -> None:
        """Flush and deregister atexit handler."""
        import atexit

        if not self._closed:
            self.flush()
            if self._file_handle is not None:
                try:
                    self._file_handle.close()
                except Exception:
                    pass
                self._file_handle = None
            atexit.unregister(self._atexit_flush)
            self._closed = True

    def __enter__(self) -> TraceRecorder:
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def _atexit_flush(self) -> None:
        """Flush remaining buffer on process exit (best effort)."""
        if not self._closed:
            try:
                self.flush()
            except Exception:
                pass

    def _generate_file_path(self) -> Path:
        """Generate a timestamped trace file path (unique even within same second)."""
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        base = self._output_dir / f"trace_{timestamp}.jsonl"
        if not base.exists():
            return base
        # Issue #151: Append counter with upper bound to prevent infinite loop
        max_counter = 10_000
        for counter in range(1, max_counter + 1):
            candidate = self._output_dir / f"trace_{timestamp}_{counter}.jsonl"
            if not candidate.exists():
                return candidate
        raise RuntimeError(f"Cannot generate unique trace file path after {max_counter} attempts in {self._output_dir}")

    def record(
        self,
        session_id: str,
        tool: str,
        verdict: Verdict,
        rule_id: str | None = None,
        pii_types: list[str] | None = None,
        latency_ms: float = 0.0,
        args: dict | None = None,
        approval_info: dict | None = None,
    ) -> None:
        """Add a trace record to the buffer.

        Args:
            session_id: Session identifier.
            tool: Tool name.
            verdict: The verdict.
            rule_id: ID of the matched rule.
            pii_types: List of detected PII type names.
            latency_ms: Processing latency in milliseconds.
            args: Original arguments (hashed in privacy mode).
            approval_info: Optional approval audit trail data.
        """
        # Issue #133: Silently drop records after close
        if self._closed:
            return

        entry: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "session_id": session_id,
            "tool": tool,
            "verdict": verdict.value,
        }

        if rule_id:
            entry["rule_id"] = rule_id
        if pii_types:
            entry["pii_types"] = pii_types
        if latency_ms > 0:
            entry["latency_ms"] = round(latency_ms, 2)
        if args:
            if self._privacy_mode:
                entry["args_hash"] = compute_args_hash(args)
            else:
                entry["args"] = args
        if approval_info:
            entry["approval"] = approval_info

        self._record(entry)

    def record_event(self, event: str, **fields: str | None) -> None:
        """Append a lifecycle event to a recorder dedicated to audit events."""
        self._record(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "event": event,
                **{name: value for name, value in fields.items() if value is not None},
            }
        )

    def _record(self, entry: dict[str, Any]) -> None:
        with self._lock:
            if self._closed:
                return
            self._buffer.append(entry)
            self._record_count += 1
            if len(self._buffer) >= self._batch_size:
                self._flush_unlocked()

    def flush(self) -> None:
        """Write buffered records to the trace file."""
        # Issue #86: Guard against flushing after close
        if self._closed:
            return
        with self._lock:
            self._flush_unlocked()

    def _open_file(self, path: Path):
        """Open trace file with restricted permissions (0o600 on Unix)."""
        import sys

        if sys.platform != "win32":
            fd = os.open(str(path), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            stat_result = os.fstat(fd)
            current = stat_result.st_mode & 0o777
            if current != 0o600:
                os.fchmod(fd, 0o600)
                logger.warning(
                    "Fixed trace file permissions: %s (%o → 600)",
                    path,
                    current,
                )
            return os.fdopen(fd, "a", encoding="utf-8")
        else:
            if not path.exists():
                path.touch()
            return open(path, "a", encoding="utf-8")  # noqa: SIM115

    def _flush_unlocked(self) -> None:
        """Flush buffer without acquiring the lock (caller must hold it)."""
        if not self._buffer:
            return

        if self._should_rotate():
            self._rotate()
            # Close old handle so the new file is opened below
            if self._file_handle is not None:
                try:
                    self._file_handle.close()
                except Exception:
                    pass
                self._file_handle = None

        try:
            assert self._file_path is not None
            if self._file_handle is None:
                self._file_handle = self._open_file(self._file_path)
            f = self._file_handle
            for entry in self._buffer:
                f.write(json.dumps(entry, default=str) + "\n")
            f.flush()
        except OSError as exc:
            # Close the handle so the next flush attempt re-opens
            if self._file_handle is not None:
                try:
                    self._file_handle.close()
                except Exception:
                    pass
                self._file_handle = None
            logger.error(
                "Failed to write trace file %s: %s (retaining %d records for retry)",
                self._file_path,
                exc,
                len(self._buffer),
            )
            # Don't clear buffer — records will be retried on next flush.
            # Cap retained buffer to prevent unbounded memory growth.
            max_retained = self._batch_size * 10
            if len(self._buffer) > max_retained:
                dropped = len(self._buffer) - max_retained
                self._buffer = self._buffer[-max_retained:]
                logger.warning("Trace buffer overflow: dropped %d oldest records", dropped)
                # Issue #73: Notify via callback
                if self._on_buffer_overflow:
                    try:
                        self._on_buffer_overflow(dropped)
                    except Exception:
                        pass
            return

        self._buffer.clear()
        self._flush_count += 1
        # Issue #98: Periodic cleanup every 100 flushes
        if self._flush_count % 100 == 0:
            try:
                self.cleanup_old_traces()
            except Exception:
                pass

    @property
    def record_count(self) -> int:
        """Return total records written (including buffered)."""
        return self._record_count

    @property
    def file_path(self) -> Path | None:
        """Return the current trace file path."""
        return self._file_path

    def _should_rotate(self) -> bool:
        """Check if current trace file needs rotation."""
        if self._file_path is None or not self._file_path.exists():
            return False
        if self._rotation == "size":
            return self._file_path.stat().st_size >= self._max_file_size
        if self._rotation == "daily":
            today = datetime.now(timezone.utc).strftime("%Y%m%d")
            return today != self._current_date
        return False

    def _rotate(self) -> None:
        """Rotate to a new trace file."""
        self._file_path = self._generate_file_path()
        self._current_date = datetime.now(timezone.utc).strftime("%Y%m%d")
        logger.info("Rotated trace file to %s", self._file_path)

    def cleanup_old_traces(self) -> int:
        """Remove trace files older than retention_days. Returns count removed."""
        if self._retention_days <= 0:
            return 0
        cutoff = datetime.now(timezone.utc) - timedelta(days=self._retention_days)
        removed = 0
        for f in self._output_dir.glob("trace_*.jsonl"):
            if f.stat().st_mtime < cutoff.timestamp():
                f.unlink()
                removed += 1
        if removed:
            logger.info(
                "Cleaned up %d old trace files (retention=%dd)",
                removed,
                self._retention_days,
            )
        return removed
