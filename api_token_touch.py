"""Coalescing worker for best-effort API token last_used_at updates.

Authorization stays synchronous; this module only persists telemetry.  The
queue holds immutable token ids and candidate timestamps (never raw bearer
values or token hashes).  Each persist step re-reads data.json and saves the
fresh document while the application's DATA_LOCK is held, so an old request
snapshot can never overwrite unrelated state.
"""
import asyncio
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Optional


def normalize_timestamp(value: Any) -> Optional[datetime]:
    """Parse ISO/datetime into an aware UTC datetime.

    Naive values are treated as UTC so naive and aware timestamps can always
    be compared strictly instead of falling back on subtraction errors.
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value)
        except (TypeError, ValueError):
            return None
    else:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


_parse_timestamp = normalize_timestamp


def _touch_is_newer(candidate: str, current: str) -> bool:
    """True when candidate is at least as new as the pending timestamp."""
    new_dt = normalize_timestamp(candidate)
    old_dt = normalize_timestamp(current)
    if new_dt is not None and old_dt is not None:
        return new_dt >= old_dt
    return str(candidate) >= str(current)


def _should_apply_touch(entry: dict, candidate: str, interval: float) -> bool:
    """Apply a candidate only when it is due and not older than stored time."""
    candidate_dt = normalize_timestamp(candidate)
    if candidate_dt is None:
        return False
    last = entry.get('last_used_at')
    if last:
        previous = normalize_timestamp(last)
        if previous is not None:
            if previous >= candidate_dt:
                return False
            if (candidate_dt - previous).total_seconds() < interval:
                return False
    return True


class ApiTokenTouchWorker:
    """One coalescing worker per process; all disk work stays off the loop."""

    def __init__(self, *, load: Callable[[], dict], save: Callable[[dict], Any],
                 lock_provider: Callable[[], Any], logger: Any,
                 interval_getter: Callable[[], float],
                 shutdown_timeout: float = 2.0):
        self._load = load
        self._save = save
        self._lock = lock_provider
        self._logger = logger
        self._interval = interval_getter
        self._shutdown_timeout = shutdown_timeout

        self._pending = {}
        self._pending_lock = threading.Lock()
        self._loop = None
        self._task = None
        self._wake = None
        self._state_changed = None
        self._accepting = False
        self._stopping = False
        self._processing = False
        # Remaining items of the batch currently owned by _run (the one in
        # flight plus not-yet-started batch entries), for accurate shutdown logs.
        self._in_flight = 0
        self.stats = {
            'queued': 0,
            'written': 0,
            'skipped': 0,
            'skipped_revoked': 0,
            'failed': 0,
            'rejected_after_close': 0,
        }

    def start(self):
        """Start the worker on the currently running (main) event loop."""
        loop = asyncio.get_running_loop()
        wake = asyncio.Event()
        state_changed = asyncio.Event()
        with self._pending_lock:
            self._pending.clear()
            self._loop = loop
            self._wake = wake
            self._state_changed = state_changed
            self._accepting = True
            self._stopping = False
            self._processing = False
            self._in_flight = 0
        self._task = loop.create_task(
            self._run(wake, state_changed), name='api-token-last-used-worker')

    def submit(self, token_id: Any, candidate: Any) -> bool:
        """Queue one immutable (token id, candidate timestamp) touch O(1)."""
        token_id = str(token_id or '')
        candidate = str(candidate) if candidate is not None else ''
        if not token_id or _parse_timestamp(candidate) is None:
            return False
        with self._pending_lock:
            if not self._accepting:
                self.stats['rejected_after_close'] += 1
                return False
            current = self._pending.get(token_id)
            if current is None or _touch_is_newer(candidate, current):
                self._pending[token_id] = candidate
            self.stats['queued'] += 1
            loop = self._loop
        self._schedule_wake(loop)
        return True

    def _schedule_wake(self, loop):
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(self._on_wake)
        except RuntimeError:
            pass

    def _on_wake(self):
        wake = self._wake
        if wake is not None:
            wake.set()

    def _has_pending(self) -> bool:
        with self._pending_lock:
            return bool(self._pending)

    def _take_batch(self):
        with self._pending_lock:
            batch = list(self._pending.items())
            self._pending.clear()
            return batch

    def _discard_pending(self) -> int:
        with self._pending_lock:
            count = len(self._pending)
            self._pending.clear()
            return count

    def _log_leftover(self, count: int):
        self._logger.warning(
            "API token last_used_at shutdown drain timed out; "
            "dropped %d pending update(s)", count)

    async def _run(self, wake, state_changed):
        while True:
            if not self._has_pending():
                if self._stopping:
                    break
                wake.clear()
                if self._has_pending():
                    continue
                await wake.wait()
                continue
            batch = self._take_batch()
            if not batch:
                continue
            self._processing = True
            self._in_flight = len(batch)
            try:
                for token_id, candidate in batch:
                    await self._persist_one(token_id, candidate)
                    self._in_flight -= 1
            finally:
                self._in_flight = 0
                self._processing = False
                state_changed.set()

    async def _persist_one(self, token_id: str, candidate: str):
        try:
            async with self._lock():
                fresh = await asyncio.to_thread(self._load)
                tokens = fresh.get('api_tokens') if isinstance(fresh, dict) else None
                if not isinstance(tokens, list):
                    tokens = []
                entry = next(
                    (t for t in tokens if isinstance(t, dict)
                     and str(t.get('id') or '') == token_id),
                    None,
                )
                if entry is None:
                    self.stats['skipped_revoked'] += 1
                    return
                if not _should_apply_touch(entry, candidate, self._interval()):
                    self.stats['skipped'] += 1
                    return
                entry['last_used_at'] = candidate
                await asyncio.to_thread(self._save, fresh)
                self.stats['written'] += 1
        except asyncio.CancelledError:
            raise
        except Exception:
            self.stats['failed'] += 1
            self._logger.warning("Failed to persist API token last_used_at")

    async def drain(self, timeout: Optional[float] = None) -> bool:
        """Wait until the queue is empty and no persist step is in flight."""
        loop = asyncio.get_running_loop()
        task = self._task
        if task is None or task.get_loop() is not loop:
            return not self._has_pending()
        deadline = None if timeout is None else loop.time() + max(0.0, float(timeout))
        while True:
            if not self._has_pending() and not self._processing:
                return True
            if task.done():
                return False
            wake = self._wake
            state_changed = self._state_changed
            if wake is not None:
                wake.set()
            if state_changed is not None:
                state_changed.clear()
            if not self._has_pending() and not self._processing:
                return True
            if deadline is None:
                wait_timeout = None
            else:
                wait_timeout = deadline - loop.time()
                if wait_timeout <= 0:
                    return False
            try:
                if wait_timeout is None:
                    await state_changed.wait()
                else:
                    await asyncio.wait_for(state_changed.wait(), wait_timeout)
            except asyncio.TimeoutError:
                return False

    async def close(self, timeout: Optional[float] = None):
        """Reject new touches, drain within a bounded timeout, then stop."""
        with self._pending_lock:
            self._accepting = False
            self._stopping = True
        loop = asyncio.get_running_loop()
        task = self._task
        wake = self._wake
        if wake is not None:
            wake.set()
        if task is None or task.get_loop() is not loop:
            dropped = self._discard_pending()
            in_flight = self._in_flight if self._processing else 0
            if dropped or in_flight:
                self._log_leftover(dropped + in_flight)
            self._task = None
            with self._pending_lock:
                self._loop = None
            return
        budget = self._shutdown_timeout if timeout is None else float(timeout)
        drained = await self.drain(timeout=max(0.0, budget))
        if not drained:
            pending_left = self._discard_pending()
            in_flight = self._in_flight if self._processing else 0
            self._log_leftover(pending_left + in_flight)
        if not task.done():
            if wake is not None:
                wake.set()
            if not drained:
                task.cancel()
            try:
                await asyncio.wait_for(task, timeout=0.5)
            except asyncio.CancelledError:
                pass
            except asyncio.TimeoutError:
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass
            except Exception:
                pass
        self._task = None
        self._wake = None
        self._state_changed = None
        with self._pending_lock:
            self._loop = None
            self._stopping = False
