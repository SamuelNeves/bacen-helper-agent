"""Sliding-window circuit breakers protecting external BCB and Vertex RAG dependencies (SPEC-02 5.4)."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable
from enum import StrEnum
from typing import Any


class CircuitState(StrEnum):
    """Canonical circuit breaker states."""

    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitOpenError(Exception):
    """Raised when a protected dependency call is rejected because the breaker is OPEN."""

    def __init__(self, breaker_name: str, retry_after_s: float) -> None:
        super().__init__(
            f"Circuit breaker '{breaker_name}' is OPEN; retry after {retry_after_s:.1f}s."
        )
        self.breaker_name = breaker_name
        self.retry_after_s = retry_after_s


class CircuitBreaker:
    """Thread-safe sliding-window circuit breaker with single-probe HALF_OPEN recovery."""

    def __init__(
        self,
        *,
        name: str,
        failure_threshold: int = 5,
        window_seconds: float = 60.0,
        recovery_timeout_s: float = 120.0,
        half_open_success_threshold: int = 1,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if window_seconds <= 0.0:
            raise ValueError("window_seconds must be > 0")
        if recovery_timeout_s <= 0.0:
            raise ValueError("recovery_timeout_s must be > 0")
        if half_open_success_threshold < 1:
            raise ValueError("half_open_success_threshold must be >= 1")

        self.name = name
        self.failure_threshold = failure_threshold
        self.window_seconds = window_seconds
        self.recovery_timeout_s = recovery_timeout_s
        self.half_open_success_threshold = half_open_success_threshold
        self._clock = clock

        self._lock = threading.Lock()
        self._state: CircuitState = CircuitState.CLOSED
        self._failures: deque[float] = deque()
        self._opened_at: float | None = None
        self._half_open_probe_in_flight: bool = False
        self._half_open_successes: int = 0

    def _prune_failures_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        while self._failures and self._failures[0] < cutoff:
            self._failures.popleft()

    def _refresh_state_locked(self, now: float) -> CircuitState:
        if self._state == CircuitState.OPEN and self._opened_at is not None:
            elapsed = now - self._opened_at
            if elapsed >= self.recovery_timeout_s:
                self._state = CircuitState.HALF_OPEN
                self._half_open_probe_in_flight = False
                self._half_open_successes = 0
        return self._state

    @property
    def state(self) -> CircuitState:
        """Return current effective circuit state."""
        with self._lock:
            return self._refresh_state_locked(self._clock())

    def remaining_cooldown_s(self) -> float:
        """Return remaining seconds until OPEN transitions to HALF_OPEN."""
        with self._lock:
            now = self._clock()
            state = self._refresh_state_locked(now)
            if state != CircuitState.OPEN or self._opened_at is None:
                return 0.0
            remaining = self.recovery_timeout_s - (now - self._opened_at)
            return max(0.0, remaining)

    def allow_request(self) -> bool:
        """Return True if a request is allowed to execute; permits a single HALF_OPEN probe."""
        with self._lock:
            now = self._clock()
            state = self._refresh_state_locked(now)
            if state == CircuitState.CLOSED:
                return True
            if state == CircuitState.HALF_OPEN and not self._half_open_probe_in_flight:
                self._half_open_probe_in_flight = True
                return True
            return False

    def record_success(self) -> None:
        """Record a successful dependency invocation."""
        with self._lock:
            now = self._clock()
            state = self._refresh_state_locked(now)
            if state == CircuitState.HALF_OPEN:
                self._half_open_probe_in_flight = False
                self._half_open_successes += 1
                if self._half_open_successes >= self.half_open_success_threshold:
                    self._state = CircuitState.CLOSED
                    self._failures.clear()
                    self._opened_at = None
                    self._half_open_successes = 0
            elif state == CircuitState.CLOSED:
                self._prune_failures_locked(now)

    def record_failure(self) -> None:
        """Record a retryable dependency failure and open the circuit if threshold is breached."""
        with self._lock:
            now = self._clock()
            state = self._refresh_state_locked(now)
            if state == CircuitState.HALF_OPEN:
                self._state = CircuitState.OPEN
                self._opened_at = now
                self._half_open_probe_in_flight = False
                self._half_open_successes = 0
                return

            if state == CircuitState.CLOSED:
                self._prune_failures_locked(now)
                self._failures.append(now)
                if len(self._failures) >= self.failure_threshold:
                    self._state = CircuitState.OPEN
                    self._opened_at = now
                    self._failures.clear()

    def reset(self) -> None:
        """Reset circuit breaker cleanly to CLOSED state (used in tests and recovery)."""
        with self._lock:
            self._state = CircuitState.CLOSED
            self._failures.clear()
            self._opened_at = None
            self._half_open_probe_in_flight = False
            self._half_open_successes = 0

    def snapshot(self) -> dict[str, Any]:
        """Return structured state snapshot for /readyz and OpenTelemetry attributes."""
        with self._lock:
            now = self._clock()
            state = self._refresh_state_locked(now)
            self._prune_failures_locked(now)
            remaining = 0.0
            if state == CircuitState.OPEN and self._opened_at is not None:
                remaining = max(0.0, self.recovery_timeout_s - (now - self._opened_at))
            return {
                "name": self.name,
                "state": state.value,
                "recent_failures": len(self._failures),
                "failure_threshold": self.failure_threshold,
                "remaining_cooldown_s": round(remaining, 2),
            }


POL_CB_BCB_LIVE = CircuitBreaker(
    name="POL_CB_BCB_LIVE",
    failure_threshold=5,
    window_seconds=60.0,
    recovery_timeout_s=120.0,
    half_open_success_threshold=1,
)

POL_CB_VERTEX_RAG = CircuitBreaker(
    name="POL_CB_VERTEX_RAG",
    failure_threshold=5,
    window_seconds=60.0,
    recovery_timeout_s=30.0,
    half_open_success_threshold=1,
)
