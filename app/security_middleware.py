from collections import defaultdict, deque
import hashlib
import os
from threading import Lock
import time


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)

    def check(self, bucket: str, client_key: str, limit: int, window_seconds: int = 60) -> tuple[bool, int, int]:
        """Returns (allowed, remaining, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds
        key = (bucket, client_key)
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, int(window_seconds - (now - q[0])) + 1)
                return False, 0, retry_after
            q.append(now)
            remaining = max(0, limit - len(q))
            return True, remaining, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class LoginBruteForceGuard:
    """Tracks consecutive failed login attempts and temporarily locks abused accounts/IPs."""

    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 300) -> None:
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._lock = Lock()
        self._failures: dict[str, list] = {}  # key -> [count, locked_until_mono]

    def is_locked(self, ident: str, client_ip: str) -> tuple[bool, int]:
        key = f"{ident.lower()}@{client_ip}"
        now = time.monotonic()
        with self._lock:
            rec = self._failures.get(key)
            if not rec:
                return False, 0
            count, locked_until = rec
            if locked_until > now:
                return True, max(1, int(locked_until - now))
            if locked_until and locked_until <= now:
                self._failures.pop(key, None)
            return False, 0

    def record_failure(self, ident: str, client_ip: str) -> tuple[bool, int]:
        key = f"{ident.lower()}@{client_ip}"
        now = time.monotonic()
        with self._lock:
            count, locked_until = self._failures.get(key, [0, 0.0])
            if locked_until and locked_until <= now:
                count = 0
                locked_until = 0.0
            count += 1
            if count >= self.max_attempts:
                locked_until = now + self.lockout_seconds
                self._failures[key] = [count, locked_until]
                return True, self.lockout_seconds
            self._failures[key] = [count, 0.0]
            return False, 0

    def record_success(self, ident: str, client_ip: str) -> None:
        key = f"{ident.lower()}@{client_ip}"
        with self._lock:
            self._failures.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


def hash_ip(ip_address: str) -> str:
    return hashlib.sha256((ip_address or "unknown").encode("utf-8")).hexdigest()[:16]


def rate_limit_bucket_for_path(path: str, method: str) -> tuple[str, int, int] | None:
    """Maps request path + method to (bucket_name, max_requests, window_seconds)."""
    if path in ("/health", "/favicon.ico") or path.startswith("/static/"):
        return None
    if os.getenv("DISABLE_RATE_LIMIT", "").strip().lower() in ("1", "true", "yes"):
        return None
    if path in ("/auth/login", "/auth/register", "/auth/setup"):
        return ("auth", int(os.getenv("RATE_LIMIT_AUTH_PER_MIN", "25")), 60)
    if path == "/scans/trigger" and method.upper() == "POST":
        return ("scan_trigger", int(os.getenv("RATE_LIMIT_SCAN_PER_MIN", "20")), 60)
    if path == "/threat-intel/sync" and method.upper() == "POST":
        return ("intel_sync", int(os.getenv("RATE_LIMIT_INTEL_PER_MIN", "15")), 60)
    return ("api", int(os.getenv("RATE_LIMIT_API_PER_MIN", "300")), 60)
