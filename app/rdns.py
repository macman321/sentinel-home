"""Reverse DNS with a per-call deadline.

Never use socket.setdefaulttimeout() for this: it is process-global, so every socket accepted afterwards
(including long-lived WebSockets) inherits the timeout and is torn down after a quiet interval.
gethostbyaddr() ignores socket timeouts anyway, so the deadline is enforced with a worker thread.
"""
import socket
from concurrent.futures import ThreadPoolExecutor, TimeoutError as _Timeout
from functools import lru_cache

_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="rdns")


@lru_cache(maxsize=4096)
def _lookup(ip: str):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return None


def rdns(ip: str, timeout: float = 1.5):
    try:
        return _pool.submit(_lookup, ip).result(timeout=timeout)
    except _Timeout:
        return None
