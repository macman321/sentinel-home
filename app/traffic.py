"""Real-time network traffic capture using psutil polling."""

import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Callable, List, Optional

import psutil
import shutil
import subprocess
import sys

from sentinel_home import config


def _busiest_interface() -> str:
    """Fallback when the routing table can't be read: the non-loopback interface with the most traffic."""
    try:
        io = psutil.net_io_counters(pernic=True)
        names = [n for n in io if not n.startswith(("lo", "utun", "awdl", "llw", "bridge", "docker", "veth"))]
        return max(names, key=lambda n: io[n].bytes_recv + io[n].bytes_sent) if names else ""
    except Exception:
        return ""


def primary_interface(fallback: str = "") -> str:
    """This machine's internet interface: local_sensor.interface, or (when "auto") the one holding the
    default route. Only reads the local routing table; nothing is sent on the network."""
    want = str(config.get()["local_sensor"]["interface"] or "auto")
    if want != "auto":
        return want
    try:
        if sys.platform == "darwin" and shutil.which("route"):
            out = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=3).stdout
            for line in out.splitlines():
                if line.strip().startswith("interface:"):
                    return line.split(":", 1)[1].strip() or fallback or _busiest_interface()
        elif shutil.which("ip"):
            out = subprocess.run(["ip", "-o", "route", "show", "default"], capture_output=True, text=True, timeout=3).stdout
            parts = out.split()
            if "dev" in parts:
                return parts[parts.index("dev") + 1]
    except Exception:
        pass
    return fallback or _busiest_interface()


@dataclass
class InterfaceSample:
    timestamp: float
    interface: str
    rx_bytes: int
    tx_bytes: int
    rx_packets: int
    tx_packets: int
    rx_errors: int = 0
    tx_errors: int = 0


class TrafficMonitor:
    """Monitor interface traffic in real time by polling psutil net_io_counters."""

    def __init__(self, interface: Optional[str] = None, history_seconds: int = 300, poll_interval: float = 1.0):
        self.follow_default = interface is None
        self._iface_checked = time.time()
        self.interface = interface or ""   # resolved in start(), so importing this module runs nothing
        self.poll_interval = poll_interval
        self.history_seconds = history_seconds
        self.history: deque = deque(maxlen=history_seconds)
        self._callbacks: List[Callable[[InterfaceSample], None]] = []
        self._thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self.last_sample: Optional[InterfaceSample] = None

    def add_callback(self, cb: Callable[[InterfaceSample], None]):
        with self._lock:
            self._callbacks.append(cb)

    def remove_callback(self, cb: Callable[[InterfaceSample], None]):
        with self._lock:
            if cb in self._callbacks:
                self._callbacks.remove(cb)

    def _notify(self, sample: InterfaceSample):
        with self._lock:
            cbs = list(self._callbacks)
        for cb in cbs:
            try:
                cb(sample)
            except Exception:
                pass

    def _read_sample(self) -> Optional[InterfaceSample]:
        try:
            if self.follow_default and time.time() - self._iface_checked > 30:
                self._iface_checked = time.time()
                cur = primary_interface(self.interface)
                if cur != self.interface:
                    self.interface, self.last_sample = cur, None  # counters differ per NIC: restart the delta
            counters = psutil.net_io_counters(pernic=True)
            data = counters.get(self.interface)
            if data is None:
                return None
            return InterfaceSample(
                timestamp=time.time(),
                interface=self.interface,
                rx_bytes=data.bytes_recv,
                tx_bytes=data.bytes_sent,
                rx_packets=data.packets_recv,
                tx_packets=data.packets_sent,
                rx_errors=data.errin,
                tx_errors=data.errout,
            )
        except Exception:
            return None

    def _compute_delta(self, sample: InterfaceSample) -> Optional[InterfaceSample]:
        if self.last_sample is None:
            self.last_sample = sample
            return None
        if sample.timestamp <= self.last_sample.timestamp:
            return None
        dt = sample.timestamp - self.last_sample.timestamp
        if dt <= 0:
            return None
        delta = InterfaceSample(
            timestamp=sample.timestamp,
            interface=sample.interface,
            rx_bytes=max(0, int((sample.rx_bytes - self.last_sample.rx_bytes) / dt)),
            tx_bytes=max(0, int((sample.tx_bytes - self.last_sample.tx_bytes) / dt)),
            rx_packets=max(0, int((sample.rx_packets - self.last_sample.rx_packets) / dt)),
            tx_packets=max(0, int((sample.tx_packets - self.last_sample.tx_packets) / dt)),
            rx_errors=max(0, int((sample.rx_errors - self.last_sample.rx_errors) / dt)),
            tx_errors=max(0, int((sample.tx_errors - self.last_sample.tx_errors) / dt)),
        )
        self.last_sample = sample
        return delta

    def _run(self):
        while not self._stop_event.is_set():
            sample = self._read_sample()
            if sample:
                delta = self._compute_delta(sample)
                if delta is not None:
                    self.history.append(delta)
                    self._notify(delta)
            time.sleep(self.poll_interval)

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        if not self.interface:
            self.interface = primary_interface()
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=3)

    def get_history(self) -> List[InterfaceSample]:
        return list(self.history)


class DemoTrafficMonitor(TrafficMonitor):
    """Demo mode: a made-up, smoothly varying rate. Reads nothing from this machine."""

    def __init__(self):
        super().__init__(interface="demo0")
        self.follow_default = False

    def _run(self):
        import math
        import random
        rnd = random.Random(7)
        now = time.time()
        for i in range(self.history_seconds, 0, -1):   # pre-fill so charts are not empty on first load
            self.history.append(self._fake(now - i, rnd, math))
        while not self._stop_event.is_set():
            s = self._fake(time.time(), rnd, math)
            self.history.append(s)
            self._notify(s)
            time.sleep(self.poll_interval)

    @staticmethod
    def _fake(t, rnd, math):
        wave = 1 + 0.6 * math.sin(t / 37) + 0.3 * math.sin(t / 7)
        rx = max(20_000, int(900_000 * wave + rnd.uniform(-150_000, 250_000)))
        tx = max(8_000, int(140_000 * wave + rnd.uniform(-40_000, 60_000)))
        return InterfaceSample(timestamp=t, interface="demo0", rx_bytes=rx, tx_bytes=tx,
                               rx_packets=rx // 900, tx_packets=tx // 400)


# Global singleton monitor (follows the default route unless local_sensor.interface names one).
traffic_monitor = DemoTrafficMonitor() if config.demo() else TrafficMonitor()
