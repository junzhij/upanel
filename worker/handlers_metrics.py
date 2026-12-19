"""Lightweight pure-stdlib Linux host telemetry sampler (CPU, Memory, Network, Disk, Load).

Maintains a two-tier in-memory ring buffer:
- High-resolution tier: 2-second interval, 1800 points (1 hour)
- Long-horizon tier: 30-second interval, 2880 points (24 hours)
"""

from __future__ import annotations

import collections
import concurrent.futures
import json
import os
import platform
import shutil
import socket
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from typing import Any

from worker.config import WorkerConfig

_VIRTUAL_NIC_PREFIXES = (
    "lo",
    "veth",
    "docker",
    "br-",
    "virbr",
    "cali",
    "flannel",
    "cni",
    "tunl",
    "sit",
    "ip6tnl",
)

_WINDOW_SECONDS: dict[str, int] = {
    "5m": 300,
    "15m": 900,
    "1h": 3600,
    "6h": 21600,
    "24h": 86400,
}


def _is_virtual_nic(name: str) -> bool:
    if name == "lo":
        return True
    return any(name.startswith(pref) for pref in _VIRTUAL_NIC_PREFIXES if pref != "lo")


def _detect_cpu_model() -> tuple[str, int]:
    cores = os.cpu_count() or 1
    model = ""
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if ":" not in line:
                    continue
                k, v = [x.strip() for x in line.split(":", 1)]
                if k.lower() in ("model name", "hardware", "processor") and v and not v.isdigit():
                    model = v
                    break
    except OSError:
        pass

    if not model:
        try:
            proc = subprocess.run(
                ["lscpu"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=3.0,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            )
            if proc.returncode == 0:
                vendor = ""
                mname = ""
                for line in proc.stdout.splitlines():
                    if ":" not in line:
                        continue
                    k, v = [x.strip() for x in line.split(":", 1)]
                    if k == "Vendor ID":
                        vendor = v
                    elif k == "Model name":
                        mname = v
                if vendor and mname and not mname.lower().startswith(vendor.lower()):
                    model = f"{vendor} {mname}"
                elif mname:
                    model = mname
        except Exception:
            pass

    if not model:
        model = platform.machine() or "Linux CPU"
    return model, cores


def _read_proc_stat() -> tuple[tuple[int, ...], list[tuple[int, ...]]]:
    total_ticks: tuple[int, ...] = ()
    core_ticks: list[tuple[int, ...]] = []
    with open("/proc/stat", "r", encoding="ascii", errors="replace") as fh:
        for line in fh:
            if not line.startswith("cpu"):
                continue
            parts = line.split()
            label = parts[0]
            nums = tuple(int(x) for x in parts[1:9])
            if len(nums) < 4:
                continue
            padded = nums + (0,) * (8 - len(nums))
            if label == "cpu":
                total_ticks = padded
            elif label[3:].isdigit():
                core_ticks.append(padded)
    return total_ticks, core_ticks


def _compute_cpu_pct(prev: tuple[int, ...], cur: tuple[int, ...]) -> dict[str, float]:
    if not prev or not cur or len(prev) < 8 or len(cur) < 8:
        return {"total": 0.0, "user": 0.0, "system": 0.0, "iowait": 0.0, "steal": 0.0, "idle": 100.0}
    deltas = [max(0, c - p) for p, c in zip(prev, cur)]
    total_d = sum(deltas)
    if total_d <= 0:
        return {"total": 0.0, "user": 0.0, "system": 0.0, "iowait": 0.0, "steal": 0.0, "idle": 100.0}
    user_pct = (deltas[0] + deltas[1]) / total_d * 100.0
    sys_pct = (deltas[2] + deltas[5] + deltas[6]) / total_d * 100.0
    iowait_pct = deltas[4] / total_d * 100.0
    steal_pct = deltas[7] / total_d * 100.0
    idle_pct = deltas[3] / total_d * 100.0
    busy_pct = max(0.0, min(100.0, 100.0 - idle_pct - iowait_pct))
    # Include iowait in overall non-idle or report cleanly; standard top busy = 100 - idle
    total_busy = max(0.0, min(100.0, 100.0 - idle_pct))
    del busy_pct
    return {
        "total": round(total_busy, 2),
        "user": round(user_pct, 2),
        "system": round(sys_pct, 2),
        "iowait": round(iowait_pct, 2),
        "steal": round(steal_pct, 2),
        "idle": round(max(0.0, 100.0 - total_busy), 2),
    }


def _read_proc_meminfo() -> dict[str, int]:
    vals: dict[str, int] = {}
    with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as fh:
        for line in fh:
            if ":" not in line:
                continue
            k, rest = line.split(":", 1)
            parts = rest.split()
            if parts and parts[0].isdigit():
                vals[k.strip()] = int(parts[0]) * 1024

    total = vals.get("MemTotal", 0)
    free = vals.get("MemFree", 0)
    avail = vals.get("MemAvailable", free)
    buffers = vals.get("Buffers", 0)
    cached = vals.get("Cached", 0) + vals.get("SReclaimable", 0)

    used = max(0, total - avail)
    # Reclaimable cache slice so used + cache + unused == total cleanly for donut rendering
    reclaimable = max(0, min(total - used, buffers + cached))
    unused = max(0, total - used - reclaimable)

    swap_total = vals.get("SwapTotal", 0)
    swap_free = vals.get("SwapFree", 0)
    swap_used = max(0, swap_total - swap_free)

    return {
        "total": total,
        "used": used,
        "available": avail,
        "free": free,
        "buffers": buffers,
        "cached": cached,
        "reclaimable": reclaimable,
        "unused": unused,
        "swap_total": swap_total,
        "swap_used": swap_used,
        "swap_free": swap_free,
    }


def _read_proc_net_dev() -> dict[str, tuple[int, int, int, int]]:
    nics: dict[str, tuple[int, int, int, int]] = {}
    with open("/proc/net/dev", "r", encoding="ascii", errors="replace") as fh:
        for line in fh:
            if ":" not in line:
                continue
            iface, rest = line.split(":", 1)
            name = iface.strip()
            cols = rest.split()
            if len(cols) < 10:
                continue
            rx_bytes = int(cols[0])
            rx_pkts = int(cols[1])
            tx_bytes = int(cols[8])
            tx_pkts = int(cols[9])
            nics[name] = (rx_bytes, rx_pkts, tx_bytes, tx_pkts)
    return nics


def _read_load_and_uptime() -> dict[str, Any]:
    load1, load5, load15 = 0.0, 0.0, 0.0
    procs_running, procs_total = 0, 0
    uptime_sec = 0.0
    try:
        with open("/proc/loadavg", "r", encoding="ascii") as fh:
            parts = fh.read().split()
            if len(parts) >= 4:
                load1, load5, load15 = float(parts[0]), float(parts[1]), float(parts[2])
                if "/" in parts[3]:
                    r_str, t_str = parts[3].split("/", 1)
                    procs_running = int(r_str)
                    procs_total = int(t_str)
    except (OSError, ValueError):
        pass
    try:
        with open("/proc/uptime", "r", encoding="ascii") as fh:
            parts = fh.read().split()
            if parts:
                uptime_sec = float(parts[0])
    except (OSError, ValueError):
        pass
    return {
        "load_1": round(load1, 2),
        "load_5": round(load5, 2),
        "load_15": round(load15, 2),
        "procs_running": procs_running,
        "procs_total": procs_total,
        "uptime_sec": int(uptime_sec),
    }


def _disk_usage_dict(path: str) -> dict[str, Any] | None:
    if not path or not os.path.exists(path):
        return None
    try:
        u = shutil.disk_usage(path)
        pct = round((u.used / u.total * 100.0), 1) if u.total > 0 else 0.0
        return {"path": path, "total": u.total, "used": u.used, "free": u.free, "pct": pct}
    except OSError:
        return None


class HostTelemetrySampler:
    def __init__(self, *, fast_interval: float = 2.0, slow_every: int = 15) -> None:
        self.fast_interval = fast_interval
        self.slow_every = slow_every
        self._lock = threading.Lock()
        self._fast_ring: collections.deque[dict[str, Any]] = collections.deque(maxlen=1800)
        self._slow_ring: collections.deque[dict[str, Any]] = collections.deque(maxlen=2880)
        self._tick_count = 0

        self._prev_mono: float = 0.0
        self._prev_cpu: tuple[int, ...] = ()
        self._prev_cores: list[tuple[int, ...]] = []
        self._prev_nics: dict[str, tuple[int, int, int, int]] = {}
        self._latest_current: dict[str, Any] | None = None

        self._disks_cache: dict[str, Any] = {}
        self._disks_ts: float = 0.0

        self._cpu_model, self._cpu_cores = _detect_cpu_model()
        self._hostname = socket.gethostname()
        self._arch = platform.machine() or "unknown"
        self._kernel = platform.release() or "Linux"

        self._thread: threading.Thread | None = None
        self._stop_evt = threading.Event()
        self._data_mount = "/mnt/data"

    def configure(self, cfg: WorkerConfig) -> None:
        data_parent = os.path.dirname(cfg.base_home.rstrip("/")) or "/"
        self._data_mount = data_parent

    def start(self, cfg: WorkerConfig) -> None:
        self.configure(cfg)
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_evt.clear()
            self._thread = threading.Thread(
                target=self._run_loop, name="upanel-telemetry", daemon=True
            )
            self._thread.start()

    def _run_loop(self) -> None:
        # Seed baseline ticks then sample continuously
        try:
            self.sample_once()
            time.sleep(0.2)
            self.sample_once()
        except Exception:
            pass
        while not self._stop_evt.wait(self.fast_interval):
            try:
                self.sample_once()
            except Exception:
                pass

    def _refresh_disks(self, now_mono: float) -> dict[str, Any]:
        if self._disks_cache and (now_mono - self._disks_ts) < 10.0:
            return self._disks_cache
        root_d = _disk_usage_dict("/")
        data_d = _disk_usage_dict(self._data_mount) if self._data_mount != "/" else None
        if data_d and root_d and data_d["total"] == root_d["total"] and data_d["free"] == root_d["free"]:
            data_d = None
        disks = {"root": root_d, "data": data_d}
        self._disks_cache = disks
        self._disks_ts = now_mono
        return disks

    def sample_once(self) -> dict[str, Any]:
        now_wall = time.time()
        now_mono = time.monotonic()
        cpu_ticks, core_ticks = _read_proc_stat()
        mem = _read_proc_meminfo()
        nics = _read_proc_net_dev()
        lu = _read_load_and_uptime()

        with self._lock:
            dt = now_mono - self._prev_mono if self._prev_mono > 0 else 0.0
            has_prev = self._prev_mono > 0 and dt > 0.005

            cpu_pct = _compute_cpu_pct(self._prev_cpu, cpu_ticks) if has_prev else {
                "total": 0.0,
                "user": 0.0,
                "system": 0.0,
                "iowait": 0.0,
                "steal": 0.0,
                "idle": 100.0,
            }
            per_core: list[float] = []
            if has_prev and len(self._prev_cores) == len(core_ticks):
                for pc, cc in zip(self._prev_cores, core_ticks):
                    per_core.append(_compute_cpu_pct(pc, cc)["total"])
            else:
                per_core = [0.0 for _ in core_ticks]

            phys_rx_bps = 0.0
            phys_tx_bps = 0.0
            phys_rx_pps = 0.0
            phys_tx_pps = 0.0
            phys_rx_total = 0
            phys_tx_total = 0
            ifaces_out: list[dict[str, Any]] = []

            # If only virtual NICs exist in some container test environment, fallback to non-lo
            has_phys = any(not _is_virtual_nic(name) for name in nics)

            for name in sorted(nics.keys()):
                if name == "lo":
                    continue
                rx_b, rx_p, tx_b, tx_p = nics[name]
                is_virt = _is_virtual_nic(name)
                rx_rate = 0.0
                tx_rate = 0.0
                rx_prate = 0.0
                tx_prate = 0.0
                if has_prev and name in self._prev_nics:
                    prx_b, prx_p, ptx_b, ptx_p = self._prev_nics[name]
                    rx_rate = max(0.0, (rx_b - prx_b) / dt)
                    tx_rate = max(0.0, (tx_b - ptx_b) / dt)
                    rx_prate = max(0.0, (rx_p - prx_p) / dt)
                    tx_prate = max(0.0, (tx_p - ptx_p) / dt)

                if (not is_virt) or (not has_phys):
                    phys_rx_bps += rx_rate
                    phys_tx_bps += tx_rate
                    phys_rx_pps += rx_prate
                    phys_tx_pps += tx_prate
                    phys_rx_total += rx_b
                    phys_tx_total += tx_b

                ifaces_out.append(
                    {
                        "name": name,
                        "virtual": is_virt,
                        "rx_bps": round(rx_rate, 1),
                        "tx_bps": round(tx_rate, 1),
                        "rx_bytes": rx_b,
                        "tx_bytes": tx_b,
                        "rx_packets": rx_p,
                        "tx_packets": tx_p,
                    }
                )

            ifaces_out.sort(key=lambda x: (x["virtual"], -x["rx_bytes"] - x["tx_bytes"], x["name"]))

            self._prev_mono = now_mono
            self._prev_cpu = cpu_ticks
            self._prev_cores = core_ticks
            self._prev_nics = nics

            mem_pct = round((mem["used"] / mem["total"] * 100.0), 2) if mem["total"] > 0 else 0.0
            swap_pct = (
                round((mem["swap_used"] / mem["swap_total"] * 100.0), 2)
                if mem["swap_total"] > 0
                else 0.0
            )
            disks = self._refresh_disks(now_mono)

            ts_sec = round(now_wall, 1)
            point = {
                "ts": ts_sec,
                "cpu_total": cpu_pct["total"],
                "cpu_user": cpu_pct["user"],
                "cpu_system": cpu_pct["system"],
                "cpu_iowait": cpu_pct["iowait"],
                "mem_used": mem["used"],
                "mem_cache": mem["reclaimable"],
                "mem_pct": mem_pct,
                "net_rx_bps": round(phys_rx_bps, 1),
                "net_tx_bps": round(phys_tx_bps, 1),
                "load_1": lu["load_1"],
            }

            if has_prev:
                self._fast_ring.append(point)
                self._tick_count += 1
                if self._tick_count % self.slow_every == 1:
                    self._slow_ring.append(point)

            current = {
                "ts": ts_sec,
                "cpu": {
                    **cpu_pct,
                    "cores": per_core,
                },
                "memory": {
                    "total": mem["total"],
                    "used": mem["used"],
                    "available": mem["available"],
                    "reclaimable": mem["reclaimable"],
                    "unused": mem["unused"],
                    "buffers": mem["buffers"],
                    "cached": mem["cached"],
                    "pct": mem_pct,
                },
                "swap": {
                    "total": mem["swap_total"],
                    "used": mem["swap_used"],
                    "free": mem["swap_free"],
                    "pct": swap_pct,
                },
                "network": {
                    "rx_bps": round(phys_rx_bps, 1),
                    "tx_bps": round(phys_tx_bps, 1),
                    "rx_pps": round(phys_rx_pps, 1),
                    "tx_pps": round(phys_tx_pps, 1),
                    "rx_total": phys_rx_total,
                    "tx_total": phys_tx_total,
                },
                "load": {
                    "load_1": lu["load_1"],
                    "load_5": lu["load_5"],
                    "load_15": lu["load_15"],
                    "procs_running": lu["procs_running"],
                    "procs_total": lu["procs_total"],
                },
                "uptime_sec": lu["uptime_sec"],
                "disks": disks,
                "interfaces": ifaces_out[:12],
            }
            self._latest_current = current
            return current

    def snapshot(self, *, window: str = "15m", max_points: int = 180) -> dict[str, Any]:
        win_key = window if window in _WINDOW_SECONDS else "15m"
        horizon_sec = _WINDOW_SECONDS[win_key]
        cap = max(20, min(600, int(max_points)))

        with self._lock:
            need_warm = len(self._fast_ring) == 0

        if need_warm:
            self.sample_once()
            time.sleep(0.05)
            self.sample_once()

        now_wall = time.time()
        # Refresh current if last sample was more than 2.5s ago (e.g. unit test without background loop)
        with self._lock:
            stale = (
                self._latest_current is None
                or (now_wall - float(self._latest_current["ts"])) > 2.5
            )
        if stale:
            self.sample_once()
            now_wall = time.time()

        cutoff = now_wall - horizon_sec
        with self._lock:
            source_ring = self._fast_ring if horizon_sec <= 3600 else self._slow_ring
            pts = [p for p in source_ring if p["ts"] >= cutoff]
            if not pts and self._fast_ring:
                pts = list(self._fast_ring)
            current = dict(self._latest_current or {})

        # Downsample evenly if points exceed cap while preserving latest point
        if len(pts) > cap:
            step = (len(pts) - 1) / float(cap - 1)
            sampled = [pts[int(round(i * step))] for i in range(cap - 1)]
            sampled.append(pts[-1])
            pts = sampled

        keys = (
            "ts",
            "cpu_total",
            "cpu_user",
            "cpu_system",
            "cpu_iowait",
            "mem_used",
            "mem_cache",
            "mem_pct",
            "net_rx_bps",
            "net_tx_bps",
            "load_1",
        )
        series = {k: [p[k] for p in pts] for k in keys}

        return {
            "window": win_key,
            "horizon_sec": horizon_sec,
            "host": {
                "hostname": self._hostname,
                "arch": self._arch,
                "kernel": self._kernel,
                "cpu_model": self._cpu_model,
                "cpu_cores": self._cpu_cores,
            },
            "current": current,
            "series": series,
        }


_GLOBAL_SAMPLER = HostTelemetrySampler()
_GRAFANA_BACKOFF_LOCK = threading.Lock()
_GRAFANA_FAIL_UNTIL: float = 0.0

_PROM_QUERIES: dict[str, str] = {
    "cpu_total": 'clamp(100 - (avg(rate(node_cpu_seconds_total{mode="idle"}[30s])) * 100), 0, 100)',
    "cpu_user": 'clamp(avg(rate(node_cpu_seconds_total{mode=~"user|nice"}[30s])) * 100, 0, 100)',
    "cpu_system": 'clamp(avg(rate(node_cpu_seconds_total{mode=~"system|irq|softirq"}[30s])) * 100, 0, 100)',
    "cpu_iowait": 'clamp(avg(rate(node_cpu_seconds_total{mode="iowait"}[30s])) * 100, 0, 100)',
    "mem_used": "clamp_min(node_memory_MemTotal_bytes - node_memory_MemAvailable_bytes, 0)",
    "mem_cache": "clamp_min(node_memory_Buffers_bytes + node_memory_Cached_bytes + node_memory_SReclaimable_bytes, 0)",
    "mem_pct": "clamp((1 - (node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)) * 100, 0, 100)",
    "net_rx_bps": 'clamp_min(sum(rate(node_network_receive_bytes_total{device!~"lo|veth.*|docker.*|br-.*|virbr.*"}[30s])), 0)',
    "net_tx_bps": 'clamp_min(sum(rate(node_network_transmit_bytes_total{device!~"lo|veth.*|docker.*|br-.*|virbr.*"}[30s])), 0)',
    "load_1": "node_load1",
}


def _query_local_grafana_series(
    cfg: WorkerConfig, window: str, max_points: int
) -> dict[str, list[float]] | None:
    global _GRAFANA_FAIL_UNTIL
    if not cfg.grafana_upstream:
        return None
    now_mono = time.monotonic()
    with _GRAFANA_BACKOFF_LOCK:
        if now_mono < _GRAFANA_FAIL_UNTIL:
            return None

    horizon = _WINDOW_SECONDS.get(window, 900)
    now_wall = time.time()
    start = now_wall - horizon
    step = max(5, int(horizon / max(30, min(300, max_points))))
    base_url = (
        f"http://{cfg.grafana_upstream}/grafana/api/datasources/proxy/uid/"
        "upanel-prometheus/api/v1/query_range"
    )
    headers = {
        "Accept": "application/json",
        "X-WEBAUTH-USER": "upanel-telemetry",
        "X-WEBAUTH-ROLE": "Viewer",
    }

    def _fetch_one(key_expr: tuple[str, str]) -> tuple[str, dict[float, float]]:
        key, expr = key_expr
        qs = urllib.parse.urlencode(
            {
                "query": expr,
                "start": f"{start:.1f}",
                "end": f"{now_wall:.1f}",
                "step": str(step),
            }
        )
        req = urllib.request.Request(f"{base_url}?{qs}", headers=headers, method="GET")
        with urllib.request.urlopen(req, timeout=1.8) as resp:
            payload = json.loads(resp.read(1_048_576).decode("utf-8"))
        res_list = ((payload.get("data") or {}).get("result")) or []
        pmap: dict[float, float] = {}
        if res_list and isinstance(res_list[0], dict):
            is_int = key in ("mem_used", "mem_cache")
            for pair in res_list[0].get("values") or []:
                if isinstance(pair, list) and len(pair) >= 2:
                    t_v = round(float(pair[0]), 1)
                    raw_f = float(pair[1])
                    if raw_f != raw_f:  # NaN guard
                        raw_f = 0.0
                    pmap[t_v] = float(int(round(raw_f))) if is_int else round(raw_f, 2)
        return key, pmap

    try:
        raw_maps: dict[str, dict[float, float]] = {}
        all_ts: set[float] = set()
        with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
            for key, pmap in pool.map(_fetch_one, _PROM_QUERIES.items()):
                raw_maps[key] = pmap
                all_ts.update(pmap.keys())
        if len(all_ts) < 3:
            return None
        ordered_ts = sorted(all_ts)
        series: dict[str, list[float]] = {"ts": ordered_ts}
        for key in _PROM_QUERIES:
            pmap = raw_maps.get(key) or {}
            last_v = 0.0
            vals: list[float] = []
            for t_v in ordered_ts:
                if t_v in pmap:
                    last_v = pmap[t_v]
                vals.append(last_v)
            series[key] = vals
        return series
    except Exception:
        with _GRAFANA_BACKOFF_LOCK:
            _GRAFANA_FAIL_UNTIL = time.monotonic() + 15.0
        return None


def start_background_sampler(cfg: WorkerConfig) -> None:
    _GLOBAL_SAMPLER.start(cfg)


def get_metrics_snapshot(
    cfg: WorkerConfig, *, window: Any = "15m", max_points: Any = 180
) -> dict[str, Any]:
    _GLOBAL_SAMPLER.configure(cfg)
    win = str(window or "15m").strip().lower()
    if win not in _WINDOW_SECONDS:
        win = "15m"
    try:
        mp = max(20, min(600, int(max_points)))
    except (TypeError, ValueError):
        mp = 180
    snap = _GLOBAL_SAMPLER.snapshot(window=win, max_points=mp)
    gf_series = _query_local_grafana_series(cfg, win, mp)
    if gf_series is not None:
        snap["series"] = gf_series
        snap["source"] = "grafana_api"
    else:
        snap["source"] = "proc_ring"
    return snap
