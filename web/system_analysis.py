"""Whole-system analysis for the Northline dashboard.

Samples the machine that runs the FastAPI server: processes, the network
connections each one holds, CPU / memory / disk I/O, and per-interface traffic.
Remote addresses are named by port and (optionally) reverse DNS, then mapped to
the same application families the C++ engine uses for TLS SNI.

Optionally runs a short live packet capture with Scapy and feeds it through the
C++ DPI engine, attributing each classified flow to the local process that owns
its socket.

Everything here is read-only: it never kills, signals or changes a process.
"""

from __future__ import annotations

import asyncio
import os
import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import ip_address

import psutil

# Same substring families as sniToAppType() in src/types.cpp.
APP_PATTERNS = [
    ("YouTube", ("youtube", "ytimg", "youtu.be", "yt3.ggpht")),
    ("Google", ("google", "gstatic", "googleapis", "ggpht", "gvt1", "1e100.net")),
    ("Facebook", ("facebook", "fbcdn", "fb.com", "fbsbx", "meta.com")),
    ("Instagram", ("instagram", "cdninstagram")),
    ("WhatsApp", ("whatsapp", "wa.me")),
    ("Twitter/X", ("twitter", "twimg")),
    ("Netflix", ("netflix", "nflxvideo", "nflximg")),
    ("Amazon", ("amazon", "amazonaws", "cloudfront", "aws")),
    ("Microsoft", ("microsoft", "msn.com", "office", "azure", "live.com", "outlook", "bing", "windows")),
    ("Apple", ("apple", "icloud", "mzstatic", "itunes")),
    ("Telegram", ("telegram", "t.me")),
    ("TikTok", ("tiktok", "tiktokcdn", "musical.ly", "bytedance")),
    ("Spotify", ("spotify", "scdn.co")),
    ("Zoom", ("zoom",)),
    ("Discord", ("discord", "discordapp")),
    ("GitHub", ("github", "githubusercontent")),
    ("Cloudflare", ("cloudflare", "cf-")),
]

PORT_SERVICES = {
    20: "FTP-data", 21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 67: "DHCP", 80: "HTTP",
    110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS", 465: "SMTPS", 587: "SMTP",
    993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5222: "XMPP",
    5228: "Google Play", 5353: "mDNS", 5432: "PostgreSQL", 6379: "Redis", 8000: "HTTP-alt",
    8080: "HTTP-alt", 8443: "HTTPS-alt", 9000: "HTTP-alt", 27017: "MongoDB",
}

MAX_APPS = 40
MAX_REMOTES_PER_APP = 8
DNS_TIMEOUT = 0.6


def classify_host(hostname: str | None) -> str | None:
    if not hostname:
        return None
    lower = hostname.lower()
    for app, needles in APP_PATTERNS:
        if any(n in lower for n in needles):
            return app
    return None


def service_for_port(port: int | None) -> str:
    if port is None:
        return "—"
    return PORT_SERVICES.get(port, f"port {port}")


def is_public(ip: str) -> bool:
    try:
        addr = ip_address(ip.split("%")[0])
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified)


class ReverseDNS:
    """Resolves remote IPs in the background so sampling never blocks."""

    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.cache: dict[str, str | None] = {}
        self.pending: dict[str, object] = {}
        self.pool = ThreadPoolExecutor(max_workers=8) if enabled else None

    def lookup(self, ip: str) -> str | None:
        if ip in self.cache:
            return self.cache[ip]
        if not self.enabled or not is_public(ip):
            self.cache[ip] = None
            return None
        future = self.pending.get(ip)
        if future is None:
            if len(self.pending) < 64:
                self.pending[ip] = self.pool.submit(self._resolve, ip)
            return None
        if future.done():
            del self.pending[ip]
            self.cache[ip] = future.result()
            return self.cache[ip]
        return None

    @staticmethod
    def _resolve(ip: str) -> str | None:
        socket.setdefaulttimeout(DNS_TIMEOUT)
        try:
            return socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            return None

    def close(self):
        if self.pool:
            self.pool.shutdown(wait=False, cancel_futures=True)


def _proc_connections():
    """Return {pid: [conn, ...]}, falling back to per-process calls when the
    system-wide call is not permitted (macOS without root)."""
    by_pid: dict[int, list] = {}
    denied = 0
    try:
        for c in psutil.net_connections(kind="inet"):
            if c.pid:
                by_pid.setdefault(c.pid, []).append(c)
        return by_pid, denied
    except (psutil.AccessDenied, PermissionError):
        pass
    for proc in psutil.process_iter(["pid"]):
        try:
            getter = getattr(proc, "net_connections", None) or proc.connections
            conns = getter(kind="inet")
            if conns:
                by_pid[proc.pid] = conns
        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            denied += 1
    return by_pid, denied


class SystemSampler:
    def __init__(self, resolve_dns: bool = True):
        self.procs: dict[int, psutil.Process] = {}
        self.prev_io: dict[int, tuple[int, int]] = {}
        self.prev_net = psutil.net_io_counters(pernic=True)
        self.prev_t = time.monotonic()
        self.dns = ReverseDNS(resolve_dns)
        self.prev_conn_keys: dict[tuple, dict] = {}
        self.port_owner: dict[int, str] = {}
        psutil.cpu_percent(None)

    def _process(self, pid: int):
        proc = self.procs.get(pid)
        if proc is None:
            proc = psutil.Process(pid)
            proc.cpu_percent(None)  # prime; first reading is always 0
            self.procs[pid] = proc
        return proc

    def snapshot(self):
        now = time.monotonic()
        dt = max(now - self.prev_t, 1e-3)
        self.prev_t = now

        net = psutil.net_io_counters(pernic=True)
        nics = []
        for name, cur in net.items():
            prev = self.prev_net.get(name)
            if prev is None:
                continue
            rx = (cur.bytes_recv - prev.bytes_recv) / dt
            tx = (cur.bytes_sent - prev.bytes_sent) / dt
            nics.append({"name": name, "rx_bps": max(rx, 0), "tx_bps": max(tx, 0),
                         "rx_total": cur.bytes_recv, "tx_total": cur.bytes_sent})
        self.prev_net = net

        conns_by_pid, denied = _proc_connections()
        apps: dict[str, dict] = {}
        live_pids = set()
        conn_keys: dict[tuple, dict] = {}
        port_owner: dict[int, str] = {}
        proc_count = 0

        for proc in psutil.process_iter(["pid", "name"]):
            proc_count += 1
            pid = proc.info["pid"]
            name = proc.info["name"] or f"pid {pid}"
            live_pids.add(pid)
            conns = conns_by_pid.get(pid, [])
            try:
                p = self._process(pid)
                cpu = p.cpu_percent(None)
                mem = p.memory_info().rss
                threads = p.num_threads()
                io_rate = 0.0
                try:
                    io = p.io_counters()
                    prev = self.prev_io.get(pid)
                    if prev:
                        io_rate = max(0.0, ((io.read_bytes - prev[0]) + (io.write_bytes - prev[1])) / dt)
                    self.prev_io[pid] = (io.read_bytes, io.write_bytes)
                except (psutil.AccessDenied, AttributeError, NotImplementedError):
                    pass
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                cpu, mem, threads, io_rate = 0.0, 0, 0, 0.0

            app = apps.setdefault(name, {
                "name": name, "pids": [], "cpu": 0.0, "mem_bytes": 0, "threads": 0, "io_bps": 0.0,
                "established": 0, "listening": [], "other_conns": 0, "remotes": {}, "app_families": {},
            })
            app["pids"].append(pid)
            app["cpu"] += cpu
            app["mem_bytes"] += mem
            app["threads"] += threads
            app["io_bps"] += io_rate

            for c in conns:
                if c.laddr:
                    port_owner[c.laddr.port] = name
                if c.status == psutil.CONN_LISTEN:
                    if c.laddr and c.laddr.port not in app["listening"]:
                        app["listening"].append(c.laddr.port)
                    continue
                if not c.raddr:
                    app["other_conns"] += 1
                    continue
                if c.status == psutil.CONN_ESTABLISHED or c.type == socket.SOCK_DGRAM:
                    app["established"] += 1
                else:
                    app["other_conns"] += 1
                rip, rport = c.raddr.ip, c.raddr.port
                host = self.dns.lookup(rip)
                family = classify_host(host)
                key = (name, pid, c.laddr.port if c.laddr else 0, rip, rport)
                conn_keys[key] = {"app": name, "pid": pid, "remote": f"{rip}:{rport}", "host": host,
                                  "service": service_for_port(rport), "family": family,
                                  "proto": "UDP" if c.type == socket.SOCK_DGRAM else "TCP", "status": c.status}
                r = app["remotes"].setdefault(f"{rip}:{rport}", {
                    "ip": rip, "port": rport, "host": host, "service": service_for_port(rport),
                    "family": family, "count": 0, "public": is_public(rip)})
                r["count"] += 1
                if host and not r["host"]:
                    r["host"], r["family"] = host, family
                if family:
                    label = family
                elif is_public(rip):
                    label = service_for_port(rport)
                else:
                    label = "loopback" if ip_address(rip.split("%")[0]).is_loopback else "LAN"
                app["app_families"][label] = app["app_families"].get(label, 0) + 1

        # forget processes that exited
        for pid in list(self.procs):
            if pid not in live_pids:
                self.procs.pop(pid, None)
                self.prev_io.pop(pid, None)

        opened = [v for k, v in conn_keys.items() if k not in self.prev_conn_keys]
        closed = [v for k, v in self.prev_conn_keys.items() if k not in conn_keys]
        self.prev_conn_keys = conn_keys
        self.port_owner.update(port_owner)  # keep owners of sockets that already closed

        app_list = []
        for a in apps.values():
            remotes = sorted(a["remotes"].values(), key=lambda r: -r["count"])
            a["remote_count"] = len(remotes)
            a["remotes"] = remotes[:MAX_REMOTES_PER_APP]
            a["families"] = sorted(a.pop("app_families").items(), key=lambda kv: -kv[1])[:6]
            a["listening"] = sorted(a["listening"])[:12]
            a["cpu"] = round(a["cpu"], 1)
            a["io_bps"] = round(a["io_bps"])
            a["networked"] = bool(a["established"] or a["listening"] or a["other_conns"])
            a["score"] = a["established"] * 4 + len(a["listening"]) * 2 + a["cpu"] + a["io_bps"] / 50_000
            app_list.append(a)
        app_list.sort(key=lambda a: (-a["networked"], -a["score"], a["name"].lower()))

        vm = psutil.virtual_memory()
        return {
            "type": "sys_snapshot",
            "t": round(time.time(), 3),
            "cpu_percent": psutil.cpu_percent(None),
            "per_cpu": psutil.cpu_percent(None, percpu=True),
            "mem_percent": vm.percent,
            "mem_used": vm.used,
            "mem_total": vm.total,
            "process_count": proc_count,
            "networked_apps": sum(1 for a in app_list if a["networked"]),
            "connections": sum(a["established"] for a in app_list),
            "listening_ports": sum(len(a["listening"]) for a in app_list),
            "access_denied": denied,
            "nics": sorted(nics, key=lambda n: -(n["rx_bps"] + n["tx_bps"]))[:8],
            "apps": app_list[:MAX_APPS],
            "opened": opened[:40],
            "closed": closed[:40],
        }

    def close(self):
        self.dns.close()


def host_info():
    vm = psutil.virtual_memory()
    return {
        "host": socket.gethostname(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "cpus": psutil.cpu_count(logical=True),
        "mem_total": vm.total,
        "boot_time": psutil.boot_time(),
        "is_admin": _is_admin(),
    }


def _is_admin() -> bool:
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False


def start_capture(limit: int):
    """Start a Scapy AsyncSniffer. Returns (sniffer, None) or (None, reason)."""
    try:
        from scapy.all import AsyncSniffer, conf  # noqa: F401
    except Exception as error:  # scapy missing or broken install
        return None, f"Scapy is not available ({error})."
    try:
        sniffer = AsyncSniffer(store=True, count=limit)
        sniffer.start()
        time.sleep(0.3)
        if not getattr(sniffer, "running", True) and getattr(sniffer, "exception", None):
            raise sniffer.exception
        return sniffer, None
    except PermissionError:
        return None, "Live capture needs administrator/root rights (or CAP_NET_RAW). Skipped."
    except Exception as error:
        return None, f"Live capture could not start: {error}"


def stop_capture(sniffer, path):
    """Stop the sniffer, write Ethernet packets to path. Returns packet count."""
    from scapy.all import Ether, wrpcap
    try:
        packets = sniffer.stop() or []
    except Exception:
        packets = getattr(sniffer, "results", None) or []
    ether = [p for p in packets if p.haslayer(Ether)]
    if ether:
        wrpcap(str(path), ether, linktype=1)
    return len(packets), len(ether)


async def system_events(duration: int, capture: bool, resolve_dns: bool, engine_runner, workdir):
    """Async generator of dashboard events for one system-analysis run.

    engine_runner(input_path, output_path, total_packets) must be an async
    generator of engine events (see web.main.engine_events).
    """
    info = host_info()
    yield {"type": "sys_start", "duration": duration, "capture_requested": capture, "resolve_dns": resolve_dns, **info}
    yield {"type": "log", "line": f"[System] Host {info['host']} · {info['os']} · {info['cpus']} logical CPUs · {info['mem_total'] / 2**30:.1f} GiB RAM"}
    yield {"type": "log", "line": f"[System] Running as {'administrator/root' if info['is_admin'] else 'a normal user'}; sampling every second for {duration} s"}

    sampler = await asyncio.to_thread(SystemSampler, resolve_dns)
    sniffer = None
    pcap_path = workdir / f"system_{int(time.time() * 1000)}.pcap"
    out_path = workdir / f"system_{int(time.time() * 1000)}_out.pcap"
    if capture:
        sniffer, reason = await asyncio.to_thread(start_capture, 20000)
        if sniffer:
            yield {"type": "log", "line": "[Capture] Live packet capture started on the default interface"}
            yield {"type": "sys_capture", "state": "running"}
        else:
            yield {"type": "log", "line": f"[Capture] {reason}"}
            yield {"type": "sys_capture", "state": "unavailable", "reason": reason}

    try:
        await asyncio.sleep(0.6)  # let cpu_percent and io counters get a baseline
        first = True
        for tick in range(duration):
            snap = await asyncio.to_thread(sampler.snapshot)
            snap["tick"] = tick + 1
            snap["duration"] = duration
            if first:
                yield {"type": "log", "line": f"[Scan] {snap['process_count']} processes · {snap['networked_apps']} apps using the network · {snap['connections']} active connections · {snap['listening_ports']} listening ports"}
                if snap["access_denied"]:
                    yield {"type": "log", "line": f"[Scan] {snap['access_denied']} processes hid their sockets (needs admin/root to see them)"}
                for a in snap["apps"][:12]:
                    if a["networked"]:
                        fam = ", ".join(f"{k} ×{v}" for k, v in a["families"][:3]) or "no remote peers"
                        listen = f" · listening on {', '.join(map(str, a['listening'][:4]))}" if a["listening"] else ""
                        yield {"type": "log", "line": f"[App] {a['name']} ({len(a['pids'])} proc) · {a['established']} conn → {fam}{listen}"}
                snap["opened"] = []
                first = False
            else:
                for c in snap["opened"][:12]:
                    tag = c["family"] or c["service"]
                    yield {"type": "log", "line": f"[Net] + {c['app']} → {c['host'] or c['remote']} ({c['proto']} {tag})"}
                for c in snap["closed"][:8]:
                    yield {"type": "log", "line": f"[Net] − {c['app']} ✕ {c['host'] or c['remote']}"}
            yield snap
            await asyncio.sleep(max(0.0, 1.0 - 0.05))

        if sniffer:
            total, ether = await asyncio.to_thread(stop_capture, sniffer, pcap_path)
            yield {"type": "log", "line": f"[Capture] Stopped · {total} packets captured, {ether} Ethernet frames written"}
            if ether:
                yield {"type": "sys_capture", "state": "inspecting", "packets": ether}
                async for event in engine_runner(pcap_path, out_path, ether):
                    if event.get("type") == "flow":
                        flow = event["flow"]
                        flow["process"] = _owner(flow, sampler.port_owner)
                    yield event
            else:
                yield {"type": "sys_capture", "state": "empty"}
        yield {"type": "sys_complete", "duration": duration}
    finally:
        if sniffer and getattr(sniffer, "running", False):
            try:
                sniffer.stop()
            except Exception:
                pass
        sampler.close()
        pcap_path.unlink(missing_ok=True)
        out_path.unlink(missing_ok=True)


def _owner(flow, port_owner):
    for side in ("source", "destination"):
        try:
            port = int(flow[side].rsplit(":", 1)[1])
        except (KeyError, ValueError, IndexError):
            continue
        if port in port_owner:
            return port_owner[port]
    return ""
