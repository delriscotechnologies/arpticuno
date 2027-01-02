from __future__ import annotations

import ctypes
import errno
import ipaddress
import math
import socket
import struct
import sys
from collections.abc import Callable, Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from ctypes import wintypes
from dataclasses import dataclass
from time import perf_counter

MAX_TARGET_ADDRESSES, MAX_SENDARP_CALLS, MAX_TARGET_ENTRIES, MAX_HOSTS, MAX_ARP_RETRIES, MAX_TIMEOUT, MAX_WORKERS, MAX_PROBES = 65_536, 65_536, 256, 256, 5, 10.0, 512, 1_000_000
STATES = ("open", "closed", "timeout", "unreachable", "error")
LOCAL_RANGES = tuple(
    ipaddress.IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
)
@dataclass(frozen=True)
class Host:
    ip: str
    mac: str | None = None
    resolve_ms: float | None = None
@dataclass(frozen=True)
class PortResult:
    host: str
    port: int
    state: str
    latency_ms: float | None = None
def _finite(value: float, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise ValueError(f"{label} must be a finite number")
    if not 0 < value <= MAX_TIMEOUT:
        raise ValueError(f"{label} must be greater than 0 and no more than {MAX_TIMEOUT:g} seconds")
    return float(value)
def _local_host(value: str) -> str:
    try:
        address = ipaddress.ip_address(value.strip())
    except (AttributeError, ValueError) as exc:
        raise ValueError(f"Invalid IPv4 host: {value}") from exc
    if not isinstance(address, ipaddress.IPv4Address):
        raise TypeError("TCP scanning only supports IPv4 hosts")
    if not any(address in network for network in LOCAL_RANGES):
        raise ValueError("TCP scanning is limited to RFC1918/link-local IPv4 hosts")
    return str(address)
def _targets(text: str) -> list[ipaddress.IPv4Network]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Target is required. Example: 192.168.1.10 or 192.168.1.0/24")
    parts = [part.strip() for part in text.split(",")]
    if any(not part for part in parts) or len(parts) > MAX_TARGET_ENTRIES:
        raise ValueError(f"Target list must contain 1-{MAX_TARGET_ENTRIES} non-empty entries")
    networks = []
    for part in parts:
        try:
            network = ipaddress.ip_network(part if "/" in part else f"{part}/32", strict=True)
        except ValueError as exc:
            try:
                suggestion = ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise ValueError(f"Invalid IPv4 target: {part}") from exc
            raise ValueError(f"Invalid IPv4 target: {part} has host bits set; use {suggestion}") from exc
        if not isinstance(network, ipaddress.IPv4Network) or not any(network.subnet_of(local) for local in LOCAL_RANGES):
            raise ValueError("Discovery is limited to RFC1918/link-local IPv4 ranges")
        networks.append(network)
    collapsed = list(ipaddress.collapse_addresses(networks))
    if sum(network.num_addresses for network in collapsed) > MAX_TARGET_ADDRESSES:
        raise ValueError("Target list is too large for safe LAN discovery. Use /16 or narrower.")
    return collapsed
def _arp(send: Callable[..., int], address: str, source: int, retries: int) -> Host | None:
    destination = struct.unpack("=I", socket.inet_aton(address))[0]
    for _ in range(retries + 1):
        mac, length, started = (wintypes.ULONG * 2)(), wintypes.ULONG(6), perf_counter()
        status = send(destination, source, mac, ctypes.byref(length))
        elapsed = round((perf_counter() - started) * 1000, 2)
        if status or length.value != 6:
            continue
        raw = ctypes.string_at(ctypes.addressof(mac), 6)
        if raw == b"\x00" * 6 or (raw[0] & 1):
            continue
        return Host(address, ":".join(f"{byte:02x}" for byte in raw), elapsed)
    return None
def discover(target: str, iface: str | None, retries: int) -> list[Host]:
    if sys.platform != "win32":
        raise OSError("Arpticuno supports Windows only")
    if isinstance(retries, bool) or not isinstance(retries, int) or not 0 <= retries <= MAX_ARP_RETRIES:
        raise ValueError(f"Retries must be an integer between 0 and {MAX_ARP_RETRIES}")
    networks = _targets(target)
    addresses = [str(address) for network in networks for address in (network if network.prefixlen > 30 else network.hosts())]
    calls = len(addresses) * (retries + 1)
    if calls > MAX_SENDARP_CALLS:
        raise ValueError(f"Discovery could make up to {calls:,} SendARP calls; the limit is {MAX_SENDARP_CALLS:,}")
    source_ip = None if iface is None else _local_host(iface)
    if source_ip:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as check:
            check.bind((source_ip, 0))
    source = 0 if source_ip is None else struct.unpack("=I", socket.inet_aton(source_ip))[0]
    library = ctypes.WinDLL("iphlpapi")  # type: ignore[attr-defined]
    send = library.SendARP
    send.argtypes = (wintypes.ULONG, wintypes.ULONG, ctypes.c_void_p, ctypes.POINTER(wintypes.ULONG))
    send.restype = wintypes.DWORD
    found = []
    with ThreadPoolExecutor(max_workers=min(MAX_HOSTS, len(addresses))) as pool:
        try:
            for start in range(0, len(addresses), MAX_HOSTS * 2):
                found += [host for host in pool.map(lambda ip: _arp(send, ip, source, retries), addresses[start:start + MAX_HOSTS * 2]) if host]
                if len(found) > MAX_HOSTS:
                    raise RuntimeError(f"Discovery found more than {MAX_HOSTS} hosts; use a narrower target")
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return found
def parse_ports(text: str) -> list[int]:
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Ports must be non-empty text")
    selected: set[int] = set()
    for item in dict.fromkeys(text.split(",")):
        try:
            bounds = [int(value) for value in item.strip().split("-")]
        except ValueError as exc:
            raise ValueError(f"Invalid port list: {text}") from exc
        if len(bounds) not in (1, 2) or any(not 1 <= port <= 65_535 for port in bounds):
            raise ValueError("Ports must be between 1 and 65535")
        if len(bounds) == 2 and bounds[0] > bounds[1]:
            raise ValueError("Port range start must be less than or equal to end")
        selected.update(range(bounds[0], bounds[-1] + 1))
    return sorted(selected)
def _probe(host: str, port: int, timeout: float, iface: str | None = None) -> PortResult:
    start = perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout, source_address=(iface, 0) if iface else None):
            state = "open"
    except TimeoutError:
        state = "timeout"
    except OSError as exc:
        code = getattr(exc, "winerror", None) or getattr(exc, "errno", None)
        state = (
            "closed" if code in {errno.ECONNREFUSED, 10061} else
            "timeout" if code in {errno.ETIMEDOUT, 10060} else
            "unreachable" if code in {errno.EHOSTUNREACH, errno.ENETUNREACH, 10051, 10065} else "error"
        )
    return PortResult(host, port, state, round((perf_counter() - start) * 1000, 2))
def validate_scan_options(
    ports: Sequence[int], timeout: float, workers: int, iface: str | None = None,
) -> tuple[list[int], float, str | None]:
    checked_timeout = _finite(timeout, "TCP connect timeout")
    if isinstance(workers, bool) or not isinstance(workers, int) or not 1 <= workers <= MAX_WORKERS:
        raise ValueError(f"Workers must be an integer between 1 and {MAX_WORKERS}")
    checked_iface = _local_host(iface) if iface is not None else None
    checked_ports = list(dict.fromkeys(ports))
    if any(isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65_535 for port in checked_ports):
        raise ValueError("Ports must be integers between 1 and 65535")
    return checked_ports, checked_timeout, checked_iface
def scan(hosts: Sequence[str], ports: Sequence[int], timeout: float, workers: int, iface: str | None = None) -> tuple[list[PortResult], dict[str, dict[str, int]]]:
    checked_ports, timeout, iface = validate_scan_options(ports, timeout, workers, iface)
    checked_hosts = list(dict.fromkeys(_local_host(host) for host in hosts))
    total = len(checked_hosts) * len(checked_ports)
    if total > MAX_PROBES:
        raise ValueError(f"Scan would create {total:,} TCP probes; the limit is {MAX_PROBES:,}")
    summaries = {host: {"total": 0, **dict.fromkeys(STATES, 0)} for host in checked_hosts}
    if not total:
        return [], summaries
    jobs = iter(enumerate((host, port) for host in checked_hosts for port in checked_ports))
    results: list[tuple[int, PortResult]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = {}
        def submit() -> None:
            try:
                index, (host, port) = next(jobs)
            except StopIteration:
                return
            pending[pool.submit(_probe, host, port, timeout, iface)] = index
        try:
            for _ in range(min(total, workers * 2)):
                submit()
            while pending:
                finished, _ = wait(tuple(pending), return_when=FIRST_COMPLETED)
                for future in finished:
                    index, result = pending.pop(future), future.result()
                    summary = summaries[result.host]
                    summary["total"], summary[result.state] = summary["total"] + 1, summary[result.state] + 1
                    if result.state == "open":
                        results.append((index, result))
                    submit()
        except KeyboardInterrupt:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
    return [result for _, result in sorted(results)], summaries
