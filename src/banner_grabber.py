"""TCP banner grabbing and service/version parsing utilities."""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass
from typing import Iterable, List, Optional

DEFAULT_PORTS: List[int] = [21, 22, 25, 80, 110, 143, 443, 8000, 8080, 8443]

SERVICE_PATTERNS = [
    ("openssh", re.compile(r"OpenSSH[_\s/-]?v?([0-9]+\.[0-9]+(?:p[0-9]+)?)", re.IGNORECASE)),
    ("apache", re.compile(r"Apache/?v?([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("nginx", re.compile(r"nginx/?v?([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("vsftpd", re.compile(r"vsftpd\s+v?([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
    ("proftpd", re.compile(r"ProFTPD\s+v?([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE)),
]


@dataclass
class ServiceObservation:
    host: str
    port: int
    state: str  # "open", "closed", "filtered"
    banner: str = ""
    product: Optional[str] = None
    version: Optional[str] = None
    error: Optional[str] = None


def parse_banner(banner: str) -> tuple[Optional[str], Optional[str]]:
    """Extract normalized (product, version) from a raw service banner."""
    if not banner:
        return None, None
    for product, pattern in SERVICE_PATTERNS:
        match = pattern.search(banner)
        if match:
            return product, match.group(1)
    return None, None


def grab_banner(host: str, port: int, timeout: float = 2.0) -> ServiceObservation:
    """Connect to host:port over TCP, grab a banner if open, and parse service info."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
    except socket.timeout:
        sock.close()
        return ServiceObservation(host=host, port=port, state="filtered", error="connect timeout")
    except OSError as exc:
        sock.close()
        return ServiceObservation(host=host, port=port, state="closed", error=str(exc))

    banner = ""
    try:
        if port in (80, 8000, 8080, 8888):
            request = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")
            sock.sendall(request)
        data = sock.recv(1024)
        banner = data.decode("utf-8", errors="replace").strip()
    except socket.timeout:
        banner = ""
    except OSError as exc:
        sock.close()
        return ServiceObservation(host=host, port=port, state="open", error=f"recv error: {exc}")
    finally:
        sock.close()

    # Clean multi-line banners to a single readable line for matching
    single_line = " | ".join(line.strip() for line in banner.splitlines() if line.strip())
    product, version = parse_banner(single_line)
    return ServiceObservation(
        host=host,
        port=port,
        state="open",
        banner=single_line[:300],
        product=product,
        version=version,
    )


def scan_ports(host: str, ports: Iterable[int] = DEFAULT_PORTS, timeout: float = 2.0) -> List[ServiceObservation]:
    """Scan a sequence of TCP ports sequentially."""
    return [grab_banner(host, port, timeout=timeout) for port in ports]