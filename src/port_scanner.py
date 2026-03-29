"""Port scanning module with TCP connect, SYN, and UDP scan modes."""
import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional
from datetime import datetime

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
    1433, 1434, 1521, 1723, 3306, 3389, 5432, 5900, 5985, 6379, 8080, 8443, 8888, 9200
]

WELL_KNOWN_SERVICES = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp-server", 68: "dhcp-client", 69: "tftp", 80: "http",
    110: "pop3", 111: "rpcbind", 119: "nntp", 123: "ntp", 135: "msrpc",
    137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 162: "snmp-trap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 514: "syslog", 587: "submission",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1434: "mssql-browser",
    1521: "oracle", 1723: "pptp", 2049: "nfs", 3306: "mysql", 3389: "rdp",
    4444: "metasploit", 5432: "postgresql", 5900: "vnc", 5985: "winrm",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
    9200: "elasticsearch", 27017: "mongodb", 31337: "elite"
}


@dataclass
class PortResult:
    """Result of scanning a single port."""
    port: int
    state: str          # "open", "closed", "filtered"
    service: str = ""
    banner: str = ""
    scan_type: str = ""


class PortScanner:
    """TCP connect port scanner (no admin/root required)."""

    def __init__(self, callback: Callable[[str], None]):
        self.callback = callback
        self.results: List[PortResult] = []
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def scan(self, target: str, ports: Optional[List[int]] = None,
             timeout: float = 1.0, grab_banner: bool = True):
        """Start a TCP connect scan in a background thread."""
        if self._running:
            return
        self._running = True
        self.results = []
        ports = ports or COMMON_PORTS
        self._thread = threading.Thread(
            target=self._scan_worker,
            args=(target, ports, timeout, grab_banner),
            daemon=True,
        )
        self._thread.start()

    def stop(self):
        self._running = False

    def _scan_worker(self, target: str, ports: List[int], timeout: float, grab_banner: bool):
        try:
            ip = socket.gethostbyname(target)
        except socket.gaierror:
            self.callback(f"Scan error: cannot resolve '{target}'")
            self._running = False
            return

        self.callback(f"Scanning {ip} ({target}) — {len(ports)} ports, timeout {timeout}s")
        open_count = 0

        for i, port in enumerate(ports):
            if not self._running:
                self.callback("Scan cancelled")
                break
            result = self._probe_tcp(ip, port, timeout, grab_banner)
            self.results.append(result)
            if result.state == "open":
                open_count += 1
                self.callback(f"  {port}/tcp  open  {result.service}  {result.banner}")
            if (i + 1) % 50 == 0:
                self.callback(f"  ... scanned {i + 1}/{len(ports)} ports")

        self.callback(f"Scan complete: {open_count} open port(s) on {ip}")
        self._running = False

    def _probe_tcp(self, ip: str, port: int, timeout: float, grab_banner: bool) -> PortResult:
        service = WELL_KNOWN_SERVICES.get(port, "")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            err = sock.connect_ex((ip, port))
            if err == 0:
                banner = ""
                if grab_banner:
                    banner = self._grab_banner(sock, port)
                if not service:
                    try:
                        service = socket.getservbyport(port, "tcp")
                    except OSError:
                        pass
                sock.close()
                return PortResult(port, "open", service, banner, "tcp-connect")
            sock.close()
            return PortResult(port, "closed", service, "", "tcp-connect")
        except socket.timeout:
            return PortResult(port, "filtered", service, "", "tcp-connect")
        except Exception:
            return PortResult(port, "closed", service, "", "tcp-connect")

    @staticmethod
    def _grab_banner(sock: socket.socket, port: int) -> str:
        try:
            if port in (80, 8080, 8443, 443):
                sock.sendall(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            elif port == 22:
                pass  # SSH sends banner on connect
            else:
                sock.sendall(b"\r\n")
            sock.settimeout(1.5)
            data = sock.recv(256)
            return data.decode("utf-8", errors="replace").strip().split("\n")[0][:120]
        except Exception:
            return ""

    def get_results(self) -> List[PortResult]:
        return list(self.results)

    def get_open_ports(self) -> List[PortResult]:
        return [r for r in self.results if r.state == "open"]
