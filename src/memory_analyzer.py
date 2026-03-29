"""Memory dump / binary file analysis for incident response."""
import hashlib
import math
import os
import re
import threading
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


@dataclass
class FileAnalysisResult:
    """Result of analysing a file / memory dump."""
    filepath: str
    file_size: int = 0
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    entropy: float = 0.0
    strings_ascii: List[str] = field(default_factory=list)
    ip_addresses: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    email_addresses: List[str] = field(default_factory=list)
    embedded_pcap_offsets: List[int] = field(default_factory=list)
    pe_detected: bool = False
    elf_detected: bool = False
    credential_patterns: List[str] = field(default_factory=list)


# Regex patterns
_RE_IP = re.compile(
    rb'(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)'
)
_RE_URL = re.compile(
    rb'https?://[^\s\x00"\'<>]{4,200}'
)
_RE_EMAIL = re.compile(
    rb'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z]{2,}'
)
_RE_CRED = re.compile(
    rb'(?:password|passwd|pwd|secret|token|api[_-]?key|authorization)[=: ]+\S{4,60}',
    re.IGNORECASE,
)

# Magic bytes for embedded PCAP
_PCAP_MAGIC = [
    b'\xd4\xc3\xb2\xa1',  # pcap LE
    b'\xa1\xb2\xc3\xd4',  # pcap BE
    b'\x0a\x0d\x0d\x0a',  # pcapng
]


class MemoryAnalyzer:
    """Analyse a file / memory dump in a background thread."""

    def __init__(self, callback: Callable[[str], None]):
        self.callback = callback
        self.result: Optional[FileAnalysisResult] = None
        self._running = False
        self._thread: Optional[threading.Thread] = None

    def analyze(self, filepath: str, max_strings: int = 500):
        if self._running:
            return
        self._running = True
        self.result = None
        self._thread = threading.Thread(
            target=self._worker, args=(filepath, max_strings), daemon=True
        )
        self._thread.start()

    def stop(self):
        self._running = False

    def _worker(self, filepath: str, max_strings: int):
        try:
            fsize = os.path.getsize(filepath)
            self.callback(f"Analysing {filepath} ({fsize:,} bytes)...")
            res = FileAnalysisResult(filepath=filepath, file_size=fsize)

            # ── Hashes ────────────────────────────────────
            self.callback("  Computing hashes...")
            md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
            byte_counts = [0] * 256
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    md5.update(chunk)
                    sha1.update(chunk)
                    sha256.update(chunk)
                    for b in chunk:
                        byte_counts[b] += 1
            res.md5 = md5.hexdigest()
            res.sha1 = sha1.hexdigest()
            res.sha256 = sha256.hexdigest()

            # ── Entropy ───────────────────────────────────
            if fsize > 0:
                ent = 0.0
                for c in byte_counts:
                    if c > 0:
                        p = c / fsize
                        ent -= p * math.log2(p)
                res.entropy = round(ent, 4)
            self.callback(f"  Entropy: {res.entropy:.4f}")

            # ── Read entire file for pattern scanning ─────
            self.callback("  Extracting strings & patterns...")
            with open(filepath, "rb") as f:
                data = f.read()

            # ASCII strings (min length 6)
            res.strings_ascii = [
                m.group().decode("ascii", errors="replace")
                for m in re.finditer(rb'[\x20-\x7e]{6,}', data)
            ][:max_strings]

            # IPs
            seen_ips = set()
            for m in _RE_IP.finditer(data):
                ip = m.group().decode()
                if ip not in seen_ips:
                    seen_ips.add(ip)
                    res.ip_addresses.append(ip)

            # URLs
            seen_urls = set()
            for m in _RE_URL.finditer(data):
                url = m.group().decode("utf-8", errors="replace")
                if url not in seen_urls:
                    seen_urls.add(url)
                    res.urls.append(url)

            # Emails
            seen_emails = set()
            for m in _RE_EMAIL.finditer(data):
                email = m.group().decode("utf-8", errors="replace")
                if email not in seen_emails:
                    seen_emails.add(email)
                    res.email_addresses.append(email)

            # Credential patterns
            for m in _RE_CRED.finditer(data):
                res.credential_patterns.append(
                    m.group().decode("utf-8", errors="replace")[:120]
                )

            # Embedded PCAP magic
            for magic in _PCAP_MAGIC:
                offset = 0
                while True:
                    idx = data.find(magic, offset)
                    if idx == -1:
                        break
                    res.embedded_pcap_offsets.append(idx)
                    offset = idx + 1

            # PE / ELF detection
            if data[:2] == b'MZ':
                res.pe_detected = True
            if data[:4] == b'\x7fELF':
                res.elf_detected = True

            self.result = res
            self.callback(
                f"Analysis complete: {len(res.strings_ascii)} strings, "
                f"{len(res.ip_addresses)} IPs, {len(res.urls)} URLs, "
                f"{len(res.credential_patterns)} credential patterns"
            )
        except Exception as e:
            self.callback(f"Analysis error: {e}")
        finally:
            self._running = False
