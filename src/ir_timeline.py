"""Incident Response timeline — aggregates alerts, packet events, and annotations."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional
from alert_engine import Alert
from packet_sniffer import PacketInfo


@dataclass
class IREvent:
    """A single event in the IR timeline."""
    timestamp: datetime
    event_type: str   # "alert", "packet", "note", "pcap_loaded", "scan"
    severity: str     # "critical", "high", "medium", "low", "info"
    summary: str
    detail: str = ""
    source_ip: str = ""
    dest_ip: str = ""


class IRTimeline:
    """Collects events into a sortable timeline with filtering and report export."""

    def __init__(self):
        self.events: List[IREvent] = []

    def add_alert(self, alert: Alert):
        self.events.append(IREvent(
            timestamp=alert.timestamp,
            event_type="alert",
            severity=alert.severity,
            summary=alert.description,
            detail=alert.evidence,
            source_ip=alert.source_ip,
            dest_ip=alert.dest_ip,
        ))

    def add_note(self, text: str, severity: str = "info"):
        self.events.append(IREvent(
            timestamp=datetime.now(),
            event_type="note",
            severity=severity,
            summary=text,
        ))

    def add_event(self, event: IREvent):
        self.events.append(event)

    def get_filtered(self, severity: Optional[str] = None,
                     event_type: Optional[str] = None,
                     start: Optional[datetime] = None,
                     end: Optional[datetime] = None,
                     ip_filter: Optional[str] = None) -> List[IREvent]:
        """Return events matching given filters, sorted chronologically."""
        out = self.events
        if severity:
            out = [e for e in out if e.severity == severity]
        if event_type:
            out = [e for e in out if e.event_type == event_type]
        if start:
            out = [e for e in out if e.timestamp >= start]
        if end:
            out = [e for e in out if e.timestamp <= end]
        if ip_filter:
            out = [e for e in out if ip_filter in (e.source_ip, e.dest_ip)]
        return sorted(out, key=lambda e: e.timestamp)

    def generate_report(self) -> str:
        """Generate a plain-text IR report."""
        lines = [
            "=" * 72,
            "  INCIDENT RESPONSE TIMELINE REPORT",
            f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            f"  Total events: {len(self.events)}",
            "=" * 72,
            "",
        ]
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_events = sorted(self.events, key=lambda e: e.timestamp)

        # Summary counts
        counts: Dict[str, int] = {}
        for e in sorted_events:
            counts[e.severity] = counts.get(e.severity, 0) + 1
        lines.append("SEVERITY BREAKDOWN:")
        for sev in ("critical", "high", "medium", "low", "info"):
            if sev in counts:
                lines.append(f"  {sev.upper():10s}: {counts[sev]}")
        lines.append("")
        lines.append("-" * 72)
        lines.append("")

        for ev in sorted_events:
            ts = ev.timestamp.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
            sev = ev.severity.upper()
            lines.append(f"[{ts}] [{sev:8s}] {ev.event_type.upper()}")
            lines.append(f"  {ev.summary}")
            if ev.source_ip or ev.dest_ip:
                lines.append(f"  {ev.source_ip} → {ev.dest_ip}")
            if ev.detail:
                lines.append(f"  Detail: {ev.detail}")
            lines.append("")

        lines.append("=" * 72)
        lines.append("  END OF REPORT")
        lines.append("=" * 72)
        return "\n".join(lines)

    def clear(self):
        self.events.clear()
