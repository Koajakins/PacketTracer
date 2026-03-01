"""Route tracing utilities."""
import platform
import subprocess
from typing import List, Dict, Optional, Callable
import threading
import re


class RouteTracer:
    """Traces route to a destination host."""
    
    def __init__(self, progress_callback: Optional[Callable[[str], None]] = None):
        """
        Initialize tracer.
        
        Args:
            progress_callback: Optional callback for progress updates
        """
        self.progress_callback = progress_callback
        self.results: List[Dict] = []
        self.running = False
        self.thread: Optional[threading.Thread] = None
    
    def trace_route(self, destination: str, max_hops: int = 30):
        """
        Trace route to destination.
        
        Args:
            destination: IP address or hostname
            max_hops: Maximum number of hops
        """
        if self.running:
            return
        
        self.running = True
        self.thread = threading.Thread(
            target=self._trace_worker,
            args=(destination, max_hops),
            daemon=True
        )
        self.thread.start()
    
    def stop_trace(self):
        """Stop tracing."""
        self.running = False
    
    def _trace_worker(self, destination: str, max_hops: int):
        """Worker thread for route tracing."""
        try:
            self._log_progress(f"Tracing route to {destination}...")
            
            system = platform.system().lower()
            
            if "windows" in system:
                self._trace_windows(destination, max_hops)
            else:
                self._trace_unix(destination, max_hops)
            
            self._log_progress("Trace complete")
        except Exception as e:
            self._log_progress(f"Trace error: {e}")
        finally:
            self.running = False
    
    def _trace_windows(self, destination: str, max_hops: int):
        """Trace route on Windows."""
        try:
            cmd = ["tracert", "-h", str(max_hops), destination]
            output = subprocess.check_output(cmd, stderr=subprocess.STDOUT, 
                                           text=True, timeout=60)
            self._parse_tracert_output(output)
        except subprocess.CalledProcessError as e:
            self._log_progress(f"Tracert failed: {e.output}")
    
    def _trace_unix(self, destination: str, max_hops: int):
        """Trace route on Unix-like systems."""
        try:
            cmd = ["traceroute", "-m", str(max_hops), destination]
            output = subprocess.check_output(cmd, stderr=subprocess.STDOUT,
                                           text=True, timeout=60)
            self._parse_traceroute_output(output)
        except subprocess.CalledProcessError as e:
            self._log_progress(f"Traceroute failed: {e.output}")
    
    def _parse_tracert_output(self, output: str):
        """Parse Windows tracert output."""
        self.results.clear()
        lines = output.split("\n")
        
        for line in lines:
            # Match lines like: "1    1 ms    1 ms    1 ms  gateway [192.168.1.1]"
            match = re.search(r'^\s*(\d+)\s+(\d+)\s+ms\s+(\d+)\s+ms\s+(\d+)\s+ms\s+(.*)\[([0-9.]+)\]', line)
            if match:
                hop = {
                    "hop": int(match.group(1)),
                    "rtt_ms": [int(match.group(2)), int(match.group(3)), int(match.group(4))],
                    "host": match.group(5).strip(),
                    "ip": match.group(6)
                }
                self.results.append(hop)
                self._log_progress(f"Hop {hop['hop']}: {hop['host']} ({hop['ip']})")
    
    def _parse_traceroute_output(self, output: str):
        """Parse Unix traceroute output."""
        self.results.clear()
        lines = output.split("\n")
        
        for line in lines:
            # Match lines like: "2  router.lan (192.168.1.1)  1.234 ms  1.456 ms  1.789 ms"
            match = re.search(r'^\s*(\d+)\s+(.+?)\s+\(([0-9.]+)\)\s+([\d.]+)\s+ms', line)
            if match:
                hop = {
                    "hop": int(match.group(1)),
                    "host": match.group(2).strip(),
                    "ip": match.group(3),
                    "rtt_ms": float(match.group(4))
                }
                self.results.append(hop)
                self._log_progress(f"Hop {hop['hop']}: {hop['host']} ({hop['ip']})")
    
    def _log_progress(self, message: str):
        """Log progress message."""
        if self.progress_callback:
            self.progress_callback(message)
    
    def get_results(self) -> List[Dict]:
        """Get trace results."""
        return self.results.copy()
