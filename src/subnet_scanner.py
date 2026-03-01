"""Subnet scanning utilities."""
import ipaddress
from typing import List, Callable, Optional
import threading
from scapy.all import ARP, Ether, srp


class SubnetScanner:
    """Scans IP subnets for active hosts."""
    
    def __init__(self, progress_callback: Optional[Callable[[str], None]] = None):
        """
        Initialize scanner.
        
        Args:
            progress_callback: Optional callback for progress updates
        """
        self.progress_callback = progress_callback
        self.results: List[dict] = []
        self.running = False
        self.thread: Optional[threading.Thread] = None
    
    def scan_subnet(self, subnet: str, timeout: int = 2):
        """
        Scan subnet for active hosts using ARP.
        
        Args:
            subnet: CIDR notation (e.g., '192.168.1.0/24')
            timeout: ARP timeout in seconds
        """
        if self.running:
            return
        
        self.running = True
        self.thread = threading.Thread(
            target=self._scan_worker,
            args=(subnet, timeout),
            daemon=True
        )
        self.thread.start()
    
    def stop_scan(self):
        """Stop scanning."""
        self.running = False
    
    def _scan_worker(self, subnet: str, timeout: int):
        """Worker thread for subnet scanning."""
        try:
            # Validate subnet
            network = ipaddress.ip_network(subnet, strict=False)
            
            # Create ARP request packet
            arp = ARP(pdst=subnet)
            ether = Ether(dst="ff:ff:ff:ff:ff:ff")
            packet = ether / arp
            
            self._log_progress(f"Scanning {subnet}...")
            
            # Send and receive
            result = srp(packet, timeout=timeout, verbose=False)
            answered, unanswered = result
            
            self.results.clear()
            for sent, received in answered:
                host_info = {
                    "ip": received.psrc,
                    "mac": received.hwsrc,
                    "hostname": None  # Could add reverse DNS lookup here
                }
                self.results.append(host_info)
                self._log_progress(f"Found: {received.psrc} ({received.hwsrc})")
            
            self._log_progress(f"Scan complete: {len(self.results)} hosts found")
        
        except Exception as e:
            self._log_progress(f"Scan error: {e}")
        finally:
            self.running = False
    
    def _log_progress(self, message: str):
        """Log progress message."""
        if self.progress_callback:
            self.progress_callback(message)
    
    def get_results(self) -> List[dict]:
        """Get scan results."""
        return self.results.copy()
