"""CVE vulnerability check module."""

import subprocess
import platform
from typing import Dict, List, Any, Optional
from ..scanner.engine import Vulnerability, Severity


class CVECheck:
    """Check for known CVE vulnerabilities."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.system = platform.system().lower()
    
    def run(self, target: str, config: Dict[str, Any]) -> List[Vulnerability]:
        """Run CVE checks on target."""
        vulnerabilities = []
        
        vulnerabilities.extend(self._check_outdated_packages())
        vulnerabilities.extend(self._check_service_versions())
        
        return vulnerabilities
    
    def _check_outdated_packages(self) -> List[Vulnerability]:
        """Check for outdated packages with known CVEs."""
        vulnerabilities = []
        
        if self.system == "linux":
            vulnerabilities.extend(self._check_linux_packages())
        
        return vulnerabilities
    
    def _check_linux_packages(self) -> List[Vulnerability]:
        """Check Linux packages for vulnerabilities."""
        vulnerabilities = []
        
        known_vulns = {
            "openssl": {
                "versions": ["1.0.1", "1.0.2"],
                "cve": "CVE-2014-0160",
                "title": "Heartbleed Vulnerability",
                "description": "OpenSSL heartbeat extension memory disclosure",
                "severity": Severity.CRITICAL,
                "cvss": 7.5
            },
            "openssh": {
                "versions": ["6.6", "6.7"],
                "cve": "CVE-2016-0777",
                "title": "OpenSSH Information Leak",
                "description": "OpenSSH client information leak vulnerability",
                "severity": Severity.HIGH,
                "cvss": 5.0
            }
        }
        
        try:
            result = subprocess.run(
                ["dpkg", "-l"],
                capture_output=True,
                text=True,
                timeout=10
            )
            
            for package, vuln_info in known_vulns.items():
                for line in result.stdout.split('\n'):
                    if package in line.lower():
                        for version in vuln_info["versions"]:
                            if version in line:
                                vuln = Vulnerability(
                                    id=f"PKG-{package.upper()}",
                                    title=vuln_info["title"],
                                    description=vuln_info["description"],
                                    severity=vuln_info["severity"],
                                    cvss_score=vuln_info["cvss"],
                                    cve_id=vuln_info["cve"],
                                    recommendation=f"Update {package} to the latest version",
                                    details={"package": package, "affected_version": version}
                                )
                                vulnerabilities.append(vuln)
                                break
        except Exception:
            pass
        
        return vulnerabilities
    
    def _check_service_versions(self) -> List[Vulnerability]:
        """Check running services for known vulnerabilities."""
        vulnerabilities = []
        
        services = {
            "ssh": {"port": 22, "service": "OpenSSH"},
            "http": {"port": 80, "service": "Apache"},
            "https": {"port": 443, "service": "Nginx"}
        }
        
        for service_name, info in services.items():
            if self._is_service_running(info["port"]):
                vuln = Vulnerability(
                    id=f"SVC-{service_name.upper()}",
                    title=f"Service Running: {service_name}",
                    description=f"{info['service']} is running on port {info['port']}",
                    severity=Severity.INFO,
                    recommendation=f"Ensure {service_name} is configured securely",
                    details={"service": service_name, "port": info["port"]}
                )
                vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _is_service_running(self, port: int) -> bool:
        """Check if a service is running on a port."""
        import socket
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex(("127.0.0.1", port))
            sock.close()
            return result == 0
        except Exception:
            return False
