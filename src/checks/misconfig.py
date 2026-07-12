"""Misconfiguration check module."""

import os
import platform
from typing import Dict, List, Any, Optional
from ..scanner.engine import Vulnerability, Severity


class MisconfigCheck:
    """Check for security misconfigurations."""
    
    def __init__(self, config: Optional[Dict] = None):
        self.config = config or {}
        self.system = platform.system().lower()
    
    def run(self, target: str, config: Dict[str, Any]) -> List[Vulnerability]:
        """Run misconfiguration checks."""
        vulnerabilities = []
        
        if self.system == "linux":
            vulnerabilities.extend(self._check_linux_configs())
        elif self.system == "windows":
            vulnerabilities.extend(self._check_windows_configs())
        
        vulnerabilities.extend(self._check_common_configs())
        
        return vulnerabilities
    
    def _check_linux_configs(self) -> List[Vulnerability]:
        """Check Linux-specific configurations."""
        vulnerabilities = []
        
        ssh_config = "/etc/ssh/sshd_config"
        if os.path.exists(ssh_config):
            vulnerabilities.extend(self._check_ssh_config(ssh_config))
        
        if os.path.exists("/etc/passwd"):
            vulnerabilities.extend(self._check_file_permissions("/etc/passwd", 644))
        
        if os.path.exists("/etc/shadow"):
            vulnerabilities.extend(self._check_file_permissions("/etc/shadow", 640))
        
        return vulnerabilities
    
    def _check_windows_configs(self) -> List[Vulnerability]:
        """Check Windows-specific configurations."""
        vulnerabilities = []
        
        vuln = Vulnerability(
            id="WIN-001",
            title="Windows System Detected",
            description="Windows-specific configuration checks will be performed",
            severity=Severity.INFO,
            details={"os": "windows"}
        )
        vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _check_common_configs(self) -> List[Vulnerability]:
        """Check common configurations."""
        vulnerabilities = []
        
        if os.path.exists("/etc/hosts"):
            vuln = Vulnerability(
                id="SYS-001",
                title="Hosts File Accessible",
                description="The /etc/hosts file is accessible",
                severity=Severity.INFO,
                recommendation="Ensure proper permissions on hosts file",
                details={"file": "/etc/hosts"}
            )
            vulnerabilities.append(vuln)
        
        return vulnerabilities
    
    def _check_ssh_config(self, config_path: str) -> List[Vulnerability]:
        """Check SSH configuration for vulnerabilities."""
        vulnerabilities = []
        
        try:
            with open(config_path, 'r') as f:
                content = f.read()
            
            if "PermitRootLogin yes" in content:
                vuln = Vulnerability(
                    id="SSH-001",
                    title="SSH Root Login Enabled",
                    description="SSH configuration allows direct root login",
                    severity=Severity.HIGH,
                    cvss_score=7.0,
                    recommendation="Set 'PermitRootLogin no' in sshd_config",
                    details={"file": config_path}
                )
                vulnerabilities.append(vuln)
            
            if "PasswordAuthentication yes" in content:
                vuln = Vulnerability(
                    id="SSH-002",
                    title="SSH Password Authentication Enabled",
                    description="SSH allows password authentication",
                    severity=Severity.MEDIUM,
                    cvss_score=5.0,
                    recommendation="Use key-based authentication",
                    details={"file": config_path}
                )
                vulnerabilities.append(vuln)
            
            if "Protocol 1" in content:
                vuln = Vulnerability(
                    id="SSH-003",
                    title="SSH Protocol 1 Enabled",
                    description="SSH Protocol 1 is deprecated and insecure",
                    severity=Severity.CRITICAL,
                    cvss_score=9.0,
                    recommendation="Remove 'Protocol 1' and use Protocol 2",
                    details={"file": config_path}
                )
                vulnerabilities.append(vuln)
        except Exception:
            pass
        
        return vulnerabilities
    
    def _check_file_permissions(self, filepath: str, expected_mode: int) -> List[Vulnerability]:
        """Check file permissions."""
        vulnerabilities = []
        
        try:
            import stat
            file_stat = os.stat(filepath)
            actual_mode = stat.S_IMODE(file_stat.st_mode)
            
            if actual_mode != expected_mode:
                vuln = Vulnerability(
                    id=f"PERM-{os.path.basename(filepath).upper()}",
                    title=f"Incorrect Permissions: {filepath}",
                    description=f"File {filepath} has permissions {oct(actual_mode)}, expected {oct(expected_mode)}",
                    severity=Severity.MEDIUM,
                    recommendation=f"Set permissions to {oct(expected_mode)}: chmod {oct(expected_mode)} {filepath}",
                    details={"file": filepath, "actual": oct(actual_mode), "expected": oct(expected_mode)}
                )
                vulnerabilities.append(vuln)
        except Exception:
            pass
        
        return vulnerabilities
