"""Core vulnerability scanner engine."""

import time
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Vulnerability:
    """Represents a discovered vulnerability."""
    id: str
    title: str
    description: str
    severity: Severity
    cvss_score: float = 0.0
    cve_id: Optional[str] = None
    recommendation: str = ""
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    """Container for scan results."""
    target: str
    scan_type: str
    start_time: float = 0.0
    end_time: float = 0.0
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    
    def add_vulnerability(self, vuln: Vulnerability):
        """Add a vulnerability to the result."""
        self.vulnerabilities.append(vuln)
    
    def get_by_severity(self, severity: Severity) -> List[Vulnerability]:
        """Get vulnerabilities filtered by severity."""
        return [v for v in self.vulnerabilities if v.severity == severity]
    
    def get_summary(self) -> Dict[str, int]:
        """Get summary count by severity."""
        summary = {}
        for severity in Severity:
            summary[severity.value] = len(self.get_by_severity(severity))
        return summary
    
    def get_risk_score(self) -> float:
        """Calculate overall risk score."""
        if not self.vulnerabilities:
            return 0.0
        
        weights = {
            Severity.CRITICAL: 10.0,
            Severity.HIGH: 7.5,
            Severity.MEDIUM: 5.0,
            Severity.LOW: 2.5,
            Severity.INFO: 0.5
        }
        
        total = sum(weights[v.severity] for v in self.vulnerabilities)
        return min(total, 100.0)


class ScannerEngine:
    """Main vulnerability scanner engine."""
    
    def __init__(self, target: str, scan_type: str = "network", config: Optional[Dict] = None):
        self.target = target
        self.scan_type = scan_type
        self.config = config or {}
        self.checks = []
        self.plugins = []
        self.result = ScanResult(target=target, scan_type=scan_type)
    
    def register_check(self, check):
        """Register a vulnerability check."""
        self.checks.append(check)
    
    def register_plugin(self, plugin):
        """Register a plugin."""
        self.plugins.append(plugin)
    
    def scan(self) -> ScanResult:
        """Run the vulnerability scan."""
        self.result.start_time = time.time()
        
        for check in self.checks:
            try:
                vulns = check.run(self.target, self.config)
                for vuln in vulns:
                    self.result.add_vulnerability(vuln)
            except Exception as e:
                print(f"Error running check: {e}")
        
        for plugin in self.plugins:
            try:
                vulns = plugin.run(self.target, self.config)
                for vuln in vulns:
                    self.result.add_vulnerability(vuln)
            except Exception as e:
                print(f"Error running plugin: {e}")
        
        self.result.end_time = time.time()
        return self.result
    
    def get_duration(self) -> float:
        """Get scan duration in seconds."""
        if self.result.end_time and self.result.start_time:
            return self.result.end_time - self.result.start_time
        return 0.0
