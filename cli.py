#!/usr/bin/env python3
"""Vuln Scanner CLI - Command line interface for vulnerability scanning."""

import argparse
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.scanner.engine import ScannerEngine
from src.checks import CVECheck, MisconfigCheck
from src.plugins import PluginLoader


def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Vuln Scanner - Vulnerability scanning framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s --target 192.168.1.1
  %(prog)s --target 192.168.1.1 --type network
  %(prog)s --target localhost --type system
  %(prog)s --target http://example.com --type web
        """
    )
    
    parser.add_argument(
        "--target", "-t",
        required=True,
        help="Target IP, hostname, or URL"
    )
    
    parser.add_argument(
        "--type", "-T",
        choices=["network", "web", "system"],
        default="network",
        help="Scan type (default: network)"
    )
    
    parser.add_argument(
        "--output", "-o",
        choices=["console", "json"],
        default="console",
        help="Output format (default: console)"
    )
    
    parser.add_argument(
        "--report", "-r",
        help="Output file path for report"
    )
    
    parser.add_argument(
        "--plugins",
        help="Comma-separated list of plugins to run"
    )
    
    parser.add_argument(
        "--list-plugins",
        action="store_true",
        help="List available plugins"
    )
    
    return parser.parse_args()


def main():
    """Main entry point."""
    args = parse_args()
    
    plugin_loader = PluginLoader()
    plugins = plugin_loader.load_plugins()
    
    if args.list_plugins:
        print("\nAvailable Plugins")
        print("=" * 50)
        for plugin in plugins:
            info = plugin.get_info()
            print(f"  {info['name']}: {info['description']}")
        sys.exit(0)
    
    print(f"\nVuln Scanner v1.0.0")
    print(f"Target: {args.target}")
    print(f"Scan Type: {args.type}")
    print("-" * 50)
    
    engine = ScannerEngine(target=args.target, scan_type=args.type)
    
    engine.register_check(CVECheck())
    engine.register_check(MisconfigCheck())
    
    if args.plugins:
        for plugin_name in args.plugins.split(","):
            plugin = plugin_loader.get_plugin(plugin_name.strip())
            if plugin:
                engine.register_plugin(plugin)
                print(f"Loaded plugin: {plugin_name}")
    
    print("Starting vulnerability scan...")
    result = engine.scan()
    
    if args.output == "console":
        print("\n" + "=" * 50)
        print("  Vulnerability Scan Report")
        print("=" * 50)
        print(f"\nTarget: {result.target}")
        print(f"Scan Type: {result.scan_type}")
        print(f"Duration: {engine.get_duration():.2f} seconds")
        
        summary = result.get_summary()
        print(f"\nSummary:")
        print(f"  Critical: {summary.get('critical', 0)}")
        print(f"  High: {summary.get('high', 0)}")
        print(f"  Medium: {summary.get('medium', 0)}")
        print(f"  Low: {summary.get('low', 0)}")
        print(f"  Info: {summary.get('info', 0)}")
        
        print(f"\nRisk Score: {result.get_risk_score():.1f}/100")
        
        if result.vulnerabilities:
            print("\nVulnerabilities:")
            for vuln in result.vulnerabilities:
                print(f"  [{vuln.severity.value.upper()}] {vuln.title}")
                print(f"    {vuln.description}")
                if vuln.cve_id:
                    print(f"    CVE: {vuln.cve_id}")
                print()
    
    elif args.output == "json":
        import json
        data = {
            "target": result.target,
            "scan_type": result.scan_type,
            "duration": engine.get_duration(),
            "risk_score": result.get_risk_score(),
            "summary": result.get_summary(),
            "vulnerabilities": [
                {
                    "id": v.id,
                    "title": v.title,
                    "description": v.description,
                    "severity": v.severity.value,
                    "cvss_score": v.cvss_score,
                    "cve_id": v.cve_id,
                    "recommendation": v.recommendation
                }
                for v in result.vulnerabilities
            ]
        }
        
        report = json.dumps(data, indent=2)
        
        if args.report:
            with open(args.report, 'w') as f:
                f.write(report)
            print(f"Report saved to {args.report}")
        else:
            print(report)


if __name__ == "__main__":
    main()
