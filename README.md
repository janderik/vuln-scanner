# Vuln Scanner

[![Python](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-orange.svg)](CONTRIBUTING.md)

A comprehensive vulnerability scanning framework with extensible plugin support. Scan systems for known vulnerabilities, misconfigurations, and security weaknesses.

## Features

- **CVE Detection**: Scan for known vulnerabilities by CVE ID
- **Misconfiguration Checks**: Identify security misconfigurations
- **Plugin System**: Extend functionality with custom plugins
- **Multiple Scan Types**: Network, web, and system scans
- **Detailed Reporting**: Generate comprehensive vulnerability reports
- **Risk Assessment**: Calculate and prioritize risk scores

## Scan Types

| Type | Description | Target |
|------|-------------|--------|
| Network | Port and service vulnerabilities | IP/Host |
| Web | Web application vulnerabilities | URL |
| System | OS and software vulnerabilities | Localhost |

## Project Structure

```
vuln-scanner/
├── src/
│   ├── scanner/         # Core scanner
│   │   ├── __init__.py
│   │   └── engine.py   # Main scanner engine
│   ├── checks/          # Vulnerability checks
│   │   ├── __init__.py
│   │   ├── cve.py      # CVE detection
│   │   └── misconfig.py # Misconfiguration checks
│   └── plugins/         # Plugin system
│       ├── __init__.py
│       └── loader.py   # Plugin loader
├── cli.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
└── .gitignore
```

## Installation

### From Source

```bash
git clone https://github.com/janderik/vuln-scanner.git
cd vuln-scanner
pip install -r requirements.txt
```

### Using Docker

```bash
docker build -t vuln-scanner .
docker run -it vuln-scanner --target 192.168.1.1
```

## Usage

### Basic Scan

```bash
python cli.py --target 192.168.1.1
```

### Scan Types

```bash
# Network scan
python cli.py --target 192.168.1.1 --type network

# Web scan
python cli.py --target http://example.com --type web

# System scan
python cli.py --target localhost --type system
```

### Plugin Usage

```bash
# List available plugins
python cli.py --plugins list

# Run with specific plugin
python cli.py --target 192.168.1.1 --plugin custom_check
```

### Output Formats

```bash
# JSON output
python cli.py --target 192.168.1.1 --output json --report vulns.json

# Console output (default)
python cli.py --target 192.168.1.1 --output console
```

## Plugin Development

Create a Python file in the `plugins` directory:

```python
# plugins/my_check.py

from src.plugins.loader import BasePlugin

class MyCheckPlugin(BasePlugin):
    name = "my_check"
    description = "My custom vulnerability check"
    
    def run(self, target, config):
        findings = []
        
        # Your check logic here
        
        return findings
```

## Vulnerability Categories

- **Critical**: Immediate exploitation risk
- **High**: Significant security impact
- **Medium**: Moderate security risk
- **Low**: Minor security concern
- **Informational**: No direct risk, but worth noting

## Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit changes (`git commit -m 'Add amazing feature'`)
4. Push to branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
