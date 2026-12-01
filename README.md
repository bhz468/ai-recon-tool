# AI Recon Tool

Automated reconnaissance framework combining traditional scanning with AI-powered analysis. Designed for penetration testers and security professionals who need fast, structured intel on a target.

## Features

- **Nmap Service Scanning** — port discovery with version detection
- **DNS Enumeration** — forward/reverse lookup + subdomain brute-force
- **Shodan Enrichment** — passive intelligence from Shodan's database
- **CVE Lookup** — automatic matching of service versions against NVD
- **LLM Analysis** — local AI analysis via Ollama (Llama 3.2 3B)
- **Risk Scoring** — CVSS-based severity grading (A-F)
- **HTML & JSON Reports** — self-contained, shareable output

## Architecture

```text
ai-recon-tool/
├── src/recontool/
│   ├── __init__.py
│   ├── cli.py                  # Click CLI entry point
│   ├── orchestrator.py         # Pipeline coordinator
│   ├── scanners/
│   │   ├── nmap_scan.py        # Nmap port & service scanner
│   │   ├── shodan_lookup.py    # Shodan passive recon
│   │   └── dns_enum.py         # DNS enumeration
│   ├── analyzers/
│   │   ├── cve_lookup.py       # NVD API v2 CVE matching
│   │   └── llm_analyzer.py     # Ollama LLM analysis
│   ├── reporting/
│   │   ├── html.py             # HTML report generator
│   │   └── json_report.py      # JSON report generator
│   └── utils/
│       ├── logging.py          # Structured logging (structlog)
│       └── scoring.py          # Finding dataclass & risk scoring
├── tests/
│   ├── test_scoring.py
│   └── test_dns.py
├── .github/workflows/ci.yml    # CI/CD pipeline
├── Dockerfile
├── pyproject.toml
└── README.md
```

## Installation

```bash
git clone https://github.com/bhz468/ai-recon-tool.git
cd ai-recon-tool
pip install -e ".[dev]"
```

## Usage

```bash
# Full scan
recon scanme.nmap.org

# Skip Shodan and LLM
recon 192.168.1.1 --no-shodan --no-llm

# JSON only, custom Nmap args
recon 10.0.0.1 --nmap-args "-sS -T3 -p 1-1000" --json-only

# Custom output directory
recon target.com -o results/
```

## Reports

Reports are saved to `report/` by default:
- `report.json` — full structured data
- `report.html` — styled, self-contained HTML report with risk grade

## LLM Setup (Optional)

The tool uses Ollama for local AI analysis. To enable:

```bash
# Install Ollama
curl -fsSL https://ollama.com/install.sh | sh

# Pull the model
ollama pull llama3.2:3b

# Start the server
ollama serve
```

If Ollama is not running, the tool skips LLM analysis and continues.

## Docker

```bash
docker build -t ai-recon-tool .
docker run --rm ai-recon-tool scanme.nmap.org
```

## Development

```bash
# Install dev dependencies
pip install -e ".[dev]"

# Run tests
pytest

# Lint & format
ruff check src/ tests/
ruff format src/ tests/
```

## Tech Stack

Python 3.10+ · Click · python-nmap · Shodan API · NVD API v2 · Ollama · structlog · httpx

## License

MIT
