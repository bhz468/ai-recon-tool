"""JSON report generator."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path


def save_json_report(report: dict, output_path: Path) -> None:
    """Save the full report as a formatted JSON file."""
    report["generated_at"] = datetime.now(tz=timezone.utc).isoformat()
    output_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
