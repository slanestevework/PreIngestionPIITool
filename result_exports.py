from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from typing import Any

import pandas as pd


def _json_default(value: Any) -> Any:
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    if is_dataclass(value) and not isinstance(value, type):
        return asdict(value)
    return str(value)


def build_result_downloads(
    report: dict[str, Any], summary_rows: list[dict[str, Any]]
) -> tuple[bytes, bytes]:
    report_bytes = json.dumps(
        report, indent=2, ensure_ascii=False, default=_json_default
    ).encode("utf-8")
    summary_bytes = pd.DataFrame(summary_rows).to_csv(index=False).encode("utf-8-sig")
    return report_bytes, summary_bytes