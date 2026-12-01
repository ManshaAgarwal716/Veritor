"""Veritor static security analysis engine."""

from typing import Any

from app.analysis.analyzer import analyze_package
from app.analysis.js_scanner import Hit, Signal, scan_source, scannable_language
from app.analysis.lifecycle import check_lifecycle
from app.analysis.models import (
    AnalysisGap,
    AnalysisLimits,
    AnalysisScope,
    Finding,
    FindingCategory,
    FindingConfidence,
    GapReason,
    SecurityAnalysis,
    Severity,
)
from app.analysis.py_scanner import scan_python
from app.analysis.rules import RULES, Rule

__all__ = [
    "AnalysisGap",
    "AnalysisLimits",
    "AnalysisScope",
    "Finding",
    "FindingCategory",
    "FindingConfidence",
    "GapReason",
    "Hit",
    "RULES",
    "ReleaseAnalysis",
    "Rule",
    "SecurityAnalysis",
    "Severity",
    "Signal",
    "analyze_package",
    "analyze_release",
    "check_lifecycle",
    "scan_python",
    "scan_source",
    "scannable_language",
]


def __getattr__(name: str) -> Any:
    if name in {"ReleaseAnalysis", "analyze_release"}:
        from app.analysis.service import ReleaseAnalysis, analyze_release

        return {"ReleaseAnalysis": ReleaseAnalysis, "analyze_release": analyze_release}[name]
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
