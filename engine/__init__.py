"""Core privacy analysis package independent of Flask and browser code."""

from engine.models import SCHEMA_VERSION, make_finding, make_result
from engine.permission_analyzer import analyze_manifest
from engine.policy_analyzer import analyze_policy
from engine.report import format_text_report

__all__ = [
    "SCHEMA_VERSION",
    "analyze_manifest",
    "analyze_policy",
    "format_text_report",
    "make_finding",
    "make_result",
]
