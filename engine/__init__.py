"""Core analysis package. Kept separate from Flask and browser code."""

from engine.models import SCHEMA_VERSION, make_finding, make_result
from engine.permission_analyzer import analyze_manifest
from engine.policy_analyzer import analyze_policy

__all__ = [
    "SCHEMA_VERSION",
    "analyze_manifest",
    "analyze_policy",
    "make_finding",
    "make_result",
]
