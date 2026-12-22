"""Core analysis package. Kept separate from Flask and browser code."""

from engine.models import SCHEMA_VERSION, make_finding, make_result

__all__ = ["SCHEMA_VERSION", "make_finding", "make_result"]
