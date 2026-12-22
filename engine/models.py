"""Shared data shapes returned by both privacy analyzers."""

SCHEMA_VERSION = "1.0"


def make_finding(
    category,
    description,
    source_type,
    evidence,
    recommendation,
    status="mentioned",
):
    return {
        "category": category,
        "description": description,
        "source_type": source_type,
        "evidence": evidence,
        "recommendation": recommendation,
        "status": status,
    }


def make_result(
    analysis_type,
    findings=None,
    summary="",
    limitations=None,
    notes=None,
    error=None,
):
    items = list(findings) if findings else []
    return {
        "schema_version": SCHEMA_VERSION,
        "analysis_type": analysis_type,
        "status": "error" if error else "ok",
        "finding_count": len(items),
        "findings": items,
        "summary": summary,
        "limitations": list(limitations) if limitations else [],
        "notes": list(notes) if notes else [],
        "error": error,
    }
