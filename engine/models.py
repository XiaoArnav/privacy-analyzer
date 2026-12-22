"""Shared versioned result structures for all analysis engines."""

SCHEMA_VERSION = "1.0"


def make_finding(
    category,
    description,
    source_type,
    evidence,
    recommendation,
    status="mentioned",
):
    """Return a single structured finding as a plain dictionary."""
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
    """Return a versioned analysis result compatible with future engines."""
    finding_list = list(findings) if findings else []
    status = "error" if error else "ok"
    return {
        "schema_version": SCHEMA_VERSION,
        "analysis_type": analysis_type,
        "status": status,
        "finding_count": len(finding_list),
        "findings": finding_list,
        "summary": summary,
        "limitations": list(limitations) if limitations else [],
        "notes": list(notes) if notes else [],
        "error": error,
    }
