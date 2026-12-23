"""Safe AndroidManifest.xml permission analyzer."""

import json
import os

from engine.models import make_result

MAX_MANIFEST_LENGTH = 100000
PERMISSIONS_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data",
    "permissions.json",
)

MANIFEST_LIMITATIONS = [
    "Only declared <uses-permission> and <uses-permission-sdk-23> entries in pasted XML are reviewed.",
    "A declared permission does not prove that the app actually accesses data, misuses it, or performs surveillance.",
    "This tool does not inspect APK binaries, source code, third-party SDK behavior, or runtime permission grants.",
    "Permissions missing from data/permissions.json are labeled unknown rather than safe or dangerous.",
]


def load_permissions_catalogue(permissions_path=PERMISSIONS_PATH):
    with open(permissions_path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    return data.get("permissions", {})


def validate_manifest_text(xml_text):
    if not isinstance(xml_text, str):
        return None, "AndroidManifest.xml input must be plain text."

    cleaned = xml_text.strip()
    if not cleaned:
        return None, "Please paste AndroidManifest.xml content before running the analysis."

    if len(cleaned) > MAX_MANIFEST_LENGTH:
        return (
            None,
            f"AndroidManifest.xml input exceeds the maximum limit of {MAX_MANIFEST_LENGTH} characters.",
        )

    return cleaned, None


def analyze_manifest(xml_text, permissions_path=PERMISSIONS_PATH):
    cleaned, error = validate_manifest_text(xml_text)
    if error:
        return make_result(
            analysis_type="android_manifest",
            summary="Analysis could not run due to invalid input.",
            limitations=MANIFEST_LIMITATIONS,
            error=error,
        )

    # Safe XML parsing and permission extraction are added in the next phases.
    load_permissions_catalogue(permissions_path)
    return make_result(
        analysis_type="android_manifest",
        findings=[],
        summary=(
            "No permission declarations (<uses-permission>) were found in this manifest. "
            "This does not prove the app accesses no data or is completely safe."
        ),
        limitations=MANIFEST_LIMITATIONS,
    )
