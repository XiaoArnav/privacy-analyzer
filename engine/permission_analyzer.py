"""Safe AndroidManifest.xml permission analyzer."""

import json
import os
import re

from defusedxml import ElementTree as SafeET
from defusedxml.common import DefusedXmlException

from engine.models import make_finding, make_result

MAX_MANIFEST_LENGTH = 100000
ANDROID_NAMESPACE = "{http://schemas.android.com/apk/res/android}"
PERMISSION_TAGS = {"uses-permission", "uses-permission-sdk-23"}
UNSAFE_DECLARATION_PATTERN = re.compile(
    r"<!\s*(doctype|entity|element|attlist|notation)\b",
    re.IGNORECASE,
)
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


def local_tag_name(tag):
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def get_permission_name(element):
    value = element.attrib.get(ANDROID_NAMESPACE + "name")
    if value is None:
        value = element.attrib.get("android:name")
    if value is None:
        return None
    cleaned = value.strip()
    return cleaned if cleaned else None


def format_element_evidence(tag_name, permission_name):
    if permission_name:
        return f'<{tag_name} android:name="{permission_name}" />'
    return f"<{tag_name} /> (missing android:name attribute)"


def collect_permission_findings(root, catalogue):
    findings = []
    notes = []
    seen_counts = {}
    missing_attr_count = 0

    for element in root.iter():
        tag_name = local_tag_name(element.tag)
        if tag_name not in PERMISSION_TAGS:
            continue

        permission_name = get_permission_name(element)
        if not permission_name:
            missing_attr_count += 1
            findings.append(
                make_finding(
                    category="Missing Permission Attribute",
                    description=(
                        f"A <{tag_name}> declaration is missing a valid android:name attribute, "
                        "so the requested permission could not be identified."
                    ),
                    source_type="android_manifest",
                    evidence=format_element_evidence(tag_name, None),
                    recommendation=(
                        "Check the manifest file for incomplete permission tags and add "
                        "the full android:name attribute."
                    ),
                    status="missing_attribute",
                )
            )
            continue

        if permission_name in seen_counts:
            seen_counts[permission_name] += 1
            continue

        seen_counts[permission_name] = 1
        entry = catalogue.get(permission_name)

        if entry:
            findings.append(
                make_finding(
                    category=entry["category"],
                    description=(
                        f"{entry['explanation']} Declaring it does not prove actual access, "
                        "misuse, or surveillance."
                    ),
                    source_type="android_manifest",
                    evidence=format_element_evidence(tag_name, permission_name),
                    recommendation=entry["recommendation"],
                    status="declared",
                )
            )
        else:
            findings.append(
                make_finding(
                    category="Unknown Permission",
                    description=(
                        f"The permission '{permission_name}' is not listed in the local "
                        "permission catalogue. This does not mean it is unsafe or malicious."
                    ),
                    source_type="android_manifest",
                    evidence=format_element_evidence(tag_name, permission_name),
                    recommendation=(
                        "Review official Android documentation or the app developer's "
                        "explanation to confirm why this permission is declared."
                    ),
                    status="unknown",
                )
            )

    for perm_name, count in seen_counts.items():
        if count > 1:
            notes.append(f"Duplicate declaration ignored: {perm_name} (appeared {count} times).")

    if missing_attr_count:
        notes.append(
            f"Found {missing_attr_count} permission tag(s) without a valid android:name attribute."
        )

    return findings, notes, len(seen_counts)


def parse_manifest_xml(xml_text):
    # Reject DTD/entity declarations before invoking the XML parser.
    if UNSAFE_DECLARATION_PATTERN.search(xml_text):
        return (
            None,
            "Unsafe XML declarations such as DOCTYPE or ENTITY are not allowed. "
            "Remove them and try again.",
        )

    try:
        root = SafeET.fromstring(
            xml_text,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException:
        return None, "Unsafe XML content is not permitted."
    except SafeET.ParseError as exc:
        return None, f"Malformed XML: {exc}"

    if local_tag_name(root.tag) != "manifest":
        return None, "Expected an AndroidManifest.xml document with a <manifest> root element."

    return root, None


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

    root, parse_error = parse_manifest_xml(cleaned)
    if parse_error:
        return make_result(
            analysis_type="android_manifest",
            summary="XML could not be analyzed.",
            limitations=MANIFEST_LIMITATIONS,
            error=parse_error,
        )

    catalogue = load_permissions_catalogue(permissions_path)
    findings, notes, unique_count = collect_permission_findings(root, catalogue)

    if findings:
        summary = (
            f"Found {len(findings)} finding(s) from {unique_count} unique named "
            "permission declaration(s)."
        )
    else:
        summary = (
            "No permission declarations (<uses-permission>) were found in this manifest. "
            "This does not prove the app accesses no data or is completely safe."
        )

    return make_result(
        analysis_type="android_manifest",
        findings=findings,
        summary=summary,
        limitations=MANIFEST_LIMITATIONS,
        notes=notes,
    )
