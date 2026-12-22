"""Flask web application for Privacy Analyzer."""

import os

from flask import Flask, Response, jsonify, render_template, request

from engine import analyze_manifest, analyze_policy, format_text_report

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES_DIR = os.path.join(BASE_DIR, "fixtures")
ALLOWED_FIXTURES = {
    "sample_policy.txt": "text/plain; charset=utf-8",
    "sample_manifest.xml": "text/plain; charset=utf-8",
}

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 256 * 1024


@app.after_request
def add_security_headers(response):
    """Apply basic protective HTTP headers without external dependencies."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    )
    return response


@app.errorhandler(413)
def handle_payload_too_large(_error):
    return (
        jsonify(
            {
                "status": "error",
                "error": "Submitted input is too large. Please submit a smaller document.",
            }
        ),
        413,
    )


def read_json_object():
    """Safely parse a JSON request body as a dictionary."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None
    return payload


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/fixtures/<name>")
def fixture_sample(name):
    if name not in ALLOWED_FIXTURES:
        return jsonify({"error": "Sample file not found."}), 404
    file_path = os.path.join(FIXTURES_DIR, name)
    with open(file_path, "r", encoding="utf-8") as handle:
        content = handle.read()
    return Response(content, mimetype=ALLOWED_FIXTURES[name])


@app.route("/api/analyze/policy", methods=["POST"])
def api_analyze_policy():
    payload = read_json_object()
    if payload is None:
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Expected a JSON object containing a 'text' field.",
                }
            ),
            400,
        )

    result = analyze_policy(payload.get("text"))
    status_code = 200 if result["status"] == "ok" else 400
    return jsonify(result), status_code


@app.route("/api/analyze/permissions", methods=["POST"])
def api_analyze_permissions():
    payload = read_json_object()
    if payload is None:
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Expected a JSON object containing an 'xml' field.",
                }
            ),
            400,
        )

    result = analyze_manifest(payload.get("xml"))
    status_code = 200 if result["status"] == "ok" else 400
    return jsonify(result), status_code


@app.route("/api/report", methods=["POST"])
def api_report():
    payload = read_json_object()
    if payload is None:
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Expected a JSON object with 'analysis_type' and 'text'.",
                }
            ),
            400,
        )

    analysis_type = payload.get("analysis_type")
    text = payload.get("text")

    if analysis_type == "privacy_policy":
        result = analyze_policy(text)
    elif analysis_type == "android_manifest":
        result = analyze_manifest(text)
    else:
        return (
            jsonify(
                {
                    "status": "error",
                    "error": "Unsupported analysis_type. Use 'privacy_policy' or 'android_manifest'.",
                }
            ),
            400,
        )

    if result["status"] != "ok":
        return jsonify(result), 400

    report_text = format_text_report(result)
    filename = f"privacy-analyzer-{analysis_type}-report.txt"
    return Response(
        report_text,
        mimetype="text/plain; charset=utf-8",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
