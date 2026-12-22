# Privacy Analyzer

**Digital Personal Data Privacy Awareness and Permission Analyzer** is a beginner-friendly web application built as a first-year BTech AIML semester project.

It helps users review:
1. **Privacy policy text** — highlights mentions of common personal-data categories with supporting excerpts, plain-language explanations, and conservative handling of negated or conditional wording.
2. **`AndroidManifest.xml` declarations** — safely parses pasted XML and explains common Android permissions from a local JSON catalogue.

Live static demo (deploys from `main` via GitHub Pages): https://xiaoarnav.github.io/privacy-analyzer/

> **Academic transparency note:** This repository was built with AI-assisted development support. Before submitting for coursework, confirm your college's AI-assistance policy and include required disclosure/attribution as directed by your instructor.

## How It Works

- **Core Python engines (`engine/`):** independent of Flask and browser code.
  - `engine/models.py` defines a versioned finding/result format (`schema_version: "1.0"`).
  - `engine/policy_analyzer.py` splits pasted text into sentence-like segments, checks word-boundary rules from `data/privacy_rules.json`, avoids duplicate matches, and labels simple negations or conditional phrasing conservatively.
  - `engine/permission_analyzer.py` rejects unsafe XML declarations (`DOCTYPE`, `ENTITY`, etc.), parses XML with `defusedxml`, and looks up declared permissions in `data/permissions.json`.
  - `engine/report.py` creates downloadable plain-text reports directly from actual findings.
- **Web layer (`app.py`, `templates/`, `static/`):** serves the late-1990s-inspired HTML/CSS/Vanilla JS interface, validates payloads, sets basic protective HTTP headers, and does not store, log, or transmit submitted content externally.
- **Static GitHub Pages mode:** GitHub Pages cannot execute Flask/Python servers, so `.github/workflows/pages.yml` builds a static bundle reusing the same HTML, CSS, `static/js/main.js`, and `data/*.json` files. On GitHub Pages, the app runs locally in your browser and clearly displays a static-mode notice.

## Technologies Used

- Python (tested locally on 3.9.6; CI runs on 3.12)
- Flask `3.1.3`
- `defusedxml` `0.7.1` (pure-Python safe XML parser to prevent XML entity expansion / DTD attacks)
- HTML, CSS, Vanilla JavaScript
- JSON
- Python `unittest`
- Git, GitHub, and GitHub Actions

No React, TypeScript, Tailwind, Bootstrap, databases, Docker, paid APIs, external CDNs, or runtime LLMs are used.

## Installation and Local Execution

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser. Debug mode is disabled (`debug=False`).

## Example Inputs

Two sample fixtures are included and can also be loaded with the buttons in the UI:
- `fixtures/sample_policy.txt` — covers all 7 privacy-policy categories plus negation and conditional wording.
- `fixtures/sample_manifest.xml` — includes recognized permissions, a duplicate permission, and an unknown permission.

## Running Tests

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

## Known Limitations

- Simple keyword rules cannot interpret full legal meaning, exceptions, or missing disclosures.
- Zero matching keywords does **not** mean a privacy policy is safe.
- A declared Android permission does **not** prove actual access, misuse, or surveillance.
- Does not scan URLs, websites, cookies, live network traffic, or APK binaries.
- See `docs/LIMITATIONS.md`, `docs/ARCHITECTURE.md`, and `docs/ROADMAP.md` for details.

## Dependency Attribution

- [Flask](https://flask.palletsprojects.com/) (BSD-3-Clause, Pallets Projects)
- [defusedxml](https://github.com/tiran/defusedxml) (PSF-2.0, Christian Heimes)
