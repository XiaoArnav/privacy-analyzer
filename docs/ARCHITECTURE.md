# Architecture

Privacy Analyzer uses a simple **modular monolith** layout so each part can be read, tested, and explained independently.

## Components

```text
Browser (HTML / CSS / Vanilla JS)
        |
        |  JSON requests (local Flask mode)
        v
   Flask (app.py)
        |
        +--> engine/policy_analyzer.py      <-- data/privacy_rules.json
        +--> engine/permission_analyzer.py  <-- data/permissions.json
        +--> engine/report.py
                |
                v
        engine/models.py (shared versioned dict schema v1.0)
```

## Separation of Responsibilities

- **`engine/`**: Pure Python analysis logic with zero dependency on Flask, browsers, or databases. Every engine returns the same versioned result dictionary created by `make_result()` and `make_finding()`.
- **`data/`**: Local JSON rule files (`privacy_rules.json` and `permissions.json`). Rules can be expanded without changing Python control flow.
- **`app.py`**: Handles HTTP routes, input payload checks, size limits (`256 KB` HTTP cap plus per-analyzer character caps), protective response headers, and report downloads.
- **`templates/index.html`, `static/css/style.css`, `static/js/main.js`**: Presents the four required sections (`Home`, `Privacy Policy`, `App Permissions`, `About`). All dynamic output is inserted via `textContent` (never `innerHTML`).

## Static GitHub Pages Mode

Because GitHub Pages only serves static files, `.github/workflows/pages.yml` builds `_site/` from the existing files:
- Renders `templates/index.html` with relative `./static/...` paths and `<meta name="app-mode" content="static">`.
- Copies `static/`, `data/`, and `fixtures/`.
- In static mode, `static/js/main.js` loads the same `./data/*.json` files and performs equivalent browser-side checks (rejecting unsafe XML declarations before calling `DOMParser`).

## Data & Privacy Flow

- Submitted text is kept in memory only for the active request.
- No database, `localStorage` persistence, server logging of submitted text, or outbound network calls are used.

## Why `defusedxml` Was Added

Python's default `xml.etree.ElementTree` parser is vulnerable to XML entity expansion attacks (such as "billion laughs") on untrusted input. `defusedxml` (`0.7.1`, pure-Python, zero transitive dependencies) is combined with an explicit pre-check rejecting `<!DOCTYPE>`, `<!ENTITY>`, `<!ELEMENT>`, `<!ATTLIST>`, and `<!NOTATION>` declarations.
