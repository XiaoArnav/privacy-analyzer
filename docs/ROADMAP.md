# Future Roadmap

The items below are **planned concepts for future study** and are intentionally **not implemented** in this semester MVP:

- Advanced natural language processing (sentence structure, cross-sentence exception resolution, better negation scoping).
- Machine learning classification trained on labeled privacy-policy corpora (with documented datasets, metrics, and evaluation limits).
- Website tracker detection (analyzing exported request logs or HAR files offline).
- Cookie attribute analysis (parsing exported cookie headers or JSON dumps).
- Live network observation (strictly opt-in, local-only inspection tools).
- Browser extension companion reading active page policies locally.
- Data-flow visualization connecting declared permissions with policy mentions.
- Optional user-controlled local persistence for comparing policy revisions.
- Evidence-based assessment helpers (carefully validated before introducing any scoring).

The versioned dictionary output in `engine/models.py` (`schema_version: "1.0"`) allows future analyzers to integrate cleanly without changing report formatting or the frontend table renderer.
