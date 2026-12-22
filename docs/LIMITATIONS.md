# Known Limitations

1. **Keyword matching is approximate:** The privacy policy analyzer checks whole-word matches from `data/privacy_rules.json`. Unusual wording, synonyms, tables, or indirect references may be missed.
2. **Simple negation and ambiguity handling:** Negation checks only inspect text preceding the matched keyword in the same segment, and conditional checks look for listed words such as `may` or `depending on`. Double negatives and multi-sentence exceptions can be misclassified.
3. **No safety guarantees:** Finding zero matching categories never proves that a policy is safe, transparent, or collects no personal data.
4. **Declared permissions vs. real behavior:** `AndroidManifest.xml` lists capabilities an app may request. A declared permission does not prove actual runtime access, misuse, or surveillance.
5. **Partial permission catalogue:** Common permission areas are covered in `data/permissions.json`. Any other permission is labeled `Unknown Permission`, not safe or dangerous.
6. **Static text only:** This release does not inspect APK binaries, decompiled code, embedded third-party SDKs, URLs, live websites, cookies, or network traffic.
7. **Not legal or compliance advice:** Output is strictly educational and does not verify compliance with any privacy law or security standard.
8. **Static GitHub Pages parity:** On GitHub Pages, `app.py` and `defusedxml` do not run; the browser runs equivalent Vanilla JS checks using the same JSON rules and `DOMParser` after DTD/entity rejection.
9. **Local Python version note:** Development occurred on local Python `3.9.6` (which is end-of-life upstream as of October 2025). GitHub Actions CI runs on Python `3.12`.
