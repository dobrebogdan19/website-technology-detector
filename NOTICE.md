# NOTICE

This Actor is licensed under GPL-3.0-or-later (see `LICENSE`).

## Fingerprint database

Technology fingerprints come from **enthec/webappanalyzer** (https://github.com/enthec/webappanalyzer),
GPL-3.0, a community continuation of the **Wappalyzer** project (original authors: Elbert Alias and contributors).

- Commit used: `9948b9c03c5af51d77c5db040f0d9302e3288000` (2026-12-07)
- Files: `src/technologies/*.json`, `src/categories.json`, `src/groups.json`
- The fingerprints are **unmodified**. They are downloaded at Docker build time from
  `raw.githubusercontent.com/enthec/webappanalyzer/<commit>/src/...` (see `src/fingerprints.py`); they are not
  stored in this repository.

The detection engine (`src/detect.py`) is an independent Python implementation of the fingerprint format.
`src/aplib` is a shared helper library of this project.
