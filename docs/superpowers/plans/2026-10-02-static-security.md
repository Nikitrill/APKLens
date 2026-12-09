# Static Security Implementation Plan

> Execute inline using superpowers:executing-plans and test-driven-development.

**Goal:** Four embedded static analysis profiles after decompilation, with persistent UI/ZIP reports.
**Architecture:** Bounded shared file traversal, declarative source rules and structured manifest analysis; existing job/report transport.
**Tech Stack:** Python standard library, Flask, existing vanilla JavaScript, unittest, Playwright.
**Spec:** ../specs/2026-10-02-static-security-design.md

## Global Constraints

No new scanner services/dependencies; no runtime APK execution or network probes.
2 MiB/file, 64 MiB/read, 20 000 entries, 120 seconds, 500 findings/engine.
Own adapted rules, not claims of running the upstream engines. Evidence masks secrets.

## Review Focus

- Safe manifest defaults and inherited signature permissions must not become high severity findings.
- Missing Java and malformed XML must not produce a misleading clean report.
- Large/minified or malicious files must not exhaust resources or escape the output directory.
- Secret values and malicious markup must not leak into rendered evidence.
- Scanner errors must preserve downloadable decompiled code and visibly report incomplete analysis.

## Task 1: Analyzer

Files: security_scan/{__init__,engine,rules,manifest}.py; tests/test_security_scan.py.
Interface: scan(output: Path, progress=None) -> dict; progress(name: str).
- [x] Write positive/negative fixtures, permission/SDK, missing inputs, redaction and limit tests.
- [x] Run unittest and observe missing implementation failure.
- [x] Implement independent rules with stable IDs, evidence, references and remediation.
- [x] Run analyzer tests and fix failures.

## Task 2: Pipeline

Files: decompile.py, worker.py, Dockerfile, tests/test_jobs.py.
Consumes scan(); produces report.security and security/{engine}.json within existing ZIP.
- [x] Test API/ZIP persistence and scanner failure preserving archive.
- [x] Integrate scanning before report/package, progress and partial failure handling; copy package in Docker.
- [x] Run full unittest suite.

## Task 3: UI and delivery

Files: static/security.js, static/security.css, static/index.html, static/app.js,
tests/browser_security.py, README.md, docs/security-rules.md.
Consumes report.security; no new endpoints.
- [x] Browser test four tabs, safe evidence rendering, filter, old reports, mobile layout.
- [x] Add UI and documentation; run new and existing browser regressions.
- [x] Review final changes and verification evidence.

## Execution ledger

Ruling: User approved the design and asked to refine during implementation; proceed inline without another permission round, per session authorization.
Ruling: Directory has no Git repository; edit requested workspace, do not initialize Git or make commits/worktrees.
Pre-flight: pipeline and UI both consume the report contract above; no interface conflict.

Task 1: complete — 38 rules; source/manifest fixtures, redaction, resource limits and React Native bundles.
Task 2: complete — report/API/ZIP persistence, failure isolation and Docker packaging verified.
Task 3: complete — four accessible tabs, filters, bounded rendering, legacy report message, documentation.
Review: independent reviewer found nested package exclusion, directory-only budget checks and short-secret evidence leakage; each reproduced with failing tests, fixed, and rerun green. Component alias normalization also fixed.
Integration ruling: binary original XML with a decoded Apktool counterpart is counted separately, not as incomplete coverage; verified against two existing real decompilation archives.
Validation: 78 unittest tests passed; existing browser_results, new browser_security, and existing browser_smoke passed. Smoke ran real JADX/Apktool on .tools/test-debug.apk with an isolated DB/server/worker. Python compilation and JavaScript syntax checks passed.
Environment: initial smoke attempts required a server and then hit the existing 2 GiB disk check on 1.9 GiB /tmp. A temporary directory on the project filesystem resolved that; no production behavior was changed. In-app Browser unavailable; local Chromium test harness used.
Delivery: source updated in requested directory. Production containers have not been rebuilt or restarted.
