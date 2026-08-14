---
project: nmap-lookup
phase: build
progress: 8/8
started: 2026-08-14
updated: 2026-08-14
principal_stated_goal: "can you please create a repo along the lines of https://github.com/disclose/caido-lookup (same styling, etc) and commit"
---

# Ideal State Artifact

## Ideal state

A standalone, release-ready repository for a safe Nmap NSE integration with
lookup.disclose.io, using the visual and documentation conventions established
by disclose/caido-lookup.

## Verifiable claims

1. The README uses a centered disclose.io header, four purple badges, the
   ecosystem line, and a 1280×800 marquee derived from the caido-lookup style.
2. `scripts/lookup-disclose.nse` loads successfully through
   `nmap --script-help`.
3. Nine end-to-end tests pass, covering normal and XML output, privacy,
   concurrency limits, endpoint and credential safety, sanitization, malformed
   JSON, rate limiting, and oversized responses.
4. The README documents installation, all script arguments, privacy behavior,
   local development, and the boundary between this repository and upstream
   Nmap distribution.
5. GitHub Actions installs Nmap, validates the script metadata, and runs the
   Bun test suite.
6. The committed tree contains no dependency directory, build artifact,
   credentials, or script-argument file.
7. The repository is initialized locally on `main` with a clean initial commit.
8. No public remote, release, push, or upstream Nmap submission is created.

## Anti-claims

- The script is not represented as an official Nmap-distributed script.
- No API key or local `lookup-disclose.args` file is committed.
- No GitHub repository is created or pushed without separate authorization.

## Out of scope

- Publishing the repository or a release.
- Submission to the Nmap script library.
- Changes to the lookup.disclose.io API.
