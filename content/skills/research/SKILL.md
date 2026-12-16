---
name: research
description: Multi-lane research (--recent, --community), --think design notes, or --publish to an archive.
---

# Research

Investigate non-trivial technical questions systematically and produce durable findings.

## Modes & Flags
- `/research <question>` — Multi-lane parallel investigation (codebase, docs, web/specs) synthesized under an explicit evidence contract.
- `--recent` — Recency-first 30-day sweep prioritizing recent releases, changelogs, issues, and live discussions over stale training data or SEO articles.
- `--community` — Social, video, and forum lanes (X/Twitter, Reddit, YouTube transcripts/metadata, Hacker News, GitHub Discussions, RSS) using ordered fallbacks (native API/CLI tools such as `agent-reach` if installed, RSS/Atom, JSON endpoints, oEmbed/transcripts, then web search) and flagging unavailable channels honestly.
- `/research --think <topic>` — Structured working note framing the problem, inventorying existing surfaces, comparing greenfield vs. precedent, and converging on a decision.
- `/research --publish <packet-dir>` — Normalize frontmatter/links, run denylist/lint checks, and open a PR to the operator's configured archive repository.

## Procedure
1. Decompose the question into independent, non-overlapping investigation lanes (`--recent` and `--community` may be combined cleanly) with strict output contracts (`VERIFIED` citations with dates/URLs vs. `ASSUMED`).
2. Synthesize contradictions explicitly; never smooth over missing evidence or blocked channels.
3. When `--publish` is requested, require a configured archive repo target and pass PII/secret denylist checks before opening a PR.
