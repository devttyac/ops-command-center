---
title: Sample Inbox Note
date: 2026-01-01
---

# Sample Inbox Note

Any Markdown file placed in `data/content/inbox/` appears automatically inside your **Work** view and search index.

- Subdirectories named `PRIVATE/` are strictly ignored and never scanned.
- Symbolic links are refused to keep container reads safely bounded.
- You can also push inbox notes programmatically using `collector/occ_cli.py push-content` or `POST /api/v1/content`.
