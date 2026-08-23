# Guidelines for Claude Code

This file gives Claude Code (and human contributors) the context and conventions
for working in this repository. It is picked up automatically at the start of a
session.

## What this repository is

A single curated **"awesome list"** of resources for building an enterprise-grade
blue-team (defensive security) home lab, published as [`README.md`](README.md).
It accompanies the SANS *"Becoming an All-Around Defender"* blue-team webinar
series.

This is a **documentation repository** — there is no application code, no build,
and no runtime. The deliverable is the quality and accuracy of the list itself:
correct links, sensible categorization, and clean, consistent Markdown.

## Repository layout

| Path | Purpose |
| --- | --- |
| `README.md` | The curated list. This is the product. |
| `CLAUDE.md` | This file — working guidelines. |
| `package.json` | Declares the lint/link-check tooling and npm scripts. |
| `.markdownlint.json` | Markdown lint rules (tuned for this list's style). |
| `.markdown-link-check.json` | Link-checker configuration. |
| `.claude/hooks/session-start.sh` | Installs tooling on web-session start. |
| `.claude/settings.json` | Registers the SessionStart hook. |
| `.github/workflows/lint.yml` | CI: markdownlint on PRs, link-check on a schedule. |

## Entry format

Every resource is a single top-level bullet using this exact shape:

```markdown
* [Name](https://example.com/) - One or two sentences describing the tool.
```

Sub-points (guides, related components, caveats) are nested one level with a
dash and **4-space** indentation:

```markdown
* [Suricata](https://suricata-ids.org/) - Network threat detection engine.
    - [EveBox](https://evebox.org/) - Web GUI for analyzing Suricata EVE logs.
```

Conventions:

- **Every link must include a scheme** (`https://`), not a bare `www.` host —
  a scheme-less link renders as a broken relative link on GitHub.
- Group entries under the appropriate `##` category, and within a category use
  the `### OpenSource / Free` vs `### Commercial` sub-headings where present.
- Keep descriptions factual and concise; prefer the project's own one-line
  summary over marketing copy.
- Before adding a tool, check it is not already listed (some tools fit more than
  one category).

## Tooling and how to validate changes

Dependencies install automatically in a web session via the SessionStart hook.
To install manually: `npm install`.

| Command | What it does | Runs in the web sandbox? |
| --- | --- | --- |
| `npm run lint` | markdownlint over all Markdown. **Run before every commit.** | ✅ Yes (no network) |
| `npm run lint:fix` | Auto-fix mechanical issues (blank lines, bare URLs, etc.). | ✅ Yes |
| `npm run check-links` | Validate that every link in `README.md` resolves. | ⚠️ No — see below |
| `npm test` | Alias for `npm run lint`. | ✅ Yes |

### About link checking and the web sandbox

`npm run check-links` makes outbound HTTPS requests to every linked host. The
Claude Code **web** sandbox runs behind a network policy that only permits
package registries and Anthropic APIs, so arbitrary hosts are rejected
(`403 CONNECT`). **Link checking therefore cannot produce reliable results
inside a web session** — run it locally, or let the scheduled
`.github/workflows/lint.yml` CI job run it where full network egress is
available.

The link checker treats `403`/`429` responses as "alive" and ignores
`twitter.com`, `x.com`, and `linkedin.com`, because those hosts routinely block
automated checkers even when the link is valid for a human. Adjust
`.markdown-link-check.json` if a legitimate host is being flagged.

## Working guidelines for Claude

- **Run `npm run lint` before committing** and fix anything it reports.
- Keep changes **targeted**: when adding or editing one entry, don't reformat or
  reorder unrelated parts of the list.
- When a link is broken, fix the URL rather than removing the resource, unless
  the project itself is genuinely dead or renamed (note the rename).
- Don't introduce runtime code, frameworks, or new dependencies — this repo is a
  Markdown list, and should stay one.
