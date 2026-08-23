#!/bin/bash
#
# SessionStart hook for Claude Code on the web.
#
# Installs the repo's dev tooling (markdownlint-cli + markdown-link-check) so
# that linting is available during a web session. Runs synchronously so the
# tools are guaranteed to be ready before the agent starts working.
#
# Notes:
#   * Only runs in the remote (web) environment; local sessions install deps
#     however the developer prefers.
#   * Uses `npm install` (not `npm ci`) so the cached container state is reused
#     across sessions for faster startups.
#   * Idempotent and non-interactive — safe to run on every session start.
#
set -euo pipefail

# Only run in Claude Code on the web (remote) environment.
if [ "${CLAUDE_CODE_REMOTE:-}" != "true" ]; then
  exit 0
fi

cd "${CLAUDE_PROJECT_DIR:-.}"

# Install dev dependencies. Route npm's output to stderr so the hook's stdout
# stays clean (Claude Code parses SessionStart stdout).
echo "[session-start] Installing dev tooling (markdownlint-cli, markdown-link-check)..." 1>&2
npm install --no-audit --no-fund 1>&2

echo "[session-start] Done. Run 'npm run lint' to lint, 'npm run check-links' to check links." 1>&2
