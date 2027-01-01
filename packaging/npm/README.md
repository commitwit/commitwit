# @commitwit/cli

CommitWit checks Claude Code session transcripts for false test-passing claims against what actually ran, signs an allowlist-only Ed25519 receipt bound to a git commit SHA, and renders a Markdown risk card for GitHub pull requests.

## Install

```bash
npm install -g @commitwit/cli
# or run without installing globally:
npx @commitwit/cli --version
```

Prebuilt binaries for macOS, Linux, and Windows (amd64 and arm64) are bundled directly in this package — no postinstall download is performed.

## Documentation

See https://github.com/commitwit/commitwit for full usage, privacy details, and the GitHub Action.
