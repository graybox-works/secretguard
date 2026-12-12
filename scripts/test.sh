#!/usr/bin/env bash
# Run all checks: generate the rules for tests -> type check -> plugin validation -> plugin tests -> verify with real git, real bash and real gitleaks. Stop at the first step that fails.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
node "$here/scripts/gen-fixtures.mjs"
if [ -n "${TSC:-}" ]; then node "$TSC" -p "$here"; fi
claude plugin validate "$here" | tail -1
claude plugin test "$here" "$@"
# The next three need a real git, bash and gitleaks (installed fresh under .temp from the package bundled in vendor/), run with Node standing in for the engine (the plugin itself does not need Node)
loader="file://$(cd "$here" && pwd -W 2>/dev/null | sed 's#^#/#' || pwd)/scripts/ts-resolve.mjs"
node --import "$loader" "$here/tests-node/git-real.mjs" | tail -1
node --import "$loader" "$here/tests-node/fill-real.mjs" | tail -1
node --import "$loader" "$here/tests-node/takeover-real.mjs" | tail -1
