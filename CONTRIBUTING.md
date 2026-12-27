# Contributing to PodmanLens

PodmanLens accepts focused changes that preserve its read-only input and non-executing output
boundaries. Start with the task routing in [AGENTS.md](AGENTS.md), then read the relevant
architecture decision and public contract.

## Development environment

The recommended environment is the repository's VS Code Dev Container. It provides the pinned Rust
toolchain and all validation tools while keeping Cargo state in writable container volumes.

Outside VS Code, start the same environment with:

```console
npx --yes @devcontainers/cli@0.83.0 up --workspace-folder .
```

Use VS Code Dev Containers with your existing Podman storage, preferably rootless. Ordinary
validation adds no private store or host sudo requirement. Direct image-input changes and image
updater activation remain deferred to separate fresh GitHub CI qualification (BoxFerry #563).
Ordinary shared-tool, package and compiler updates remain automatic; the resulting image closure
is unqualified. Host/CI file tools use `scripts/install-host-tools.sh`; the shared loader supplies
the canonical locked Python, uv, Ruff and ty environment.
The complete local gate uses the same installer and selects its checksum-verified Actionlint
first on `PATH` before linting workflows.

Prettier and markdownlint-cli2 come from the same selected shared revision. For individual
commands use `python3 scripts/shared-ci.py node-tool --cwd "$PWD" prettier <args>` (or
`markdownlint-cli2`). Pass `.prettierrc.json`, `.prettierignore` and `.markdownlint.json`
explicitly, as `scripts/check-files.sh --check` and `--fix` do. The Dev Container retains
the selected installation for offline checks in a read-only checkout.

## Development loop

1. Make one focused change.
2. Add positive and negative tests for changes to supported behavior and capability boundaries.
3. Update native evidence, catalogues, schemas, and documentation when their contracts change.
4. Run the [applicable formatting, lint, and whitespace checks](docs/testing.md#local-validation-before-a-pull-request)
   on the final changed files before each commit and before opening or updating an ordinary PR.

Include committed, staged, unstaged, and new files intended for the PR. Repeat the applicable
checks after edits. For documentation-only changes, including `AGENTS.md`, pass the changed files
to the pinned Markdown tools above. Use `git diff --check` for working-tree whitespace and check
the staged and committed portions of the proposed diff where applicable.

Local tests and the complete local CI run are optional for ordinary PRs. Follow explicitly
assigned validation and the [release process](docs/releasing.md) where applicable.

For broader formatting while working, use `scripts/check-files.sh --fix` for Markdown, JSON,
YAML, TOML, and shell files.

## Evidence and fixture rules

Do not add undocumented Libpod behavior. Record the upstream source, version, and fixture
provenance before supporting a field or endpoint. Fixtures must be deterministic, synthetic or
sanitized, and free of live endpoints, environment values, secret payloads, and credentials.

Current behavior belongs in architecture, Rustdoc, tests, and machine catalogues. Historical
decisions belong in ADRs; completed work does not need to remain as a prose implementation ledger.

Contributions use the Mozilla Public License 2.0. By submitting a contribution, you license it
under the repository's [LICENSE](LICENSE).
