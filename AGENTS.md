# Repository guidance for coding agents

This file applies to the whole PodmanLens repository.

## Start with the document that owns the task

| Task                                   | Read first                                                          |
| -------------------------------------- | ------------------------------------------------------------------- |
| Any behavior or boundary change        | `README.md`, `docs/architecture.md`, and `docs/decisions/README.md` |
| Public Rust API or serialized artifact | `docs/api-stability.md` and the relevant Rustdoc or schema          |
| Podman version or native-field support | `docs/public/compatibility/index.md` and `catalogue/v1/`            |
| Tests or fixtures                      | `docs/testing.md`                                                   |
| File ownership                         | `docs/project-structure.md`                                         |
| Dependency change                      | `docs/dependency-policy.md`                                         |
| Release or workflow work               | `docs/releasing.md`, `docs/dependency-policy.md`, `CHANGELOG.md`    |
| Public guide                           | `docs/public/index.md` and `tests/public_guides.rs`                 |

Read the accepted decision records that affect the task. An architectural change must update or
supersede the relevant decision in the same change.

## Workflow and version ownership

- When shared CI or release behavior changes, audit reusable callers and equivalent tasks in
  BoxFerry, ComposeLens, and QuadletLens so the repositories keep the same contract intentionally.
- Every fixed action, runner, tool, runtime image, version, and digest must have Renovate ownership
  or an explicit documented manual owner. Update `.github/renovate.json` and executable repository
  policy tests in the same change.
- Keep one canonical current value. Tests and prose validate its structure and coupling instead of
  duplicating a version or digest that Renovate would leave stale.
- Release validation must bind evidence to the exact candidate, current run, and current run attempt, fail closed, and
  keep validation-only runs unable to publish.

## Scope

PodmanLens owns native Libpod API handling, version evidence, typed native observations, resource
discovery, ordered deployment semantics, and deterministic non-executing renderings. It does not
depend on BoxFerry, choose cross-format mappings, parse Compose or Quadlet, shell out to `podman`
for input, or execute a plan.

## Non-negotiable behavior

- Treat runtime input as fallible; malformed data produces structured failures, never panics.
- Preserve native evidence and unknown data long enough for callers to explain outcomes.
- Keep target versions explicit and evidence-backed.
- Keep transport replaceable and free from ambient connection discovery.
- Never request secret payloads.
- Redact protected and runtime-sensitive values from diagnostics, logs, snapshots, and artifacts.
- Keep observation, caller-authored intent, planning, and rendering as separate stages.
- Start every repository-owned complete YAML document with `---`.

## Development rules

- Add positive and negative tests for each supported field and capability boundary.
- Record Podman version, source, and fixture provenance for native behavior claims.
- Keep public APIs independent from private protocol response types.
- Update capability data and documentation with every version-boundary change.
- Keep current-state prose concise; history belongs in the changelog and decision records.
- Pin every GitHub Action to a full commit SHA with its exact release tag in a comment.

## Validation

Rust 2024; the minimum supported compiler is `workspace.package.rust-version` in `Cargo.toml`.
Keep `clippy.toml` and the README aligned with that floor. CI, local, and release checks consume
the manifest value; the normal development compiler is pinned separately in `rust-toolchain.toml`.

Run the applicable formatting, lint, and whitespace checks on the final changed files before each
commit and before opening or updating an ordinary PR. Documentation-only changes, including `AGENTS.md`,
can meet this requirement with file tools and Git alone. See the
[changed-file checks](docs/testing.md#local-validation-before-a-pull-request).

Local tests, the local planner, and the complete local CI run are optional development tools.
The optional `python3 scripts/validation-plan.py run-local` selects from staged, unstaged, and
untracked changes. Public guides select file checks, offline links, and the guide contract.
Code, workflow, policy, unknown, and mixed edits fall back to the complete gate, as does `--full`.
The guide contract checks page inventory and navigation, so `--docs-only` rejects public guide edits.

Follow explicit task-specific validation and the [release process](docs/releasing.md) for
pre-publication qualification. Protected Required CI reads PR and queue classification from the
trusted base and bootstraps with full validation. Main, manual dispatch, and release calls retain
complete validation. Native release conformance remains mandatory.

## Git and GitHub workflow

The Architect sets scope, assigns roles, and reviews the exact candidate and its evidence. One
recorded Integration writer owns each task's assigned Git, GitHub, and worktree operations.
Implementation, review, and verification stay within their respective assignments.

Prefer the checked-in `integration_worker` profile. Follow the [shared Integration assignment
rules](docs/development/orca-agents.md#integration-and-protected-merges) for profile recovery and
substitution. Record the repository, checkout, allowed writes, applicable base and head, and
matching review and validation evidence in the Architect's exact handoff. The writer verifies that
handoff before acting and reports the resulting state.

Use `feat`, `fix`, `perf`, `refactor`, or `revert` only for release-worthy code. Use
`docs`, `test`, `ci`, `build`, `style`, or `chore` for maintenance so release-plz does
not propose an unnecessary crate release.

## Workspace scope and standing GitHub authorization

The maintainer grants standing authorization for task-related Git and GitHub work only in these
workspace repositories:

- `Strukturpiloten/boxferry`
- `Strukturpiloten/compose-lens`
- `Strukturpiloten/podman-lens`
- `Strukturpiloten/quadlet-lens`
- `Strukturpiloten/boxferry-website`
- `Strukturpiloten/docker-lens`
- `Strukturpiloten/kubernetes-lens`
- `Strukturpiloten/containers`

Do not work on or modify any repository outside this explicit allowlist, including its issues,
pull requests, branches, settings, or workflows. An upstream documentation reference is not
permission to operate on that upstream repository. A newly discovered checkout is not implicitly
in scope.

An owner assignment for implementation or maintenance covers ordinary decisions, edits, checks,
and recovery needed for the assigned outcome. Use available tools and approved worker roles and
models within existing permissions. The assigned Integration writer may synchronize clean Git
state, manage worktrees safely, resolve in-scope conflicts, clean up verified task resources, and
handle the issue and PR lifecycle, including branches, commits, pushes, and eligible protected
merges. Ordinary release preparation and existing automatic Website, documentation, and Pages
publication through those merges are covered. Explicit task limits and later owner instructions
take precedence. Unrelated backlog work, discussion-only proposals, and product scope expansion
remain outside the assignment.

Immediately before protected merge or queue admission, Integration reads back the exact head and
verifies that the PR is ready, mergeable, independently reviewed, and has every required check
successful. Use the normal protected process with an exact-head safeguard and preserve required
reviews, CI, environment approvals, and branch protections. Never bypass branch protection or
use an administrator override. Read back the merged state and merge commit, synchronize clean
local `main` with `origin/main`, and preserve unrelated work during task cleanup.

Escalate through the Architect for explicit owner approval of deliberate product or image
releases, opening or merging release or deployment PRs, deliberate deployments including manual
production deploys, changes to deployment paths or behavior, bypass or changes to protections,
privilege, administrative or security changes, major out-of-scope decisions, and irreversible loss
of unique work. Route access only the owner can provide through the Architect as well.

## Agent roles and verification

Follow the [shared agent collaboration guide](docs/development/orca-agents.md) for role selection,
admission, worker capacity, and handoffs. BoxFerry and the five Lens projects share one engineering
workflow. PodmanLens defines its product boundaries and validation commands here and in the
[testing guide](docs/testing.md).

Use the [local agent configuration](.codex/config.toml) and the six approved profiles maintained by
BoxFerry and copied into this checkout.

- [Implementation worker](.codex/agents/implementation-worker.toml)
- [Integration worker](.codex/agents/integration-worker.toml)
- [Presentation worker](.codex/agents/presentation-worker.toml)
- [Reviewer](.codex/agents/reviewer.toml)
- [Specification researcher](.codex/agents/specification-researcher.toml)
- [Verifier](.codex/agents/verifier.toml)

Apply the following verification rules in PodmanLens.

- Define the shared contract and explicit repository, checkout, and file ownership before delegating
  a bounded task.
- Never run two writers in one checkout. Use separate assigned repositories or worktrees for
  concurrent implementation. Research and review remain read-only.
- The reviewer checks the original requirements and independent expected results, not just agreement
  between the implementation and its tests.
- After writing finishes, the verifier runs the assigned checks and reports failures without
  formatting or editing tracked files. Use `./scripts/check-all.sh --check` when a complete local
  run is assigned. Ignored build artifacts and caches are allowed.
- Run at most one complete gate or heavy runtime suite at a time across the workspace. Agent
  concurrency does not permit competing builds. The Architect reviews the verification evidence
  for the exact candidate, and the assigned Integration writer owns integration operations.

The default `./scripts/check-all.sh` still formats before checking. `--check` runs the same
complete gate without source formatting; it is not a reduced test tier. A later edit invalidates
either result. Neither mode grants release, publication, or deployment authority.

## Cross-repository workflow and version policy

- Keep equivalent local development tasks and GitHub PR, main, and release workflow definitions
  aligned across BoxFerry, ComposeLens, PodmanLens, QuadletLens, DockerLens, and the website where
  their responsibilities match. Before a change, identify the canonical definition and every
  affected consumer; coordinate updates and document justified repository-specific differences.
- Reuse common scripts, actions, and workflows without making Lens product libraries depend on
  BoxFerry. Preserve native conformance, least privilege, exact-candidate evidence, resource budgets,
  and cleanup. One repository passing does not establish that the shared rollout is complete.
- Every added or changed software dependency or operational tool/runtime pin needs an explicit
  version and immutable integrity information where the ecosystem supports it:
  - Container images: a readable version tag plus an immutable digest.
  - GitHub Actions and reusable workflows: a full commit SHA plus an exact release-tag comment.
  - Downloaded tools: a version plus a verified checksum for the selected artifact.
  - Package dependencies: policy-compliant version declarations and lockfile integrity records.
    Document justified exceptions when integrity metadata is unavailable; never invent a checksum,
    replace a reviewed pin with a floating reference, or weaken existing admission controls.
- Whenever a pin or definition is added, changed, moved, or removed, review Renovate in the same
  change: canonical ownership, manager paths and extraction, grouping, approvals, and regression
  coverage. Update configuration and affected consumers together. If no configuration edit is
  needed, record verified extraction evidence and the reason in the issue or PR. Avoid duplicate
  managers for the same operational pin; keep historical evidence and intentional fixtures outside
  automatic update streams.
- These rules do not change current validation gates or grant release, publication, deployment,
  or out-of-workspace authority. Agent model choices remain maintainer-owned routing policy, not
  automatically updated software dependencies.

## Code discovery

For code discovery, use an available codebase-memory graph first; otherwise use CodeGraph only if
the repository already has a usable index. Do not create an index without user authorization.
If neither graph is available or a query cannot answer the question, use `rg` and targeted reads.
For string literals, configuration, scripts, and documentation, start with `rg` directly.

## After an authorized merge

Read back the merged state and exact merge commit, then synchronize the primary checkout with
`origin/main`. Preserve unrelated files. Remove only the recorded task worktree with
`git worktree remove <recorded-path>`, delete the verified merged local issue branch with
`git branch --delete --force TheRealBecks/issue<NUMBER>`, and run
`git worktree prune --verbose`. Read back `git worktree list --porcelain` and
`git status --short --branch`; do not leave stale task worktree registrations.
