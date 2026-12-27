# Script guidance

This scope supplements the [root contract](../AGENTS.md). Use the applicable changed-file checks
in the [testing guide](../docs/testing.md#local-validation-before-a-pull-request) for ordinary PRs.
The optional `python3 scripts/validation-plan.py run-local` selects development checks. The shared
locked uv project runs Ruff and ty commands declared in [validation policy](validation-policy.json).
Follow the [testing guide](../docs/testing.md) for native prerequisites, evidence, budgets, and
cleanup. Preserve the Bash native harnesses and verify the reviewed runtime tuple together with
each selector update. Do not execute generated plans.

Use `install-host-tools.sh` for the selected shared file-tool inventory, including Actionlint
and Lychee. `install-file-tools.sh` is a forwarding compatibility entry point; do not add
consumer-owned versions or checksums to either launcher. The Dev Container uses the same route.
