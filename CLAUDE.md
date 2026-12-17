@AGENTS.md

# Claude Code — D3 Auth

Everything durable (stack, commands, non-negotiables, native app contract, conventions) is in AGENTS.md above.
This file holds only what is specific to Claude Code.

- Start a session with `/start-development d3-auth`.
- Foreman tracks this repo as `AUTH` (task ids `AUTH-T-…`, ADRs `AUTH-ADR-…`); call `foreman_brief` before
  starting work.
- To deploy, use the `deploy` skill (`.claude/skills/deploy/SKILL.md`).

## Deploying — through Shipyard's MCP server

The rules (Shipyard only, never by hand, approval-required, migration trailers) are in AGENTS.md. The mechanics:

- **Connect once:** remote MCP server `https://shipyard.d3cloud.io/mcp`, header
  `Authorization: Bearer <token>`. A token is scoped to the apps it names; ask the operator for one
  (`host-admin issue-token --apps <app>` on the host). Never paste it into a file in this repo.
- **What exists:** `shipyard_status` (live release, commits waiting, CI) · `shipyard_dry_run` ·
  `shipyard_deploy` (an `app`, or a `group`, and a 40-hex `sha`) · `shipyard_deploy_status` ·
  `shipyard_rollback` (to an earlier successful deploy, from the agent's own ledger).
- **What you can deploy:** only a SHA on the default branch whose image workflow is green and that
  is ahead of what is live. Shipyard re-checks all of it on the host; a refusal names the gate and
  the fix — read it, don't retry the same call.
- **Every deploy request names you:** `requester: { label: "claude: <repo> <what>", repo, branch }`.
  The label is what someone locked out will see.
- **Shipyard never queues.** `locked` means someone else is deploying: wait for their deploy to
  finish (`shipyard_deploy_status`), then ask again.
- **Approval-required apps** (d3auth) wait for a deployer to approve in the console; say so and stop
  there rather than polling for an hour.
- **When it finishes, report** the deploy ID, the final state, the commit SHA **per image**, and the
  schema revision `/health` reports — `shipyard_deploy_status` returns all of them. On a
  `rolled_back` or `failed`, report the refusal's message and fix verbatim.
