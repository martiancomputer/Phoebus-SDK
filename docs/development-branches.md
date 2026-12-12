# SDK branch guide

Audit date: 2026-12-12. This covers the **four remote branches**, not additional
private local checkouts or Git's `origin/HEAD` symbolic reference.

| Remote branch | Why it exists | Status and recommendation |
| --- | --- | --- |
| `master` | Shared SDK baseline and default branch. | Active development target. Commit `72ea317` consolidated the current persistent runtime, XPKG and console tree. |
| `codex/management-ui-release` | Initial publication of the management UI and RAM package services, at `014b00b`. | Already an ancestor of `master`. No branch-only commits remain; its publication role is finished. |
| `codex/rc5-nand-layout` | Integration branch for persistent configuration, NAND/XPKG updates, networking fixes and the redesigned UI, ending at `9b9e827`. | Its complete source tree was consolidated into `master` by `72ea317`. It is retained as the exact SDK revision pinned by the BSP-7 integration. |
| `codex/lts-management-release` | Linux 6.18 backport of router management/runtime work (`c5dad91`), followed by a merge of the then-published SDK baseline (`ea1e48b`). | Historical BSP-6 integration. Retired BSP-6 still pins `ea1e48b`; preserve its recoverability. Do not merge this old runtime over the active SDK. |

## Why the rc5 branch still looks unmerged

The default-branch integration used a **squash-style consolidation**. It copied
the exact source tree into a new commit whose parent is the previous `master`.
The original two integration commits therefore do not appear as ancestors of
`master`, despite their resulting contents being present.

At the consolidation boundary:

```text
master:                     72ea317
codex/rc5-nand-layout:       9b9e827
both Git tree objects:      399df4bf42e6273bfecda5f2412d57e488ccef65
```

Later documentation changes to `master` intentionally make the trees differ;
this does not mean the runtime integration disappeared. Compare the actual diff
and pin before interpreting an ahead/behind count as missing code.

## The LTS branch is a separate historical path

The LTS branch has two commits not in the default branch's ancestry: its backport
and merge. That does not mean every line of its management implementation is
missing from `master`; much of that functionality also arrived through the newer
mainline integration. Its older file layout and runtime are not an upgrade to the
current persistent/XPKG implementation.

BSP-6 reached end of life on 2026-12-12. Its last committed submodule pin remains
`ea1e48b45149845e1905dc824ee4faa98a6b6e0d`. Keep that object reachable for historical
reproduction. The backport branch is not a maintained security or release line.

## Cleanup policy

No remote branches were deleted by this audit.

- The initial UI branch is redundant and can be retired after confirming no open
  work or external automation depends on it.
- The rc5 branch remains useful while published BSP pins and documentation refer
  to it. Before deleting it, retain a durable reference and update those links.
- Preserve a durable reference to the LTS pin before any future branch cleanup.
- Never force-update a historical branch to hide divergence or infer that a
  submodule pin has been migrated merely because the default branch advanced.

Current BSPs consume explicit commits. A branch is a publication/integration
reference, not a mechanism that automatically updates installed firmware.
