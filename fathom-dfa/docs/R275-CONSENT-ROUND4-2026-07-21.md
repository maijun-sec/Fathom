# AetherCode Phase 3 — Consent Round 4 (T-275, T-280..T-283)

> **Date**: 2026-08-28
> **Status**: complete
> **Tests**: +48 (20 PermissionMethods + 20 GrantsCli + 8 TUI r275)

## Goal

Phase 3 Rounds 1-3 built the consent primitives (Grant,
GrantsFile, GrantsStorage, ConsentChecker, ConsentPrompt).
Round 4 wires them to the rest of the system:

| ID   | Title                                        | Where                          |
|------|----------------------------------------------|--------------------------------|
| T-275 | Wire 5 `permission/*` RPC methods to daemon | `aethercode-protocol`          |
| T-280 | `aethercode grants list` CLI                 | `aethercode-permission`        |
| T-281 | `aethercode grants revoke` CLI               | `aethercode-permission`        |
| T-282 | `aethercode grants clear` CLI                | `aethercode-permission`        |
| T-283 | Tests for CLI                                | `aethercode-permission`        |
| T-275 (TUI) | Typed RPC wrappers in aethercode-tui   | `aethercode-tui`               |

## T-275 — JSON-RPC surface

New class `org.aethercode.protocol.methods.PermissionMethods`
registers 5 methods on a `JsonRpcDispatcher`:

```
permission/check   { tool, args, sessionId? } → { allow, reason?, requiresPrompt, risk, categories, outcome, drivingGrantId? }
permission/prompt  same as check, also writes PROMPTED audit
permission/list    { scope?, sessionId? } → Grant[]
permission/revoke  { id, actor? } → { ok, id }
permission/clear   { scope, sessionId?, actor? } → { revoked }
```

Wired to the live `ConsentChecker` (for check/prompt) +
`GrantsStorage` (for read/write) + `GrantsAuditLog` (for
CREATED/REVOKED/PROMPTED events).

A new convenience factory `PermissionMethods.defaults(...)`
builds a default-wired instance for callers that don't
have a custom checker.

## T-280..T-282 — `aethercode grants ...` CLI

New class `org.aethercode.permission.cli.GrantsCli`
(plus `ListCommand`, `RevokeCommand`, `ClearCommand`
subcommands) registered as a picocli subcommand of
`aethercode-cli/Main.java`. Operates on the local
`grants.json` files directly — no daemon required.

```
aethercode grants list [--scope user|project|session] [--cwd DIR] [--user-home DIR]
aethercode grants revoke <id> [--cwd DIR] [--user-home DIR] [--actor NAME]
aethercode grants clear <scope> [--cwd DIR] [--user-home DIR] [--actor NAME] [--yes]
```

- `list`: tab-separated output (ID, SCOPE, SESSION, CATEGORY,
  DECISION, REASON, CREATED_AT, EXPIRES_AT) — scriptable.
- `revoke`: scans all three layers, removes the matching
  grant, writes REVOKED audit entry.
- `clear`: bulk-revokes every grant in the scope, prompts
  for confirmation unless `--yes` is given, writes one
  REVOKED audit entry per removed grant.

## T-275 (TUI) — typed wrappers

New module `aethercode-tui/src/permissionRpc.ts` exposes
typed wrappers around the 5 RPC methods so the TUI never
has to inline a raw method name. Wire-shape types
(`PermissionCheckResult`, `PermissionGrant`, `*Params`) are
declared in the same file so the renderer and the daemon
share a single source of truth.

## Tests

- `aethercode-permission/src/test/.../cli/GrantsCliTest.java` — 20 tests covering every subcommand (list, revoke, clear) with happy paths, error paths, expired grants, session walking, and confirmation-prompt behavior.
- `aethercode-protocol/src/test/.../methods/PermissionMethodsTest.java` — 20 tests covering all 5 RPC methods, including the dispatcher registration, audit-log side effects, multi-layer revoke, and error paths.
- `aethercode-tui/scripts/test/r275-permission-rpc.test.mjs` — 8 source-only tests confirming the typed wrappers exist, use the right method names, and match the daemon's wire shape.

## Verification

```
mvn -pl aethercode-permission,aethercode-protocol,aethercode-cli test
→ 296 + 213 + 22 = 531 tests, all pass
node --test aethercode-tui/scripts/test/r275-permission-rpc.test.mjs
→ 8 tests pass
```

## What changed (files)

```
aethercode/aethercode-permission/
  pom.xml                                                     (+ picocli)
  src/main/java/.../cli/GrantsCli.java                       (NEW, T-280..T-282)
  src/test/java/.../cli/GrantsCliTest.java                   (NEW, T-283)

aethercode/aethercode-protocol/
  pom.xml                                                     (+ aethercode-permission)
  src/main/java/.../methods/PermissionMethods.java           (NEW, T-275)
  src/test/java/.../methods/PermissionMethodsTest.java       (NEW)

aethercode/aethercode-cli/
  src/main/java/.../cli/Main.java                            (+ GrantsCli subcommand)

aethercode-tui/
  src/permissionRpc.ts                                        (NEW)
  scripts/test/r275-permission-rpc.test.mjs                  (NEW)
```
