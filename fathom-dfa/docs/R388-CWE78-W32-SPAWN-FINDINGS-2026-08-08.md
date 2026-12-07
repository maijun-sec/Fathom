# R388 (2026-08-08) — CWE-78 Win32 _w32_spawn* Propagator Completeness — FINDINGS ONLY (no fix needed)

## Background

The R37X plan allocated R388 to "CWE-78 Win32
`_w32_spawn*` propagator completeness". The CWE-78 R383
result shows the `w32_*` family buckets (e.g.,
`char_console_w32_`, `char_listen_socket_w32_`,
`wchar_t_*_w32_`) have FN=124-166, the highest in the
baseline. The plan hypothesized a sink-family gap.

## What R388 tested

`R388Cwe78W32SpawnTest` (2 tests, both pass):

1. `cwe78W32SpawnlFires` — minimal synthetic: `data` is
   `recv()`-tainted, then passed to `_spawnl(...)`.
   Expects ≥ 1 finding. **Result: passes** (1 finding).

2. `cwe78W32SpawnlpFires` — same pattern with `_spawnlp`.
   **Result: passes** (1 finding).

## Root cause (re-diagnosis)

The Win32 `_spawnl` / `_spawnlp` / `_spawnv` / `_spawnvp`
sinks **are already in `taint.sinks`** (line 68 of
`sink-families.properties`). The TaintChecker (used by the
CWE-78 Juliet runner via `DefaultCheckerRegistry.taintOnly()`)
correctly fires on these sinks — the synthetic R388 test
confirms this.

The actual FN on the `w32_*` family buckets is from the
**data-conditional control flow** in the source, not the
sink. Looking at one FN file (e.g.,
`CWE78_OS_Command_Injection__char_connect_socket_w32spawnl_03.c`),
the source is inside an `if (5 == 5) { recv(&data); }` block
(variant 03's "control flow" pattern), and the strict check
can't resolve the conditional control flow. This is the
R387 scope.

## Why R388 is a no-op

The original R37X plan's diagnosis (R388 = "Win32 _w32_spawn*
propagator completeness") was based on the R364 baseline's
observation that the `w32_*` buckets have higher FN. The
hypothesis was a missing sink entry; the R388 test confirms
the sink is already in the registry. The actual FN is from
data-conditional control flow, not the sink.

## What was added

No code change. The `R388Cwe78W32SpawnTest` (2 tests) is
kept as a regression test to ensure the Win32 spawn family
stays in the sink registry.

## Next round

R389 (cleanup + regression) is the final round per the
R37X plan. Expected scope: confirm all 4 R38X-round
synthetic tests pass, run the CWE-78/CWE-124/CWE-126/
CWE-127/CWE-191/CWE-590 full Juliet baselines, and
document the R37X summary.
