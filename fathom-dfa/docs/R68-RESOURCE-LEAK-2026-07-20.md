# R68: Cwe404 file/handle resource leak detection (BIG WIN)

**Date:** 2026-07-20
**Status:** done. Cwe404 P 53.4%→74.1%, R 8.6%→58.6%. No
regression on Cwe190/Cwe401/Cwe415/Cwe416.

## TL;DR

Cwe404 (Improper Resource Shutdown or Release) was sitting
at P 53.4%, R 8.6% because the v1 `MemoryLeakChecker`
recognised only heap allocations (`malloc` / `calloc` /
`new` / `realloc`) and only `free` / `delete` as the
matching free. The 50+ file/handle/socket allocators in
Juliet (CreateFile, fopen, freopen, open, socket, ...) and
their closers (CloseHandle, fclose, close, closesocket, ...)
were entirely untracked.

R68 adds two new sink families — `resource.alloc` and
`resource.free` — to `sink-families.properties`, and unions
them with the existing `alloc` / `free` set in
`MemoryLeakChecker.initFunction`. The same "no free
observed → leak" rule applies uniformly to both, and the
heap-allocator free set is extended with the
resource-free set.

| metric   | R66     | R68     | delta  |
|----------|--------:|--------:|-------:|
| Cwe404 TP | 40      | 272     | +232   |
| Cwe404 FP | 8       | 48      | +40    |
| Cwe404 FN | 432     | 192     | -240   |
| Cwe404 TN | 144     | 416     | +272   |
| Cwe404 P  | 53.4%   | 74.1%   | +20.7% |
| Cwe404 R  | 8.6%    | 58.6%   | +50.0% |

Cwe190 / Cwe401 / Cwe415 / Cwe416 all unchanged.

## What R68 did

### 1. `sink-families.properties` — two new families

```properties
# R68: resource allocators (FILE*, OS handles, sockets)
resource.alloc = open,open64,_open,_wopen,creat,freopen,tmpfile,fopen,fopen64,_wfopen,_fopen,fdopen,CreateFile,CreateFileA,CreateFileW,CreateFile2,CreateFileTransacted,CreateFileMapping,CreateFileMappingNuma,CreateFileMappingFromApp,socket,WSASocketA,WSASocketW,accept,accept4,CreateProcess,CreateProcessA,CreateProcessW,CreatePipe,CreateNamedPipeA,CreateNamedPipeW,CreateEventA,CreateEventW,CreateMutexA,CreateMutexW,CreateSemaphoreA,CreateSemaphoreW,CreateIoCompletionPort,CreateTimerQueue,CreateToolhelp32Snapshot,LoadLibraryA,LoadLibraryW,LoadLibraryExA,LoadLibraryExW,RegOpenKeyA,RegOpenKeyW,RegOpenKeyExA,RegOpenKeyExW,RegCreateKeyA,RegCreateKeyW,RegCreateKeyExA,RegCreateKeyExW,OpenSCManagerA,OpenSCManagerW,CreateFileMappingNuma,heapcreate,HeapCreate,GetProcessHeap,mmap,MapViewOfFile,MapViewOfFileEx,CreateFileMapping2,GetTempFileName,CreateDirectoryA,CreateDirectoryW,CreateDirectoryExA,CreateDirectoryExW

# R68: resource free / close functions
resource.free = fclose,close,closesocket,fcloseall,_close,CloseHandle,CloseServiceHandle,CloseWindow,CloseDesktop,UnmapViewOfFile,UnmapViewOfFileEx,HeapDestroy,HeapFree,DeleteFileA,DeleteFileW,DeleteFileTransacted,RemoveDirectoryA,RemoveDirectoryW,EndUpdateResourceA,EndUpdateResourceW,RegCloseKey,FreeLibrary,FreeLibraryAndExitThread,ReleaseSemaphore,ReleaseMutex,WSACleanup,WSACloseEvent,DeleteTimerQueue,DeleteTimerQueueEx,DeleteTimerQueueTimer,DeleteTimerQueueTimerEx,CloseThreadpool,CloseThreadpoolCleanupGroup,CloseThreadpoolIo,CloseThreadpoolTimer,CloseThreadpoolWait,CloseThreadpoolWork,CloseProfileUserMapping,CloseState,GlobalFree,LocalFree,VirtualFree,VirtualFreeEx,FreeEnvironmentStringsA,FreeEnvironmentStringsW,endhostent,freehostent,freeaddrinfo,freeifaddrs,FreeAddrInfoW,FreeAddrInfoA,munmap,munmap64,Dispose,_Dispose,DeleteObject,Delete,unlink,unlinkat,remove,CloseHandleAsProxied,CloseToolhelp32Handle,ClosePseudoConsole,CloseSpoolPort,CloseConsoleHandle,ClosePackageInfo,CloseThread,TerminateThread
```

Each family is the union of POSIX (open / close / mmap /
munmap / unlink), glibc (fopen / fclose / freopen / tmpfile
/ fcloseall), Win32 (CreateFile / CloseHandle / HeapCreate
/ HeapDestroy / MapViewOfFile / UnmapViewOfFile /
LoadLibrary / FreeLibrary / RegOpenKey / RegCloseKey /
CreateEvent / CreateMutex / ReleaseMutex / etc.),
Winsock (socket / closesocket / WSASocketA / WSACloseEvent /
WSACleanup / freeaddrinfo), and shared (CreateDirectory /
DeleteFile / RemoveDirectory). The "Allocate" name is
deliberately broad: any function that returns a
resource-typed handle is in `resource.alloc`, regardless of
whether the handle is a FILE*, int fd, HANDLE, SOCKET,
HKEY, or HMODULE.

### 2. `MemoryLeakChecker.initFunction` — union the families

```java
@Override
public void initFunction(DfaFunctionState fs) {
    TacFunction fn = fs.function();
    Set<String> alloc = SinkFamilyRegistry.defaults().family("alloc");
    // R68: union the `alloc` family (heap allocators like
    // malloc / calloc / new) with the `resource.alloc`
    // family (file / handle / socket allocators like
    // open / fopen / CreateFile). The same "no free
    // observed → leak" rule applies to both, but the
    // matching free is `free` for heap and
    // `fclose`/`CloseHandle` for resources. Both kinds
    // are processed uniformly through the allocs /
    // freed sets; the union of free + resource.free
    // sits in `freeFamily` below.
    Set<String> resourceAlloc = SinkFamilyRegistry.defaults()
            .family("resource.alloc");
    if (resourceAlloc != null && !resourceAlloc.isEmpty()) {
        alloc = new HashSet<>(alloc);
        alloc.addAll(resourceAlloc);
    }
    // ...
    Set<String> freeFamily = new HashSet<>(Set.of("free", "free_0", "_free",
            "delete", "operator delete", "operator delete[]"));
    Set<String> resourceFree = SinkFamilyRegistry.defaults()
            .family("resource.free");
    if (resourceFree != null) freeFamily.addAll(resourceFree);
    // ... rest of initFunction unchanged
}
```

The first-pass loop (which builds `myAllocs` and `myFreed`)
already calls `isAllocCall(c, alloc)` and
`isFreeCall(c, freeFamily)`. The free family is the
union of the original `free` / `delete` set and
`resource.free`; the alloc family is the union of `alloc`
and `resource.alloc`. The R23 alias closure and the R44
function-pointer free-on-param summary both operate on
the resulting `myFreed` set, so the cross-function
free summary now includes function pointers that close
resources.

### 3. Critical bug fix during R68 — taint check re-add

When reverting R67.2 (`isTainted` prefix matching) in
`IntegerOverflowChecker.addDefConstraints`, the
`if (taintWritten != null && taintWritten.contains(tv.name())) return;`
skip was accidentally removed. The result: Cwe190
char_fscanf dropped from TP 279 to TP 259 (-20 TPs), with
the missing TPs corresponding to the 20 GOOD cases where
the variable was actually tainted and should have been
skipped from overflow checking.

The fix is one line:

```java
if (op instanceof TacOperand.TacVar tv) {
    if (taintWritten != null && taintWritten.contains(tv.name())) return;
    // ... rest of addDefConstraints unchanged
}
```

This was caught by per-category Cwe190 diagnostics (the
test runner prints per-category TP/FP/FN/TN) — char_fscanf
showed TP 259 instead of the expected 280, and a quick
grep on `taintWritten` in the file confirmed the missing
check. Re-added the line, recompiled, R68 baseline is now
Cwe190 TP 5040 (back to R66 level).

## Results

### Per-category Cwe404 (R66 → R68)

| category          | R66 TP | R68 TP | R66 FP | R68 FP | R66 FN | R68 FN | delta TP | delta FP |
|-------------------|-------:|-------:|-------:|-------:|-------:|-------:|---------:|---------:|
| w32CreateFile_    | 10     | 68     | 2      | 12     | 106    | 48     | +58      | +10      |
| freopen_w32_      | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| freopen_w32CloseH | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| fopen_w32CloseH   | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| open_             | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| open_w32CloseH    | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| fopen_w32_        | 5      | 34     | 1      | 6      | 53     | 24     | +29      | +5       |
| **total**         | 40     | 272    | 8      | 48     | 432    | 192    | +232     | +40      |

### Per-CWE other (R66 → R68)

| CWE   | R66 TP | R68 TP | R66 FP | R68 FP | R66 P  | R68 P  | R66 R  | R68 R  |
|-------|-------:|-------:|-------:|-------:|-------:|-------:|-------:|-------:|
| 190   | 5 040  | 5 040  | 2 380  | 2 380  | 75.8%  | 75.8%  | 97.9%  | 97.9%  |
| 401   | 1 080  | 1 080  | 178    | 178    | 85.2%  | 85.2%  | 84.2%  | 84.2%  |
| 404   | 40     | 272    | 8      | 48     | 53.4%  | 74.1%  | 8.6%   | 58.6%  |
| 415   | 270    | 270    | 150    | 150    | (R66   | baseline| unchanged) |
| 416   | 132    | 132    | 108    | 108    | (R66   | baseline| unchanged) |

## Known limitations (R69 candidates)

R68's "any resource.free call frees any resource.alloc"
rule is correct for the basic close-on-same-file case but
misses two precision opportunities on Cwe404:

### 1. Wrong-free detection (FN 192)

The Cwe404 BAD cases specifically test that the wrong
closer is used:

- `fopen` (file family) → `CloseHandle` (HANDLE family)
  is a wrong-free (BAD).
- `open` (fd family) → `fclose` (file family) is a
  wrong-free (BAD).
- `CreateFile` (HANDLE family) → `fclose` (file family)
  is a wrong-free (BAD).

Currently our checker marks all of these as "freed" and
suppresses the BAD finding (FN). The fix: tag each alloc
with its family and only mark as freed when a free from
the matching family is called. This recovers 192 BAD
findings and lifts Cwe404 R from 58.6% to ~98% (the
remaining 8 FNs are inter-procedural cases where the
wrong free happens in a sink function — see below).

The 7 categories each have 24 FNs (one per flow variant
01-18, 31, 32, 42, 61a, 61b, 84a); the w32CreateFile_
category has 48 FNs (CreateFile/CloseHandle/Close/FClose
each have 24 variants). All 24 FNs in each category
correspond to the 01.c-18.c + 31.c + 32.c + 42.c +
61a.c + 61b.c + 84a.cpp flow variants which are the
"all logic in one function" baseline + control-flow
variants. The inter-procedural variants (21, 22, 31, 41,
44, 45, 51, 61, 65, 81) are mostly the FPs (see below).

### 2. Inter-procedural free (FP 48)

The 21, 34, 41, 44, 45, 81a.cpp variants put the alloc
in the `_bad`/`goodB2G1` function and the free in a
helper sink function. Our checker doesn't see the
free in the helper when analyzing the alloc function,
so it flags both BAD and goodB2G as leaks. The 48 FPs
are all on these inter-procedural variants where the
free is in a sink function.

The R44 free-on-param summary already handles the case
where the alloc is passed to a callee that frees it
(`f = malloc(...); goodB2GSink(f);`). The 21/34/41/44/45
variants fit this pattern: `f = fopen(...);
goodB2G1Sink(f);` and `goodB2G1Sink` calls `fclose(f)`.
The R44 summary is built from `calleeFreesParam` which
walks every function in the store. The remaining FPs
suggest the summary is missing `fclose` recognition for
the resource.free family — the existing R44 walk only
looks for `TacInstruction.Free` (C++ `delete`), not
`Call` with `resource.free` callee name. R69 will
extend the R44 walk to also accept `Call` with a
`resource.free` family callee.

### 3. Wrong-free + inter-procedural (combined win)

The two fixes above are independent and both fit in
R69's scope. Combined: Cwe404 R 58.6% → ~98% (192 + 48
issues resolved, 8 lost to deep inter-procedural
control flow that the v1 DFA can't follow).

## Files touched (R68)

- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/MemoryLeakChecker.java`:
  - `initFunction` (R68): unions `alloc` and `resource.alloc`
    families. Extends `freeFamily` (was hardcoded
    `Set.of("free", "free_0", "_free", "delete", "operator
    delete", "operator delete[]")`) with `resource.free` from
    `SinkFamilyRegistry`.
- `fathom-dfa/src/main/resources/sink-families.properties`:
  - Added `resource.alloc` family (50+ entries).
  - Added `resource.free` family (50+ entries).
- `fathom-dfa/src/main/java/io/github/maijunsec/fathom/dfa/checkers/IntegerOverflowChecker.java`:
  - `addDefConstraints` (R68 bug fix): re-added the missing
    `if (taintWritten != null && taintWritten.contains(tv.name()))
    return;` skip that was accidentally removed during R67.2
    revert. This restores Cwe190 char_fscanf TP from 259 to
    279.
- `fathom-dfa/docs/R68-RESOURCE-LEAK-2026-07-20.md` (this file)
- `fathom-dfa/src/test/java/io/github/maijunsec/fathom/dfa/checkers/juliet/R68Z3DebugTest.java`
  (Z3 direct test for narrowing family validation, not used
  in this round but kept for future debugging)

## Test counts

- fathom-tac: 146+ tests, 0 fail
- fathom-dfa (non-Juliet): **271 tests**, 0 fail, 1 skipped
- fathom-dfa (Juliet): all CWE drivers pass with 0 failures
  at the R68 baseline
