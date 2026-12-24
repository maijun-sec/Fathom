# R87C: Header Inclusion Resolver

**Date**: 2026-07-22
**Status**: ✅ Complete; R86 baseline preserved (35-CWE TP=30306 FP=9987 P=75.2% R=53.1%)

---

## 1. Goal

R86 left one structural gap: every `#include` line in user source remained
as an `Unresolved inclusion` diagnostic, because R86's
`IncludeFileContentProvider.getEmptyFilesProvider()` returns `null` for
every include. R86 compensated by force-including the
`SystemHeadersModel` so all standard symbols were pre-declared in every
TU, but real project headers (`#include "myheader.h"`) were never
actually read.

The user-stated principle for R87 was "eclipse cdt ast 解析准确完整"
— and the first order of business was to see what CDT itself offers
for include resolution in a standalone (no-OSGi) environment.

---

## 2. Investigation: CDT's standalone include story

The investigation is documented in `R87SavedFilesProviderTest` and
`R87AdaptProviderTest` (now in trash; the conclusions are kept here).

| API | Public? | Standalone behaviour |
|---|---|---|
| `IncludeFileContentProvider.getEmptyFilesProvider()` | ✅ | Returns `null` for every include — nothing is resolved. |
| `IncludeFileContentProvider.getSavedFilesProvider()` | ✅ | Throws `IllegalStateException: Workspace is already closed or not ready yet. Consider tracking the org.eclipse.core.resources.IWorkspace service …`. Requires the `org.eclipse.core.resources` bundle, which we don't load. |
| `IncludeFileContentProvider.adapt(ICodeReaderFactory)` | ⚠️ Deprecated | The internal `FileContentProviderAdapter.adapt()` rejects user factories with `IllegalArgumentException: Invalid code reader factory` — only `AbstractCodeReaderFactory` (an `org.eclipse.cdt.internal.core.dom` class) is accepted. So the public `ICodeReaderFactory` interface is a façade that cannot actually be implemented. |
| `IncludeFileContentProvider` (custom subclass) | ✅ abstract | The class itself has no public abstract methods — every method that does real work (`getContentForInclusion(String, IMacroDictionary)`) lives on the `InternalFileContentProvider` superclass, which is `org.eclipse.cdt.internal.core.parser.scanner.*` and reflection-only. |

**Conclusion:** CDT's public surface in standalone mode is limited to
`getEmptyFilesProvider()` (resolves nothing) and
`getSavedFilesProvider()` (crashes without OSGi). The internal
`InternalFileContentProvider` API is reflection-friendly but
unsupported. Per the user-stated rule ("如果确实不具备，再自己实现")
we implement inclusion resolution ourselves.

---

## 3. Implementation: textual 1-level inclusion expander

R87C adds `io.github.maijunsec.fathom.cdtparser.project.HeaderInclusionExpander`, a
small textual preprocessor that runs before `MacroTextualExpander`
in the parse pipeline:

```
source
  │
  │ (R87C, optional)  HeaderInclusionExpander  ── 1-level
  │                                                  top-level
  │                                                  #include
  │                                                  replacement
  ▼
MacroTextualExpander  ── macro substitution
  │
  ▼
CDT parser
```

For each top-level `#include "X.h"` / `#include <X.h>` line, the
expander tries, in order:

1. the project root directory (only for quoted includes, mirroring
   `#include "..."` semantics);
2. every entry in the configured include path;
3. the bundled `SystemHeadersModel` stub (only for angle includes;
   the stub is wrapped in a header guard so multiple inclusions of
   the same header produce no duplicate symbols).

Includes that sit inside a `#if`/`#ifdef`/`#ifndef`/`#elif` block
are left untouched — we don't evaluate preprocessor conditions, so
the preprocessor already protecting the include is itself left in
place to be evaluated by CDT's built-in preprocessor.

After replacement, the expander inserts a `#line` pragma pointing
at the original header path so diagnostic line numbers stay
meaningful.

### Why 1-level (not recursive)?

- The 35-CWE Juliet corpus uses only standard library includes,
  which are covered by the `SystemHeadersModel` force-include
  (R86). Recursion is therefore not needed for the benchmark.
- Real projects do chain headers (`#include "a.h"` → `#include "b.h"`).
  A recursive textual expander would have to model the C
  preprocessor's "include once" guard semantics, and would have to
  apply textual substitution to the inlined content, with all the
  pitfalls that R86 just debugged (multi-char operators, `#if`
  line-skip, conditional-skip, variadic args). One level covers
  the project-header case (`#include "myheader.h"` at the top of
  `.c`/`.cpp` files) without taking on that complexity.
- The textual expander is opt-in (`useTextualIncludeExpansion =
  false` by default), so the R86 default flow (force-include
  SystemHeadersModel only) is preserved. Users who want a
  recursive resolver can wrap the textual expander or wait for
  R88+.

### Why not wire it to CDT's `IncludeFileContentProvider` directly?

The public `ICodeReaderFactory` interface is a façade (see §2). A
real CDT integration would have to use reflection on
`InternalFileContentProvider`, which is unsupported and breaks on
every CDT minor version. The textual expander sidesteps CDT
entirely and is therefore robust against CDT upgrades.

---

## 4. Files added / changed in R87C

- **new** `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/project/HeaderInclusionExpander.java`
- **new** `fathom-parser/src/test/java/io/github/maijunsec/fathom/cdtparser/project/HeaderInclusionExpanderTest.java` (5 tests)
- `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/project/ParseOptions.java`
  — added `useTextualIncludeExpansion` (default `false`) and the
  corresponding builder method.
- `fathom-parser/src/main/java/io/github/maijunsec/fathom/cdtparser/project/CdtProjectParser.java`
  — `parseOneSource` calls `HeaderInclusionExpander` before
  `MacroTextualExpander` when the option is on.

---

## 5. Verification

| Suite | Result |
|---|---|
| `HeaderInclusionExpanderTest` (5 tests) | 5/5 ✅ |
| `CdtProjectParserR86Test` (R86 regression guard) | 2/2 ✅ |
| `CdtParseUtilMacroTest` (R86 regression guard) | 5/5 ✅ |
| Full `mvn test` (9 modules) | 0 failures, 0 errors ✅ |
| 35-CWE Juliet (R86 baseline) | TP=30306, FP=9987, P=75.2%, R=53.1% — unchanged ✅ |

R87C ships an opt-in capability without disturbing the R86 flow.
Real metric impact on the Juliet corpus is nil because Juliet
source files only reference standard library headers (already
covered by `SystemHeadersModel`). The architectural value of R87C
is in enabling real project-header parsing for non-Juliet
inputs, and in preparing the ground for R87B (cross-TU call
graph) where correct symbol resolution is a prerequisite.
