# Fathom

> A multi-module Maven playground that demonstrates how to load
> [Eclipse CDT](https://projects.eclipse.org/projects/tools.cdt) outside an OSGi
> runtime and use its C/C++ parser / AST programmatically.

The project ships eight modules. The first two pull in the same Eclipse CDT
bundle JARs from a public p2 mirror, install them into the local Maven
repository during the parent build, and then run as ordinary `java` programs.
The third module wires the first two together into a parse → TAC → file
pipeline.

| Module          | What it shows                                                     |
| --------------- | ----------------------------------------------------------------- |
| `fathom-parser`    | C/C++ parsing facade (`CdtProjectParser`) plus a demo `main()`.   |
| `fathom-tac` | Clang/MLIR-style three-address-code IR (SSA + basic blocks + CFG) for C/C++. |
| `fathom-main`      | End-to-end pipeline: calls `fathom-parser` to build an AST, then `fathom-tac` to lower it to TAC IR and writes the IR to disk. Also retains the legacy AST node-catalog demo. |

The repository is laid out as:

```
Fathom/
├── pom.xml                              → multi-module parent; downloads+installs the bundles
├── fathom-parser/                          → C/C++ parsing library + demo
│   ├── pom.xml
│   ├── docs/
│   │   ├── project-parser-design.md
│   │   ├── compile-database-integration.md
│   │   └── README.md
│   └── src/main/java/io/github/maijunsec/fathom/cdtparser/
│       ├── ParserExample.java           → in-memory parse demo
│       ├── project/                     → project-level parser facade
│       │   ├── CdtProjectParser.java    → core entry: parse(Path)
│       │   ├── ProjectParserMain.java   → CLI wrapper
│       │   ├── ParseOptions.java
│       │   ├── ParseResult.java
│       │   ├── ProjectSummary.java
│       │   ├── FolderScanner.java
│       │   ├── HeaderSearchBuilder.java
│       │   ├── BuildConfigExtractor.java
│       │   ├── SystemHeadersModel.java
│       │   ├── CmakeScanner.java
│       │   ├── MakefileScanner.java
│       │   └── ...
│       └── compiledb/                   → compile_commands.json support
│           ├── CompilationDatabase.java
│           ├── CompilationDatabaseLoader.java
│           ├── BuiltinMacros.java
│           └── CompileDbParserExample.java
├── fathom-tac/                       → comprehensive C/C++ TAC IR + translator
│   ├── pom.xml
│   ├── docs/
│   │   ├── TAC-DESIGN.md                → IR shape & translation rules
│   │   ├── CxxCoverage.md              → audit of every C/C++ construct
│   │   ├── CxxSnippets.md              → 200 pre-planned test snippets
│   │   ├── CxxDesign.md                → IR extensions closing each gap
│   │   └── TASKS.md                    → atomic task list
│   └── src/main/java/io/github/maijunsec/fathom/tac/
│       ├── ir/                          → sealed IR records
│       │   ├── TacType.java             → B-T1: 14-type hierarchy
│       │   ├── TacOperand.java          → B-T2: TacVar/TacConst carry TacType
│       │   ├── TacInstruction.java      → B-M1: +Alloca/+GEP/+ExtractValue/+InsertValue
│       │   ├── TacBasicBlock.java
│       │   ├── TacFunction.java
│       │   ├── TacProgram.java
│       │   ├── BinaryOperator.java
│       │   ├── UnaryOperator.java
│       │   └── TypeMapper.java           → B-T3: IType → TacType bridge
│       ├── translate/                   → per-family AST translators
│       │   ├── TacBuilderContext.java    → shared mutable state
│       │   ├── ExpressionTranslator.java
│       │   ├── StatementTranslator.java
│       │   ├── DeclarationTranslator.java
│       │   ├── DeclSpecTranslator.java
│       │   ├── DeclaratorTranslator.java
│       │   ├── InitializerTranslator.java
│       │   └── TacBuilder.java           → facade
│       ├── printer/TacPrinter.java
│       ├── text/                         → ANTLR4-based text format
│       │   ├── Tac.g4
│       │   ├── TacTextWriter.java
│       │   ├── TacTextBuilder.java
│       │   └── TacTextCodec.java
│       ├── CxxSnippets.java             → B-SN1: 200-snippet central catalog
│       └── TacDemo.java                  → in-memory parse+TAC demo
└── fathom-main/                            → pipeline entry point
    ├── pom.xml                          → depends on fathom-parser + fathom-tac
    └── src/main/java/io/github/maijunsec/fathom/
        ├── cdtmain/
        │   └── Main.java                → <input> <output> pipeline CLI
        └── cdtast/                      → legacy AST node-catalog demo
            ├── AstNodeDumper.java
            ├── AstSnippet.java
            ├── AstTreeDumper.java
            ├── CdtParseUtil.java
            └── Snippets.java
```

## Why this looks weird

Eclipse CDT is published as a *p2 repository* (an Eclipse/OSGi concept), not as
regular Maven artifacts. To consume the bundles from a normal Maven build, the
parent POM uses `maven-antrun-plugin` to download each bundle from the
Tsinghua p2 mirror and `maven-install-plugin:install-file` to push them into
the local Maven repo under the `p2.eclipse.plugin` groupId. The child modules
then reference them like any other dependency.

No Tycho, no OSGi runtime, no Eclipse IDE — just `mvn package`.

## Requirements

* JDK 17 or newer (verified on Temurin 25)
* Maven 3.9+
* Network access to download the CDT bundles from a p2 mirror

## Build everything

```bash
mvn clean package
```

The parent build downloads 19 bundle JARs (~14 MB) into
`target/cdt-lib/` and installs them into `~/.m2/repository/`. Each child
module produces two JARs: a regular one and a `*-standalone.jar` that bundles
everything for offline execution.

## Run the demos

```bash
# fathom-parser: in-memory C++ parse demo
mvn -pl fathom-parser exec:java
java -jar fathom-parser/target/fathom-parser-1.0.0-SNAPSHOT-standalone.jar

# fathom-parser: project-level CLI (parses a folder or compile_commands.json)
mvn -pl fathom-parser exec:java \
    -Dexec.mainClass=io.github.maijunsec.fathom.cdtparser.project.ProjectParserMain \
    -Dexec.args="./src"
java -cp fathom-parser/target/fathom-parser-1.0.0-SNAPSHOT-standalone.jar \
     io.github.maijunsec.fathom.cdtparser.project.ProjectParserMain ./src

# fathom-tac: in-memory parse + TAC demo
mvn -pl fathom-tac exec:java
java -jar fathom-tac/target/fathom-tac-1.0.0-SNAPSHOT-standalone.jar

# fathom-main: end-to-end pipeline (parse → TAC → file/dir)
mvn -pl fathom-main exec:java -Dexec.args="./src ./tac-out"
java -jar fathom-main/target/fathom-main-1.0.0-SNAPSHOT-standalone.jar \
     ./compile_commands.json ./build.tac
```

`fathom-main` accepts two positional arguments: the input path (auto-dispatched
by `CdtProjectParser` between folder mode and `compile_commands.json` mode)
and the output path. If the output name ends in `.tac` (or is an existing
regular file) every translation unit is concatenated into one file under a
`=== <source> ===` separator; otherwise each TU is written to its own
`<basename>.tac` under the output directory.

## Configuration

| Property              | Default                                                               | Notes                                                      |
| --------------------- | --------------------------------------------------------------------- | ---------------------------------------------------------- |
| `cdt.mirror`          | `https://download.eclipse.org/releases/2026-06/202606101000/plugins`  | Override to fetch from a different p2 mirror (see below).  |
| `cdt.skip.install`    | `false`                                                               | Activate the `skip-cdt-install` profile to skip the downloads if you already have the bundles installed another way. |

Other p2 mirrors worth trying:

* `https://mirrors.tuna.tsinghua.edu.cn/eclipse/releases/2026-06/202606101000/plugins` (mainland China; may lag the official mirror)
* `https://ftp.kaist.ac.kr/eclipse/releases/2026-06/202606101000/plugins`

To use a different Eclipse release, edit the `<cdt.*.version>` properties in
`fathom-parser/pom.xml`.

## What the AST-node catalog actually shows you

When you run the legacy `AstNodeDumper` (still shipped inside `fathom-main` as
`io.github.maijunsec.fathom.cdtast.AstNodeDumper`), you get:

1. The full C++ source it parsed (concatenated from per-family snippets).
2. Any preprocessor / node-level diagnostics.
3. A catalog grouped by AST node family:
   ```
   # Declaration
       CPPASTSimpleDeclaration         <- [simple-variable]
       CPPASTFunctionDefinition        <- [function-definition]
       CPPASTNamespaceDefinition       <- [namespace-definition]
       ...
   # Statement
       CPPASTCompoundStatement         <- [compound]
       CPPASTIfStatement               <- [if]
       ...
   ```
4. The preprocessor statements in source order.

Every concrete class you'll encounter (`CPPASTLambdaExpression`,
`CPPASTFoldExpression`, `CPPASTDesignatedInitializer`, … shows up at least
once.

## What the TAC generator actually does

`fathom-tac` lowers every `IASTTranslationUnit` produced by CDT to a
clang/MLIR-style three-address-code IR. Highlights:

* **`TacType`** — a 14-record sealed type hierarchy (`Primitive`,
  `Pointer`, `Array`, `Struct`, `Union`, `Function`, `Vector`,
  `Complex`, `Atomic`, `Qualified`, `MemberPointer`, … modelled
  after LLVM's `Type`. Every `TacVar` / `TacConst` carries a `TacType` so
  data-flow analyses can reason about pointers, structs, etc. without
  re-querying CDT.
* **SSA + basic blocks + CFG** — each function is a list of labelled
  basic blocks connected by `Branch` / `Goto` / `Return` / `Phi`.
* **Memory model** — `Alloca`, `Load`, `Store`, `GetElementPtr`,
  `ExtractValue`, `InsertValue` for proper struct/array addressing.
* **Memory-API translator split** — six translator classes
  (`Expression`, `Statement`, `Declaration`, plus three helpers)
  share state through a single `TacBuilderContext`. New AST node kinds
  become a new branch in the dispatch — no monolithic builder.
* **Text format** — the IR can be written to / read from a stable
  ANTLR4-based `.tac` text format (see `text/Tac.g4`), suitable for
  cross-tool consumption and round-trip tests.
* **Snippet library** — 200 C/C++ snippets cataloged in `CxxSnippets`,
  each with a stable id (`TYPE.PRIMITIVE.INT`, `STMT.SWITCH.FALLTHROUGH`,
  `EXC.TRY_CATCH`, … `SnippetsCoverageTest` runs every id through the
  pipeline and reports which are still missing.

Coverage docs:
* `fathom-tac/docs/CxxCoverage.md` — every C/C++ construct vs
  current IR vs clang IR.
* `fathom-tac/docs/CxxSnippets.md` — the 200-snippet catalog.
* `fathom-tac/docs/CxxDesign.md` — IR extensions closing each gap.
* `fathom-tac/docs/TASKS.md` — atomic task list (B-series, the
  clang/MLIR-style redesign).

## Limitations

* We use `IncludeFileContentProvider.getEmptyFilesProvider()`, so any
  `#include <stdio.h>` etc. produces an `Unresolved inclusion` problem. The
  AST is still produced; only the *contents* of those includes are empty.
* We pass `index=null` to `getASTTranslationUnit(...)`, which means the
  parser doesn't try to resolve cross-file bindings. Names are returned but
  `resolveBinding()` will be a no-op.
* `target/cdt-lib/` is just a download cache; the real artefacts live in
  your local Maven repository (`~/.m2/repository/p2/eclipse/plugin/...`).

## Adapting this for your own SAST-style project

* Replace the demo C++ source with `Files.readString(Path.of(path))` and feed
  it into the same `CdtParseUtil.parse(...)` helper.
* Replace `AstTreeDumper` with your own `ASTVisitor` that emits findings.
* `IASTTranslationUnit.getPreprocessorProblems()` and a node-walking
  visitor collecting `IASTProblem` give you the diagnostic surface.