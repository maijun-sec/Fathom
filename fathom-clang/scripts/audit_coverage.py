#!/usr/bin/env python3
"""Audit which source constructs reach the TAC.

The coverage matrix (``R618FeatureMatrix``) measures a *curated* corpus of
known constructs: it says whether construct X of the feature list made it
into the TAC.  It cannot say anything about a construct nobody put in the
list.

This script measures the other thing: for every translation unit it is
given, it asks the sidecar how many constructs it looked at and which of
them it did **not** recognise.  A construct the translator did not
recognise does not reach the TAC at all, so it is a hole in the coverage.

The sidecar is a loop: one process serves any number of requests, so all
the files are fed to a single child process.

Usage:
    python audit_coverage.py <root> [<root> ...] [options]

Options:
    --limit N        audit at most N files (0 = no limit, the default)
    --lang c|c++     force the language instead of deriving it from the
                     file name
    --std STD        the -std= to use (default: c99 for C, c++11 for C++)
    --out FILE       write the per-kind table to FILE as TSV
    --quiet          print only the summary
"""

import argparse
import json
import os
import subprocess
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "..", "src", "main", "resources", "org",
                       "fathom", "clang", "sidecar", "clang_worker.py")

C_EXT = (".c",)
CPP_EXT = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".h")
ALL_EXT = C_EXT + CPP_EXT


def find_python():
    """The Python that has the libclang binding, if there is one."""
    here = os.path.abspath(HERE)
    for up in (here, os.path.dirname(here), os.path.dirname(os.path.dirname(here))):
        cand = os.path.join(up, ".venv-clang", "Scripts", "python.exe")
        if os.path.isfile(cand):
            return cand
    return sys.executable


def collect_files(roots, limit):
    """The source files to audit, in a stable order."""
    out = []
    for root in roots:
        if os.path.isfile(root):
            out.append(root)
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames.sort()
            for name in sorted(filenames):
                if name.lower().endswith(ALL_EXT):
                    out.append(os.path.join(dirpath, name))
    out.sort()
    if limit:
        # A spread-out sample, not the first N: the first N files of a
        # corpus are usually one family of test cases.
        if len(out) > limit:
            step = len(out) // limit
            out = out[::step][:limit]
    return out


def language_of(path, forced):
    if forced:
        return forced
    return "c++" if path.lower().endswith(CPP_EXT) else "c"


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--lang", default=None, choices=("c", "c++"))
    ap.add_argument("--std", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    python = find_python()
    if not os.path.isfile(python):
        print("no python interpreter found", file=sys.stderr)
        return 2

    files = collect_files(args.roots, args.limit)
    if not files:
        print("no source files found", file=sys.stderr)
        return 2

    child = subprocess.Popen([python, WORKER], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, encoding="utf-8", bufsize=1)
    not_recognised = defaultdict(int)
    crashed = defaultdict(int)
    in_file = defaultdict(int)
    visited_kind = defaultdict(int)
    skipped = defaultdict(int)
    examples = defaultdict(list)
    visited = 0
    parsed = 0
    failed = 0
    fatal = 0

    try:
        for index, path in enumerate(files):
            lang = language_of(path, args.lang)
            std = args.std or ("c99" if lang == "c" else "c++11")
            req = {
                "id": path,
                "file": os.path.abspath(path),
                "args": ["-x", lang, "-std=" + std],
                "defines": {},
                "includes": [],
                "language": lang,
                "census": True,
            }
            try:
                child.stdin.write(json.dumps(req) + "\n")
                child.stdin.flush()
                line = child.stdout.readline()
            except (BrokenPipeError, OSError):
                fatal += 1
                break
            if not line:
                fatal += 1
                break
            try:
                resp = json.loads(line)
            except ValueError:
                failed += 1
                continue
            if not resp.get("ok"):
                failed += 1
                continue
            ast = resp.get("ast") or {}
            diagnostics = ast.get("diagnostics") or []
            if any(d.get("severity") == "error" for d in diagnostics):
                failed += 1
                continue
            parsed += 1
            if not args.quiet and (index + 1) % 100 == 0:
                sys.stderr.write("  %d/%d files\n" % (index + 1, len(files)))
                sys.stderr.flush()
            census = ast.get("census") or {}
            visited += int(census.get("visited") or 0)
            for kind, count in (census.get("inFile") or {}).items():
                in_file[kind] += int(count or 0)
            for kind, count in (census.get("visitedByKind") or {}).items():
                visited_kind[kind] += int(count or 0)
            for table, sink in (("notRecognised", not_recognised),
                                ("crashed", crashed)):
                for kind, entry in (census.get(table) or {}).items():
                    count = int(entry.get("count") or 0)
                    sink[kind] += count
                    for ex in entry.get("examples") or []:
                        if len(examples[kind]) < 3:
                            examples[kind].append(
                                "%s: %s" % (os.path.basename(path), ex))
            for kind, entry in (census.get("neverLookedAt") or {}).items():
                count = int(entry.get("count") or 0)
                skipped[kind] += count
                for ex in entry.get("examples") or []:
                    if len(examples[kind]) < 3:
                        examples[kind].append(
                            "%s:%s" % (os.path.basename(path), ex))
    finally:
        try:
            child.stdin.close()
        except Exception:
            pass
        child.terminate()
        try:
            child.wait(timeout=10)
        except Exception:
            child.kill()

    lost = sum(not_recognised.values()) + sum(crashed.values())
    pct = (100.0 * (visited - lost) / visited) if visited else 0.0

    # The constructs the file holds that the translator never even looked
    # at.  Some of them are legitimately not translated (a type reference
    # is a type, not a value); the rest are holes.
    skipped = dict(skipped)

    print("files: %d audited, %d parsed, %d did not parse, %d fatal"
          % (len(files), parsed, failed, fatal))
    print("constructs: %d examined, %d reached the TAC, %d did not "
          "(%.3f%% covered)" % (visited, visited - lost, lost, pct))
    if not_recognised:
        print("\nnot recognised (%d):" % sum(not_recognised.values()))
        for kind, count in sorted(not_recognised.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            print("  %-40s %8d" % (kind, count))
            for ex in examples.get(kind, [])[:2]:
                print("      %s" % ex)
    if crashed:
        print("\ncrashed the translator (%d):" % sum(crashed.values()))
        for kind, count in sorted(crashed.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            print("  %-40s %8d" % (kind, count))
    if skipped:
        print("\nnever looked at (%d):" % sum(skipped.values()))
        for kind, count in sorted(skipped.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            print("  %-40s %8d" % (kind, count))
            for ex in examples.get(kind, [])[:3]:
                print("      %s" % ex)

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write("kind\tnotRecognised\tcrashed\tneverLookedAt\n")
            for kind in sorted(set(not_recognised) | set(crashed)
                               | set(skipped)):
                fh.write("%s\t%d\t%d\t%d\n"
                         % (kind, not_recognised.get(kind, 0),
                            crashed.get(kind, 0), skipped.get(kind, 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
