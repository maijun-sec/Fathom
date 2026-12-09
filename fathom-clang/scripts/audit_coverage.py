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
the files are fed to a single child process.  With ``--jobs`` the files
are split over several child processes, which is what a whole corpus needs:
one process audits about a file a second, and a corpus of a hundred
thousand files is a day of work for one of them.

Usage:
    python audit_coverage.py <root> [<root> ...] [options]

Options:
    --limit N        audit at most N files (0 = no limit, the default)
    --per-family N   take N files out of every family of the corpus
                     instead of a spread over the whole corpus
    --jobs N         audit with N sidecar processes (default: 1)
    --lang c|c++     force the language instead of deriving it from the
                     file name
    --std STD        the -std= to use (default: c99 for C, c++11 for C++)
    --out FILE       write the per-kind table to FILE as TSV
    --progress-every N
                     report the progress every N files of a chunk
                     (default: 100)
    --progress-seconds N
                     report the progress at least every N seconds
                     (default: 60)
    --quiet          print only the summary
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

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


def _family_of(path):
    """The family a file belongs to: the CWE directory above it.

    The Juliet corpus keeps every family of test cases in its own
    directory - ``CWE190_Integer_Overflow`` and so on - and the C++ and
    the C variants of a family sit side by side in it.
    """
    parts = os.path.normpath(path).split(os.sep)
    for i, part in enumerate(parts):
        if part.upper().startswith("CWE") and i + 1 < len(parts):
            return part
    return ""


def sample_per_family(files, per_family):
    """N files out of every family of the corpus.

    A sample spread evenly over the corpus says how much of the
    *typical* code reaches the TAC.  It says nothing about the families
    it never touches - and a family is exactly where a rare construct
    lives, because a rare construct is rare in the corpus but is the
    whole point of its family.  So the census can also walk the
    families one by one and take a few files out of each.

    Within a family the files are spread as well, so the sample of a
    family is not all of one sub-directory.
    """
    families = defaultdict(list)
    for path in files:
        families[_family_of(path)].append(path)
    out = []
    for family in sorted(families):
        group = families[family]
        if len(group) <= per_family:
            out.extend(group)
            continue
        step = len(group) // per_family
        out.extend(group[::step][:per_family])
    return out


def language_of(path, forced):
    if forced:
        return forced
    return "c++" if path.lower().endswith(CPP_EXT) else "c"


def split_files(files, jobs):
    """The files in `jobs` chunks, round robin.

    Round robin, not contiguous blocks: the files of one family are next to
    each other on disk, and a block of them would give one worker a family
    of test cases and the others nothing.
    """
    if jobs <= 1:
        return [list(files)]
    chunks = [[] for _ in range(jobs)]
    for index, path in enumerate(files):
        chunks[index % jobs].append(path)
    return [c for c in chunks if c]


def audit_chunk(python, files, args, index):
    """Audit one chunk of files with its own sidecar process.

    The sidecar's stderr goes to a file, not to a pipe: a pipe nobody
    reads fills up, and then the sidecar blocks on writing to it.  That
    looks like a slow run - the workers sit at a few per cent of a core
    and the audit crawls - and not like a broken pipe.
    """
    errlog = os.path.join(tempfile.gettempdir(),
                          "fathom-audit-%d-%d.log" % (os.getpid(), index))
    errfile = open(errlog, "w", encoding="utf-8")
    child = subprocess.Popen([python, WORKER], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=errfile,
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
    started = time.perf_counter()
    last_report = started

    try:
        for done, path in enumerate(files):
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
            now = time.perf_counter()
            if not args.quiet and (
                    (done + 1) % max(1, args.progress_every) == 0
                    or now - last_report >= args.progress_seconds):
                # The progress is reported before the file is judged, so a
                # file that does not parse still moves the counter: the
                # line says how far the chunk got and how much of it was
                # usable, which is what a run that takes hours needs.
                #
                # It is reported on a clock as well as on a count: the
                # files of a corpus are not the same size - one of them
                # can take forty seconds - so a count of files says
                # nothing about how long the run will take.
                sys.stderr.write(
                    "  [%d] %d/%d files (parsed %d, failed %d, %.0f s)\n"
                    % (index, done + 1, len(files), parsed, failed,
                       now - started))
                sys.stderr.flush()
                last_report = now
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

    return {
        "notRecognised": dict(not_recognised),
        "crashed": dict(crashed),
        "inFile": dict(in_file),
        "visitedByKind": dict(visited_kind),
        "neverLookedAt": dict(skipped),
        "examples": {k: list(v) for k, v in examples.items()},
        "visited": visited,
        "parsed": parsed,
        "failed": failed,
        "fatal": fatal,
    }


def merge(into, part):
    """Add one chunk's counters to the totals."""
    for table in ("notRecognised", "crashed", "inFile", "visitedByKind",
                  "neverLookedAt"):
        for kind, count in part[table].items():
            into[table][kind] = into[table].get(kind, 0) + count
    for kind, examples in part["examples"].items():
        bucket = into["examples"].setdefault(kind, [])
        for ex in examples:
            if len(bucket) < 3:
                bucket.append(ex)
    for key in ("visited", "parsed", "failed", "fatal"):
        into[key] += part[key]


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("roots", nargs="+")
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--per-family", type=int, default=0,
                    help="take N files out of every family of the corpus "
                         "instead of a spread over the whole corpus")
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--lang", default=None, choices=("c", "c++"))
    ap.add_argument("--std", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--progress-every", type=int, default=100,
                    help="report progress every N files per chunk")
    ap.add_argument("--progress-seconds", type=float, default=60.0,
                    help="report progress at least every N seconds")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    python = find_python()
    if not os.path.isfile(python):
        print("no python interpreter found", file=sys.stderr)
        return 2

    files = collect_files(args.roots, args.limit)
    if args.per_family:
        files = sample_per_family(files, args.per_family)
    if not files:
        print("no source files found", file=sys.stderr)
        return 2

    chunks = split_files(files, max(1, args.jobs))
    if len(chunks) == 1:
        parts = [audit_chunk(python, chunks[0], args, 0)]
    else:
        with ThreadPoolExecutor(max_workers=len(chunks)) as pool:
            parts = list(pool.map(
                lambda pair: audit_chunk(python, pair[1], args, pair[0]),
                list(enumerate(chunks))))

    totals = {
        "notRecognised": {},
        "crashed": {},
        "inFile": {},
        "visitedByKind": {},
        "neverLookedAt": {},
        "examples": {},
        "visited": 0,
        "parsed": 0,
        "failed": 0,
        "fatal": 0,
    }
    for part in parts:
        merge(totals, part)

    not_recognised = totals["notRecognised"]
    crashed = totals["crashed"]
    skipped = totals["neverLookedAt"]
    examples = totals["examples"]
    visited = totals["visited"]
    parsed = totals["parsed"]
    failed = totals["failed"]
    fatal = totals["fatal"]

    lost = sum(not_recognised.values()) + sum(crashed.values())
    pct = (100.0 * (visited - lost) / visited) if visited else 0.0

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
