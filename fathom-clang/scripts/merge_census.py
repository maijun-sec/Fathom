#!/usr/bin/env python3
"""Merge the counters of several census runs into one.

The census of a whole corpus takes days, so it is run in pieces: a
shard of the families (``audit_coverage.py --shard I/N``) or a run that
is resumed (``audit_coverage.py --resume``).  Every piece writes the
counters of its chunks as JSON files, and this script adds those
counters up and prints the same summary a single run would print.

Usage:
    python merge_census.py <chunk-dir> [<chunk-dir> ...] [--out FILE]

A chunk directory is any directory that holds ``chunk-NNN.json`` files,
which is what ``audit_coverage.py --chunk-dir`` writes.
"""

import argparse
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from audit_coverage import merge  # noqa: E402  (the path is set above)


def empty_totals():
    """A totals table with the same shape the census itself uses."""
    return {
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


def load_chunks(directories):
    """Every chunk file of every directory, in a stable order."""
    parts = []
    for directory in directories:
        paths = sorted(glob.glob(os.path.join(directory, "chunk-*.json")))
        for path in paths:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    parts.append((path, json.load(fh)))
            except (OSError, ValueError) as exc:
                print("skipped %s: %s" % (path, exc), file=sys.stderr)
    return parts


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("directories", nargs="+",
                    help="directories that hold chunk-NNN.json files")
    ap.add_argument("--out", default=None,
                    help="write the per-kind table to this file as TSV")
    args = ap.parse_args(argv)

    parts = load_chunks(args.directories)
    if not parts:
        print("no chunk files found", file=sys.stderr)
        return 2

    totals = empty_totals()
    for _path, part in parts:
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

    print("chunks: %d merged" % len(parts))
    print("files: %d parsed, %d did not parse, %d fatal"
          % (parsed, failed, fatal))
    print("constructs: %d examined, %d reached the TAC, %d did not "
          "(%.3f%% covered)" % (visited, visited - lost, lost, pct))
    if not_recognised:
        print("\nnot recognised (%d):" % sum(not_recognised.values()))
        for kind, count in sorted(not_recognised.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            print("  %-40s %8d" % (kind, count))
            for ex in examples.get(kind, [])[:3]:
                print("      %s" % ex)
    if crashed:
        print("\ncrashed the translator (%d):" % sum(crashed.values()))
        for kind, count in sorted(crashed.items(),
                                  key=lambda kv: (-kv[1], kv[0])):
            print("  %-40s %8d" % (kind, count))
            for ex in examples.get(kind, [])[:3]:
                print("      %s" % ex)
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
