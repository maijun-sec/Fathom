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
    --chunk-dir DIR  write the counters of every chunk into DIR, one JSON
                     file per chunk, as the chunk finishes
    --resume         with --chunk-dir: a chunk whose JSON file is already
                     there is not audited again, it is read back
    --shard I/N      audit only the I-th of N shards of the families
                     (0-based).  A shard holds whole families, so the
                     shards can be run one after the other and their
                     counters added up.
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
from concurrent.futures import ThreadPoolExecutor, as_completed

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


def shard_families(files, index, count):
    """The files of the I-th of N shards of the families.

    The family is the unit, not the file: a shard holds whole families,
    so the shards cover different parts of the corpus and their counters
    can simply be added up.  Sharding the files instead would cut a
    family in half and neither shard would be able to answer a question
    about it.
    """
    families = defaultdict(list)
    for path in files:
        families[_family_of(path)].append(path)
    out = []
    for position, family in enumerate(sorted(families)):
        if position % count == index:
            out.extend(families[family])
    return out


def chunk_path(chunk_dir, index):
    """Where the counters of one chunk are kept."""
    return os.path.join(chunk_dir, "chunk-%03d.json" % index)


def save_chunk(chunk_dir, index, part):
    """Write the counters of one chunk, atomically.

    Atomic, because a run that is killed half way through must not leave
    a half-written file behind that a later run would read back as a
    finished chunk.
    """
    path = chunk_path(chunk_dir, index)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(part, fh, indent=1, sort_keys=True)
    os.replace(tmp, path)


def load_chunk(chunk_dir, index):
    """The counters of a chunk that was already audited, or None.

    A chunk file that cannot be read is treated as missing: a run that
    is resumed has to redo that chunk rather than lose its counters.
    """
    path = chunk_path(chunk_dir, index)
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            part = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(part, dict):
        return None
    if "files" not in part:
        # A chunk file from before the checkpoints were added holds
        # counters but not the list of the files they came from.  It
        # cannot be continued - the files it covers are unknown - so it
        # is treated as missing and the chunk is measured again.
        return None
    return part


def blank_part():
    """The counters of a chunk that has not looked at a file yet."""
    return {
        "notRecognised": defaultdict(int),
        "crashed": defaultdict(int),
        "inFile": defaultdict(int),
        "visitedByKind": defaultdict(int),
        "neverLookedAt": defaultdict(int),
        "examples": defaultdict(list),
        "visited": 0,
        "parsed": 0,
        "failed": 0,
        "fatal": 0,
        "files": [],
    }


def part_from_state(state):
    """The counters of a chunk that is resumed."""
    part = blank_part()
    if not state:
        return part
    for table in ("notRecognised", "crashed", "inFile", "visitedByKind",
                  "neverLookedAt"):
        for kind, count in (state.get(table) or {}).items():
            part[table][kind] = int(count or 0)
    for kind, examples in (state.get("examples") or {}).items():
        part["examples"][kind] = list(examples)
    for key in ("visited", "parsed", "failed", "fatal"):
        part[key] = int(state.get(key) or 0)
    part["files"] = list(state.get("files") or [])
    return part


def plain_part(part):
    """A copy of the counters that can be written as JSON."""
    out = {}
    for table in ("notRecognised", "crashed", "inFile", "visitedByKind",
                  "neverLookedAt"):
        out[table] = dict(part[table])
    out["examples"] = {k: list(v) for k, v in part["examples"].items()}
    for key in ("visited", "parsed", "failed", "fatal"):
        out[key] = part[key]
    out["files"] = list(part["files"])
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


def audit_chunk(python, files, args, index, state=None, chunk_dir=None):
    """Audit one chunk of files with its own sidecar process.

    The sidecar's stderr goes to a file, not to a pipe: a pipe nobody
    reads fills up, and then the sidecar blocks on writing to it.  That
    looks like a slow run - the workers sit at a few per cent of a core
    and the audit crawls - and not like a broken pipe.

    The counters are written to the chunk file every
    ``--checkpoint-every`` files, so a run that is killed keeps what it
    has measured so far and the run that follows it continues from
    there instead of starting over.
    """
    errlog = os.path.join(tempfile.gettempdir(),
                          "fathom-audit-%d-%d.log" % (os.getpid(), index))
    errfile = open(errlog, "w", encoding="utf-8")
    child = subprocess.Popen([python, WORKER], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=errfile,
                             text=True, encoding="utf-8", bufsize=1)
    part = part_from_state(state)
    not_recognised = part["notRecognised"]
    crashed = part["crashed"]
    in_file = part["inFile"]
    visited_kind = part["visitedByKind"]
    skipped = part["neverLookedAt"]
    examples = part["examples"]
    visited = part["visited"]
    parsed = part["parsed"]
    failed = part["failed"]
    fatal = part["fatal"]
    started = time.perf_counter()
    last_report = started
    # The files this chunk has already looked at.  A run that is killed
    # and started again does not look at them a second time.
    already = set(part["files"])
    if already:
        sys.stderr.write("  [%d] resuming, %d files already done\n"
                         % (index, len(already)))
        sys.stderr.flush()

    def snapshot():
        """The counters as they are right now, ready to be written."""
        part["notRecognised"] = not_recognised
        part["crashed"] = crashed
        part["inFile"] = in_file
        part["visitedByKind"] = visited_kind
        part["neverLookedAt"] = skipped
        part["examples"] = examples
        part["visited"] = visited
        part["parsed"] = parsed
        part["failed"] = failed
        part["fatal"] = fatal
        return plain_part(part)

    try:
        for done, path in enumerate(files):
            if path in already:
                continue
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
            # The file has been looked at: from here on it is not looked at
            # again, whatever the outcome of this attempt was.
            part["files"].append(path)
            try:
                resp = json.loads(line)
            except ValueError:
                failed += 1
                resp = None
            if resp is not None and not resp.get("ok"):
                failed += 1
                resp = None
            if resp is not None:
                ast = resp.get("ast") or {}
                diagnostics = ast.get("diagnostics") or []
                if any(d.get("severity") == "error" for d in diagnostics):
                    failed += 1
                else:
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
            if (chunk_dir
                    and len(part["files"]) % max(1, args.checkpoint_every) == 0):
                # The counters and the list of the files that were looked
                # at are written together, so a run that is killed leaves a
                # consistent state behind.
                save_chunk(chunk_dir, index, snapshot())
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

    return snapshot()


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
    ap.add_argument("--chunk-dir", default=None,
                    help="keep the counters of every chunk in this directory, "
                         "one JSON file per chunk, as the chunk finishes")
    ap.add_argument("--resume", action="store_true",
                    help="with --chunk-dir: a chunk that is already done is "
                         "read back instead of being audited again")
    ap.add_argument("--checkpoint-every", type=int, default=10,
                    help="write the counters of a chunk every N files, so a "
                         "run that is killed keeps what it has measured")
    ap.add_argument("--shard", default=None,
                    help="audit only the I-th of N shards of the families, "
                         "0-based, e.g. 0/4")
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
    if args.shard:
        try:
            index_text, count_text = args.shard.split("/", 1)
            index = int(index_text)
            count = int(count_text)
        except ValueError:
            print("--shard wants I/N, e.g. 0/4", file=sys.stderr)
            return 2
        if count <= 0 or index < 0 or index >= count:
            print("--shard wants 0 <= I < N", file=sys.stderr)
            return 2
        files = shard_families(files, index, count)
    if not files:
        print("no source files found", file=sys.stderr)
        return 2

    chunk_dir = args.chunk_dir
    if chunk_dir:
        os.makedirs(chunk_dir, exist_ok=True)

    chunks = split_files(files, max(1, args.jobs))
    parts = {}
    if len(chunks) == 1:
        index = 0
        cached = load_chunk(chunk_dir, index) if (chunk_dir and args.resume) else None
        if cached is not None and set(cached.get("files") or []) >= set(chunks[0]):
            parts[index] = cached
        else:
            if chunk_dir and cached is None:
                # A run that does not resume starts from nothing, so the
                # file of a previous run must not be left behind: it
                # would be read back as a finished chunk.
                path = chunk_path(chunk_dir, index)
                if os.path.isfile(path):
                    os.remove(path)
            parts[index] = audit_chunk(python, chunks[0], args, index,
                                       cached, chunk_dir)
            if chunk_dir:
                save_chunk(chunk_dir, index, parts[index])
    else:
        with ThreadPoolExecutor(max_workers=len(chunks)) as pool:
            futures = {}
            for index, chunk in enumerate(chunks):
                cached = (load_chunk(chunk_dir, index)
                          if (chunk_dir and args.resume) else None)
                if cached is not None and set(cached.get("files") or []) >= set(chunk):
                    # The chunk has been measured completely already.
                    parts[index] = cached
                    continue
                if chunk_dir and cached is None:
                    # A run that does not resume starts from nothing, so
                    # the file of a previous run must not be left behind:
                    # it would be read back as a finished chunk.
                    path = chunk_path(chunk_dir, index)
                    if os.path.isfile(path):
                        os.remove(path)
                futures[pool.submit(audit_chunk, python, chunk,
                                    args, index, cached, chunk_dir)] = index
            for future in as_completed(futures):
                index = futures[future]
                parts[index] = future.result()
                if chunk_dir:
                    save_chunk(chunk_dir, index, parts[index])
    parts = [parts[index] for index in sorted(parts)]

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
