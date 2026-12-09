#!/usr/bin/env python3
# Copyright (c) 2026 maijun
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""Fathom Clang sidecar worker.

Reads one JSON request per line from stdin, parses the translation unit with
libclang, and writes one JSON response per line to stdout.

Request  : {"id": 1, "file": "C:/src/a.c", "args": ["-std=c11"], "defines": {...},
            "includes": ["C:/inc"], "language": "c"}
Response : {"id": 1, "ok": true, "ast": {...}}   or   {"id": 1, "ok": false, "error": "..."}

Why a sidecar instead of JNI:
  libclang has process-global state, so a single JVM can only run one
  parse at a time.  Running the parser in its own process removes that
  limit: the Java side keeps N workers alive, each parsing sequentially
  (which is exactly libclang's threading contract), and the TAC building
  on the Java side runs in parallel with the parsing.

  A JNI port would also remove the Python overhead, but it is not the
  cheap win it looks like (measured, R616).  Of the time this worker
  spends building the AST, 78% is glue — the `cindex` binding layer and
  this file's own walking — and only 22% is the actual translation from
  cursors to AST nodes.  A JNI port would have to *rewrite* that 22%
  (about 900 lines of `translate_expr` / `translate_stmt` /
  `translate_decl`) in Java over the C API, and would add JNI glue, a
  cross-platform native build, and the loss of the crash isolation a
  separate process gives for free (a JNI crash takes the JVM with it;
  a sidecar crash just means starting another worker).  For the same
  money, the glue was removed where it actually was: the walk over the
  translation unit's cursor tree, which holds the declarations of every
  included header (54,234 top-level cursors for one curl translation
  unit, of which the main file has 326).

  Measured on 40 curl translation units: the AST build went from 68.6 s
  to 26.9 s, and the JSON that crosses the process boundary from 34.4 MB
  to 6.2 MB, without a single change in the TAC the Java side produces.

Why a purpose-built AST instead of `clang -ast-dump=json`:
  the JSON dump is megabytes per file, carries no macro information, and
  names its nodes after Clang internals.  This worker emits only what the
  TAC translator needs, in a stable schema of our own.

Binding quirks this worker has to work around
---------------------------------------------
The `libclang` PyPI package ships a *reduced* `cindex.py`: several
`CursorKind` names are missing and a few `Type`/`Cursor` methods are
spelled differently than in the upstream bindings.  Three consequences:

1.  A missing name must never be compared against a cursor kind.
    `CursorKind.__eq__` dereferences `other.value`, so comparing a kind
    against `None` raises `AttributeError` instead of returning False.
    `_KindProxy` therefore hands out a *sentinel* kind whose value can
    never match, not `None`.

2.  The method names differ.  This worker only ever calls the spellings
    that exist in the reduced binding (`Type.get_result`,
    `Type.argument_types`, `Type.get_array_element_type`,
    `Type.element_type`, `Cursor.semantic_parent`); `Cursor.get_fields`
    and `Cursor.get_enumerators` do not exist at all and are replaced by
    the `_record_fields` / `_enum_constants` helpers below.

3.  This libclang build reports conversions as *nested unexposed
    expressions* rather than as implicit-cast cursors: `double d = i;`
    yields UNEXPOSED_EXPR(double) -> UNEXPOSED_EXPR(int) -> DECL_REF.
    A wrapper whose type differs from its operand's type is therefore
    treated as an implicit cast.  `sizeof` / `alignof` arrive as an
    unnamed kind, so they are recognised by their leading token instead.

Operator recovery:
  the Python libclang binding does not expose
  `clang_getCursorBinaryOperatorKind` / `...UnaryOperatorKind` /
  `clang_getCursorCastKind`, so the operator spelling is recovered from
  the token stream instead (the file is tokenized once, then a binary
  search picks the operator token out of the operator cursor's extent).
"""

import bisect
import ctypes
import json
import os
import sys
import time
import traceback

try:
    import clang.cindex as ci
except Exception as exc:  # pragma: no cover - reported to the Java side
    sys.stderr.write("fathom-clang-sidecar: cannot import clang.cindex: %s\n" % exc)
    sys.exit(3)


# Set FATHOM_CLANG_DEBUG=1 to have swallowed exceptions printed to stderr.
_DEBUG = os.environ.get("FATHOM_CLANG_DEBUG", "") not in ("", "0")


def _dbg(exc):
    if _DEBUG:
        traceback.print_exc()


# --------------------------------------------------------------------------
# kind proxies
# --------------------------------------------------------------------------

class _NeverKind:
    """A kind-like object that never compares equal to a real kind.

    The reduced libclang binding ships a smaller enum set (no
    `UCHAR16`, `UNARY_EXPR_OR_TYPE_TRAIT_EXPR`, `IMPLICIT_CAST_EXPR`, ...),
    and the exact set differs between libclang releases.  A missing name
    must compare *false*, never raise: some bindings compare kinds by
    value (`self.value == other.value`), so the sentinel carries a
    `value` attribute that cannot collide with a real kind.
    """

    __slots__ = ("value",)

    def __init__(self):
        self.value = -1

    def __eq__(self, other):
        return False

    def __ne__(self, other):
        return True

    def __hash__(self):
        return 0

    def __bool__(self):
        return False

    def __repr__(self):
        return "<never-kind>"


class _KindProxy:
    """Attribute proxy that yields a never-matching kind for missing names."""

    def __init__(self, cls):
        self._cls = cls
        self._missing = _NeverKind()

    def __getattr__(self, name):
        value = getattr(self._cls, name, None)
        if value is None:
            return self._missing
        return value


_TK = _KindProxy(ci.TypeKind)
_CK = _KindProxy(ci.CursorKind)


# Kinds the reduced binding does not name.  The numbers are the libclang
# C API values and are stable across the versions we support.
_KIND_IMPLICIT_CAST = 120      # CXCursor_ImplicitCastExpr
_KIND_TYPE_TRAIT = 136         # CXCursor_UnaryExprOrTypeTraitExpr (sizeof / alignof)
# CXCursor_StmtExpr - the GNU statement expression.  The binding spells
# this one `StmtExpr` and not `STMT_EXPR`, so the number is used: the C
# API value is stable across the versions we support.
_KIND_STMT_EXPR = 121

_PRIM_SPEC = (
    ("VOID", "void"), ("BOOL", "bool"), ("CHAR_U", "uchar"),
    ("UCHAR", "uchar"), ("CHAR_S", "char"), ("SCHAR", "char"),
    ("WCHAR", "wchar"), ("CHAR16", "char16"), ("CHAR32", "char32"),
    ("UCHAR16", "char16"), ("UCHAR32", "char32"),
    ("SHORT", "short"), ("USHORT", "ushort"),
    ("INT", "int"), ("UINT", "uint"),
    ("LONG", "long"), ("ULONG", "ulong"),
    ("LONG_LONG", "longlong"), ("LONGLONG", "longlong"),
    ("ULONG_LONG", "ulonglong"), ("ULONGLONG", "ulonglong"),
    ("INT128", "int128"), ("UINT128", "uint128"),
    ("FLOAT", "float"), ("DOUBLE", "double"),
    ("LONG_DOUBLE", "ldouble"), ("LONGDOUBLE", "ldouble"),
    ("NULLPTR", "nullptr"),
)

_PRIM = {}
for _attr, _json in _PRIM_SPEC:
    _v = getattr(ci.TypeKind, _attr, None)
    if _v is not None:
        _PRIM[_v] = _json


def _array_kinds():
    out = []
    for n in ("CONSTANTARRAY", "INCOMPLETEARRAY", "VARIABLEARRAY",
              "DEPENDENTSIZEDARRAY"):
        v = getattr(ci.TypeKind, n, None)
        if v is not None:
            out.append(v)
    return tuple(out)


_ARRAY_KINDS = _array_kinds()

_UNSIGNED_KINDS = set()
for _n in ("UINT", "USHORT", "ULONG", "ULONGLONG", "UCHAR", "CHAR_U", "UINT128"):
    _v = getattr(ci.TypeKind, _n, None)
    if _v is not None:
        _UNSIGNED_KINDS.add(_v)


# --------------------------------------------------------------------------
# libclang API helpers (the reduced binding spells some of these differently)
# --------------------------------------------------------------------------

def _type_result(t):
    """Result type of a function type."""
    try:
        return t.get_result()
    except Exception:
        return None


def _type_arg_types(t):
    """Argument types of a function type."""
    try:
        return list(t.argument_types)
    except Exception:
        return []


def _type_array_element(t):
    try:
        return t.get_array_element_type()
    except Exception:
        return None


def _type_element(t):
    """Element type of a complex / vector type."""
    try:
        return t.element_type
    except Exception:
        return None


def _type_is_signed(t):
    try:
        return t.kind not in _UNSIGNED_KINDS
    except Exception:
        return True


def _type_key(t):
    """Canonical string for a type, used to compare two types for equality."""
    if t is None:
        return "?"
    try:
        kind = t.kind
    except Exception:
        return "?"
    try:
        if kind == _TK.POINTER:
            return "ptr->" + _type_key(t.get_pointee())
        if kind == _TK.BLOCKPOINTER:
            return "blk->" + _type_key(t.get_pointee())
        if kind == _TK.LVALUEREFERENCE:
            return "lref->" + _type_key(t.get_pointee())
        if kind == _TK.RVALUEREFERENCE:
            return "rref->" + _type_key(t.get_pointee())
        if kind in _ARRAY_KINDS:
            return "arr->" + _type_key(_type_array_element(t))
        if kind == _TK.RECORD:
            decl = t.get_declaration()
            return "rec:" + (decl.spelling if decl is not None else t.spelling)
        if kind == _TK.ELABORATED:
            return _type_key(t.get_canonical())
        if kind == _TK.TYPEDEF:
            return "typedef:" + t.spelling
        if kind == _TK.ENUM:
            return "enum:" + t.spelling
        if kind == _TK.FUNCTIONPROTO:
            return "func"
        return _PRIM.get(kind, "kind%s" % kind.value)
    except Exception:
        return "?"


def _record_fields(cursor):
    """Field cursors of a record declaration.

    The reduced binding has no `Cursor.get_fields`; the children of a
    record declaration are its field declarations, and `Type.get_fields`
    is the fallback for a record whose declaration is not spelled out.
    """
    out = []
    try:
        for ch in cursor.get_children():
            if ch.kind == _CK.FIELD_DECL:
                out.append(ch)
    except Exception:
        pass
    if out:
        return out
    try:
        t = cursor.type
        if t is not None and t.kind in (_TK.RECORD, _TK.ELABORATED):
            return list(t.get_fields())
    except Exception:
        pass
    return out


def _base_name(base_specifier):
    """The name of the class a base specifier names.

    The name is the base class's own spelling (not the type's), so a
    template base is reported as `Base` and not as `Base<int>` - that
    is the name the Java side finds the layout under.
    """
    try:
        t = base_specifier.type
        if t is not None:
            decl = t.get_declaration()
            if decl is not None and decl.spelling:
                return decl.spelling
            if t.spelling:
                return t.spelling
    except Exception:
        pass
    return ""


def _record_bases(cursor):
    """The names of the base classes of a class declaration, in order.

    R240: a derived class holds its base classes *before* its own
    members, so the layout of a derived class is the base classes'
    layouts followed by its own.  The Java side needs to know the bases
    to work that out; without them every inherited member was looked
    up in the derived class's own field list, where it is not, and
    fell back to offset 0.
    """
    out = []
    try:
        for ch in cursor.get_children():
            if ch.kind != _CK.CXX_BASE_SPECIFIER:
                continue
            name = _base_name(ch)
            if name and name not in out:
                out.append(name)
    except Exception:
        pass
    return out


def _needs_default_constructor(ctors):
    """True when the class has no default constructor of its own.

    R242: libclang does not expose the *implicit* default constructor
    of a class - a class without a user-written constructor has no
    CONSTRUCTOR cursor at all.  But C++ still has one, and it runs the
    default constructor of every base class and of every class-typed
    member.  Without it the TAC had no constructor function for the
    class at all, so `Derived x;` called a function that did not exist
    and the base constructor never ran.

    A constructor that is only *declared* (`Base();`) is defined
    somewhere else, and one that is `= delete` does not exist at all -
    neither is ours to synthesise.  One that is `= default` is the
    implicit constructor written out, so it is.
    """
    if not ctors:
        return _LANGUAGE.startswith("c+")
    for c in ctors:
        try:
            if c.is_definition():
                # A constructor with a body of its own.
                continue
        except Exception:
            continue
        try:
            toks = [t.spelling for t in c.get_tokens()]
        except Exception:
            toks = []
        if "default" in toks:
            return True
    return False


def _implicit_default_constructor(cursor, bases, fields):
    """The default constructor C++ gives a class that has none.

    R242: it runs the default constructor of every base class and of
    every class-typed member.  The body is synthesised here so the
    Java side lowers it like any other constructor: the base
    constructors go into the constructor's `ctorInits`, the member
    constructors into its member initialiser list.
    """
    ctor_inits = []
    for b in bases:
        name = b.get("name") or ""
        if name:
            ctor_inits.append({"class": name, "args": []})
    inits = []
    for f in fields:
        ftype = f.get("type")
        if not isinstance(ftype, dict) or ftype.get("t") != "record":
            continue
        name = ftype.get("name") or ""
        if not name:
            continue
        inits.append({
            "field": f.get("name") or "",
            "value": node("Call", None, callee=None, args=[], obj=None,
                          ctor=True, operatorCall=False,
                          ctorName=name, type=ftype),
            "type": ftype,
        })
    return node("Function", cursor, name=cursor.spelling,
                type=encode_type(cursor.type),
                ret=encode_type(cursor.result_type),
                params=[],
                body=node("Compound", cursor, children=[]),
                inits=inits,
                ctorInits=ctor_inits,
                storage=storage_of(cursor),
                isMethod=False, isCtor=True, isVirtual=False,
                parent=_record_path(cursor),
                isDefinition=True)


def _constructor_calls(cursor, toks):
    """The constructors a constructor calls before its own body.

    R241: libclang reports a base class initialiser of a constructor
    (`Derived() : Base() {}`) as a CALL_EXPR child of the constructor -
    the call names the base class and its arguments are the
    constructor's arguments.  Without it the base constructor was never
    called, so the base subobject was never built and the base
    constructor's body was unreachable code.

    A *member* initialiser of class type (`S() : t() {}`) has the very
    same shape, so the two are told apart by the sibling that precedes
    the call: a member initialiser is preceded by the MEMBER_REF of the
    member, a base initialiser is not.

    A constructor that delegates to another constructor of its own class
    (`D() : D(1) {}`) names the class itself - it is reported too, for
    the same reason: that call has to happen as well.
    """
    out = []
    own = ""
    bases = []
    try:
        parent = cursor.semantic_parent
    except Exception:
        parent = None
    if parent is not None:
        try:
            own = parent.spelling or ""
        except Exception:
            own = ""
        try:
            for b in parent.get_children():
                if b.kind != _CK.CXX_BASE_SPECIFIER:
                    continue
                name = _base_name(b)
                if name and name not in bases:
                    bases.append(name)
        except Exception:
            pass
    try:
        kids = list(cursor.get_children())
    except Exception:
        kids = []
    for i, ch in enumerate(kids):
        if ch.kind != _CK.CALL_EXPR:
            continue
        if i > 0 and kids[i - 1].kind == _CK.MEMBER_REF:
            # The value of a member initialiser, not a constructor call.
            continue
        name = ""
        try:
            name = ch.spelling or ""
        except Exception:
            name = ""
        if not name:
            continue
        if name != own and name not in bases:
            continue
        args = []
        for a in ch.get_children():
            args.append(translate_expr(a, toks))
        out.append({"class": name, "args": args})
    return out


def _class_of(decl):
    """The name of the class a declaration belongs to, or ""."""
    try:
        sem = decl.semantic_parent
    except Exception:
        return ""
    if sem is None:
        return ""
    try:
        if sem.kind in (_CK.CLASS_DECL, _CK.STRUCT_DECL, _CK.UNION_DECL):
            return sem.spelling or ""
    except Exception:
        pass
    return ""


def _member_target(cursor):
    """What a member reference names: (owner, is_virtual, kind).

    R236: a member reference with no base names a member of the
    enclosing class - `value` written inside a method.  What it names
    decides how it is lowered: a *field* is read from the object, a
    *method* is called, a *static data member* is a global of the
    class.  Before R236 every such reference was reported as a field,
    so a call of an inherited method (`base_value()`) became "read
    field 0 and call it" - a call of a constant.

    `owner` is the class that declares the member, which is not
    necessarily the class the reference was written in: a method
    inherited from a base class belongs to the base.
    """
    owner = ""
    virtual = False
    kind = "field"
    try:
        ref = cursor.referenced
    except Exception:
        ref = None
    if ref is None:
        return owner, virtual, kind
    owner = _class_of(ref)
    try:
        rk = ref.kind
    except Exception:
        return owner, virtual, kind
    if rk in (_CK.CXX_METHOD, _CK.FUNCTION_TEMPLATE, _CK.CONVERSION_FUNCTION):
        kind = "method"
        try:
            virtual = bool(ref.is_virtual_method())
        except Exception:
            virtual = False
    elif rk == _CK.VAR_DECL:
        # A static data member is declared as a variable; a variable
        # that belongs to a class is a static data member of it.
        if owner:
            kind = "staticField"
    elif rk == _CK.ENUM_CONSTANT_DECL:
        kind = "enum"
    return owner, virtual, kind


def _enum_constants(cursor):
    """Enumerator cursors of an enum declaration."""
    try:
        return [ch for ch in cursor.get_children()
                if ch.kind == _CK.ENUM_CONSTANT_DECL]
    except Exception:
        return []


# --------------------------------------------------------------------------
# type encoding
# --------------------------------------------------------------------------

def _decl_key(decl):
    """Stable identity of a declaration, used to break type cycles.

    The file is identified by its raw libclang pointer: that is what
    tells two declarations of the same name in different headers apart,
    and reading the pointer is much cheaper than decoding the file name
    out of libclang on every call.
    """
    try:
        l = decl.location
        if l is None:
            return (decl.spelling, "", -1)
        f = _file_ptr(l.file)
        if f is None:
            f = l.file.name if l.file is not None else ""
        off = l.offset if l is not None else -1
        return (decl.spelling, f, off)
    except Exception:
        try:
            return (decl.spelling, "", -1)
        except Exception:
            return ("", "", -1)


# Record declarations whose layout has to travel with the AST, keyed by
# the declaration identity.  Filled while the main file is translated —
# `encode_record_type` is the single funnel for record types, so every
# record a type tree can mention registers itself here — and drained by
# `harvest_record_layouts`.  Cleared for every translation unit.
_RECORD_DECLS = {}

# The language of the translation unit being translated: "c" or "c++".
# R242: C has no constructors at all, so the default constructor that C++
# gives a class is synthesised for C++ only.  Set for every request.
_LANGUAGE = "c"

# R246: the census of the constructs the translator looked at and the ones
# it did not recognise.  The coverage matrix (R618) measures a curated
# corpus of known constructs; this measures *every* construct of a
# translation unit, so a hole nobody thought to put in the corpus still
# shows up.  Cleared for every request.
_CENSUS = {"on": False, "visited": 0, "visitedByKind": {}, "seen": set(),
           "notRecognised": {}, "crashed": {}, "inFile": {}}


def _census_note(table, cursor, where):
    """Record one construct that did not reach the TAC."""
    kind = kind_name(cursor)
    entry = table.get(kind)
    if entry is None:
        entry = {"count": 0, "where": where, "examples": []}
        table[kind] = entry
    entry["count"] += 1
    if len(entry["examples"]) < 3:
        entry["examples"].append(cursor_text(cursor)[:80])


def _census_visit(cursor):
    """Count a cursor once, however many paths reached it.

    A function declared inside a record is translated through
    `_translate_function` and not through `translate_decl`, so counting the
    entry points alone would make it look like the translator never saw it.
    """
    try:
        key = cursor.hash
    except Exception:
        key = None
    if key is not None:
        if key in _CENSUS["seen"]:
            return False
        _CENSUS["seen"].add(key)
    kind = kind_name(cursor)
    _CENSUS["visitedByKind"][kind] = \
        _CENSUS["visitedByKind"].get(kind, 0) + 1
    _CENSUS["visited"] += 1
    return True


def _census_wrap(fn, where):
    """Wrap a translate entry point so the census sees every construct."""
    def wrapped(cursor, toks):
        if not _CENSUS["on"]:
            return fn(cursor, toks)
        _census_visit(cursor)
        result = fn(cursor, toks)
        if isinstance(result, dict) and result.get("k") == "Unknown":
            # A node with a `note` is one the translator *threw* on; a node
            # without one is one it did not recognise.
            if result.get("note"):
                _census_note(_CENSUS["crashed"], cursor, where)
            else:
                _census_note(_CENSUS["notRecognised"], cursor, where)
        return result
    return wrapped


def _census_walk(tu, path):
    """Every cursor the main file holds, by kind, and the ones not looked at.

    The first answer is the denominator the translator's own count is
    compared with: a cursor the translator never even looked at did not
    reach the TAC either - and unlike the "not recognised" case it did
    so *silently*.

    The second answer says *where* those cursors are: a count says how
    many, a location says which construct was dropped, and only the
    second one can be judged.

    Both come out of one walk.  The walk is the expensive part of the
    census - it visits every cursor of the translation unit, and a unit
    that includes <windows.h> holds hundreds of thousands of them - so
    the file a cursor lives in is decided once per file and cached,
    instead of once per cursor.  Deciding it per cursor cost a
    `getcwd` syscall each time, and the census was two and a half times
    as slow as the parse it was measuring.
    """
    counts = {}
    unvisited = {}
    target = os.path.normcase(os.path.abspath(path))
    seen = _CENSUS["seen"]

    def visit(cur, depth=0):
        if depth > 200:
            return
        try:
            kind = kind_name(cur)
            if kind.endswith("TRANSLATION_UNIT"):
                # The unit itself is not a construct of the source file,
                # but the declarations under it are.
                for ch in cur.get_children():
                    visit(ch, depth + 1)
                return
            if not in_main_file(cur, target):
                return
            loc = cur.location
            counts[kind] = counts.get(kind, 0) + 1
            try:
                key = cur.hash
            except Exception:
                key = None
            if key is None or key not in seen:
                entry = unvisited.get(kind)
                if entry is None:
                    entry = {"count": 0, "examples": []}
                    unvisited[kind] = entry
                entry["count"] += 1
                if len(entry["examples"]) < 3 and loc is not None:
                    entry["examples"].append("%d:%d" % (loc.line, loc.column))
            for ch in cur.get_children():
                visit(ch, depth + 1)
        except Exception:
            pass

    try:
        visit(tu.cursor)
    except Exception:
        pass
    return counts, unvisited


def encode_type(t, seen=None):
    """Encode a clang type into the compact JSON form.

    `seen` holds the record declarations already being encoded, so that a
    self-referential struct (`struct Node { struct Node *next; }`) does not
    recurse forever; the recursive reference is emitted without fields.
    """
    if seen is None:
        seen = set()
    if t is None:
        return {"t": "unknown"}
    kind = t.kind
    if kind in _PRIM:
        return {"t": _PRIM[kind], "size": t.get_size()}
    if kind == _TK.POINTER:
        return {"t": "ptr", "to": encode_type(t.get_pointee(), seen)}
    if kind == _TK.BLOCKPOINTER:
        return {"t": "blockptr", "to": encode_type(t.get_pointee(), seen)}
    if kind == _TK.LVALUEREFERENCE:
        return {"t": "lref", "to": encode_type(t.get_pointee(), seen)}
    if kind == _TK.RVALUEREFERENCE:
        return {"t": "rref", "to": encode_type(t.get_pointee(), seen)}
    if kind in _ARRAY_KINDS:
        size = t.get_array_size()
        return {"t": "array", "elem": encode_type(_type_array_element(t), seen),
                "size": -1 if size < 0 else size}
    if kind == _TK.RECORD:
        decl = t.get_declaration()
        if decl is not None:
            return encode_record_type(decl, seen)
        return {"t": "record", "name": t.spelling, "kind": "struct",
                "fields": [], "size": t.get_size()}
    if kind == _TK.ELABORATED:
        decl = t.get_declaration()
        if decl is not None:
            # An elaborated type can wrap a *typedef* name: this
            # libclang reports the pointee of `int64_t *` as an
            # ElaboratedType whose declaration is the typedef.  Encoding
            # it as a record would invent a struct the source never
            # declared, and the type-based checks downstream would then
            # treat an array of 64-bit integers as a structure.
            try:
                if decl.kind == _CK.TYPEDEF_DECL:
                    return {"t": "typedef", "name": decl.spelling,
                            "under": encode_type(t.get_canonical(), seen)}
            except Exception:
                pass
            return encode_record_type(decl, seen)
        canon = t.get_canonical()
        if canon.kind != kind:
            return encode_type(canon, seen)
        return {"t": "unknown"}
    if kind == _TK.ENUM:
        decl = t.get_declaration()
        name = decl.spelling if decl is not None else t.spelling
        signed = True
        if decl is not None:
            signed = _type_is_signed(decl.type)
        return {"t": "enum", "name": name, "size": t.get_size(),
                "signed": signed}
    if kind == _TK.TYPEDEF:
        return {"t": "typedef", "name": t.spelling,
                "under": encode_type(t.get_canonical(), seen)}
    if kind == _TK.FUNCTIONPROTO:
        return {"t": "func", "ret": encode_type(_type_result(t), seen),
                "params": [encode_type(p, seen) for p in _type_arg_types(t)],
                "variadic": _is_variadic(t)}
    if kind == _TK.MEMBERPOINTER:
        return {"t": "memptr", "to": encode_type(t.get_pointee(), seen)}
    if kind == _TK.COMPLEX:
        return {"t": "complex", "to": encode_type(_type_element(t), seen)}
    if kind == _TK.VECTOR:
        return {"t": "vector", "to": encode_type(_type_element(t), seen)}
    return {"t": "unknown"}


def _is_variadic(t):
    try:
        return bool(t.is_function_variadic())
    except Exception:
        return False


def encode_record_type(decl, seen=None):
    if seen is None:
        seen = set()
    name = decl.spelling
    key = _decl_key(decl)
    # A named record's layout is harvested separately (see
    # `harvest_record_layouts`); remember the declaration so that it can
    # be reached without walking the whole translation unit again.
    #
    # Only real record declarations are registered.  An elaborated type
    # reaches this function with the declaration of an *enum* as well
    # (`enum E` spelled out), and the record table is a table of record
    # layouts — an enum has none.
    if name:
        try:
            if decl.kind in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
                _RECORD_DECLS.setdefault(key, decl)
        except Exception:
            pass
    kind = "struct"
    try:
        if decl.type.kind == _TK.ELABORATED:
            sp = decl.type.spelling or ""
            if sp.startswith("class"):
                kind = "class"
            elif sp.startswith("union"):
                kind = "union"
        elif decl.kind == _CK.CLASS_DECL:
            kind = "class"
        elif decl.kind == _CK.UNION_DECL:
            kind = "union"
    except Exception:
        pass
    try:
        size = decl.type.get_size()
    except Exception:
        size = 0
    if key in seen:
        # Recursive reference: report the record without expanding it.
        return {"t": "record", "name": name, "kind": kind, "fields": [],
                "size": size}
    seen = seen | {key}
    fields = []
    if name:
        # R613: a *named* record's layout is reported once, in the "records"
        # map of the translation unit; the Java side resolves it from there.
        # Repeating the whole field list at every reference makes the AST
        # grow exponentially in the depth of the type graph — a type graph
        # with a diamond (two fields of the same record type) doubles at
        # every level.  curl's ftp.c produced 215 MB of JSON for 611
        # declarations that way, and the Java side ran out of heap.
        return {"t": "record", "name": name, "kind": kind, "fields": [],
                "size": size}
    # An anonymous record has no name to look up, so its layout has to
    # travel with the type.
    for f in _record_fields(decl):
        fields.append({"name": f.spelling, "type": encode_type(f.type, seen)})
    return {"t": "record", "name": name, "kind": kind, "fields": fields,
            "size": size}


# --------------------------------------------------------------------------
# token index (operator recovery)
# --------------------------------------------------------------------------

class TokenIndex:
    """Whole-file token list, queried by extent."""

    def __init__(self, tu):
        self.starts = []
        self.tokens = []
        try:
            from clang.cindex import TokenGroup
            for tok in TokenGroup.get_tokens(tu, tu.cursor.extent):
                try:
                    ext = tok.extent
                    self.starts.append(ext.start.offset)
                    self.tokens.append((ext.start.offset, ext.end.offset,
                                        tok.spelling, tok.kind.name))
                except Exception:
                    continue
        except Exception:
            pass

    def in_extent(self, cursor):
        """All tokens inside the cursor's extent."""
        try:
            ext = cursor.extent
            lo = bisect.bisect_left(self.starts, ext.start.offset)
            out = []
            i = lo
            while i < len(self.starts) and self.starts[i] < ext.end.offset:
                out.append(self.tokens[i])
                i += 1
            return out
        except Exception:
            return []

    def operator_token(self, cursor, exclude=()):
        """The single operator token of a cursor's extent.

        `exclude` holds the extents of the operand sub-trees; the
        operator is the token that belongs to neither.
        """
        try:
            excluded = []
            for e in exclude:
                try:
                    excluded.append((e.start.offset, e.end.offset))
                except Exception:
                    pass
            for (s, e, spelling, kind) in self.in_extent(cursor):
                if any(s >= xs and e <= xe for (xs, xe) in excluded):
                    continue
                if kind == "PUNCTUATION":
                    return spelling
            # Fall back: any token not inside an excluded extent.
            for (s, e, spelling, kind) in self.in_extent(cursor):
                if any(s >= xs and e <= xe for (xs, xe) in excluded):
                    continue
                return spelling
        except Exception:
            pass
        return None

    def first_token(self, cursor):
        """The leftmost token of a cursor's extent."""
        toks = self.in_extent(cursor)
        if toks:
            return toks[0][2]
        return None


# --------------------------------------------------------------------------
# node helpers
# --------------------------------------------------------------------------

def loc(cursor):
    try:
        l = cursor.location
        if l is None or l.file is None:
            return None
        return {"line": l.line, "col": l.column, "file": l.file.name}
    except Exception:
        return None


def kind_name(cursor):
    """The cursor kind as ``<number> <name>``, for diagnostics.

    The reduced libclang binding is missing many ``CursorKind`` names, so
    the numeric value is always included: it is the only stable handle.
    """
    try:
        k = cursor.kind
        try:
            return "%d %s" % (k.value, k.name)
        except Exception:
            return str(k.value)
    except Exception:
        return "?"


def cursor_text(cursor, limit=12):
    """The source text of a cursor, for the 'unknown construct' report.

    A construct the backend cannot lower is reported with the text that
    produced it, so the report says *what* was skipped and not only that
    something was.
    """
    try:
        toks = [t.spelling for t in cursor.get_tokens()]
    except Exception:
        return ""
    text = " ".join(toks[:limit])
    if len(toks) > limit:
        text += " ..."
    return text


def node(node_kind, cursor=None, **fields):
    n = {"k": node_kind}
    if cursor is not None:
        l = loc(cursor)
        if l is not None:
            n["line"] = l["line"]
            n["col"] = l["col"]
        # The end of the cursor's extent, so the Java side can build a
        # source range (not just a point) for every node.
        try:
            ext = cursor.extent
            n["endLine"] = ext.end.line
            n["endCol"] = ext.end.column
        except Exception:
            pass
    n.update(fields)
    return n


# Verdict cache for `in_main_file`, keyed by the raw libclang file
# pointer.  A translation unit holds a few hundred files but a few
# hundred thousand cursors, and the name of a file has to be decoded out
# of libclang on every access, so the test is done once per file instead
# of once per cursor.  The cache is cleared for every translation unit,
# because the verdict depends on which file is the main one.
_FILE_VERDICT = {}


def _file_ptr(fobj):
    """The raw libclang file pointer of a `File`, used as a cache key.

    `clang.cindex` hands the pointer out in three different shapes
    depending on how the file was obtained, so all of them are folded
    into one integer here.
    """
    try:
        obj = fobj.obj
    except Exception:
        return None
    if obj is None:
        return None
    try:
        if isinstance(obj, int):
            return obj
        if hasattr(obj, "value"):
            return obj.value
        return ctypes.cast(obj, ctypes.c_void_p).value
    except Exception:
        return None


def in_main_file(cursor, main_file):
    """True when the cursor lives in the translation unit's main file.

    The verdict depends only on the file the cursor lives in, so it is
    cached per file.  The name comparison itself is unchanged — the
    cache only avoids repeating it for every cursor of the same file.
    """
    try:
        loc = cursor.location
        if loc is None or loc.file is None:
            return False
        fobj = loc.file
    except Exception:
        return False
    key = _file_ptr(fobj)
    verdict = _FILE_VERDICT.get(key) if key is not None else None
    if verdict is None:
        try:
            verdict = (os.path.normcase(fobj.name)
                       == os.path.normcase(main_file))
        except Exception:
            verdict = False
        if key is not None:
            _FILE_VERDICT[key] = verdict
    return verdict


def _starts_at(child, parent):
    """True when `child` begins at the same source offset as `parent`.

    The callee of a call shares the call's own start offset, whereas the
    first argument of a constructor call starts later — that difference is
    the only reliable way to tell the two shapes apart.
    """
    try:
        return child.extent.start.offset == parent.extent.start.offset
    except Exception:
        return False


def _unwrap_unexposed(cursor):
    """Peel the nested unexposed expressions this build produces.

    A conversion arrives as UNEXPOSED_EXPR(new type) wrapping
    UNEXPOSED_EXPR(old type) wrapping the operand, so the operand has to
    be dug out before it can be recognised.
    """
    try:
        while cursor.kind == _CK.UNEXPOSED_EXPR:
            kids = list(cursor.get_children())
            if not kids:
                return cursor
            cursor = kids[0]
    except Exception:
        pass
    return cursor


def _is_operator_ref(cursor):
    """True for an implicit reference to `operator()`."""
    try:
        c = _unwrap_unexposed(cursor)
        if c.kind != _CK.DECL_REF_EXPR:
            return False
        return c.spelling == "operator()"
    except Exception:
        return False


def _ctor_name(cursor):
    """The class name a constructor call constructs.

    R256: the class is the one the *constructor* belongs to, and the two
    are not always the same name.  The type of an object written with a
    typedef (`typedef struct _twoIntsStruct {...} twoIntsStruct;`) is
    spelled after the typedef, and the type of an object of a template
    class is spelled with its template arguments (`Holder<int>`).  Neither
    is a class name: the class is `_twoIntsStruct` and `Holder`.

    The name has to be the class's, because that is the name the record
    and the destructor of the class go by - the TAC named the destructor
    `~_twoIntsStruct` and the record `_twoIntsStruct`, so a constructor
    called `twoIntsStruct` pointed at a function that does not exist.

    The class of the constructor is the semantic parent of the
    constructor the call resolves to, so that is where the name comes
    from.  When the call resolves to nothing - an implicit instantiation
    of a template of a library - the type spelling is the fallback, with
    the template arguments cut off.
    """
    try:
        ref = cursor.referenced
        if ref is not None:
            parent = ref.semantic_parent
            name = parent.spelling if parent is not None else ""
            if name:
                return name
    except Exception:
        pass
    try:
        t = cursor.type
        if t is not None:
            sp = t.spelling
            if sp:
                # R245: the type of an object written `struct P p` is
                # spelled "struct P", but the constructor is named after the
                # class - and the class is "P".  With the prefix the call
                # named a function that does not exist.
                for prefix in ("struct ", "class ", "union "):
                    if sp.startswith(prefix):
                        sp = sp[len(prefix):]
                # The template arguments are not part of the class name.
                cut = sp.find("<")
                if cut > 0:
                    sp = sp[:cut]
                return sp
    except Exception:
        pass
    return "?"


# Names bound by the functions that enclose the cursor being translated.
# A closure can only capture what those functions bind, so the stack is
# what turns "the free names of a lambda body" into "the captured names".
_FN_SCOPE = []


def _collect_bound_names(cursor, out, depth=0):
    """The names a function body binds: its parameters and its locals."""
    if depth > 64:
        return
    try:
        kids = cursor.get_children()
    except Exception:
        return
    for ch in kids:
        try:
            k = ch.kind
        except Exception:
            continue
        if k in (_CK.FUNCTION_DECL, _CK.CXX_METHOD, _CK.CONSTRUCTOR,
                 _CK.DESTRUCTOR, _CK.LAMBDA_EXPR):
            continue
        if k in (_CK.PARM_DECL, _CK.VAR_DECL):
            nm = ch.spelling
            if nm:
                out.add(nm)
            continue
        _collect_bound_names(ch, out, depth + 1)


def _collect_free_names(cursor, bound, out, depth=0):
    """The names an expression reads without binding them itself.

    `out` maps a name to the cursor that referenced it, so the caller
    can recover the declared type of a capture.
    """
    if depth > 64:
        return
    try:
        kids = cursor.get_children()
    except Exception:
        return
    for ch in kids:
        try:
            k = ch.kind
        except Exception:
            continue
        if k == _CK.DECL_REF_EXPR:
            nm = ch.spelling
            if nm and nm not in bound:
                out.setdefault(nm, ch)
            continue
        if k in (_CK.PARM_DECL, _CK.VAR_DECL):
            nm = ch.spelling
            if nm:
                bound.add(nm)
            continue
        if k in (_CK.FUNCTION_DECL, _CK.CXX_METHOD, _CK.CONSTRUCTOR,
                 _CK.DESTRUCTOR):
            continue
        if k == _CK.COMPOUND_STMT:
            # A nested block shadows only inside itself.
            _collect_free_names(ch, set(bound), out, depth + 1)
            continue
        _collect_free_names(ch, bound, out, depth + 1)


def _lambda_captures(body_cursor, param_names):
    """The enclosing variables a lambda body reads.

    libclang does not expose a closure's capture list, so the free names
    of the body are intersected with the names the enclosing functions
    bind: those are exactly the locals a closure can capture.
    """
    if body_cursor is None:
        return []
    free = {}
    _collect_free_names(body_cursor, set(param_names), free)
    bound = set()
    for scope in _FN_SCOPE:
        bound |= scope
    caps = []
    for nm in sorted(free):
        if nm not in bound:
            continue
        caps.append({"name": nm, "type": _ref_type(free[nm])})
    return caps


def _lambda_return_type(body_cursor):
    """The type a lambda body returns, or None when it does not say."""
    if body_cursor is None:
        return None
    try:
        for ch in body_cursor.get_children():
            if ch.kind != _CK.RETURN_STMT:
                continue
            for sub in ch.get_children():
                return encode_type(sub.type)
    except Exception:
        pass
    return None


def _ref_type(cursor):
    """The type of the declaration a reference points at."""
    try:
        ref = cursor.referenced
        if ref is not None:
            return encode_type(ref.type)
    except Exception:
        pass
    try:
        return encode_type(cursor.type)
    except Exception:
        return {"t": "unknown"}


def _literal_text(cursor):
    try:
        toks = list(cursor.get_tokens())
        if toks:
            return toks[0].spelling
    except Exception:
        pass
    return None


_TYPE_TRAIT_TOKENS = ("sizeof", "alignof", "_Alignof", "__alignof__")

# Sizes of the built-in type names, used when `sizeof(T)` spells the
# type in its tokens instead of exposing it as a child cursor.
_BUILTIN_TYPE_SIZES = {
    "char": 1, "signed char": 1, "unsigned char": 1,
    "short": 2, "short int": 2, "signed short": 2, "signed short int": 2,
    "unsigned short": 2, "unsigned short int": 2,
    "int": 4, "signed": 4, "signed int": 4,
    "unsigned": 4, "unsigned int": 4,
    "long": 8, "long int": 8, "signed long": 8, "signed long int": 8,
    "unsigned long": 8, "unsigned long int": 8,
    "long long": 8, "long long int": 8,
    "unsigned long long": 8, "unsigned long long int": 8,
    "float": 4, "double": 8, "long double": 16,
    "_Bool": 1, "bool": 1, "void": 0,
    "size_t": 8, "wchar_t": 4, "char16_t": 2, "char32_t": 4,
    "int8_t": 1, "int16_t": 2, "int32_t": 4, "int64_t": 8,
    "uint8_t": 1, "uint16_t": 2, "uint32_t": 4, "uint64_t": 8,
}


def _sizeof_size(cursor):
    """The size `sizeof(...)` denotes, in bytes.

    `sizeof(expr)` exposes the operand as a child cursor, and
    `sizeof(struct Foo)` exposes a type reference — both carry the
    type whose size is wanted.  `sizeof(int)` has no child at all:
    the type is only spelled in the tokens, so the built-in sizes are
    consulted for that case.
    """
    try:
        for ch in cursor.get_children():
            t = ch.type
            if t is not None:
                s = t.get_size()
                if s and s > 0:
                    return s
    except Exception:
        pass
    try:
        toks = [t.spelling for t in cursor.get_tokens()]
    except Exception:
        return 0
    if "(" not in toks or ")" not in toks:
        return 0
    open_idx = toks.index("(")
    close_idx = len(toks) - 1 - toks[::-1].index(")")
    inner = " ".join(toks[open_idx + 1:close_idx]).strip()
    return _BUILTIN_TYPE_SIZES.get(inner, 0)


def _is_type_trait(cursor, toks):
    """True for `sizeof` / `alignof` expressions.

    The kind and the spelling have to agree, and neither of them is
    enough on its own.

    The kind alone is not enough: this libclang reports `noexcept` under
    the very same kind as `sizeof`, and the two mean different things.

    The spelling alone is not enough either.  The value of a `sizeof` is
    a `size_t`, so the compiler wraps it in a conversion to `size_t`, and
    that wrapper starts with the same word as the `sizeof` it wraps.
    Taking the wrapper for the type-trait itself swallowed the whole
    expression: the size that reached the TAC was the size of the
    *conversion* - `sizeof(size_t)` - instead of the size of the operand.
    `fgets(buf, sizeof(*buf), stdin)` wrote the size of a `size_t` into
    the TAC, which is half of the buffer.

    So the cursor has to be the type-trait expression itself, and say so.
    """
    try:
        if cursor.kind.value != _KIND_TYPE_TRAIT:
            return False
    except Exception:
        # The kind could not be read, so the spelling has to decide.
        try:
            first = toks.first_token(cursor)
            return first is not None and first in _TYPE_TRAIT_TOKENS
        except Exception:
            return False
    try:
        first = toks.first_token(cursor)
        if first is not None:
            return first in _TYPE_TRAIT_TOKENS
    except Exception:
        pass
    return True


# --------------------------------------------------------------------------
# expression translation
# --------------------------------------------------------------------------

def _value_child(kids):
    """The operand of a cast, ignoring the type reference.

    A cast cursor in this binding carries **two** children: the type
    reference that names the target type and the value that is
    converted.  `(int64_t *)malloc(...)` looks like

        CSTYLE_CAST_EXPR
          TYPE_REF 'int64_t'
          CALL_EXPR 'malloc'

    Taking the first child therefore translated the *type* instead of
    the value, and the whole call was dropped from the TAC — which
    silently removed the allocation from every `p = (T *)malloc(n)`
    statement.  The type reference is not a value, so the operand is
    the first child that is not one.

    A cast to a **function pointer** type carries one more thing: the
    parameters of the function prototype, as declarations.  `SIG_DFL` is
    `((__sighandler_t)0)` with `__sighandler_t` a pointer to
    `void(int)`, and libclang reports the prototype's parameter as a
    child of the cast.  Taking the first child therefore translated a
    *parameter declaration* as if it were the value - the operand came
    out as an unhandled expression, and the cast lost its value.

    A declaration is not a value, so the operand is the first child
    that is an expression.
    """
    if not kids:
        return None
    for ch in kids:
        try:
            if ch.kind == _CK.TYPE_REF:
                continue
        except Exception:
            pass
        if not _is_expression(ch):
            continue
        return ch
    # Every child was a declaration: the last one is the best guess.
    return kids[-1]


def _operand_is_polymorphic(cursor):
    """True when the operand of a `typeid` is evaluated.

    C++ evaluates the operand of `typeid(x)` only when the type of `x` is
    polymorphic - a class with a virtual function.  For every other type
    the operand is unevaluated, so reading it would put a call into the
    TAC that never runs at runtime.

    The same rule governs `sizeof`, whose operand is never evaluated at
    all - which is why the operand of a `sizeof` is not translated
    either.
    """
    try:
        t = cursor.type
        if t is None or t.kind not in (_TK.CLASS, _TK.STRUCT, _TK.UNION):
            return False
        decl = t.declaration
        if decl is None:
            return False
        for ch in decl.get_children():
            try:
                if ch.kind == _CK.CXX_METHOD and ch.is_virtual_method():
                    return True
            except Exception:
                continue
    except Exception:
        return False
    return False


def _type_spelling(cursor):
    """The spelling of a cursor's type, or the empty string."""
    try:
        t = cursor.type
        return t.spelling if t is not None else ""
    except Exception:
        return ""


def _is_default_assoc(cursor):
    """True for the `default:` association of a `_Generic` selection.

    libclang does not name the default association with a cursor kind of
    its own; it is the one whose written type is the keyword `default`.
    """
    try:
        if cursor.spelling == "default":
            return True
    except Exception:
        pass
    try:
        return cursor.type.spelling == "default"
    except Exception:
        return False


def _synthesised_unary_op(kids):
    """The operator of a unary expression that has no token in the source.

    A synthesised dereference (``*__begin``, the implicit read of a
    range-based for loop) is a real memory read and has to stay one.
    Every other synthesised unary operator is only a conversion, and the
    TAC cannot express it; the caller then lowers it to its operand.
    """
    if not kids:
        return ""
    try:
        kind = kids[0].type.kind
    except Exception:
        return ""
    for name in ("POINTER", "CONSTANTARRAY", "INCOMPLETEARRAY",
                 "VARIABLEARRAY"):
        value = getattr(ci.TypeKind, name, None)
        if value is not None and kind == value:
            return "*"
    return ""


# The statements that branch.  A statement expression is lowered in the
# middle of an expression, and the TAC cannot carry a branch out of one:
# the rest of the expression would only be evaluated on the path that
# reaches the join.
_BRANCHING_STMTS = ("If", "While", "For", "RangeFor", "Switch", "Try",
                    "Break", "Continue", "Return", "Goto")


def _branches(stmt, depth=0):
    """True when the lowered statement branches."""
    if not isinstance(stmt, dict) or depth > 32:
        return False
    if stmt.get("k") in _BRANCHING_STMTS:
        return True
    for value in stmt.values():
        if isinstance(value, dict):
            if _branches(value, depth + 1):
                return True
        elif isinstance(value, list):
            for item in value:
                if _branches(item, depth + 1):
                    return True
    return False


def translate_expr(cursor, toks):
    k = cursor.kind
    try:
        if k == _CK.INTEGER_LITERAL:
            return node("IntLit", cursor, value=_literal_text(cursor) or "0")
        if k == _CK.FLOATING_LITERAL:
            return node("FloatLit", cursor, value=_literal_text(cursor) or "0")
        if k in (_CK.STRING_LITERAL, _CK.OBJC_STRING_LITERAL):
            return node("StrLit", cursor, value=_literal_text(cursor) or '""')
        if k == _CK.CHARACTER_LITERAL:
            return node("CharLit", cursor, value=_literal_text(cursor) or "0")
        if k == _CK.CXX_BOOL_LITERAL_EXPR:
            return node("BoolLit", cursor, value=_literal_text(cursor) or "false")
        if k in (_CK.CXX_NULL_PTR_LITERAL_EXPR, _CK.GNU_NULL_EXPR):
            return node("IntLit", cursor, value="0")

        if k == _CK.PAREN_EXPR:
            # `(expr)` is a grouping, not a value: the operand keeps its
            # identity.  This is the most common wrapper in real code —
            # without it every parenthesised expression was dropped.
            kids = list(cursor.get_children())
            if not kids:
                return node("Unknown", cursor, ckind=kind_name(cursor),
                            text=cursor_text(cursor))
            return translate_expr(kids[0], toks)

        # ------------------------------------------------------------------
        # R618: the expression kinds the sidecar used to drop.
        #
        # Every construct below is defined by the C/C++ standards.  The
        # sidecar had no case for them, so the node came out as
        # `Unknown`, the translator reported "unhandled expression", and
        # the whole construct disappeared from the TAC without a trace.
        # The coverage matrix (R618FeatureMatrix) is what made them
        # visible.
        # ------------------------------------------------------------------

        if k == _CK.NAMESPACE_REF:
            # A namespace used as a value (`std::` inside a qualified
            # name).  A namespace has no runtime value.
            return node("IntLit", cursor, value="0")

        if k == _CK.TEMPLATE_REF:
            # A template name used as a value.
            return node("Ref", cursor, name=cursor.spelling, refKind="func",
                        type=encode_type(cursor.type))

        if k in (_CK.UNEXPOSED_ATTR, _CK.ALIGNED_ATTR):
            # An attribute — `[[maybe_unused]]`, `_Alignas(16)` — has no
            # runtime value.  The operand, when there is one, is kept so
            # that the declaration still knows its type.
            for ch in cursor.get_children():
                if ch.kind != _CK.TYPE_REF:
                    return translate_expr(ch, toks)
            return node("IntLit", cursor, value="0")

        if k == _CK.IMAGINARY_LITERAL:
            # The imaginary part of a complex literal (`1.0i`).  The TAC
            # has no complex type, so the literal contributes nothing.
            return node("FloatLit", cursor, value="0")

        if k == _CK.CXX_THROW_EXPR:
            # R235: `throw x` keeps its operand.  The exception leaves the
            # function on an unwind edge, so the expression itself has no
            # value -- but the operand is evaluated, and its side effects
            # and its taint matter, so the operand is handed on instead of
            # being dropped on the floor.
            operand = None
            for ch in cursor.get_children():
                if ch.kind != _CK.TYPE_REF:
                    operand = translate_expr(ch, toks)
                    break
            return node("Throw", cursor, expr=operand)

        if k == _CK.DECL_STMT:
            # A declaration used where a value is expected: the
            # initialiser of an `if (int v = ...; )` or of a `for`.  The
            # initialiser is the value of the declaration.
            for ch in cursor.get_children():
                if ch.kind != _CK.VAR_DECL:
                    continue
                for sub in ch.get_children():
                    if sub.kind == _CK.TYPE_REF:
                        continue
                    return translate_expr(sub, toks)
            return node("IntLit", cursor, value="0")

        if k == _CK.COMPOUND_STMT:
            # A compound statement used as an expression — the condition
            # of an `if consteval { ... }`.  The value of the block is
            # the value of its last expression statement.
            last = None
            for ch in cursor.get_children():
                if ch.kind in (_CK.COMPOUND_STMT, _CK.DECL_STMT):
                    continue
                last = ch
            if last is not None and last.kind == _CK.EXPR_STMT:
                sub = list(last.get_children())
                if sub:
                    return translate_expr(sub[0], toks)
            return node("IntLit", cursor, value="0")

        if getattr(k, "value", None) == _KIND_STMT_EXPR:
            # A GNU statement expression: `({ ... })`.  Its value is the
            # value of the last expression statement of the block, and
            # the statements before it have to be lowered as well - they
            # may declare the variables that value reads, and the
            # expression statements before the last one still have their
            # side effects.  The block is a scope of its own, but the
            # TAC has no notion of one inside an expression, so the
            # statements are handed over as they are and the Java side
            # lowers them in order.
            stmts = []
            value = None
            control = False
            for ch in cursor.get_children():
                if ch.kind != _CK.COMPOUND_STMT:
                    continue
                block = translate_stmt(ch, toks)
                children = block.get("children") or []
                for index, st in enumerate(children):
                    if st.get("k") == "ExprStmt" and index == len(children) - 1:
                        # The value of the whole expression.
                        value = st.get("expr")
                        continue
                    if _branches(st):
                        # A block that branches cannot be lowered in the
                        # middle of an expression: the TAC would have to
                        # carry the branch out of it.
                        control = True
                    stmts.append(st)
            return node("StmtExpr", cursor, stmts=stmts, value=value,
                        control=control, type=encode_type(cursor.type))

        if k == _CK.GENERIC_SELECTION_EXPR:
            # `_Generic(ctrl, type: value, ..., default: value)`.  The
            # controlling expression is evaluated, and the association
            # whose type matches it is the value of the selection; the
            # `default` association is used when no type matches.
            kids = list(cursor.get_children())
            if not kids:
                return node("IntLit", cursor, value="0")
            ctrl = translate_expr(kids[0], toks)
            ctrl_type = _type_spelling(kids[0])
            chosen = None
            default = None
            i = 1
            while i + 1 < len(kids):
                assoc_type = kids[i]
                assoc_value = kids[i + 1]
                if default is None and _is_default_assoc(assoc_type):
                    default = assoc_value
                elif chosen is None and _type_spelling(assoc_type) == ctrl_type:
                    chosen = assoc_value
                i += 2
            if chosen is None:
                chosen = default
            if chosen is None:
                return ctrl
            return translate_expr(chosen, toks)

        if k == _CK.MEMBER_REF:
            # A bare member reference.  It appears as the designator of a
            # designated initialiser (`.x = 4`) and as the member of an
            # implicit `this` access.
            return node("Ref", cursor, name=cursor.spelling, refKind="field",
                        type=encode_type(cursor.type))

        if k == _CK.DECL_REF_EXPR:
            ref = cursor.referenced
            kind = "var"
            owner = ""
            if ref is not None:
                if ref.kind in (_CK.FUNCTION_DECL, _CK.CONSTRUCTOR,
                                _CK.DESTRUCTOR, _CK.FUNCTION_TEMPLATE,
                                _CK.CONVERSION_FUNCTION):
                    kind = "func"
                elif ref.kind == _CK.CXX_METHOD:
                    # R236: a method named by a plain identifier is a
                    # static member function - a non-static one has to
                    # be reached through an object.  It names the
                    # method, so the call reaches the method's body.
                    kind = "staticMethod"
                    owner = _class_of(ref)
                elif ref.kind == _CK.ENUM_CONSTANT_DECL:
                    kind = "enum"
                elif ref.kind == _CK.FIELD_DECL:
                    kind = "field"
                else:
                    # R236: a static data member is declared as a
                    # variable.  Written plain (`total` inside the
                    # class) or qualified (`C::total` outside it), it
                    # names one global of the class, not a local of the
                    # function that mentions it.
                    owner = _class_of(ref)
                    if owner:
                        kind = "staticField"
            return node("Ref", cursor, name=cursor.spelling, refKind=kind,
                        owner=owner, type=encode_type(cursor.type))

        if k == _CK.MEMBER_REF_EXPR:
            kids = list(cursor.get_children())
            base = None
            for ch in kids:
                if ch.kind != _CK.TYPE_REF:
                    base = translate_expr(ch, toks)
                    break
            owner, virtual, kind = _member_target(cursor)
            if base is None:
                # An implicit `this` reference (`value` written inside
                # a method) has no base: it is a member of the
                # enclosing class, not a member expression.  What it
                # names decides how it is lowered: a field of the
                # object, a method of the class, a static member of
                # the class.
                if kind == "field":
                    kind = "thisField"
                return node("Ref", cursor, name=cursor.spelling,
                            refKind=kind, owner=owner, isVirtual=virtual,
                            type=encode_type(cursor.type))
            op = toks.operator_token(cursor)
            arrow = (op == "->")
            return node("Member", cursor, base=base, name=cursor.spelling,
                        arrow=arrow, owner=owner, isVirtual=virtual,
                        type=encode_type(cursor.type))

        if k == _CK.CALL_EXPR:
            kids = list(cursor.get_children())
            callee = None
            args = []
            obj = None
            operator_call = False
            # A closure call (`lam(1)`) exposes the closure object as the
            # first child and the implicit `operator()` as the second one;
            # both start at the call's own offset.
            if len(kids) >= 2 and _is_operator_ref(kids[1]):
                obj = translate_expr(kids[0], toks)
                operator_call = True
                rest = kids[2:]
            # A C++ constructor call has no callee child — the "callee"
            # is the object being constructed, so the children are all
            # arguments.  The callee of an ordinary call starts at the
            # same source offset as the call itself; a constructor
            # call's first argument starts later.
            elif kids and _starts_at(kids[0], cursor):
                callee = translate_expr(kids[0], toks)
                rest = kids[1:]
            else:
                rest = kids
            for ch in rest:
                args.append(translate_expr(ch, toks))
            # R245: the arguments the source left out are the declared
            # defaults.  The compiler inserts a value for each of them, and
            # libclang exposes that value as an unexposed expression without
            # an extent - it is not in the AST at the call site.  The
            # declaration does carry it, so the default is taken from there.
            args = _fill_default_arguments(cursor, rest, args, toks)
            ctor = callee is None and not operator_call
            return node("Call", cursor, callee=callee, args=args, obj=obj,
                        ctor=ctor, operatorCall=operator_call,
                        ctorName=_ctor_name(cursor) if ctor else None,
                        type=encode_type(cursor.type))

        if k == _CK.BINARY_OPERATOR:
            kids = list(cursor.get_children())
            lhs = translate_expr(kids[0], toks) if len(kids) > 0 else None
            rhs = translate_expr(kids[1], toks) if len(kids) > 1 else None
            excluded = []
            for ch in kids[:2]:
                try:
                    excluded.append(ch.extent)
                except Exception:
                    pass
            op = toks.operator_token(cursor, excluded)
            return node("Bin", cursor, op=op, lhs=lhs, rhs=rhs,
                        type=encode_type(cursor.type))

        if k == _CK.UNARY_OPERATOR:
            kids = list(cursor.get_children())
            operand = translate_expr(kids[0], toks) if kids else None
            excluded = []
            if kids:
                try:
                    excluded.append(kids[0].extent)
                except Exception:
                    pass
            op = toks.operator_token(cursor, excluded)
            synth = False
            if not op:
                # R618: the compiler synthesises unary operators that have
                # no spelling of their own: the implicit dereference of a
                # range-based for loop (`*__begin`) and the conversion of
                # an imaginary literal to a complex type.  The first one
                # is a real memory read and has to stay one; the second
                # one is only a conversion, which the TAC cannot express.
                op = _synthesised_unary_op(kids)
                synth = True
            prefix = True
            try:
                if kids and kids[0].extent.start.offset > cursor.extent.start.offset:
                    prefix = True
                else:
                    prefix = False
            except Exception:
                pass
            return node("Un", cursor, op=op, operand=operand, prefix=prefix,
                        synth=synth, type=encode_type(cursor.type))

        if k == _CK.COMPOUND_ASSIGNMENT_OPERATOR:
            kids = list(cursor.get_children())
            lhs = translate_expr(kids[0], toks) if len(kids) > 0 else None
            rhs = translate_expr(kids[1], toks) if len(kids) > 1 else None
            excluded = []
            for ch in kids[:2]:
                try:
                    excluded.append(ch.extent)
                except Exception:
                    pass
            op = toks.operator_token(cursor, excluded)
            return node("CompoundAssign", cursor, op=op, lhs=lhs, rhs=rhs,
                        type=encode_type(cursor.type))

        if k == _CK.CONDITIONAL_OPERATOR:
            kids = list(cursor.get_children())
            return node("Cond", cursor,
                        cond=translate_expr(kids[0], toks) if len(kids) > 0 else None,
                        then=translate_expr(kids[1], toks) if len(kids) > 1 else None,
                        els=translate_expr(kids[2], toks) if len(kids) > 2 else None,
                        type=encode_type(cursor.type))

        if k == _CK.ARRAY_SUBSCRIPT_EXPR:
            kids = list(cursor.get_children())
            return node("Index", cursor,
                        base=translate_expr(kids[0], toks) if len(kids) > 0 else None,
                        index=translate_expr(kids[1], toks) if len(kids) > 1 else None,
                        type=encode_type(cursor.type))

        if k == _CK.CSTYLE_CAST_EXPR or k == _CK.CXX_STATIC_CAST_EXPR \
                or k == _CK.CXX_CONST_CAST_EXPR \
                or k == _CK.CXX_REINTERPRET_CAST_EXPR \
                or k == _CK.CXX_DYNAMIC_CAST_EXPR \
                or k == _CK.CXX_FUNCTIONAL_CAST_EXPR:
            kids = list(cursor.get_children())
            sub = translate_expr(_value_child(kids), toks) if kids else None
            return node("Cast", cursor, cast="explicit", sub=sub,
                        type=encode_type(cursor.type))

        if k == _CK.INIT_LIST_EXPR:
            inits = [translate_expr(ch, toks) for ch in cursor.get_children()]
            # R245: the list carries the type of the thing it initialises.
            # Without it the translator cannot tell an aggregate list from a
            # list of scalars, and it kept only the last element of the
            # list - so the members of the initialised aggregate never got
            # their own value.
            return node("InitList", cursor, inits=inits,
                        type=encode_type(cursor.type))

        if k == _CK.COMPOUND_LITERAL_EXPR:
            kids = list(cursor.get_children())
            # The children are the written type and the initialiser list;
            # the type reference is not a value.
            value = None
            for ch in kids:
                if ch.kind == _CK.TYPE_REF:
                    continue
                value = translate_expr(ch, toks)
                break
            return node("CompoundLit", cursor, type=encode_type(cursor.type),
                        init=value)

        if k == _CK.CXX_NEW_EXPR:
            args = [translate_expr(ch, toks) for ch in cursor.get_children()
                    if ch.kind != _CK.TYPE_REF]
            return node("New", cursor, type=encode_type(cursor.type), args=args)

        if k == _CK.CXX_DELETE_EXPR:
            kids = list(cursor.get_children())
            operand = translate_expr(kids[0], toks) if kids else None
            is_array = False
            try:
                is_array = kids[0].type.kind in _ARRAY_KINDS if kids else False
            except Exception:
                is_array = False
            return node("Delete", cursor, operand=operand, isArray=is_array)

        if k == _CK.CXX_THIS_EXPR:
            # R236: `this` carries the type of the object it points
            # at, so the lowering can give it the class's own layout
            # instead of a string.
            return node("This", cursor, type=encode_type(cursor.type))

        if k == _CK.TYPE_REF:
            return node("TypeRef", cursor, name=cursor.spelling,
                        type=encode_type(cursor.type))

        if k == _CK.LAMBDA_EXPR:
            params = []
            body = None
            body_cursor = None
            for ch in cursor.get_children():
                if ch.kind == _CK.PARM_DECL:
                    params.append(translate_decl(ch, toks))
                elif ch.kind == _CK.COMPOUND_STMT:
                    body_cursor = ch
                    body = translate_stmt(ch, toks)
            param_names = [p.get("name", "") for p in params]
            captures = _lambda_captures(body_cursor, param_names)
            return node("Lambda", cursor, captures=captures, params=params,
                        body=body, retType=_lambda_return_type(body_cursor))

        if k == _CK.SIZE_OF_PACK_EXPR:
            # R256: `sizeof...(args)` is the number of arguments in the
            # pack.  That number belongs to the instantiation, not to the
            # template pattern that is analysed here, so the value is not
            # computable - it is an opaque value.  The same shape the CDT
            # backend gives it.
            return node("PackSize", cursor, type=encode_type(cursor.type))

        if k == _CK.CXX_TYPEID_EXPR:
            # R256: `typeid(x)` is the type information of the operand's
            # type.  The TAC has no object for it, so the expression
            # becomes a constant that names it - the same shape the CDT
            # backend gives it.
            #
            # The operand is read only when the type of the operand is
            # polymorphic: C++ leaves the operand of a `typeid` unevaluated
            # otherwise, and translating it would put calls into the TAC
            # that never run at runtime.
            kids = list(cursor.get_children())
            operand = None
            if kids and _operand_is_polymorphic(kids[0]):
                operand = translate_expr(kids[0], toks)
            return node("TypeId", cursor, operand=operand,
                        type=encode_type(cursor.type))

        if _is_type_trait(cursor, toks):
            return node("SizeOf", cursor, value=_sizeof_size(cursor),
                        type=encode_type(cursor.type))

        if k == _CK.CXX_UNARY_EXPR:
            # R618: `noexcept(expr)`.  This libclang reports it under the
            # same cursor kind as `sizeof` (136), so the type-trait
            # branch above has already claimed the `sizeof` / `alignof`
            # spellings; what is left here is the `noexcept` operator.
            # The operand is evaluated — its side effects and its taint
            # matter — but the TAC has no notion of throwing, so the
            # answer is a constant.
            for ch in cursor.get_children():
                if ch.kind != _CK.TYPE_REF:
                    translate_expr(ch, toks)
            return node("IntLit", cursor, value="1")

        if k == _CK.REQUIRES_EXPR:
            # R618: a requires-expression (`requires { a + a; }`) states a
            # constraint.  The compiler has already checked it - the
            # translation unit compiled - and the TAC has no notion of
            # constraints, so the expression is answered with "true".
            # The body of the requirement is *not* executed, so it is not
            # translated either.
            return node("Requires", cursor, value="1")

        if k == _CK.UNEXPOSED_EXPR:
            kids = list(cursor.get_children())
            if not kids:
                # R618: a compiler-inserted value - the default argument
                # of a call - reaches libclang as an unexposed expression
                # without children.  It is not a construct the translator
                # failed on: the compiler put it there, and its value is
                # simply not exposed.
                return node("Implicit", cursor, ckind=kind_name(cursor),
                            text=cursor_text(cursor))
            if _is_fold(cursor, toks):
                # R251: a fold expression - `(args + ... + 0)` - has no
                # cursor kind of its own; libclang hands it over as an
                # unexposed wrapper.  Read as a binary operator it became
                # the *opening parenthesis* of the fold, so the whole
                # expression was dropped without a word.
                return _translate_fold(cursor, kids, toks)
            designated = _designated_init(cursor, kids, toks)
            if designated is not None:
                return designated
            if len(kids) == 2 and _is_expression(kids[0]) and _is_expression(kids[1]):
                # R618: a binary operator libclang does not model itself
                # — the C++20 three-way comparison `a <=> b` — arrives as
                # an unexposed wrapper with the two operands as its
                # children.  Before this case the wrapper was unwrapped
                # to its first child and the right-hand side was lost.
                excluded = []
                for ch in kids:
                    try:
                        excluded.append(ch.extent)
                    except Exception:
                        pass
                op = toks.operator_token(cursor, excluded)
                return node("Bin", cursor, op=op,
                            lhs=translate_expr(kids[0], toks),
                            rhs=translate_expr(kids[1], toks),
                            type=encode_type(cursor.type))
            value = _value_child(kids)
            sub = translate_expr(value, toks)
            # A conversion is an unexposed wrapper whose type differs from
            # the operand's type.  This libclang build does not emit
            # implicit-cast cursors, so the type change is the only signal.
            if _type_key(cursor.type) != _type_key(value.type):
                name = cast_name(cursor, kids)
                if name == "implicit":
                    # An implicit conversion changes the *type* of the
                    # operand, not its value: the operand keeps its
                    # identity.  The CDT backend never emits a cast for
                    # an implicit conversion either, and the downstream
                    # checkers are written against that shape — a
                    # `free(data)` whose argument was wrapped in a cast
                    # would no longer be recognised as freeing `data`.
                    if isinstance(sub, dict):
                        # R236: the conversion changes the type the
                        # operand is *used* at, not the type it *has*.
                        # The operand's own type is kept in `srcType`,
                        # so a `new Derived()` that is converted to a
                        # `Base *` still says that it allocates a
                        # Derived - before this the conversion
                        # overwrote the operand's type and the object
                        # was allocated with the base's layout.
                        if "type" in sub:
                            sub["srcType"] = sub["type"]
                        sub["type"] = encode_type(cursor.type)
                    return sub
                return node("Cast", cursor, cast=name, sub=sub,
                            type=encode_type(cursor.type))
            return sub

    except Exception as exc:
        _dbg(exc)
        return node("Unknown", cursor, note=type(exc).__name__, ckind=kind_name(cursor), text=cursor_text(cursor))

    return node("Unknown", cursor, ckind=kind_name(cursor), text=cursor_text(cursor))


def _is_fold(cursor, toks):
    """True when the cursor is a C++17 fold expression.

    libclang has no cursor kind for a fold, so the fold arrives as an
    unexposed wrapper.  The ellipsis is what gives it away: it is the one
    token a fold expression has and no other expression has.
    """
    try:
        for tok in toks.in_extent(cursor):
            if tok[2] == "...":
                return True
    except Exception:
        pass
    return False


def _fold_operator(cursor, toks):
    """The operator of a fold expression, recovered from the token stream.

    The operator sits next to the ellipsis: the token before it, or - for
    the left fold form `(... op pack)` - the token after it.
    """
    tokens = toks.in_extent(cursor)
    index = -1
    for i, tok in enumerate(tokens):
        if tok[2] == "...":
            index = i
            break
    if index < 0:
        return None
    brackets = ("(", ")", "[", "]", "{", "}")

    def operator_at(i):
        spelling, kind = tokens[i][2], tokens[i][3]
        if kind != "PUNCTUATION" or spelling in brackets:
            return None
        return spelling

    for i in range(index - 1, -1, -1):
        op = operator_at(i)
        if op is not None:
            return op
    for i in range(index + 1, len(tokens)):
        op = operator_at(i)
        if op is not None:
            return op
    return None


def _translate_fold(cursor, kids, toks):
    """Translate a fold expression - `(args + ... + 0)`.

    The operands are the children of the wrapper libclang hands over.  The
    fold itself is kept as a node of its own: the value of a fold depends
    on how many arguments the pack holds, so it belongs to the
    instantiation and not to the pattern that is being analysed.
    """
    operands = [translate_expr(k, toks) for k in kids]
    return node("Fold", cursor, op=_fold_operator(cursor, toks),
                operands=operands, type=encode_type(cursor.type))


def _designated_init(cursor, kids, toks):
    """Recognise a designated initialiser and return its node.

    A designated initialiser (`{.x = 4}`, `{[1] = 10}`) arrives as an
    unexposed wrapper whose type is ``void`` and which holds two children:
    the designator and the value.  The wrapper looks like an implicit
    conversion, so without this test the value was dropped and only the
    designator survived.
    """
    if len(kids) < 2:
        return None
    try:
        if _type_key(cursor.type) != "void":
            return None
    except Exception:
        return None
    designator = kids[0]
    value = kids[1]
    try:
        dkind = designator.kind
    except Exception:
        return None
    # A field designator names a member; an array designator is a literal
    # index.  Anything else is not a designated initialiser.
    is_field = dkind == _CK.MEMBER_REF
    is_index = dkind == _CK.INTEGER_LITERAL
    if not (is_field or is_index):
        return None
    dnode = translate_expr(designator, toks)
    vnode = translate_expr(value, toks)
    if dnode is None or vnode is None:
        return None
    return node("Designated", cursor, designator=dnode, value=vnode,
                type=encode_type(cursor.type))


def _is_implicit_placeholder(cursor):
    """True for the value the compiler inserted for an omitted argument.

    The value the compiler puts in for an argument the source left out has
    no source extent at all - it does not exist in the text - and libclang
    reports it as an unexposed expression without children.
    """
    try:
        if cursor.kind != _CK.UNEXPOSED_EXPR:
            return False
        # `get_children` hands out a generator, so it has to be consumed
        # before it can be asked whether it is empty.
        if list(cursor.get_children()):
            return False
        ext = cursor.extent
        return ext.start.offset == 0 and ext.end.offset == 0
    except Exception:
        return False


def _default_argument(param):
    """The default argument of a parameter, or ``None``.

    A parameter that has a default carries the expression that computes it
    as its child.  A parameter whose type is a function pointer carries the
    parameters of that pointer instead - those are not a default argument.
    """
    try:
        for ch in param.get_children():
            if ch.kind == _CK.PARM_DECL:
                continue
            if _is_expression(ch):
                return ch
    except Exception:
        pass
    return None


def _names_parameter(cursor):
    """True when the expression names one of the parameters of the call.

    C++ forbids a default argument from naming a parameter - the compiler
    rejects such a program - so this is a guard, not a normal case.  It
    matters because such a default would live in the callee's frame, and
    moving it to the call site would be meaningless.
    """
    try:
        stack = [cursor]
        while stack:
            cur = stack.pop()
            try:
                if cur.kind == _CK.DECL_REF_EXPR:
                    ref = cur.referenced
                    if ref is not None and ref.kind == _CK.PARM_DECL:
                        return True
                for ch in cur.get_children():
                    stack.append(ch)
            except Exception:
                pass
    except Exception:
        pass
    return False


def _fill_default_arguments(cursor, rest, args, toks):
    """Put the declared default arguments back into a call's argument list.

    The compiler inserts a value for every argument the source left out, so
    the call always has as many arguments as the declaration has parameters.
    The inserted value is not in the AST at the call site, but the
    declaration carries it, so the default is taken from there.
    """
    try:
        ref = cursor.referenced
    except Exception:
        return args
    if ref is None:
        return args
    try:
        params = [ch for ch in ref.get_children() if ch.kind == _CK.PARM_DECL]
    except Exception:
        return args
    if not params:
        return args
    # The arguments the compiler inserted are the trailing ones.
    inserted = 0
    while inserted < len(rest) and \
            _is_implicit_placeholder(rest[len(rest) - 1 - inserted]):
        inserted += 1
    if inserted == 0:
        return args
    written = len(rest) - inserted
    # Every argument the source left out has to be a parameter with a
    # default; if the counts do not line up the call is not the shape this
    # assumes, and it is left as it is.
    if len(params) - written != inserted:
        return args
    filled = list(args[:written])
    for i in range(written, len(params)):
        default = _default_argument(params[i])
        if default is None or _names_parameter(default):
            # No default, or a default that lives in the callee's frame:
            # the compiler-inserted value stays.
            filled.append(args[i])
            continue
        filled.append(translate_expr(default, toks))
    return filled


def cast_name(cursor, kids):
    """Name an implicit cast by what it does.

    The binding does not expose `clang_getCursorCastKind`, so the kind is
    derived from the types: an array that becomes a pointer is the array
    decay, a function that becomes a pointer is the function decay, and
    anything else is an lvalue-to-rvalue conversion (transparent for the
    TAC).
    """
    try:
        sub = _value_child(kids)
        if sub is None:
            return "implicit"
        st = sub.type
        tt = cursor.type
        if st is None or tt is None:
            return "implicit"
        if st.kind in _ARRAY_KINDS and tt.kind == _TK.POINTER:
            return "arr2ptr"
        if st.kind in (_TK.FUNCTIONPROTO, _TK.FUNCTIONNOPROTO) \
                and tt.kind == _TK.POINTER:
            return "fn2ptr"
        return "implicit"
    except Exception:
        return "implicit"


# --------------------------------------------------------------------------
# statement translation
# --------------------------------------------------------------------------

_FALLBACK_EXPR_KINDS = None


def _is_expression(cursor):
    """True when the cursor is an expression rather than a statement.

    libclang does not wrap expression statements in a node of their own:
    `x++;` appears directly as a child of the enclosing compound
    statement.  The binding exposes `clang_isExpression`; the fallback
    set covers libclang builds that do not.
    """
    try:
        return bool(cursor.kind.is_expression())
    except Exception:
        pass
    global _FALLBACK_EXPR_KINDS
    if _FALLBACK_EXPR_KINDS is None:
        names = ("INTEGER_LITERAL", "FLOATING_LITERAL", "STRING_LITERAL",
                 "CHARACTER_LITERAL", "CXX_BOOL_LITERAL_EXPR",
                 "CXX_NULL_PTR_LITERAL_EXPR", "GNU_NULL_EXPR",
                 "DECL_REF_EXPR", "MEMBER_REF_EXPR", "CALL_EXPR",
                 "BINARY_OPERATOR", "UNARY_OPERATOR",
                 "COMPOUND_ASSIGNMENT_OPERATOR", "CONDITIONAL_OPERATOR",
                 "ARRAY_SUBSCRIPT_EXPR", "CSTYLE_CAST_EXPR", "INIT_LIST_EXPR",
                 "COMPOUND_LITERAL_EXPR", "UNEXPOSED_EXPR", "TYPE_REF",
                 "CXX_NEW_EXPR", "CXX_DELETE_EXPR", "CXX_THIS_EXPR",
                 "LAMBDA_EXPR", "CXX_STATIC_CAST_EXPR", "CXX_CONST_CAST_EXPR",
                 "CXX_REINTERPRET_CAST_EXPR", "CXX_DYNAMIC_CAST_EXPR",
                 "CXX_FUNCTIONAL_CAST_EXPR", "PAREN_EXPR", "MEMBER_REF",
                 "OBJC_STRING_LITERAL", "OBJC_BOOL_LITERAL_EXPR")
        kinds = []
        for n in names:
            v = getattr(ci.CursorKind, n, None)
            if v is not None:
                kinds.append(v)
        _FALLBACK_EXPR_KINDS = frozenset(kinds)
    try:
        return cursor.kind in _FALLBACK_EXPR_KINDS
    except Exception:
        return False


def _as_stmt(cursor, toks):
    """Translate a child that may be a statement or a bare expression."""
    if cursor is None:
        return None
    if _is_expression(cursor):
        return node("ExprStmt", cursor, expr=translate_expr(cursor, toks))
    return translate_stmt(cursor, toks)


def _catch_clause(cursor, toks):
    """One catch clause of a try statement.

    The clause names the exception type it catches, the variable it binds
    to the exception object (`catch (int e)` binds `e`, `catch (...)`
    binds nothing) and the handler body.
    """
    exc_type = None
    var = ""
    body = None
    try:
        for ch in cursor.get_children():
            if ch.kind in (_CK.VAR_DECL, _CK.PARM_DECL):
                var = ch.spelling or ""
                try:
                    exc_type = encode_type(ch.type, set())
                except Exception:
                    exc_type = None
            elif ch.kind == _CK.COMPOUND_STMT and body is None:
                body = _as_stmt(ch, toks)
    except Exception:
        pass
    clause = {"var": var, "body": body}
    if exc_type is not None:
        clause["type"] = exc_type
    return clause


def _for_slots(cursor, kids, toks):
    """Split a for statement's children into (init, cond, inc).

    libclang reports the three clauses as unnamed children, so their
    positions are recovered from the two top-level `;` separators of the
    statement's extent.
    """
    body = None
    clauses = []
    for ch in kids:
        if ch.kind == _CK.COMPOUND_STMT:
            body = ch
        else:
            clauses.append(ch)

    excluded = []
    for ch in kids:
        # Only expression clauses are excluded: the extent of a DECL_STMT
        # covers its trailing `;`, and excluding it would swallow the
        # first separator.
        if not _is_expression(ch):
            continue
        try:
            ext = ch.extent
            excluded.append((ext.start.offset, ext.end.offset))
        except Exception:
            pass
    seps = []
    for (s, e, spelling, kind) in toks.in_extent(cursor):
        if spelling != ";":
            continue
        if any(s >= xs and e <= xe for (xs, xe) in excluded):
            continue
        seps.append(s)
    seps.sort()
    sep1 = seps[0] if len(seps) > 0 else None
    sep2 = seps[1] if len(seps) > 1 else None

    init = cond = inc = None
    for ch in clauses:
        try:
            off = ch.extent.start.offset
        except Exception:
            continue
        if sep1 is not None and off < sep1:
            slot = "init"
        elif sep2 is not None and off < sep2:
            slot = "cond"
        else:
            slot = "inc"
        if slot == "init":
            if init is None:
                if ch.kind == _CK.DECL_STMT:
                    init = translate_stmt(ch, toks)
                elif ch.kind == _CK.VAR_DECL:
                    init = node("DeclStmt", ch, decls=[translate_decl(ch, toks)])
                else:
                    init = translate_expr(ch, toks)
        elif slot == "cond":
            if cond is None:
                cond = translate_expr(ch, toks)
        else:
            if inc is None:
                inc = translate_expr(ch, toks)
    return init, cond, inc, body


def _init_cond_arms(kids, toks):
    """Split the children of an `if` or a `switch` into (init, cond, arms).

    R234: an `if` or a `switch` may carry an init statement (C++17
    `if (init; cond)`, C23 `if (init; cond)`), and libclang reports it
    as an extra child.  Taking the children by position then reads the
    init as the condition and the then branch as the else branch, so
    the two arms of the statement were reversed.

    The init is a declaration statement or an expression, the
    condition is an expression, and the arms are statements.  So:
      * a declaration statement child is the init;
      * with two expression children, the first is the init and the
        last is the condition;
      * everything that is neither is an arm.
    """
    init = None
    exprs = []
    arms = []
    for ch in kids:
        if ch.kind == _CK.DECL_STMT:
            if init is None:
                init = translate_stmt(ch, toks)
            continue
        if _is_expression(ch):
            exprs.append(ch)
            continue
        arms.append(ch)
    if len(exprs) == 1:
        cond = translate_expr(exprs[0], toks)
    elif len(exprs) >= 2:
        init = node("ExprStmt", exprs[0], expr=translate_expr(exprs[0], toks))
        cond = translate_expr(exprs[-1], toks)
    else:
        cond = None
    return init, cond, arms


def translate_stmt(cursor, toks):
    k = cursor.kind
    try:
        if k == _CK.COMPOUND_STMT:
            return node("Compound", cursor,
                        children=[_as_stmt(ch, toks)
                                  for ch in cursor.get_children()])

        if k == _CK.DECL_STMT:
            decls = [translate_decl(ch, toks) for ch in cursor.get_children()]
            return node("DeclStmt", cursor, decls=decls)

        if k == _CK.IF_STMT:
            kids = list(cursor.get_children())
            # R234: an `if` may carry an init statement (C++17
            # `if (init; cond)`, C23 `if (init; cond)`), and libclang
            # reports it as an extra child.  Taking the children by
            # position therefore read the init as the condition and the
            # then branch as the else branch -- the two arms were
            # reversed.  The children are selected by kind instead.
            init, cond, arms = _init_cond_arms(kids, toks)
            then = _as_stmt(arms[0], toks) if arms else None
            els = _as_stmt(arms[-1], toks) if len(arms) > 1 else None
            return node("If", cursor, init=init, cond=cond, then=then, els=els)

        if k == _CK.WHILE_STMT:
            kids = list(cursor.get_children())
            return node("While", cursor,
                        cond=translate_expr(kids[0], toks) if len(kids) > 0 else None,
                        body=_as_stmt(kids[1], toks) if len(kids) > 1 else None)

        if k == _CK.DO_STMT:
            kids = list(cursor.get_children())
            return node("Do", cursor,
                        body=_as_stmt(kids[0], toks) if len(kids) > 0 else None,
                        cond=translate_expr(kids[1], toks) if len(kids) > 1 else None)

        if k == _CK.FOR_STMT:
            kids = list(cursor.get_children())
            init, cond, inc, body = _for_slots(cursor, kids, toks)
            return node("For", cursor, init=init, cond=cond, inc=inc,
                        body=_as_stmt(body, toks) if body is not None else None)

        if k == _CK.CXX_FOR_RANGE_STMT:
            kids = list(cursor.get_children())
            var = None
            rng = None
            body = None
            for ch in kids:
                if ch.kind == _CK.VAR_DECL:
                    var = translate_decl(ch, toks)
                elif ch.kind == _CK.COMPOUND_STMT:
                    body = _as_stmt(ch, toks)
                else:
                    rng = translate_expr(ch, toks)
            return node("RangeFor", cursor, var=var, range=rng, body=body)

        if k == _CK.SWITCH_STMT:
            kids = list(cursor.get_children())
            # R234: a `switch` may carry an init statement too, and the
            # children cannot be taken by position for the same reason
            # as for an `if`.
            init, cond, arms = _init_cond_arms(kids, toks)
            body = _as_stmt(arms[0], toks) if arms else None
            return node("Switch", cursor, init=init, cond=cond, body=body)

        if k == _CK.CASE_STMT:
            kids = list(cursor.get_children())
            return node("Case", cursor,
                        value=translate_expr(kids[0], toks) if len(kids) > 0 else None,
                        body=_as_stmt(kids[1], toks) if len(kids) > 1 else None)

        if k == _CK.DEFAULT_STMT:
            kids = list(cursor.get_children())
            return node("Default", cursor,
                        body=_as_stmt(kids[0], toks) if len(kids) > 0 else None)

        if k == _CK.RETURN_STMT:
            kids = list(cursor.get_children())
            return node("Return", cursor,
                        expr=translate_expr(kids[0], toks) if kids else None)

        if k == _CK.BREAK_STMT:
            return node("Break", cursor)
        if k == _CK.CONTINUE_STMT:
            return node("Continue", cursor)

        if k == _CK.GOTO_STMT:
            # The target of a goto is a LABEL_REF *child*; the goto
            # statement cursor itself carries an empty spelling.  Using
            # the cursor's spelling therefore produced a goto to a
            # block that does not exist, and the block the label opens
            # was left with no predecessor — the code behind the label
            # became unreachable in the TAC.
            label = ""
            try:
                for ch in cursor.get_children():
                    if ch.kind == _CK.LABEL_REF:
                        label = ch.spelling
                        break
            except Exception:
                pass
            if not label:
                label = cursor.spelling
            return node("Goto", cursor, label=label)

        if k == _CK.LABEL_STMT:
            kids = list(cursor.get_children())
            return node("Label", cursor, label=cursor.spelling,
                        body=_as_stmt(kids[0], toks) if kids else None)

        if k == _CK.NULL_STMT:
            return node("NullStmt", cursor)

        if k == _CK.UNEXPOSED_STMT:
            # R618: an attributed statement — `[[fallthrough]];`,
            # `if (c) [[likely]] { ... }` — reaches libclang as an
            # "unexposed" statement that wraps the real one.  The sidecar
            # did not unwrap it, so the statement was reported as
            # unhandled and the whole construct was dropped from the TAC.
            kids = list(cursor.get_children())
            if len(kids) == 1:
                return _as_stmt(kids[0], toks)
            if kids:
                # R235: an unexposed wrapper with *several* children
                # carries code as well: the body of a coroutine arrives
                # as one such wrapper, holding the user's statements next
                # to the compiler's ramp.  The wrapper used to become an
                # empty statement, which erased the whole body of every
                # coroutine.
                return node("Compound", cursor,
                            children=[_as_stmt(ch, toks) for ch in kids])
            return node("NullStmt", cursor)

        if k == _CK.CXX_TRY_STMT:
            # R235: a try statement carries its body and its catch
            # clauses.  Before R235 the whole statement was replaced by
            # an *empty* compound: the try body and every catch handler
            # vanished from the TAC without a trace -- and without a
            # marker, so the coverage gate could not see the loss either.
            body = None
            catches = []
            for ch in cursor.get_children():
                if ch.kind == _CK.CXX_CATCH_STMT:
                    catches.append(_catch_clause(ch, toks))
                elif body is None and ch.kind == _CK.COMPOUND_STMT:
                    body = _as_stmt(ch, toks)
            return node("Try", cursor, body=body, catches=catches)

        if _is_expression(cursor):
            return node("ExprStmt", cursor, expr=translate_expr(cursor, toks))

    except Exception as exc:
        _dbg(exc)
        return node("UnknownStmt", cursor, note=type(exc).__name__,
                    ckind=kind_name(cursor))

    return node("UnknownStmt", cursor, ckind=kind_name(cursor))


# --------------------------------------------------------------------------
# declaration translation
# --------------------------------------------------------------------------

def storage_of(cursor):
    try:
        s = cursor.storage_class
        if s == ci.StorageClass.STATIC:
            return "static"
        if s == ci.StorageClass.EXTERN:
            return "extern"
        if s == ci.StorageClass.AUTO:
            return "auto"
        if s == ci.StorageClass.REGISTER:
            return "register"
    except Exception:
        pass
    return None


def _class_path(cursor):
    """The path of the class a method belongs to: ``Outer::Inner``.

    A method of a nested class belongs to both classes, and the name of
    the function has to name both - otherwise a method of a nested class
    and a method of the enclosing class with the same name are the same
    function.
    """
    parts = []
    try:
        sem = cursor.semantic_parent
    except Exception:
        sem = None
    depth = 0
    while sem is not None and depth < 16:
        depth += 1
        try:
            if sem.kind not in (_CK.CLASS_DECL, _CK.STRUCT_DECL,
                                _CK.UNION_DECL, _CK.CLASS_TEMPLATE,
                                _CK.FUNCTION_TEMPLATE):
                break
            name = sem.spelling
            if name:
                parts.append(name)
            sem = sem.semantic_parent
        except Exception:
            break
    parts.reverse()
    return "::".join(parts)


def _record_path(decl):
    """The qualified path of a record: ``Outer::Inner``.

    A nested class is named with the path of its enclosing classes, and
    that is the name its type is spelled with.
    """
    name = ""
    try:
        name = decl.spelling or ""
    except Exception:
        name = ""
    outer = _class_path(decl)
    if not name:
        return outer
    return outer + "::" + name if outer else name


def _translate_function(cursor, toks):
    """Build the Function node of a function-like cursor.

    The same shape serves a plain function, a method, a constructor and
    the *pattern* of a function template — libclang exposes all of them
    with the same children: the parameters and the body.
    """
    k = cursor.kind
    params = []
    body = None
    inits = []
    body_cursor = None
    kids = list(cursor.get_children())
    for i, ch in enumerate(kids):
        if ch.kind == _CK.COMPOUND_STMT:
            body_cursor = ch
        elif ch.kind == _CK.UNEXPOSED_STMT:
            # R618: a coroutine's body reaches libclang wrapped in an
            # "unexposed" statement (the compiler-generated ramp).  The
            # function had no direct compound-statement child, so the
            # body was lost and the whole coroutine function dropped
            # from the TAC.
            for sub in ch.get_children():
                if sub.kind == _CK.COMPOUND_STMT:
                    body_cursor = sub
                    break
        elif k == _CK.CONSTRUCTOR and ch.kind == _CK.MEMBER_REF:
            # A member initialiser (`Point(int a) : x(a) {}`) is a
            # reference to the field; the initialising value is either
            # its own child or the sibling that follows it.
            value = None
            for sub in ch.get_children():
                value = translate_expr(sub, toks)
                break
            if value is None and i + 1 < len(kids):
                value = translate_expr(kids[i + 1], toks)
            inits.append({"field": ch.spelling, "value": value,
                          "type": encode_type(ch.type)})
    parent = None
    try:
        sem = cursor.semantic_parent
        if sem is not None and sem.kind in (_CK.CLASS_DECL,
                                            _CK.STRUCT_DECL,
                                            _CK.UNION_DECL,
                                            _CK.CLASS_TEMPLATE,
                                            _CK.FUNCTION_TEMPLATE):
            # R246: the path of the enclosing classes, not just the
            # innermost one - a method of a nested class belongs to the
            # nested class *and* to the enclosing one.
            path = _class_path(cursor)
            parent = path if path else sem.spelling
    except Exception:
        pass
    is_virtual = False
    try:
        is_virtual = bool(cursor.is_virtual_method())
    except Exception:
        is_virtual = False
    # The names this function binds decide what a lambda written inside
    # it can capture, so the scope is collected before the body is
    # translated.
    bound = set()
    if body_cursor is not None:
        _collect_bound_names(body_cursor, bound)
    for ch in kids:
        if ch.kind == _CK.PARM_DECL:
            params.append(translate_decl(ch, toks))
            if ch.spelling:
                bound.add(ch.spelling)
    if body_cursor is not None:
        _FN_SCOPE.append(bound)
        try:
            body = translate_stmt(body_cursor, toks)
        finally:
            _FN_SCOPE.pop()
    return node("Function", cursor, name=cursor.spelling,
                type=encode_type(cursor.type),
                ret=encode_type(cursor.result_type),
                params=params, body=body, inits=inits,
                ctorInits=(_constructor_calls(cursor, toks)
                           if k == _CK.CONSTRUCTOR else []),
                storage=storage_of(cursor),
                isMethod=k == _CK.CXX_METHOD,
                isCtor=k in (_CK.CONSTRUCTOR, _CK.DESTRUCTOR),
                isVirtual=is_virtual,
                parent=parent,
                isDefinition=cursor.is_definition())


def translate_decl(cursor, toks):
    k = cursor.kind
    try:
        if k in (_CK.FUNCTION_DECL, _CK.CXX_METHOD, _CK.CONSTRUCTOR,
                 _CK.DESTRUCTOR, _CK.CONVERSION_FUNCTION):
            return _translate_function(cursor, toks)

        if k in (_CK.VAR_DECL, _CK.PARM_DECL):
            init = None
            array_size = None
            is_array = False
            try:
                is_array = cursor.type.kind in _ARRAY_KINDS
            except Exception:
                is_array = False
            # A declarator that mentions an array — `int buf[10]`,
            # `int (*table[2])(int)` — reports the bound as a literal
            # child.  The written type spelling is the only reliable
            # signal, because the *type* of `int (*table[2])(int)` is a
            # pointer, not an array.
            written = ""
            try:
                written = cursor.type.spelling or ""
            except Exception:
                written = ""
            has_bracket = "[" in written
            for ch in cursor.get_children():
                if ch.kind == _CK.TYPE_REF:
                    # The written type of the declaration, not a value.
                    continue
                if ch.kind in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
                    # An inline type definition (`struct { int a; } v;`) is
                    # part of the *type* of the declaration, not its
                    # initialiser.  Treating it as the initialiser made
                    # the variable's value unknown - and the census saw
                    # the type definition as a construct the front end
                    # did not recognise.  The layout itself still
                    # reaches the TAC: it is spelled out in the type.
                    continue
                if ch.kind == _CK.PARM_DECL:
                    # The parameter of a function-pointer declarator
                    # (`int (*fp)(int)`) belongs to the *type*, not to the
                    # value.  Treating it as the initialiser dropped the
                    # initialiser of every function-pointer variable.
                    continue
                if k == _CK.PARM_DECL:
                    break
                if ch.kind == _CK.INTEGER_LITERAL and array_size is None \
                        and init is None and (is_array or has_bracket):
                    # `int buf[10];` reports the bound, not an initializer.
                    # This is *not* the last child: `int buf[10] = {…}` has
                    # the initializer after the bound, so the scan has to
                    # continue instead of breaking out of the loop.
                    array_size = _literal_text(ch)
                    continue
                if not _is_expression(ch):
                    # R256: a child that is not an expression is part of the
                    # *type* of the declaration, not its value.  The type of
                    # an object of a template class carries the template
                    # reference (`list<twoIntsStruct>`), and libclang reports
                    # it as the first child of the declaration - before the
                    # constructor call that is the real initialiser.
                    # Taking it as the initialiser dropped the constructor
                    # call of every object of a template class: the TAC had
                    # the object but not the call that built it, and the
                    # class's own constructor body was unreachable code.
                    continue
                init = translate_expr(ch, toks)
                break
            return node("Var", cursor, name=cursor.spelling,
                        type=encode_type(cursor.type), init=init,
                        storage=storage_of(cursor),
                        isParam=k == _CK.PARM_DECL,
                        isField=False,
                        arraySize=array_size,
                        isArray=is_array)

        if k == _CK.FIELD_DECL:
            return node("Field", cursor, name=cursor.spelling,
                        type=encode_type(cursor.type))

        if k in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
            # A record declared in the main file has to be in the record
            # table even when no type mentions it: the Java side asks
            # the type mapper for the layout of the enclosing class when
            # it resolves a field of it.
            try:
                name = cursor.spelling
                if name:
                    _RECORD_DECLS.setdefault(_decl_key(cursor), cursor)
            except Exception:
                pass
            fields = [translate_decl(f, toks) for f in _record_fields(cursor)]
            bases = []
            methods = []
            nested = []
            ctors = []
            for b in cursor.get_children():
                if b.kind == _CK.CXX_BASE_SPECIFIER:
                    bases.append({"name": _base_name(b),
                                  "type": encode_type(b.type)})
                elif b.kind in (_CK.CXX_METHOD, _CK.CONSTRUCTOR, _CK.DESTRUCTOR,
                                _CK.CONVERSION_FUNCTION):
                    # The methods of a record are children of the record
                    # cursor, so they would never reach the top level.
                    methods.append(translate_decl(b, toks))
                    if b.kind == _CK.CONSTRUCTOR:
                        ctors.append(b)
                elif b.kind in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
                    # R246: a nested class is a child of the enclosing
                    # class, so it never reached the top level - and
                    # neither did its methods, which is where the code is.
                    # A promise_type of a coroutine, for one: its eight
                    # methods were nowhere in the TAC.
                    nested.append(translate_decl(b, toks))
                elif b.kind == _CK.FUNCTION_TEMPLATE:
                    # A member function template is a child of the class,
                    # not of the translation unit, so it is collected the
                    # same way as an ordinary method.  libclang exposes
                    # only the pattern, never the instantiations.
                    m = _translate_function(b, toks)
                    m["isTemplate"] = True
                    methods.append(m)
            # R242: the default constructor C++ gives a class that has
            # none.  libclang does not expose it, so it is synthesised
            # here - without it the class had no constructor function in
            # the TAC at all, and the base constructor never ran.
            if _needs_default_constructor(ctors):
                methods.append(_implicit_default_constructor(cursor, bases,
                                                            fields))
            kind = "struct"
            if k == _CK.CLASS_DECL:
                kind = "class"
            elif k == _CK.UNION_DECL:
                kind = "union"
            return node("Record", cursor, name=cursor.spelling, kind=kind,
                        fields=fields, bases=bases, methods=methods,
                        nested=nested,
                        isDefinition=cursor.is_definition(),
                        type=encode_type(cursor.type))

        if k == _CK.ENUM_DECL:
            enums = []
            for e in _enum_constants(cursor):
                enums.append({"name": e.spelling, "value": e.enum_value})
            return node("Enum", cursor, name=cursor.spelling, enumerators=enums,
                        isDefinition=cursor.is_definition())

        if k in (_CK.TYPEDEF_DECL, _CK.TYPE_ALIAS_DECL):
            under = encode_type(cursor.underlying_typedef_type)
            return node("Typedef", cursor, name=cursor.spelling, type=under)

        if k == _CK.NAMESPACE:
            kids = [translate_decl(ch, toks) for ch in cursor.get_children()]
            return node("Namespace", cursor, name=cursor.spelling, children=kids)

        if k in (_CK.NAMESPACE_ALIAS, _CK.USING_DECLARATION,
                 _CK.USING_DIRECTIVE):
            return node("Using", cursor, name=cursor.spelling, target="")

        if k in (_CK.FUNCTION_TEMPLATE, _CK.CLASS_TEMPLATE,
                 _CK.TYPE_ALIAS_TEMPLATE_DECL):
            kids = []
            fn = None
            for ch in cursor.get_children():
                if ch.kind in (_CK.TEMPLATE_TYPE_PARAMETER, _CK.TYPE_REF):
                    # The template's own type parameters are not code.
                    continue
                if ch.kind == _CK.PARM_DECL or ch.kind == _CK.COMPOUND_STMT:
                    continue
                kids.append(translate_decl(ch, toks))
            if k == _CK.FUNCTION_TEMPLATE:
                # libclang does not expose the *instantiations* of a
                # template — only the pattern.  The pattern body is
                # translated, and the Java side reports that the
                # per-instantiation bodies are unavailable.
                fn = _translate_function(cursor, toks)
            return node("Template", cursor, name=cursor.spelling,
                        children=kids, fn=fn,
                        isFunctionTemplate=k == _CK.FUNCTION_TEMPLATE)

        if k == _CK.LINKAGE_SPEC:
            kids = [translate_decl(ch, toks) for ch in cursor.get_children()]
            return node("Linkage", cursor, spec=cursor.spelling, children=kids)

        if k == _CK.STATIC_ASSERT:
            return node("StaticAssert", cursor)

    except Exception as exc:
        _dbg(exc)
        return node("UnknownDecl", cursor, note=type(exc).__name__)

    return node("UnknownDecl", cursor)


def collect_record_layouts(cursor, out):
    """Record every named record's field layout, wherever it is defined.

    This is the reference implementation of the *old* behaviour: it walks
    the whole translation unit, so it sees every record of every included
    header.  It is not on the hot path any more — `harvest_record_layouts`
    collects the same layouts on demand, which is what the sidecar uses.
    Kept because it is the "before" side of the R616 A/B measurement, and
    because it is the only way to get the layout of a record the AST does
    not mention (e.g. while debugging a type).
    """
    try:
        for ch in cursor.get_children():
            if ch.kind in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
                name = ch.spelling
                if name and name not in out:
                    try:
                        size = ch.type.get_size()
                    except Exception:
                        size = 0
                    kind = "struct"
                    if ch.kind == _CK.CLASS_DECL:
                        kind = "class"
                    elif ch.kind == _CK.UNION_DECL:
                        kind = "union"
                    # The record's own key seeds the cycle guard, so a
                    # self-referential field stops at one level.
                    seen = {_decl_key(ch)}
                    fields = []
                    for f in _record_fields(ch):
                        fields.append({"name": f.spelling,
                                       "type": encode_type(f.type, seen)})
                    out[name] = {"name": name, "kind": kind, "fields": fields,
                                 "size": size, "bases": _record_bases(ch)}
            collect_record_layouts(ch, out)
    except Exception:
        pass


def harvest_record_layouts(out):
    """Fill `out` with the layout of every record the AST refers to.

    The translation unit's cursor tree holds the declarations of *every*
    included header: 54,234 top-level cursors and 205,100 cursors in
    total for one curl translation unit.  Walking all of them to find the
    record layouts cost 45% of the AST build (measured on curl's
    cookie.c, R616), and 99.6% of the layouts it found were never used:
    the Java side looks a layout up by the name that appears in a type
    tree, and only 185 of the 43,736 harvested names were ever
    mentioned across 40 translation units.

    So the layout of a record is harvested on demand instead.  Two
    sources feed the set:

    * every record whose type was encoded — `encode_record_type` is the
      single funnel for record types, so those are exactly the names a
      type tree can mention;
    * the records declared in the main file — the Java side asks the
      type mapper for the layout of the enclosing class when it resolves
      a field.

    The set is closed transitively: harvesting a record encodes its
    fields, and a field whose type names another record registers that
    record, whose layout the Java side may need in turn.
    """
    processed = set()
    while True:
        todo = [d for k, d in _RECORD_DECLS.items() if k not in processed]
        if not todo:
            break
        for decl in todo:
            try:
                processed.add(_decl_key(decl))
            except Exception:
                pass
            _harvest_one(decl, out)


def _harvest_one(decl, out):
    """The layout of one record declaration, in the `records` table."""
    try:
        if decl.kind not in (_CK.STRUCT_DECL, _CK.CLASS_DECL, _CK.UNION_DECL):
            return
        name = decl.spelling
        if not name or name in out:
            return
    except Exception:
        return
    try:
        size = decl.type.get_size()
    except Exception:
        size = 0
    kind = "struct"
    try:
        if decl.kind == _CK.CLASS_DECL:
            kind = "class"
        elif decl.kind == _CK.UNION_DECL:
            kind = "union"
    except Exception:
        pass
    # The record's own key seeds the cycle guard, so a self-referential
    # field stops at one level.
    seen = {_decl_key(decl)}
    fields = []
    for f in _record_fields(decl):
        fields.append({"name": f.spelling, "type": encode_type(f.type, seen)})
    out[name] = {"name": name, "kind": kind, "fields": fields, "size": size,
                 "bases": _record_bases(decl)}
    # R246: the type of a nested class is spelled with the path of its
    # enclosing classes (`Outer::Inner`), so the layout has to be findable
    # under that name too - otherwise the members of a nested class have no
    # known position and every one of them lands at offset 0.
    try:
        qualified = _record_path(decl)
        if qualified and qualified != name and qualified not in out:
            out[qualified] = dict(out[name], name=qualified)
    except Exception:
        pass


MAX_SYSTEM_DIAGNOSTICS = 20


def system_include_dirs(args):
    """The include directories clang treats as system directories.

    A diagnostic inside one of them is not a problem of the analysed
    project: it is the build environment talking about itself.  The
    compiler's own intrinsics headers, for instance, are gcc-specific and
    make clang complain about every ``__builtin_ia32_*`` call in them.
    """
    dirs = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-isystem", "-idirafter", "-cxx-isystem") and i + 1 < len(args):
            dirs.append(args[i + 1])
            i += 2
            continue
        i += 1
    return dirs


def in_system_dirs(path, dirs):
    """True when ``path`` lies inside one of the system directories."""
    if not path or not dirs:
        return False
    try:
        p = os.path.normcase(os.path.abspath(path))
    except Exception:
        return False
    for d in dirs:
        try:
            dd = os.path.normcase(os.path.abspath(d))
        except Exception:
            continue
        if p == dd or p.startswith(dd + os.sep):
            return True
    return False


def parse_request(req):
    global _LANGUAGE
    path = req["file"]
    # Per-translation-unit state: the file verdict cache and the record
    # declarations collected while the main file is translated.
    _FILE_VERDICT.clear()
    _RECORD_DECLS.clear()
    # R246: the census is per translation unit, and it is opt-in: the
    # census walks the cursor tree a second time, and a normal translation
    # has no use for that.
    _CENSUS["on"] = bool(req.get("census"))
    _CENSUS["visited"] = 0
    _CENSUS["visitedByKind"] = {}
    _CENSUS["seen"] = set()
    _CENSUS["notRecognised"] = {}
    _CENSUS["crashed"] = {}
    _CENSUS["inFile"] = {}
    # R242: C has no constructors, so the default constructor C++ gives a
    # class must not be synthesised for a C translation unit.
    _LANGUAGE = (req.get("language") or "c").lower()
    args = list(req.get("args") or [])
    defines = req.get("defines") or {}
    includes = req.get("includes") or []
    for inc in includes:
        args.append("-I" + inc)
    for k, v in defines.items():
        args.append("-D" + k + ("=" + str(v) if v is not None else ""))
    # Clang parses a *dependent* template body lazily: the body is only
    # parsed when the template is instantiated.  An uninstantiated
    # template therefore has no body in the AST at all — the
    # FUNCTION_TEMPLATE cursor has no COMPOUND_STMT child, and the
    # member functions of a class template have none either.  The body
    # of a template that is never instantiated would then vanish from
    # the TAC, while the CDT backend lowers it (CDT parses template
    # bodies eagerly).  Switching the delayed parsing off makes Clang
    # parse every template body at its definition point, which is what
    # the CDT backend sees.
    if not any(a.startswith("-fdelayed-template-parsing")
               or a.startswith("-fno-delayed-template-parsing")
               for a in args):
        args.append("-fno-delayed-template-parsing")

    index = ci.Index.create()
    _t_parse0 = time.perf_counter()
    tu = index.parse(path, args=args,
                     options=ci.TranslationUnit.PARSE_DETAILED_PROCESSING_RECORD)
    _t_parse1 = time.perf_counter()

    diagnostics = []
    sysdirs = system_include_dirs(args)
    system_count = 0
    for d in tu.diagnostics:
        dloc = d.location
        dfile = ""
        try:
            if dloc is not None and dloc.file is not None:
                dfile = dloc.file.name
        except Exception:
            dfile = ""
        is_sys = in_system_dirs(dfile, sysdirs)
        if is_sys:
            system_count += 1
            # The compiler's own headers are gcc-specific and clang
            # reports an error for every intrinsic call in them — 2991 of
            # them for a single curl translation unit.  They are the build
            # environment talking about itself, not a problem of the
            # analysed code, so they are capped and counted instead of
            # being shipped in full.
            if system_count > MAX_SYSTEM_DIAGNOSTICS:
                continue
        diagnostics.append({
            # libclang's Diagnostic.severity: 0=Ignored, 1=Note,
            # 2=Warning, 3=Error, 4=FatalError.
            "sev": {0: "ignored", 1: "note", 2: "warning",
                    3: "error", 4: "fatal"}.get(d.severity, "?"),
            "msg": d.spelling,
            "line": dloc.line if dloc else -1,
            "col": dloc.column if dloc else -1,
            # The file the diagnostic is about, so the Java side can tell
            # a problem of the project from a problem of the build
            # environment.
            "file": dfile,
            "sys": is_sys,
        })
    if system_count > MAX_SYSTEM_DIAGNOSTICS:
        diagnostics.append({
            "sev": "note",
            "msg": "%d further diagnostics in system headers (not shown)"
                    % (system_count - MAX_SYSTEM_DIAGNOSTICS),
            "line": -1,
            "col": -1,
            "file": "",
            "sys": True,
        })

    _t_tok0 = time.perf_counter()
    toks = TokenIndex(tu)
    _t_tok1 = time.perf_counter()

    decls = []
    for ch in tu.cursor.get_children():
        if not in_main_file(ch, path):
            continue
        decls.append(translate_decl(ch, toks))

    records = {}
    harvest_record_layouts(records)
    _t_ast1 = time.perf_counter()

    # R620: per-phase timings, so the Java side can attribute the cost of
    # a batch run to the libclang parse, the token index, the cursor walk
    # and (by subtraction from the round trip) the JSON transfer plus the
    # Java-side AST model.  The field is additive: an older Java side
    # ignores it, and an older worker simply does not send it.
    #
    # R246: the census of the constructs this translation unit held.  It is
    # additive in the same way.
    #
    # R252: the census walks the translation unit once and answers both
    # questions from that one walk.  It used to walk it twice - once for
    # the kinds the file holds and once for the ones the translator never
    # looked at - and to decide per cursor which file the cursor lives
    # in, which cost a `getcwd` syscall each time.  On a unit that
    # includes <windows.h> that made the census two and a half times as
    # slow as the parse it was measuring.
    census_in_file = {}
    census_unvisited = {}
    _t_census0 = time.perf_counter()
    if _CENSUS["on"]:
        census_in_file, census_unvisited = _census_walk(tu, path)
    _t_census1 = time.perf_counter()
    return {
        "file": path,
        "lang": req.get("language") or "c",
        "diagnostics": diagnostics,
        "decls": decls,
        "records": records,
        "census": {
            "visited": _CENSUS["visited"],
            "visitedByKind": _CENSUS["visitedByKind"],
            "notRecognised": _CENSUS["notRecognised"],
            "crashed": _CENSUS["crashed"],
            "inFile": census_in_file,
            "neverLookedAt": census_unvisited,
        },
        "timings": {
            "parse_ms": round((_t_parse1 - _t_parse0) * 1000.0, 3),
            "token_ms": round((_t_tok1 - _t_tok0) * 1000.0, 3),
            "ast_ms": round((_t_ast1 - _t_tok1) * 1000.0, 3),
            "census_ms": round((_t_census1 - _t_census0) * 1000.0, 3),
        },
    }


# R246: the census sees every construct through the entry points.  The
# rebinding has to come after all of them are defined, and it does not
# change what they do - it only counts what they were asked to translate
# and what they did not recognise.
_translate_function = _census_wrap(_translate_function, "fn")
translate_expr = _census_wrap(translate_expr, "expr")
translate_stmt = _census_wrap(translate_stmt, "stmt")
translate_decl = _census_wrap(translate_decl, "decl")


def main():
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            out.write(json.dumps({"id": None, "ok": False,
                                  "error": "bad request: %s" % exc}) + "\n")
            out.flush()
            continue
        rid = req.get("id")
        try:
            ast = parse_request(req)
            out.write(json.dumps({"id": rid, "ok": True, "ast": ast},
                                 ensure_ascii=False) + "\n")
        except Exception as exc:
            _dbg(exc)
            out.write(json.dumps({"id": rid, "ok": False,
                                  "error": "%s: %s" % (type(exc).__name__, exc)},
                                 ensure_ascii=False) + "\n")
        out.flush()


if __name__ == "__main__":
    main()
