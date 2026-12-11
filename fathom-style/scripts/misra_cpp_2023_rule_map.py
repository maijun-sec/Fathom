"""Which MISRA C++:2023 section each Fathom AST rule covers.

The mapping is content-derived: the rule id names the defect the rule
detects, and this map says which normative section of the standard says the
same thing.

The repository carried a rule-id mapping file before this map existed, but
its assignment did not match the standard. Two examples that were checked
against the standard's own titles:

* ``union`` pointed at 6.5.1, which is "A function or object with external
  linkage should be introduced in a header file"; the standard's union rule
  is 12.3.1.
* ``public-data-member`` pointed at 12.2.1, which is "Bit-fields should not
  be declared"; the standard's rule about data member access is 14.1.1.

So the assignment here was made by reading the section titles in
``misra_cpp_2023_sections.py`` - which were extracted from the standard PDF -
and matching each rule's description against them. A rule with no
counterpart in the standard simply has no entry here; it keeps its CWE and
its MISRA C:2012 mapping.

A rule may cover more than one section, and several rules may cover the
same section: the standard is one rule per requirement, while Fathom's
catalogue is one rule per detectable shape.
"""

# rule id -> section(s) of MISRA C++:2023
SECTIONS_BY_RULE = {
    # ── lexical ───────────────────────────────────────────────────────────
    "octal-constant": "5.13.3",
    "integer-literal-suffix": "5.13.4",
    "long-literal-suffix": "5.13.5",
    "floating-suffix-mixing": "5.13.5",
    "unterminated-octal-escape": "5.13.2",
    "trigraph": "5.0.1",
    "nested-comment": "5.7.1",
    "line-splice-in-comment": "5.7.3",
    "plain-char-arithmetic": "7.0.3",
    "signed-unsigned-comparison": "7.0.5",
    "bitwise-on-signed": "7.0.4",
    "implicit-conversion-to-bool": "7.0.2",
    "identifier-leading-underscore": "5.10.1",
    "identifier-reserved-word": "5.10.1",
    "duplicate-case-label": "9.4.2",
    "case-outside-switch": "9.4.2",
    "bare-zero-literal": "7.11.1",

    # ── declaration ───────────────────────────────────────────────────────
    "global-variable": "6.7.2",
    "global-function": "6.0.3",
    "extern-c-in-implementation": "6.5.1",
    "anonymous-namespace": "10.3.1",
    "static-at-namespace-scope": "6.5.2",
    "union": "12.3.1",
    "bit-field": "12.2.1",
    "single-bit-signed-field": "12.2.3",
    "bitfield-inappropriate-type": "12.2.2",
    "multiple-declaration": "10.0.1",
    "declaration-after-statement": "6.0.1",
    "local-var-hiding": "6.4.1",
    "unscoped-enum": ("10.2.1", "10.2.2"),
    "enum-duplicate-value": "11.6.3",
    "partial-array-init": "11.6.1",
    "pointer-nesting-depth": "11.3.2",

    # ── statement ─────────────────────────────────────────────────────────
    "unreachable-statement": "0.0.1",
    "unreachable-code-after-exit": "0.0.1",
    "dead-code-after-return": "0.0.1",
    "dead-code-after-break": "0.0.1",
    "dead-code-after-continue": "0.0.1",
    "dead-code-after-goto": "0.0.1",
    "else-after-return": "0.0.1",
    "unnecessary-local-write": "0.1.1",
    "unnecessary-parameter-write": "0.1.1",
    "infinite-while": "0.0.2",
    "invariant-controlling-expression": "0.0.2",
    "loop-floating-counter": "0.3.1",
    "switch-fallthrough": "9.4.2",
    "empty-switch": "9.4.2",
    "default-not-first-or-last": "9.4.2",
    "switch-single-clause": "9.4.2",
    "switch-missing-default": "9.4.2",
    "case-in-nested-block": "9.4.2",
    "goto-statement": "9.6.1",
    "backward-goto": "9.6.3",
    "goto-into-block": "9.6.2",
    "missing-return": "9.6.5",
    "comma-operator": "8.19.1",
    "redundant-parentheses": "8.0.1",
    "if-without-else": "9.4.1",
    "compound-statement-body": "9.3.1",
    "empty-else-branch": "9.4.1",
    "dangling-else": "9.4.1",

    # ── expression ────────────────────────────────────────────────────────
    "implicit-narrowing": "7.0.6",
    "implicit-integral": "7.0.6",
    "implicit-floating": "7.0.6",
    "implicit-bool": "7.0.2",
    "implicit-conversion-from-bool": "7.0.1",
    "narrowing-initializer": "7.0.6",
    "implicit-conversion-cond": "7.0.2",
    "implicit-conversion-return": "7.0.6",
    "implicit-conversion-arg": "7.0.6",
    "implicit-conversion-overload": "7.0.6",
    "implicit-conversion-template": "7.0.6",
    "static-cast-polymorphic": "8.2.1",
    "reinterpret-cast": "8.2.5",
    "reinterpret-cast-pointer": "8.2.5",
    "reinterpret-cast-to-pointer": "8.2.6",
    "const-cast": "8.2.3",
    "const-cast-removal": "8.2.3",
    "cast-removes-const": "8.2.3",
    "c-style-cast": "8.2.2",
    "function-style-cast-on-class": "8.2.2",
    "function-pointer-cast": "8.2.4",
    "array-to-pointer-cast": "7.11.2",
    "array-decay-in-arg": "7.11.2",
    "pmf-comparison-non-nullptr": "13.3.4",
    "implementation-defined": "4.1.3",
    "unspecified-behaviour": "4.1.3",
    "shift-negative-operand": "7.0.4",
    "shift-out-of-range": "7.0.4",
    "mixed-essential-types": "7.0.5",
    "inappropriate-operand-type": "7.0.4",
    "char-type-arithmetic": "7.0.3",
    "narrowing-assignment": "7.0.6",
    "cast-to-inappropriate-type": "7.0.6",
    "wider-essential-type-assignment": "7.0.6",
    "pointer-to-integer-cast": "8.2.7",
    "integer-to-pointer-cast": "8.2.6",
    "integer-null-pointer-constant": "7.11.1",
    "assignment-result-used": "8.18.2",
    "logical-and-side-effect": "8.14.1",

    # ── class ─────────────────────────────────────────────────────────────
    "public-data-member": "14.1.1",
    "protected-data-member": "14.1.1",
    "protected-access": "14.1.1",
    "virtual-base-class": "13.1.1",
    "virtual-function-hiding": "6.4.2",
    "override-without-keyword": "13.3.1",
    # final-method-non-final is not a 13.3.1 implementation: 13.3.1 asks for
    # override or final on a member that hides an inherited function, and a
    # final member satisfies it. The rule keeps its CWE and claims no clause.
    "virtual-in-final-class": "13.3.1",
    "copy-ctor-without-copy-op": "15.0.1",
    "copy-op-without-copy-ctor": "15.0.1",
    "dtor-non-polymorphic": "15.0.1",
    "special-memfn-side-effect": "15.0.1",
    "implicit-copy-assignment": "15.0.1",
    "base-dtor-not-virtual": "15.0.1",
    "uninitialized-member": "15.1.4",
    "dtor-union-like": "12.3.1",
    "throwing-move": "15.0.2",
    "virtual-call-in-ctor": "15.1.1",
    "new-overload": "21.6.4",
    "delete-overload": "21.6.4",
    "global-new-delete": "21.6.4",
    "exception-spec": "18.4.1",
    "noexcept-throw": "18.5.1",
    "data-race": "4.6.1",
    "template-specialization": "17.8.1",
    "explicit-constructor": "15.1.3",
    "static-member-in-header": "6.2.4",
    "new-delete-mismatch": "21.6.2",
    "new-without-delete": "21.6.2",
    "new-in-loop": "21.6.1",
    "new-no-exc-safety": "21.6.2",
    "raw-new-in-ctor": "21.6.2",
    "catch-all-no-rethrow": "18.3.1",
    "catch-by-value": "18.3.2",
    "conversion-to-bool": "7.0.2",
    "logical-operator-overload": "16.5.1",
    "overload-logical": "16.5.1",

    # ── function ──────────────────────────────────────────────────────────
    "no-recursion": "8.2.10",
    "parameter-shadowing": "6.4.1",
    "array-parameter-size": "11.3.1",
    "return-value-unused": "0.1.2",
    "variadic-args-used": "21.10.1",
    "exit-path-no-return": "9.6.5",
    "unused-function": "0.2.4",
    "unused-parameter": "0.2.2",
    "function-defined-in-header": "6.2.4",
    "inconsistent-return-type": "9.6.5",
    "incorrect-number-of-arguments": "8.2.11",
    "variable-as-argument": "8.2.11",
    "return-local-reference": "6.8.2",
    "return-local-pointer": "6.8.2",
    "initializer-local-reference": "6.8.3",
    "dynamic-exception-spec": "18.4.1",

    # ── preprocessor ──────────────────────────────────────────────────────
    "else-without-endif": "19.1.2",
    "else-after-else": "19.1.2",
    "token-pasting-macro": "19.3.1",
    "hash-in-macro": "19.3.1",
    "hash-hash-adjacent": "19.3.2",
    "undef-directive": "19.0.4",
    "nested-macro-expansion": "19.3.3",
    "pragma-directive": "19.6.1",
    "include-guard-missing": "19.2.1",
    "include-not-at-top": "19.0.3",
    "macro-param-not-parenthesised": "19.3.4",
    "directive-in-macro-arg": "19.3.5",
    "commented-out-code": "5.7.2",

    # ── library ───────────────────────────────────────────────────────────
    "exit-call": "18.5.2",
    "abort-call": "18.5.2",
    "system-call": "21.2.3",
    "atof-call": "21.2.1",
    "atoi-family-call": "21.2.1",
    "strtok-call": "21.2.2",
    "cstring-in-std-string": "21.2.2",
    "cstring-function-used": "21.2.2",
    "errno-direct-access": "22.4.1",
    "assert-side-effects": "22.3.1",
    "setlocale-multithreaded": "25.5.1",
    "localeconv-call": "25.5.2",
    "ctime-pointer-reuse": "25.5.3",
    "vector-bool": "26.3.1",
    "mutating-overlapping-range": "28.3.1",
    "predicated-find": "28.3.1",
    "predicated-count": "28.3.1",
    "moved-from-state": "28.6.3",
    # "cstdio-mixed" does not claim 30.0.1: the clause is about the C
    # input/output functions, and mixing the two interfaces is a property of
    # the whole translation unit, so no rule can decide the clause's own
    # instance with it. "stdio-used" implements the clause.
    "stdio-used": "30.0.1",
    "fstream-positioning": "30.0.2",
    "stdlib-alloc-used": "21.6.1",
    "signal-header-used": "21.10.3",
    "setjmp-used": "21.10.2",
    "free-non-heap": "21.6.2",
    "double-free": "21.6.2",
    "use-after-free": "6.8.1",
    "memory-leak": "21.6.1",
    "unchecked-return-value": "0.1.2",

    # ── quality ───────────────────────────────────────────────────────────
    "unused-variable": "0.2.1",
    "unused-type": "0.2.3",
    "constant-condition": "0.0.2",
    "expression-always-true": "0.0.2",
    "expression-always-false": "0.0.2",
    "missing-default-case": "9.4.2",
    "omitted-break": "9.4.2",
    "infinite-loop": "0.0.2",

    # ── security ──────────────────────────────────────────────────────────
    "system-command": "21.2.3",
    "obsolete-function": "4.1.2",
    "uninitialized-variable": ("11.6.1", "11.6.2"),
    "signed-unsigned-mismatch": "7.0.5",
    "numeric-truncation": "7.0.6",
    "incorrect-conversion": "7.0.6",
    "pointer-scaling": "8.7.1",
    "pointer-subtraction-size": "8.7.2",
    "mismatched-management": "21.6.2",
}


def sections_for(rule_id):
    """The sections a rule claims, as a tuple.

    <p>A rule may cover more than one section: the same detection can break
    two requirements of the standard - an unscoped enumeration without a
    fixed underlying type breaks 10.2.1 and 10.2.2 alike. A rule with no
    entry in the map claims no section at all.</p>
    """
    value = SECTIONS_BY_RULE.get(rule_id)
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    return tuple(value)
