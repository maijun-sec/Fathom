/*
 * R610 — parity fixture.
 *
 * This file is lowered by BOTH TAC backends (Eclipse CDT and Clang) and
 * the two instruction lists are compared instruction by instruction.
 * Every construct here is one whose lowering the two backends must
 * agree on.  When a construct is added to this file and the two
 * backends disagree, the difference is a TAC-shape bug in one of them
 * — which is exactly what this fixture is for.
 *
 * Keep the file free of constructs whose *source* differs between the
 * two frontends (the CDT backend parses C files with the C++ parser, so
 * `NULL` stays an unresolved identifier there; the comparison normalises
 * that one difference away).
 */

struct Pair {
    int a;
    int b;
};

int add(int x, int y) {
    int s = x + y;
    return s;
}

int constants(void) {
    int n = 100 * 1;
    int m = 100 - 1;
    int k = -5;
    int q = 7 / 2;
    return n + m + k + q;
}

int not_constant(int a) {
    int v = a * 1;
    return v;
}

int array_sum(const int *buf, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += buf[i];
    }
    return total;
}

int fields(struct Pair *p) {
    return p->a + p->b;
}

int branches(int x) {
    if (x > 0) {
        return 1;
    } else {
        return 0;
    }
}

int calls(int x) {
    return add(x, 1);
}

/*
 * R611: the value of a cast must survive the cast.
 *
 * A cast cursor carries *two* children in this libclang binding: the
 * type reference that names the target type and the value that is
 * converted.  Taking the first child translates the *type* instead of
 * the operand, and the operand disappears from the TAC altogether — an
 * `(int *)malloc(n)` then loses the allocation, and every rule that
 * reasons about memory (leaks, double frees) silently changes its
 * verdict on the very same source file.
 */
long widen(int x) {
    return (long)x;
}

void *malloc(unsigned long n);
void free(void *p);

int allocation(int n) {
    int *buf = (int *)malloc((unsigned long)n * 4);
    if (buf == 0) {
        return 0;
    }
    buf[0] = n;
    free(buf);
    return 0;
}

/*
 * R611: a goto must reach the label it names, and the code behind that
 * label must stay reachable.
 *
 * The target of a goto is a LABEL_REF *child* of the goto statement; the
 * statement cursor itself carries an empty spelling.  Reading the
 * spelling therefore produced a goto to a block that does not exist, and
 * the block the label opens was left with no predecessor — everything
 * behind the label became unreachable in the TAC.
 *
 * The gate compares the two backends' instruction lists, so a goto whose
 * target is wrong shows up as a difference in the `goto` target — and the
 * `after_goto` block (the code the goto skips over) shows up as a
 * difference in the block structure.
 */
int jumpy(int x) {
    if (x > 0) {
        goto sink;
    }
    x = x + 1;
source:
    x = x + 2;
sink:
    return x;
}

/*
 * The switch must be lowered with a real dispatch: a `switch_dispatch`
 * block holding the Switch instruction, one `case_body` block per case,
 * a `default_body` block for the default, and a `break` that leaves to
 * `switch_exit`.  A straight-line lowering of the switch body would
 * duplicate every case's code and lose the dispatch.
 */
int dispatch(int variant) {
    int total = 0;
    switch (variant) {
    case 0:
        total = 1;
        break;
    case 1:
        total = 2;
        break;
    default:
        total = 3;
        break;
    }
    return total;
}

/*
 * R617: `*p = v` writes *through* the pointer.
 *
 * The CDT backend used to translate the whole dereference expression and
 * then store into the loaded value — one dereference too many:
 *
 *     deref_0 = *(p_0);
 *     *(deref_assign_0) = v_0;      /* one level too deep *\/
 *
 * and the Clang backend dropped the write altogether (the assignment fell
 * through to `assign_0 = v_0`, with no store at all).  Both backends must
 * store through the pointer itself:
 *
 *     *(p_0) = v_0;
 */
void write_through(int *p, int v) {
    *p = v;
}

/* The read side, for the same reason. */
int read_through(const int *p) {
    return *p;
}
