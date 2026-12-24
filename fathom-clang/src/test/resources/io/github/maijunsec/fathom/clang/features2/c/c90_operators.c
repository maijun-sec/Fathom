/* R618 feature probe: C90.OPERATORS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_operators(int a, int b) {
    int r = a + b;
    r = a - b;
    r = a * b;
    r = a / b;
    r = a % b;
    r = a << 1;
    r = a >> 1;
    r = a & b;
    r = a | b;
    r = a ^ b;
    r = (a < b) + (a > b) + (a <= b) + (a >= b) + (a == b) + (a != b);
    r = (a && b) + (a || b);
    r = ~a;
    r = -a;
    r = +a;
    r = !a;
    return r;
}
