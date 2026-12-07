/* R618 feature probe: C11.ANON_STRUCT_UNION (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c11_anon {
    int a;
    union {
        int b;
        char c[4];
    };
    struct {
        int d;
        int e;
    } nested;
};
int feat_c11_anon_struct_union(void) {
    struct feat_c11_anon s;
    s.a = 1;
    s.b = 2;
    s.nested.d = 3;
    return s.a + s.b + s.nested.d;
}
