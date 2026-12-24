/* R618 feature probe: C90.TYPEDEF (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
typedef int feat_c90_typedef_int;
typedef struct { int v; } feat_c90_typedef_struct;
int feat_c90_typedef(void) {
    feat_c90_typedef_int a = 1;
    feat_c90_typedef_struct s;
    s.v = 2;
    return a + s.v;
}
