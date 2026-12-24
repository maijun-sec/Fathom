/* R618 feature probe: C90.STRUCT (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c90_struct { int a; char b; };
int feat_c90_struct_use(void) {
    struct feat_c90_struct s;
    s.a = 1;
    s.b = 'x';
    return s.a + s.b;
}
