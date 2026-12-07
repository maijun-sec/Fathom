/* R618 feature probe: C90.SUBSCRIPT_MEMBER (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c90_sm { int v; int arr[2]; };
int feat_c90_subscript_member(void) {
    struct feat_c90_sm s;
    int *p = s.arr;
    p[0] = 1;
    return s.v + s.arr[0] + p[0];
}
