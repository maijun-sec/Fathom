/* R618 feature probe: C23.EMPTY_INIT (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c23_empty { int a; int b; };
int feat_c23_empty_init(void) {
    struct feat_c23_empty s = {};
    int arr[3] = {};
    return s.a + arr[0];
}
