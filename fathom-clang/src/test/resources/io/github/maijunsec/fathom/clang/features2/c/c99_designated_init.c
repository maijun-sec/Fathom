/* R618 feature probe: C99.DESIGNATED_INIT (c99).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c99_desig { int a; int b; int c; };
int feat_c99_designated_init(void) {
    struct feat_c99_desig s = {.a = 1, .c = 3};
    int arr[5] = {[1] = 10, [4] = 40};
    return s.a + s.c + arr[1] + arr[4];
}
