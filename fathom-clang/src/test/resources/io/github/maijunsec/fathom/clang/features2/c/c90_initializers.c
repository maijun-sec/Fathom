/* R618 feature probe: C90.INITIALIZERS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c90_init_agg { int a; int b; char c[4]; };
int feat_c90_initializers(void) {
    int scalar = 5;
    int array[3] = {1, 2, 3};
    struct feat_c90_init_agg agg = {1, 2, "abc"};
    char text[6] = "hello";
    return scalar + array[1] + agg.a + text[0];
}
