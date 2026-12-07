/* R618 feature probe: C11.GENERIC (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#define FEAT_C11_TYPE(x) _Generic((x), int: 1, double: 2, char *: 3, default: 0)
int feat_c11_generic(void) {
    int i = 0;
    double d = 0;
    char *s = 0;
    return FEAT_C11_TYPE(i) + FEAT_C11_TYPE(d) + FEAT_C11_TYPE(s);
}
