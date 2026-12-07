/* R618 feature probe: C90.QUALIFIERS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c90_qualifiers(void) {
    const int c = 1;
    volatile int v = 2;
    const volatile int cv = 3;
    return c + v + cv;
}
