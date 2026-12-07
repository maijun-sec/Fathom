/* R618 feature probe: C90.BITFIELDS (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_c90_bitfields {
    unsigned int a : 3;
    unsigned int b : 5;
    int c : 4;
};
int feat_c90_bitfields_use(void) {
    struct feat_c90_bitfields s;
    s.a = 1;
    s.b = 2;
    s.c = 3;
    return (int)(s.a + s.b + s.c);
}
