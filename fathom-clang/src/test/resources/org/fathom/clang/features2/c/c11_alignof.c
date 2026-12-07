/* R618 feature probe: C11.ALIGNOF (c11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c11_alignof(void) {
    int a = _Alignof(int);
    int b = _Alignof(double);
    return a + (int)b;
}
