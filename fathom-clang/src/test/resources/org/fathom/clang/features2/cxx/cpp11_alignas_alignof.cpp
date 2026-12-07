/* R618 feature probe: CPP11.ALIGNAS_ALIGNOF (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp11_alignas {
    alignas(16) char buf[16];
};
int feat_cpp11_alignas_alignof(void) {
    feat_cpp11_alignas a;
    a.buf[0] = 1;
    return a.buf[0] + (int)alignof(int);
}
