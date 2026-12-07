/* R618 feature probe: CPP17.IF_INIT (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp17_if_init(int n) {
    if (int v = n * 2; v > 4) {
        return v;
    }
    return 0;
}
