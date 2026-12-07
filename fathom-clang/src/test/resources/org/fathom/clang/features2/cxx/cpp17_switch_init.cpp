/* R618 feature probe: CPP17.SWITCH_INIT (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp17_switch_init(int n) {
    switch (int v = n; v) {
    case 1:
        return 10;
    default:
        return 20;
    }
}
