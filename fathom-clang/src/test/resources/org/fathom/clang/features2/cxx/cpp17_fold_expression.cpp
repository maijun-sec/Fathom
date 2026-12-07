/* R618 feature probe: CPP17.FOLD_EXPRESSION (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename... Args> int feat_cpp17_fold(Args... args) {
    return (args + ... + 0);
}
int feat_cpp17_fold_expression(void) {
    return feat_cpp17_fold(1, 2, 3);
}
