/* R618 feature probe: CPP20.DEFAULT_TEMPLATE_ARG (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T = int> T feat_cpp20_default_template_arg(T a) {
    return a + 1;
}
int feat_cpp20_default_template_arg_use(void) {
    return feat_cpp20_default_template_arg(1);
}
