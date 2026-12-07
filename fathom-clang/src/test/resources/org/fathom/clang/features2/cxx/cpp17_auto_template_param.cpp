/* R618 feature probe: CPP17.AUTO_TEMPLATE_PARAM (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <auto N> int feat_cpp17_auto_template_param() {
    return (int)N;
}
int feat_cpp17_auto_template_param_use(void) {
    return feat_cpp17_auto_template_param<3>();
}
