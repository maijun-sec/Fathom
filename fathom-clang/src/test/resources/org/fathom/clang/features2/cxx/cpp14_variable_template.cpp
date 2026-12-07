/* R618 feature probe: CPP14.VARIABLE_TEMPLATE (cpp14).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T> constexpr T feat_cpp14_var_template = T(3);
int feat_cpp14_variable_template(void) {
    return (int)feat_cpp14_var_template<int>;
}
