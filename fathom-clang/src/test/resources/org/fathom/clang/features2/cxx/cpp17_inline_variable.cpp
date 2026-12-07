/* R618 feature probe: CPP17.INLINE_VARIABLE (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
inline int feat_cpp17_inline_variable = 5;
int feat_cpp17_inline_variable_use(void) {
    return feat_cpp17_inline_variable;
}
