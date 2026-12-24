/* R618 feature probe: CPP20.CONST_EVAL (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
consteval int feat_cpp20_consteval(int x) {
    return x * 2;
}
int feat_cpp20_consteval_use(void) {
    return feat_cpp20_consteval(3);
}
