/* R618 feature probe: CPP20.CONST_INIT (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
constinit int feat_cpp20_constinit = 5;
int feat_cpp20_constinit_use(void) {
    return feat_cpp20_constinit;
}
