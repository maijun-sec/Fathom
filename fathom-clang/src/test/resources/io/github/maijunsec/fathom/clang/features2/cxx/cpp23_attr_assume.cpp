/* R618 feature probe: CPP23.ATTR_ASSUME (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp23_attr_assume(int a) {
    [[assume(a > 0)]];
    return a;
}
