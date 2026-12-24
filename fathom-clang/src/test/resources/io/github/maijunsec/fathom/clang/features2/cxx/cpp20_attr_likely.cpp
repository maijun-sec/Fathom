/* R618 feature probe: CPP20.ATTR_LIKELY (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp20_attr_likely(int a) {
    if (a > 0) [[likely]] {
        return 1;
    }
    return 0;
}
