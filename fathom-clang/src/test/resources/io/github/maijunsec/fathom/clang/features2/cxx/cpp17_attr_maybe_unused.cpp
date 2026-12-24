/* R618 feature probe: CPP17.ATTR_MAYBE_UNUSED (cpp17).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp17_attr_maybe_unused(void) {
    [[maybe_unused]] int unused_local = 1;
    return 2;
}
