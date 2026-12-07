/* R618 feature probe: CPP23.AUTO_COPY (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp23_auto_copy(void) {
    int x = 5;
    auto y = auto(x);
    return y;
}
