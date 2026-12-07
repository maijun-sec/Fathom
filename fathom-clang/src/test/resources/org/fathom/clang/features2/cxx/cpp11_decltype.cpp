/* R618 feature probe: CPP11.DECLTYPE (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp11_decltype(int x) {
    decltype(x) y = x + 1;
    decltype(x + 1) z = 2;
    return y + z;
}
