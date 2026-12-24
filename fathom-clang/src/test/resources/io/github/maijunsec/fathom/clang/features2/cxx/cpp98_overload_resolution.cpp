/* R618 feature probe: CPP98.OVERLOAD_RESOLUTION (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_cpp98_overload(int x) { return x; }
double feat_cpp98_overload(double x) { return x; }
int feat_cpp98_overload_resolution(void) {
    return feat_cpp98_overload(1) + (int)feat_cpp98_overload(1.0);
}
