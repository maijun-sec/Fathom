/* R618 feature probe: CPP20.EXPLICIT_BOOL (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp20_explicit_bool {
    int v;
public:
    explicit operator bool() const { return v != 0; }
};
int feat_cpp20_explicit_bool_use(void) {
    feat_cpp20_explicit_bool b;
    return b ? 1 : 0;
}
