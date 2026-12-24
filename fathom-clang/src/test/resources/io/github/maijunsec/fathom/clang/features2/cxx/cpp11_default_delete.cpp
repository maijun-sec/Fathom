/* R618 feature probe: CPP11.DEFAULT_DELETE (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp11_default_delete {
public:
    int v;
    feat_cpp11_default_delete() = default;
    feat_cpp11_default_delete(const feat_cpp11_default_delete &) = delete;
};
int feat_cpp11_default_delete_use(void) {
    feat_cpp11_default_delete d;
    d.v = 1;
    return d.v;
}
