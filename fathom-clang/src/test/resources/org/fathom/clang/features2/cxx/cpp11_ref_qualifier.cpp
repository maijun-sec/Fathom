/* R618 feature probe: CPP11.REF_QUALIFIER (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp11_ref_qualifier {
public:
    int v;
    int get() & { return v; }
    int get() const & { return v; }
};
int feat_cpp11_ref_qualifier_use(void) {
    feat_cpp11_ref_qualifier c;
    c.v = 1;
    return c.get();
}
