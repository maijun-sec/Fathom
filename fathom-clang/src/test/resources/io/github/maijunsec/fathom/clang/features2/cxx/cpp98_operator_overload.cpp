/* R618 feature probe: CPP98.OPERATOR_OVERLOAD (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp98_operator {
    int v;
    feat_cpp98_operator operator+(const feat_cpp98_operator &o) const {
        feat_cpp98_operator r;
        r.v = v + o.v;
        return r;
    }
    feat_cpp98_operator &operator+=(const feat_cpp98_operator &o) {
        v += o.v;
        return *this;
    }
    bool operator==(const feat_cpp98_operator &o) const { return v == o.v; }
};
int feat_cpp98_operator_overload(void) {
    feat_cpp98_operator a;
    a.v = 1;
    feat_cpp98_operator b;
    b.v = 2;
    feat_cpp98_operator c = a + b;
    c += a;
    return c.v + (a == b ? 1 : 0);
}
