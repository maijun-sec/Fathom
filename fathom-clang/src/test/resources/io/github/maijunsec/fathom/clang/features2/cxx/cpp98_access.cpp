/* R618 feature probe: CPP98.ACCESS (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_access {
private:
    int priv;
protected:
    int prot;
public:
    int pub;
    int get() { return priv + prot + pub; }
};
int feat_cpp98_access_use(void) {
    feat_cpp98_access a;
    a.pub = 1;
    return a.get();
}
