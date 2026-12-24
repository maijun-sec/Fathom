/* R618 feature probe: CPP98.INHERITANCE (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
class feat_cpp98_base {
public:
    int base_value() { return 1; }
};
class feat_cpp98_derived : public feat_cpp98_base {
public:
    int derived_value() { return base_value() + 1; }
};
int feat_cpp98_inheritance(void) {
    feat_cpp98_derived d;
    return d.derived_value();
}
