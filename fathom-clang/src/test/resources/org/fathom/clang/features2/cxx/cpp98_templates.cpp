/* R618 feature probe: CPP98.TEMPLATES (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T> T feat_cpp98_tmpl_add(T a, T b) { return a + b; }
template <typename T> struct feat_cpp98_tmpl_box {
    T value;
    T get() const { return value; }
};
int feat_cpp98_templates(void) {
    feat_cpp98_tmpl_box<int> b;
    b.value = 1;
    return feat_cpp98_tmpl_add(1, 2) + b.get();
}
