/* R618 feature probe: CPP23.EXPLICIT_OBJECT_PARAM (cpp23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
struct feat_cpp23_explicit_object {
    int v;
    int get(this feat_cpp23_explicit_object &self) { return self.v; }
};
int feat_cpp23_explicit_object_param(void) {
    feat_cpp23_explicit_object o{1};
    return o.get();
}
