/* R618 feature probe: CPP11.ENUM_CLASS (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
enum class feat_cpp11_color { red, green };
enum struct feat_cpp11_shape { circle };
int feat_cpp11_enum_class(feat_cpp11_color c) {
    feat_cpp11_color local = feat_cpp11_color::red;
    return (int)c + (int)local;
}
