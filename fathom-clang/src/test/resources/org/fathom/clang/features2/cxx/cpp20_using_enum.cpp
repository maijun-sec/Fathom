/* R618 feature probe: CPP20.USING_ENUM (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
enum class feat_cpp20_color { red, green };
int feat_cpp20_using_enum(void) {
    using enum feat_cpp20_color;
    return (int)red;
}
