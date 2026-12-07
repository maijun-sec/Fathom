/* R618 feature probe: CPP98.USING_DECL (cpp98).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
namespace feat_cpp98_using_ns {
int value() { return 7; }
}
using feat_cpp98_using_ns::value;
int feat_cpp98_using_decl(void) {
    return value();
}
