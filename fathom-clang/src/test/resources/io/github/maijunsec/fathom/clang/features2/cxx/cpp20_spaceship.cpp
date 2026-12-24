/* R618 feature probe: CPP20.SPACESHIP (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <compare>
struct feat_cpp20_spaceship {
    int v;
    std::strong_ordering operator<=>(const feat_cpp20_spaceship &o) const {
        return std::strong_ordering(v - o.v);
    }
};
int feat_cpp20_spaceship_use(void) {
    feat_cpp20_spaceship a{1};
    feat_cpp20_spaceship b{2};
    return (a < b) ? 1 : 0;
}
