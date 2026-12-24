/* R618 feature probe: CPP20.SPACESHIP_BUILTIN (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
#include <compare>
struct feat_cpp20_spaceship_builtin {
    int v;
    auto operator<=>(const feat_cpp20_spaceship_builtin &o) const {
        return v <=> o.v;
    }
};
int feat_cpp20_spaceship_builtin_use(void) {
    feat_cpp20_spaceship_builtin a{1};
    feat_cpp20_spaceship_builtin b{2};
    return (a < b) ? 1 : 0;
}
