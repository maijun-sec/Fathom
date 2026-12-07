/* R618 feature probe: CPP20.REQUIRES_CLAUSE (cpp20).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
template <typename T> int feat_cpp20_requires_clause(T a)
    requires requires(T x) { x + x; }
{
    return 1;
}
int feat_cpp20_requires_clause_use(void) {
    return feat_cpp20_requires_clause(1);
}
