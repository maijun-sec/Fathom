/* R618 feature probe: C90.UNION (c90).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
union feat_c90_union { int i; char c[4]; };
int feat_c90_union(void) {
    union feat_c90_union u;
    u.i = 0;
    u.c[0] = 1;
    return u.i;
}
