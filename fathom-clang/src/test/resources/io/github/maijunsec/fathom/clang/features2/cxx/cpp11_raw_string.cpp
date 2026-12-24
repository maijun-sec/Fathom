/* R618 feature probe: CPP11.RAW_STRING (cpp11).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
const char *feat_cpp11_raw_string(void) {
    const char *s = R"(raw "string" with 
)";
    return s;
}
