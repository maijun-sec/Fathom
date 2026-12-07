/* R618 feature probe: C23.EMBED (c23).
 * One construct per file so a parse failure is attributable
 * to exactly one feature.  Do not edit by hand - regenerate
 * with fathom-clang/scripts/gen_feature_corpus.py. */
int feat_c23_embed(void) {
    static const unsigned char data[] = {
#embed "embed_payload.bin"
    };
    return (int)data[0];
}
