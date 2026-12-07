// MISRA C++:2023 — Rule 5.13.2
// Category: Required
//
// Octal/hex/UCN escape sequences shall be terminated.

#include <cstdint>

// Non-compliant: \x followed by non-hex / no terminator
int32_t bad1 = '\xZZ';       // Non-compliant — not a hex escape

// Non-compliant: \u not 4 hex digits
int32_t bad2 = '\u123';      // Non-compliant — only 3 hex digits

// Compliant: \x with hex digits
int32_t good1 = '\x41';

// Compliant: \u with exactly 4 hex digits
int32_t good2 = u'\u00E9';

// Compliant: \U with exactly 8 hex digits
int32_t good3 = U'\U00000041';
