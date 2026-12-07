// MISRA C++:2023 — Rule 5.13.7
// Category: Required
//
// String literals with different encoding prefixes shall not be concatenated.

#include <cstdint>
#include <string>

// Non-compliant: mixing u8"" and L""
const char* bad1 = u8"hello" L"world";  // Non-compliant

// Non-compliant: mixing u"" and ""
const char16_t* bad2 = u"hi" "there";   // Non-compliant

// Compliant: same prefix
const char* good1 = "hello" "world";
const char16_t* good2 = u"hi" u"there";
const wchar_t* good3 = L"foo" L"bar";
