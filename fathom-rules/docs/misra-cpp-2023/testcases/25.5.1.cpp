// MISRA C++:2023 — Rule 25.5.1
// Category: Required
//
// setlocale / std::locale::global shall not be called.

#include <clocale>
#include <locale>

void bad1() {
    setlocale(LC_ALL, "C");    // Non-compliant
}

void bad2() {
    std::locale::global(std::locale(""));  // Non-compliant
}

void good() {
    // no locale changes
}
