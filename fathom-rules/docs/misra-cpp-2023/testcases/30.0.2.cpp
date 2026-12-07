// MISRA C++:2023 — Rule 30.0.2
// Category: Required
//
// Read/write separated by positioning operation.

#include <fstream>
#include <string>

// Non-compliant: read after write without seek
void bad() {
    std::fstream f{"hello.txt"};
    f << "Hello\n";
    std::string s;
    std::getline(f, s);        // Non-compliant
}

// Compliant: seekg between write and read
void good() {
    std::fstream f{"hello.txt"};
    f << "Hello\n";
    f.seekg(0);
    std::string s;
    std::getline(f, s);
}
