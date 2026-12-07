// MISRA C++:2023 — Rule 4.6.1
// Category: Required
// Analysis: Undecidable, System
//
// Operations on a memory location shall be sequenced appropriately.

#include <cstdint>
#include <thread>
#include <atomic>

extern int32_t shared_counter;

// Non-compliant: unsynchronized access to shared variable
void increment_race() {
    ++shared_counter;        // Non-compliant — data race
}

// Non-compliant: read-modify-write not atomic
void increment_race2() {
    int32_t v = shared_counter;  // Non-compliant
    ++v;
    shared_counter = v;
}

// Compliant: use std::atomic
void increment_safe() {
    std::atomic_ref<int32_t> ref(shared_counter);
    ref.fetch_add(1);
}

// Compliant: lock guard
extern void lock();
extern void unlock();
void increment_locked() {
    lock();
    ++shared_counter;        // Compliant — critical section
    unlock();
}

int32_t shared_counter = 0;
