// exp41: the table a node and the resume helper share: a file in tmpfs, mapped and locked by both, one entry per suspend
// the node holds. Every way out of an entry is a compare-and-swap on one word that holds the cut's incarnation and its
// state, so a save whose suspend was taken over cannot be published, an entry is not used for another cut while the helper
// acts on it, and a helper that was delayed cannot act on a newer cut.
#pragma once
#include <stdatomic.h>
#include <stdint.h>
#define HELD_N 256
struct held {
    char uuid[80];
    _Atomic uint64_t word;    // incarnation << 8 | state
    _Atomic uint64_t since;   // CLOCK_BOOTTIME ms; of the incarnation in `word` when that word is read before and after it
    _Atomic uint64_t resumed_ms;  // CLOCK_BOOTTIME ms at which the helper last finished a resume of this entry
    uint64_t pad;
};
enum {
    FREE = 0,
    HELD = 1,          // the entry is complete, the suspend ioctl follows
    TAKEN = 2,         // the helper has taken the suspend over and resumed: never publish
    GIVEN_UP = 3,      // the holder gave up (its own deadline) and resumes itself: never publish
    COPIED = 4,        // the last copy is complete and was made under this suspend: the save may be published
    TAKEN_COPIED = 5,  // COPIED, taken over afterwards: the copy was complete
    BUSY = 8,          // the helper is resuming: nobody else changes the entry
    SETUP = 9          // the holder is writing the entry, nothing is suspended yet
};
static inline uint64_t hstate(uint64_t w) { return w & 255; }
static inline uint64_t hword(uint64_t w, uint64_t st) { return (w & ~255ull) | st; }  // same incarnation
static inline uint64_t hnext(uint64_t w, uint64_t st) { return (w & ~255ull) + 256 + st; }  // a new cut
// No udev cookie: an invented one makes udev run `dmsetup udevcomplete` on a semaphore that could belong to another command.
// What udev may do with a Sandbox's LV belongs in a udev rule of the host.
#define HELD_UDEV 0
