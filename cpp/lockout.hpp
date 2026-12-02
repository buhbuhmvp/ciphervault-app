// CipherVault — C++ port. lockout.hpp
// Persistent exponential lockout — the SAFE replacement for auto-wipe (which is forbidden).
// The counter lives in the vault file itself (see keyring.hpp: LockState sealed under keK),
// so it survives process restart and copy of the file.
#pragma once

#include "vault.hpp"

#include <cstdint>
#include <string>

namespace cv {

constexpr uint64_t LOCKOUT_MAX_DELAY_S = 300;  // 5 minutes, hard ceiling
constexpr uint32_t LOCKOUT_WARN_AT     = 3;    // print the loud warning from here on

// Delay after the n-th consecutive failure: min(2^(n-1), 300) seconds. n = 0 -> 0.
// Computed with saturation so huge counters cannot overflow.
uint64_t lockout_delay_seconds(uint32_t consecutive_failures);

// next_allowed_at for a fresh failure at now = max(now, previous next_allowed_at) + delay.
// Using max() means the delay does not silently expire while the program was not running
// *during* an active lockout: a locked-out attacker who waits longer than the delay gets in
// on schedule, which is what the delay is for, but a long absence never *shortens* the next one.
int64_t lockout_next_allowed(int64_t now, int64_t previous_next_allowed, uint32_t failures_after);

// Persisted per-vault lockout state.
struct LockState {
    uint32_t failures        = 0;   // consecutive failures since last success
    uint64_t total_failures  = 0;   // lifetime, informational
    int64_t  last_failure_at = 0;   // unix seconds, 0 = never
    int64_t  next_allowed_at = 0;   // unix seconds; unlock refused before this
    int64_t  last_success_at = 0;   // unix seconds, 0 = never
    bool     destroyed       = false; // tombstone flag; destroy() overwrites the file, so this
                                      // only ever appears in a vault that was being destroyed
};

// Seconds until the lockout allows the next attempt; 0 if not locked out.
int64_t lockout_remaining(const LockState& s, int64_t now);

// Human message for the console (no secrets in it).
std::string lockout_message(const LockState& s, int64_t now);

// Fixed wire encoding stored in the vault header (little-endian).
//   0..3 failures | 4..11 total_failures | 12..19 last_failure_at | 20..27 next_allowed_at
//   28 destroyed | 29..31 flags (zero) | 32..39 last_success_at
constexpr size_t LOCK_STATE_WIRE = 40;
void lock_state_encode(const LockState& s, unsigned char out[LOCK_STATE_WIRE]);
LockState lock_state_decode(const unsigned char in[LOCK_STATE_WIRE]);

} // namespace cv
