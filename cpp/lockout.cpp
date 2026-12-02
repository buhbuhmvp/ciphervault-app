// CipherVault — C++ port. lockout.cpp
#include "lockout.hpp"

#include <cstdio>
#include <cstring>

namespace cv {

uint64_t lockout_delay_seconds(uint32_t consecutive_failures) {
    if (consecutive_failures == 0) return 0;
    // 2^(n-1) with saturation: n >= 10 already exceeds the 300 s ceiling.
    uint64_t d = 1;
    uint32_t shift = consecutive_failures - 1;
    if (shift >= 63) return LOCKOUT_MAX_DELAY_S;
    d = (uint64_t)1 << shift;
    return d > LOCKOUT_MAX_DELAY_S ? LOCKOUT_MAX_DELAY_S : d;
}

int64_t lockout_next_allowed(int64_t now, int64_t previous_next_allowed, uint32_t failures_after) {
    int64_t base = now > previous_next_allowed ? now : previous_next_allowed;
    return base + (int64_t)lockout_delay_seconds(failures_after);
}

int64_t lockout_remaining(const LockState& s, int64_t now) {
    if (s.next_allowed_at <= now) return 0;
    return s.next_allowed_at - now;
}

std::string lockout_message(const LockState& s, int64_t now) {
    int64_t rem = lockout_remaining(s, now);
    char b[512];
    if (rem <= 0) {
        std::snprintf(b, sizeof b,
            "attempt allowed (%u consecutive failed attempt%s so far)",
            s.failures, s.failures == 1 ? "" : "s");
    } else {
        std::snprintf(b, sizeof b,
            "LOCKED OUT: %lld second%s to wait, then %u consecutive failed attempt%s. "
            "Waiting does not erase the counter; only a successful unlock does.",
            (long long)rem, rem == 1 ? "" : "s",
            s.failures, s.failures == 1 ? "" : "s");
    }
    return b;
}

void lock_state_encode(const LockState& s, unsigned char out[LOCK_STATE_WIRE]) {
    std::memset(out, 0, LOCK_STATE_WIRE);
    uint32_t f = s.failures;
    for (int i = 0; i < 4; ++i) out[i] = (unsigned char)((f >> (8 * i)) & 0xff);
    uint64_t tf = s.total_failures, lf = (uint64_t)s.last_failure_at, na = (uint64_t)s.next_allowed_at;
    for (int i = 0; i < 8; ++i) {
        out[4 + i]  = (unsigned char)((tf >> (8 * i)) & 0xff);
        out[12 + i] = (unsigned char)((lf >> (8 * i)) & 0xff);
        out[20 + i] = (unsigned char)((na >> (8 * i)) & 0xff);
    }
    out[28] = s.destroyed ? 1 : 0;
    out[29] = out[30] = out[31] = 0;
    uint64_t ls = (uint64_t)s.last_success_at;
    for (int i = 0; i < 8; ++i) out[32 + i] = (unsigned char)((ls >> (8 * i)) & 0xff);
}

LockState lock_state_decode(const unsigned char in[LOCK_STATE_WIRE]) {
    LockState s;
    auto rd64 = [&](size_t o) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= (uint64_t)in[o + i] << (8 * i);
        return v;
    };
    s.failures = (uint32_t)in[0] | ((uint32_t)in[1] << 8) | ((uint32_t)in[2] << 16) | ((uint32_t)in[3] << 24);
    s.total_failures = rd64(4);
    s.last_failure_at = (int64_t)rd64(12);
    s.next_allowed_at = (int64_t)rd64(20);
    s.destroyed = in[28] != 0;
    uint64_t ls = 0;
    for (int i = 0; i < 8; ++i) ls |= (uint64_t)in[32 + i] << (8 * i);
    s.last_success_at = (int64_t)ls;
    return s;
}

} // namespace cv
