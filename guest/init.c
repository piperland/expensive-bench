#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

/* Public reproducible workload: sieve to 10,000 plus one million xorshift64*
 * steps. Both VM engines and native execute the same compiled guest binary. */
static uint64_t clock_ns(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t) != 0) _exit(2);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}

static unsigned sieve(void) {
    unsigned char composite[10001] = {0};
    for (unsigned p = 2; p <= 100; ++p) {
        if (composite[p]) continue;
        for (unsigned multiple = p * p; multiple <= 10000; multiple += p)
            composite[multiple] = 1;
    }
    unsigned count = 0;
    for (unsigned n = 2; n <= 10000; ++n) count += !composite[n];
    return count;
}

static uint64_t chain(void) {
    uint64_t state = UINT64_C(0x455850454e534956);
    for (unsigned i = 0; i < 1000000; ++i) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state *= UINT64_C(0x2545f4914f6cdd1d);
    }
    return state;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("EXPENSIVE_USERSPACE_INIT");
    puts("EXPENSIVE_READY");
    puts("BENCH_READY");
    const uint64_t start = clock_ns();
    unsigned count = sieve();
    uint64_t checksum = chain();
    const uint64_t elapsed = clock_ns() - start;
    printf("EXPENSIVE_RESULT:primes=%u,checksum=0x%016" PRIx64 "\n", count, checksum);
    printf("BENCH_RESULT primes=%u checksum=0x%016" PRIx64 " work_ns=%" PRIu64 "\n",
           count, checksum, elapsed);
    if (count != 1229 || checksum != UINT64_C(0xe71f1f2b0d47a648) || !elapsed)
        return 1;
    puts("EXPENSIVE_SHUTDOWN");
    puts("BENCH_DONE");
    if (getpid() == 1) {
        reboot(RB_AUTOBOOT);
        reboot(RB_POWER_OFF);
        for (;;) pause();
    }
    return 0;
}
