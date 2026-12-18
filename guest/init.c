#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <sys/reboot.h>
#include <time.h>
#include <unistd.h>

static uint64_t ns(void)
{
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) _exit(2);
    return (uint64_t)t.tv_sec * 1000000000ULL + (uint64_t)t.tv_nsec;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    puts("BENCH_READY");
    const uint64_t start = ns();
    volatile uint64_t sum = 0;
    for (uint64_t i = 1; i <= 1000000; i++) sum += i;
    const uint64_t end = ns();
    printf("BENCH_RESULT sum=%llu work_ns=%llu\n",
           (unsigned long long)sum, (unsigned long long)(end - start));
    puts("BENCH_DONE");
    if (sum != 500000500000ULL) return 1;
    if (getpid() == 1) {
        reboot(RB_AUTOBOOT);
        reboot(RB_POWER_OFF);
        for (;;) pause();
    }
    return 0;
}
