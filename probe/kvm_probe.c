#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#if !defined(__x86_64__)
#error This probe requires an x86-64 host and guest.
#endif

/* In real mode: mov al,42; mov [0x1000],al; out 0xe9,al; hlt. */
static const uint8_t guest[] = {0xb0, 0x2a, 0xa2, 0x00, 0x10, 0xe6, 0xe9, 0xf4};

int main(void)
{
    int rc = 1;
    int kvm = -1, vm = -1, vcpu = -1;
    int api = -1, map_len = -1;
    const size_t page = 4096, mem_len = 2 * page;
    uint8_t *mem = MAP_FAILED;
    struct kvm_run *run = MAP_FAILED;
    const char *stage = "open /dev/kvm";
    unsigned long dirty_bitmap = 0;
    unsigned io_seen = 0, halt_seen = 0;

    kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
    if (kvm < 0) goto sysfail;
    stage = "KVM_GET_API_VERSION";
    api = ioctl(kvm, KVM_GET_API_VERSION, 0UL);
    if (api < 0) goto sysfail;
    if (api != KVM_API_VERSION) {
        fprintf(stderr, "FAIL: KVM API version %d, expected %d\n", api, KVM_API_VERSION);
        goto out;
    }

    stage = "KVM_CHECK_EXTENSION(KVM_CAP_USER_MEMORY)";
    int user_mem = ioctl(kvm, KVM_CHECK_EXTENSION, KVM_CAP_USER_MEMORY);
    if (user_mem < 0) goto sysfail;
    if (!user_mem) {
        fprintf(stderr, "FAIL: KVM user memory capability unavailable\n");
        goto out;
    }

    stage = "KVM_CREATE_VM";
    vm = ioctl(kvm, KVM_CREATE_VM, 0UL);
    if (vm < 0) goto sysfail;
    stage = "mmap guest RAM";
    mem = mmap(NULL, mem_len, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) goto sysfail;
    memcpy(mem, guest, sizeof guest);

    struct kvm_userspace_memory_region region = {
        .slot = 0,
        .flags = KVM_MEM_LOG_DIRTY_PAGES,
        .guest_phys_addr = 0,
        .memory_size = mem_len,
        .userspace_addr = (uint64_t)(uintptr_t)mem
    };
    stage = "KVM_SET_USER_MEMORY_REGION";
    if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region) < 0) goto sysfail;
    stage = "KVM_CREATE_VCPU";
    vcpu = ioctl(vm, KVM_CREATE_VCPU, 0UL);
    if (vcpu < 0) goto sysfail;

    stage = "KVM_GET_VCPU_MMAP_SIZE";
    map_len = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0UL);
    if (map_len < 0) goto sysfail;
    if ((size_t)map_len < sizeof(struct kvm_run)) {
        fprintf(stderr, "FAIL: invalid vCPU mmap size %d\n", map_len);
        goto out;
    }
    stage = "mmap vCPU run state";
    run = mmap(NULL, (size_t)map_len, PROT_READ | PROT_WRITE,
               MAP_SHARED, vcpu, 0);
    if (run == MAP_FAILED) goto sysfail;

    struct kvm_sregs sregs;
    stage = "KVM_GET_SREGS";
    if (ioctl(vcpu, KVM_GET_SREGS, &sregs) < 0) goto sysfail;
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    sregs.ds.base = 0;
    sregs.ds.selector = 0;
    stage = "KVM_SET_SREGS";
    if (ioctl(vcpu, KVM_SET_SREGS, &sregs) < 0) goto sysfail;

    struct kvm_regs regs = {.rip = 0, .rflags = 2};
    stage = "KVM_SET_REGS";
    if (ioctl(vcpu, KVM_SET_REGS, &regs) < 0) goto sysfail;

    for (unsigned attempt = 0; attempt < 16; ++attempt) {
        stage = "KVM_RUN";
        if (ioctl(vcpu, KVM_RUN, 0UL) < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            goto sysfail;
        }
        if (run->exit_reason == KVM_EXIT_IO) {
            if (io_seen || run->io.direction != KVM_EXIT_IO_OUT ||
                run->io.port != 0xe9 || run->io.size != 1 ||
                run->io.count != 1 || run->io.data_offset >= (uint64_t)map_len ||
                ((const uint8_t *)run)[run->io.data_offset] != 42) {
                fprintf(stderr, "FAIL: invalid guest I/O\n");
                goto out;
            }
            io_seen = 1;
        } else if (run->exit_reason == KVM_EXIT_HLT) {
            halt_seen = 1;
            break;
        } else {
            fprintf(stderr, "FAIL: unexpected KVM exit %u\n", run->exit_reason);
            goto out;
        }
    }
    if (!io_seen || !halt_seen || mem[page] != 42) {
        fprintf(stderr, "FAIL: guest output, halt or memory write missing\n");
        goto out;
    }

    struct kvm_dirty_log log = {.slot = 0, .dirty_bitmap = &dirty_bitmap};
    stage = "KVM_GET_DIRTY_LOG";
    if (ioctl(vm, KVM_GET_DIRTY_LOG, &log) < 0) goto sysfail;
    if (!(dirty_bitmap & (1UL << 1))) {
        fprintf(stderr, "FAIL: guest-written page not marked dirty\n");
        goto out;
    }

    printf("{\"status\":\"PASS\",\"kvm_api\":%d,\"guest_io\":%u,"
           "\"guest_halt\":%u,\"guest_memory_write\":42,"
           "\"dirty_page_1\":true}\n", api, io_seen, halt_seen);
    rc = 0;
    goto out;

sysfail:
    fprintf(stderr, "FAIL: %s: %s\n", stage, strerror(errno));
out:
    if (run != MAP_FAILED) munmap(run, (size_t)map_len);
    if (vcpu >= 0) close(vcpu);
    if (vm >= 0) close(vm);
    if (mem != MAP_FAILED) munmap(mem, mem_len);
    if (kvm >= 0) close(kvm);
    return rc;
}
