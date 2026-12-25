/* SPDX-License-Identifier: MIT */
#include <sys/fcntl.h>
#include <os/atomic_private.h>

extern bool in2020_dyld_user_armed;
extern unsigned long cs_native4k_full_blocks, cs_native4k_ready_blobs;
unsigned int in2020_dyld_mapped;

static unsigned int in2020_dyld_first_call;
static unsigned int in2020_dyld_open_lines;
static unsigned int in2020_dyld_fcntl_lines;
static unsigned int in2020_dyld_post_map_calls;

static void
in2020_dyld_syscall(unsigned short code, int error, struct uthread *uthread)
{
    if (os_atomic_cmpxchg(&in2020_dyld_first_call, 0, 1, relaxed)) {
        printf("SMEL0119 FIRST pid=1 syscall=%u errno=%d\n", code, error);
    }
    if (os_atomic_load(&in2020_dyld_mapped, acquire)) {
        unsigned int sequence = os_atomic_inc_orig(&in2020_dyld_post_map_calls, relaxed);
        if (sequence < 64) {
            printf("SMBOOT126 USER seq=%u syscall=%u errno=%d\n", sequence + 1, code, error);
        }
    }
    switch (code) {
    case SYS_open:
    case SYS_open_nocancel:
    case SYS_openat:
    case SYS_openat_nocancel: {
        unsigned index = code == SYS_openat || code == SYS_openat_nocancel;
        char path[256];
        vm_size_t copied;
        /* This copyinstr ABI always writes the length, including on failure. */
        if (!copyinstr((user_addr_t)uthread->uu_arg[index], path, sizeof(path), &copied) &&
            (!strncmp(path, "dyld_shared_cache", sizeof("dyld_shared_cache") - 1) ||
             !strncmp(path, "/private/preboot/System/Library/Caches/com.apple.dyld", sizeof("/private/preboot/System/Library/Caches/com.apple.dyld") - 1) ||
             !strncmp(path, "/System/Library/Caches/com.apple.dyld", sizeof("/System/Library/Caches/com.apple.dyld") - 1)) &&
            os_atomic_inc_orig(&in2020_dyld_open_lines, relaxed) < 64) {
            int dirfd = index ? (int)uthread->uu_arg[0] : AT_FDCWD;
            printf("SMEL0119 OPEN code=%u errno=%d fd=%d dirfd=%d path=%s\n",
                code, error, error ? -1 : uthread->uu_rval[0], dirfd, path);
        }
        break;
    }
    case SYS_fcntl:
    case SYS_fcntl_nocancel:
        if ((int)uthread->uu_arg[1] == F_ADDFILESIGS_RETURN &&
            os_atomic_inc_orig(&in2020_dyld_fcntl_lines, relaxed) < 64) {
            printf("SMEL0119 CACHE_SIG fd=%d errno=%d full16k=%lu ready=%lu\n",
                (int)uthread->uu_arg[0], error, os_atomic_load(&cs_native4k_full_blocks, relaxed),
                os_atomic_load(&cs_native4k_ready_blobs, relaxed));
        }
        break;
    case SYS_shared_region_check_np:
        printf("SMEL0119 REGION_CHECK errno=%d\n", error);
        break;
    case SYS_shared_region_map_and_slide_2_np:
        printf("SMEL0119 MAP syscall=%u errno=%d full16k=%lu ready=%lu\n", code, error,
            os_atomic_load(&cs_native4k_full_blocks, relaxed), os_atomic_load(&cs_native4k_ready_blobs, relaxed));
        if (!error && os_atomic_load(&cs_native4k_ready_blobs, relaxed) >= 43 &&
            os_atomic_cmpxchg(&in2020_dyld_mapped, 0, 1, release)) {
            printf("SMBOOT126 RESUME pid=1\n");
        }
        break;
    default:
        break;
    }
}
