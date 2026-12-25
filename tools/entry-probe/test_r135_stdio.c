/* Exercise the actual fd close and final table check without touching host fds. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>

typedef struct mock_proc {
    unsigned open_mask;
    bool locked;
    int close_error_at;
} *proc_t;
struct fdt_iterator { const void *fdti_fp; };

static int close_nocancel(proc_t p, int fd)
{
    assert(fd >= 0 && fd <= 2 && !p->locked);
    if (fd == p->close_error_at) return EIO;
    const unsigned mask = 1u << fd;
    if (!(p->open_mask & mask)) return EBADF;
    p->open_mask &= ~mask;
    return 0;
}

static void proc_fdlock(proc_t p) { assert(!p->locked); p->locked = true; }
static void proc_fdunlock(proc_t p) { assert(p->locked); p->locked = false; }
static struct fdt_iterator fdt_next(proc_t p, int start, bool only_settled)
{
    assert(p->locked && start == -1 && !only_settled);
    return (struct fdt_iterator){.fdti_fp = p->open_mask ? p : NULL};
}

#include "IN2020LaunchStdio.h"

int main(void)
{
    struct mock_proc process = {.close_error_at = -1};
    proc_t p = &process;
    p->open_mask = 0x7;
    assert(in2020_launch_close_stdio(p) == 0 && !p->open_mask && !p->locked);
    p->open_mask = 0x5;
    assert(in2020_launch_close_stdio(p) == 0 && !p->open_mask && !p->locked);
    assert(in2020_launch_close_stdio(p) == 0 && !p->open_mask);
    p->open_mask = 0x17;
    assert(in2020_launch_close_stdio(p) == EBUSY && p->open_mask == 0x10 && !p->locked);
    p->open_mask = 0x7;
    p->close_error_at = 1;
    assert(in2020_launch_close_stdio(p) == EIO && p->open_mask == 0x6 && !p->locked);
    puts("launch stdio controls passed");
    return 0;
}
