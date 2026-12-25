/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* The formatter needed /dev/console. Return PID 1 to a boot-time empty fd table. */
static int
in2020_launch_close_stdio(proc_t p)
{
    unsigned closed = 0;
    int error = 0;
    for (int fd = 0; fd <= 2; ++fd) {
        error = close_nocancel(p, fd);
        if (!error) {
            ++closed;
        } else if (error != EBADF) {
            break;
        } else {
            error = 0;
        }
    }
    proc_fdlock(p);
    const bool empty = fdt_next(p, -1, false).fdti_fp == NULL;
    proc_fdunlock(p);
    if (!error && !empty) error = EBUSY;
    printf("SMLAUNCH135 STDIO errno=%d closed=%u empty=%d\n", error, closed, empty);
    return error;
}
