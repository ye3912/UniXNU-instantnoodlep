/* Exercise the real handoff function with controlled process and VM results. */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <setjmp.h>
#include <string.h>

typedef struct process { int pid; } *proc_t;
typedef void *task_t;
typedef void *vm_map_t;
typedef uint64_t mach_vm_size_t, mach_vm_address_t;
enum { EAUTH = 80, EIO = 5, EBADEXEC = 85, ENOMEM = 12 };
enum { KERN_SUCCESS, VM_FLAGS_ANYWHERE, VM_KERN_MEMORY_NONE };
enum endpoint { STOP = 1, RETIRE };

static struct process initial = {1}, child = {2};
static proc_t initproc;
static const bool in2020_native_owner_accepted = true, in2020_first_exec_armed = true;
static bool in2020_dyld_user_armed, switched, fail_allocate;
static int boot_error, publish_error, exec_error, stopped;
static unsigned published, executions, freed;
static jmp_buf escape;

static int proc_getpid(proc_t p) { return p->pid; }
static bool proc_is64bit(proc_t p) { return p == initproc; }
static int kebab_device_keybag_bootstrap(void) { return boot_error; }
static int kebab_aks_userclient_start(void) { ++published; return publish_error; }
static vm_map_t get_task_map(task_t task) { return task; }
static task_t current_task(void) { return &initial; }
static mach_vm_size_t vm_map_page_size(vm_map_t map) { assert(map != NULL); return 4096; }
static bool task_did_exec(task_t task) { assert(task == current_task()); return switched; }
static void __attribute__((noreturn)) in2020_first_exec_stop(int error)
{
    stopped = error;
    longjmp(escape, STOP);
}
static void __attribute__((noreturn)) thread_exception_return(void) { longjmp(escape, RETIRE); }

static int mach_vm_allocate_kernel(vm_map_t map, mach_vm_address_t *address,
    mach_vm_size_t size, int flags, int usage)
{
    assert(map == current_task() && size == 4096);
    assert(flags == VM_FLAGS_ANYWHERE && usage == VM_KERN_MEMORY_NONE);
    if (fail_allocate) return 1;
    *address = 0x4000;
    return 0;
}
static int mach_vm_deallocate(vm_map_t map, mach_vm_address_t address, mach_vm_size_t size)
{
    assert(map == current_task() && address == 0x4000 && size == 4096 && !switched);
    ++freed;
    return 0;
}
static int load_init_program_at_path(proc_t p, mach_vm_address_t scratch, const char *path)
{
    assert(p == initproc && scratch == 0x4000 && !strcmp(path, "/sbin/launchd"));
    assert(in2020_dyld_user_armed);
    ++executions;
    return exec_error;
}

#include "IN2020LaunchAfterRestore.h"

static int run_handoff(proc_t p)
{
    const int result = setjmp(escape);
    if (result) return result;
    in2020_launch_after_restore(p);
}

int main(void)
{
    initproc = &initial;
    assert(run_handoff(&child) == STOP && stopped == EAUTH && !published && !executions);
    boot_error = EIO;
    assert(run_handoff(initproc) == STOP && stopped == EAUTH && !published && !executions);
    boot_error = 0;
    publish_error = EIO;
    assert(run_handoff(initproc) == STOP && stopped == EAUTH && published == 1 && !executions);
    publish_error = 0;
    fail_allocate = true;
    assert(run_handoff(initproc) == STOP && stopped == ENOMEM && !executions && !freed);
    fail_allocate = false;
    exec_error = EIO;
    assert(run_handoff(initproc) == STOP && stopped == EIO && executions == 1 && freed == 1);
    exec_error = 0;
    assert(run_handoff(initproc) == STOP && stopped == EBADEXEC && executions == 2 && freed == 2);
    switched = true;
    assert(run_handoff(initproc) == RETIRE && executions == 3 && freed == 2);
    puts("launch handoff controls passed");
    return 0;
}
