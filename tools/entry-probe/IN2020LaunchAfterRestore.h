/* SPDX-License-Identifier: BSD-2-Clause-Patent */
extern int kebab_device_keybag_bootstrap(void);
extern int kebab_aks_userclient_start(void);

/* Called once from the successful signed formatter's PID 1 exit path, before
 * exit1. Native exec switches initproc and retires the old task. */
static void __attribute__((noreturn))
in2020_launch_after_restore(proc_t p)
{
    if (p != initproc || proc_getpid(p) != 1 || !proc_is64bit(p) ||
        !in2020_native_owner_accepted || !in2020_first_exec_armed) {
        in2020_first_exec_stop(EAUTH);
    }
    int error = kebab_device_keybag_bootstrap();
    if (!error) error = kebab_aks_userclient_start();
    printf("SMLAUNCH134 AKS status=0x%x ready=%d\n", (unsigned)error, error == 0);
    if (error) in2020_first_exec_stop(EAUTH);

    task_t previous = current_task();
    vm_map_t map = get_task_map(previous);
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        in2020_first_exec_stop(ENOMEM);
    }
    in2020_dyld_user_armed = true;
    printf("SMLAUNCH134 HANDOFF pid=1 path=/sbin/launchd\n");
    error = load_init_program_at_path(p, scratch, "/sbin/launchd");
    const bool switched = task_did_exec(previous);
    printf("SMLAUNCH134 EXEC status=%d switched=%d\n", error, switched);
    if (switched) {
        /* The original thread must take its pending termination AST. */
        thread_exception_return();
        in2020_first_exec_stop(EIO);
    }
    (void)mach_vm_deallocate(map, scratch, page);
    in2020_first_exec_stop(error ? error : EBADEXEC);
}
