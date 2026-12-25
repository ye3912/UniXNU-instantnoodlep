/* SystemConfiguration config.defs MIG routes seen in the 20H392 exit stacks. */
#define IN2020_STORE_TRACE_LIMIT 16

/* These BSD process accessors are declared in sys/proc.h, whose type
 * definitions conflict with this Mach compilation unit. */
extern void proc_selfname(char *buf, int size);
extern int proc_selfpid(void);

enum in2020_store_phase {
    IN2020_STORE_SEND,
    IN2020_STORE_SEND_RESULT,
    IN2020_STORE_RECEIVE,
    IN2020_STORE_PHASE_COUNT,
};

static int
in2020_store_route(mach_msg_id_t id)
{
    switch (id) {
    case 20016: case 20116: return 0; /* configget_m */
    case 20020: case 20120: return 1; /* notifychanges */
    case 20021: case 20121: return 2; /* notifyviaport */
    case 20025: case 20125: return 3; /* notifyset */
    default: return -1;
    }
}

static void
in2020_store_trace(enum in2020_store_phase phase, mach_msg_id_t id,
    ipc_port_t port, mach_msg_return_t result)
{
    const int route = in2020_store_route(id);
    if (route < 0) {
        return;
    }
    char name[16];
    proc_selfname(name, sizeof(name));
    if (strcmp(name, "configd")) {
        return;
    }

    static unsigned counts[IN2020_STORE_PHASE_COUNT][4][2];
    unsigned *counter = &counts[phase][route][id >= 20100];
    unsigned index = __atomic_fetch_add(counter, 1, __ATOMIC_RELAXED);
    if (index >= IN2020_STORE_TRACE_LIMIT) {
        if (index == IN2020_STORE_TRACE_LIMIT) {
            printf("SMSTORE163 LIMIT id=%d phase=%u\n", id, phase);
        }
        return;
    }

    pid_t receiver = -1;
    unsigned queued = 0;
    if (IP_VALID(port)) {
        ip_mq_lock(port);
        if (ip_active(port)) {
            receiver = ipc_port_get_receiver_task_locked(port, NULL);
            queued = port->ip_messages.imq_msgcount;
        }
        ip_mq_unlock(port);
    }
    static const char *const names[] = {"SEND", "SEND_RESULT", "RECEIVE"};
    printf("SMSTORE163 %s id=%d pid=%d tid=%llu owner=%d queued=%u kr=0x%x\n",
        names[phase], id, proc_selfpid(), thread_tid(current_thread()), receiver, queued, result);
}
