/* Five Dynamic Store RPCs seen in 20H392 stacks. Keep the latest call per
 * client thread. Reply rights are opaque correlation keys, never dereferenced
 * or printed. The existing IPC code owns every right throughout its use. */
extern void proc_selfname(char *, int);
extern int proc_selfpid(void);
void in2020_configd_exit(int);

enum flight_event { CLIENT_SEND, CLIENT_RESULT, SERVER_DEQUEUE, SERVER_REPLY, CLIENT_RECEIVE };
enum flight_flags { STARTED = 1, SENT = 2, DEQUEUED = 4, REPLY_ATTEMPT = 8, RECEIVED = 16 };
struct store_flight {
    int pid, id;
    uint64_t tid, started, latest;
    uintptr_t reply_key;
    unsigned flags, starts, completed, replaced;
    mach_msg_return_t send_kr, receive_kr;
};
static struct store_flight flights[64];
static unsigned flight_overflow;
static LCK_SPIN_DECLARE(flight_lock, &ipc_lck_grp);

static bool
flight_route(mach_msg_id_t id)
{
    return id == 20016 || id == 20017 || id == 20020 || id == 20021 || id == 20025;
}

/* Caller holds flight_lock. All fields apart from cumulative counters describe
 * one call. A receive with an error is retained. Missing phases stay unset. */
static void
flight_update(enum flight_event event, int pid, uint64_t tid, int id,
    uintptr_t key, mach_msg_return_t kr, uint64_t now)
{
    struct store_flight *row = NULL, *empty = NULL;
    bool peer = event == SERVER_DEQUEUE || event == SERVER_REPLY;
    for (unsigned i = 0; i < sizeof(flights) / sizeof(flights[0]); ++i) {
        struct store_flight *candidate = &flights[i];
        if (!empty && !candidate->pid) empty = candidate;
        if (candidate->pid != pid) continue;
        if (peer) {
            if (!key || candidate->reply_key != key || candidate->id != id) continue;
            if (row) return; /* Ambiguous live reply rights. */
        } else if (candidate->tid != tid) continue;
        row = candidate;
        if (!peer) break;
    }
    if (event == CLIENT_SEND) {
        if (!row) row = empty;
        if (!row) {
            ++flight_overflow;
            return;
        }
        unsigned replaced = row->replaced + (row->starts && !(row->flags & RECEIVED) && !row->send_kr);
        *row = (struct store_flight){ .pid = pid, .tid = tid, .id = id,
            .started = now, .latest = now, .reply_key = key, .flags = STARTED,
            .starts = row->starts + 1, .completed = row->completed, .replaced = replaced };
        return;
    }
    if (!row || row->id != id) return;
    if (event == CLIENT_RESULT) {
        row->flags |= SENT;
        row->send_kr = kr;
        if (kr) row->reply_key = 0;
    } else if (event == SERVER_DEQUEUE) {
        row->flags |= DEQUEUED;
    } else if (event == SERVER_REPLY) {
        row->flags |= REPLY_ATTEMPT;
    } else if (event == CLIENT_RECEIVE) {
        if (!key || row->reply_key != key) return;
        row->flags |= RECEIVED;
        row->receive_kr = kr;
        row->completed += kr == MACH_MSG_SUCCESS;
        row->reply_key = 0;
    }
    row->latest = now;
}

static void
flight_event(enum flight_event event, mach_msg_id_t wire_id, uintptr_t key, mach_msg_return_t kr)
{
    if (wire_id < 20016 || wire_id > 20125) return;
    int id = (event == SERVER_REPLY || event == CLIENT_RECEIVE) ? wire_id - 100 : wire_id;
    if (!flight_route(id)) return;
    char name[16];
    proc_selfname(name, sizeof(name));
    if (strcmp(name, "configd")) return;
    int pid = proc_selfpid();
    uint64_t tid = thread_tid(current_thread());
    lck_spin_lock(&flight_lock);
    flight_update(event, pid, tid, id, key, kr, mach_absolute_time());
    lck_spin_unlock(&flight_lock);
}

void
in2020_configd_exit(int pid)
{
    uint64_t exit_tid = thread_tid(current_thread());
    unsigned rows = 0;
    /* Copy one thread at a time. Concurrent teardown can still finish a
     * receive; each line reports its own sampling time. No printf under lock. */
    for (unsigned i = 0; i < sizeof(flights) / sizeof(flights[0]); ++i) {
        lck_spin_lock(&flight_lock);
        struct store_flight row = flights[i];
        if (row.pid == pid) flights[i] = (struct store_flight){0};
        uint64_t now = mach_absolute_time();
        unsigned overflow = flight_overflow;
        lck_spin_unlock(&flight_lock);
        if (row.pid == pid) {
            ++rows;
            printf("SMRPC165 THREAD pid=%d tid=%llu exit_tid=%llu id=%d flags=0x%x starts=%u completed=%u replaced=%u send=0x%x recv=0x%x age_ticks=%llu idle_ticks=%llu\n",
                pid, row.tid, exit_tid, row.id, row.flags, row.starts, row.completed,
                row.replaced, row.send_kr, row.receive_kr, now-row.started, now-row.latest);
        }
        if (i + 1 == sizeof(flights) / sizeof(flights[0]))
            printf("SMRPC165 EXIT_END pid=%d exit_tid=%llu rows=%u overflow_total=%u\n",
                pid, exit_tid, rows, overflow);
    }
}
