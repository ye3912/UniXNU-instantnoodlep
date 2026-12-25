#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef int mach_msg_id_t, mach_msg_return_t;
#define MACH_MSG_SUCCESS 0
#define LCK_SPIN_DECLARE(name, group) int name
static int locked, pid = 35;
static uint64_t tid = 349, ticks;
static const char *name = "configd";
static void lck_spin_lock(int *unused) { (void)unused; assert(!locked++); }
static void lck_spin_unlock(int *unused) { (void)unused; assert(locked-- == 1); }
static uint64_t mach_absolute_time(void) { return ++ticks; }
static uint64_t current_thread(void) { return tid; }
static uint64_t thread_tid(uint64_t value) { return value; }
int proc_selfpid(void) { return pid; }
void proc_selfname(char *out, int len) { snprintf(out, len, "%s", name); }
/* The XNU ARM64 uint64_t printf spelling is unsigned long long. */
#pragma clang diagnostic ignored "-Wformat"
#include "IN2020ConfigdFlight.inc"

int main(void)
{
    name = "another";
    flight_event(CLIENT_SEND, 20021, 42, 0);
    name = "configd";
    flight_event(CLIENT_SEND, 20019, 42, 0);
    assert(!flights[0].pid);
    flight_event(CLIENT_SEND, 20021, 42, 0);
    flight_event(CLIENT_RESULT, 20021, 0, 0);
    tid = 752;
    flight_event(SERVER_DEQUEUE, 20021, 42, 0);
    flight_event(SERVER_REPLY, 20121, 42, 0);
    tid = 349;
    flight_event(CLIENT_RECEIVE, 20121, 11, 0);
    assert(flights[0].flags == 15);
    flight_event(CLIENT_RECEIVE, 20121, 42, 0);
    assert(flights[0].flags == 31 && flights[0].completed == 1);
    flight_event(CLIENT_SEND, 20017, 52, 0);
    flight_event(CLIENT_RESULT, 20017, 0, 7);
    assert(flights[0].send_kr == 7 && !flights[0].reply_key);
    flight_event(CLIENT_SEND, 20016, 62, 0);
    flight_event(CLIENT_RESULT, 20016, 0, 0);
    flight_event(CLIENT_SEND, 20020, 72, 0);
    assert(flights[0].starts == 4 && flights[0].replaced == 1);
    pid = 170;
    flight_event(CLIENT_SEND, 20020, 72, 0);
    flight_event(SERVER_REPLY, 20120, 72, 0);
    assert(flights[0].flags == 1 && flights[1].flags == 9);
    in2020_configd_exit(35);
    assert(!flights[0].pid && flights[1].pid == 170);
    flight_event(CLIENT_RECEIVE, 20120, 72, 77);
    assert(flights[1].receive_kr == 77 && !flights[1].completed);
    for (tid = 1000; tid < 1064; ++tid) flight_event(CLIENT_SEND, 20025, tid, 0);
    assert(flight_overflow == 1 && !locked);
}
