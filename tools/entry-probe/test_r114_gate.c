/* SPDX-License-Identifier: MIT */
/* gate.inc is extracted unchanged from the actual compiled BSD source. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <setjmp.h>
#include "RootOwnerAudit.h"
static struct SmUfsOwnerAudit fixture;
static int active=1,native_error=80,observed=-1,owner,allowed;
static jmp_buf target;
static int in2020_native_root_requested(void){return active;}
static uint32_t in2020_native_root_auth_result(int error){
    observed=error;
    owner=smufs_owner_accept_evidence(&fixture,0x1000006,0x1000006,1,error);
    return owner;
}
#define VNOP_IOCTL(...) native_error
#define panic(...) longjmp(target,1)
static void actual_gate(void){
#include "gate.inc"
    allowed=1;
    if(observed!=autherr)abort();
}
static void reset(void){
    fixture=(struct SmUfsOwnerAudit){.enabled=1,.policy=1,.signature_status=0,.immutable=1,.bound=1,
        .unique=1,.uuid=1,.typed=1,.chain=1,.readonly=1,.selftests=15,.trust_requested=1,
        .units=343939,.verified=4,.failures=0,.media_id=1};
    active=1;native_error=80;observed=-1;owner=allowed=0;
}
static void run(int expected){if(setjmp(target)==0)actual_gate();if(allowed!=expected)abort();}
int main(void){
    /* A native rejection with no owner authority must be rejected first. */
    reset();fixture.trust_requested=0;run(0);
    reset();fixture.signature_status=3;run(0);
    reset();fixture.immutable=0;run(0);
    reset();fixture.bound=0;run(0);
    reset();fixture.unique=0;run(0);
    reset();fixture.uuid=0;run(0);
    reset();fixture.typed=0;run(0);
    reset();fixture.chain=0;run(0);
    reset();fixture.readonly=0;run(0);
    reset();fixture.verified=0;run(0);
    reset();fixture.failures=1;run(0);
    for(unsigned bits=0;bits<15;++bits){reset();fixture.selftests=bits;run(0);}
    reset();native_error=5;run(0);
    reset();native_error=81;run(0);
    reset();active=0;run(0);
    reset();run(1);if(observed!=80||owner!=1)abort();
    reset();native_error=0;fixture.trust_requested=0;run(1);if(observed!=0||owner!=0)abort();
    puts("ACTUAL_BSD_GATE_PASS negative=29 owner_exception_preserves_80=1 native_success_preserved=1");
}
