/* SPDX-License-Identifier: MIT */
#ifndef MACH_KERNEL_PRIVATE
#define MACH_KERNEL_PRIVATE 1
#endif
#include <stdint.h>
#include <pexpert/pexpert.h>
#include <mach/machine.h>
#include <QcomXnuUsbDebug.h>
extern void smcdc91_draw(unsigned int, const char *);
extern void kernel_startup_initialize_upto(unsigned int);
extern void OSKextRemoveKextBootstrap(void);
extern void machine_lockdown(void);
extern void PE_lockdown_iokit(void);
extern void ml_set_max_cpus(unsigned int);
extern struct machine_info machine_info;
volatile uint32_t smcdc91_stage, smcdc91_usb_checkpoint;
volatile uint64_t smcdc91_polls, smcdc91_heartbeats;
static char *text91(char *p,const char *s) {while (*s) *p++=*s++;return p;}
static char *hex91(char *p,uint64_t v) {
    static const char digits[]="0123456789ABCDEF";
    for (int s=60;s>=0;s-=4) *p++=digits[(v>>s)&15];
    return p;
}
static void line91(unsigned row,const char *a,uint64_t x,const char *b,uint64_t y) {
    char s[120],*p=s;p=text91(p,a);p=hex91(p,x);p=text91(p,b);p=hex91(p,y);*p=0;smcdc91_draw(row,s);
}
void smcdc91_progress(unsigned int stage) {smcdc91_stage=stage;line91(0,"R91 STAGE=",stage," USB=",smcdc91_usb_checkpoint);}
void smcdc91_usb_mark(unsigned int stage) {
    if (smcdc91_usb_checkpoint==stage) return;
    smcdc91_usb_checkpoint=stage;line91(0,"R91 STAGE=",smcdc91_stage," USB=",stage);
}
void smcdc91_mmio(unsigned int stage,uint64_t address) {line91(4,"MMIO STEP=",stage," ADDRESS=",address);}
void smcdc91_lockdown(unsigned int phase) {smcdc91_progress(1);kernel_startup_initialize_upto(phase);smcdc91_progress(2);}
void smcdc91_retire(void) {smcdc91_progress(3);OSKextRemoveKextBootstrap();smcdc91_progress(4);}
void smcdc91_machine(void) {smcdc91_progress(5);machine_lockdown();smcdc91_progress(6);}
void smcdc91_iokit(void) {
    smcdc91_progress(7);PE_lockdown_iokit();
    /* Reuse the existing board-port publication before kperf waits for it. */
    ml_set_max_cpus(machine_info.max_cpus);smcdc91_progress(8);
}
static uint64_t ticks91(void) {uint64_t v;__asm__ volatile("isb\nmrs %0,cntvct_el0":"=r"(v)::"memory");return v;}
__attribute__((noreturn)) void smcdc90_hold(void) {
    struct qcom_usb_debug_status s={0};uint64_t frequency,last;
    smcdc91_progress(9);kprintf("SMCDC91 post-lockdown, before BSD; CDC init pending\n");
    int ok=qcom_usb_debug_init();smcdc91_progress(10);
    __asm__ volatile("mrs %0,cntfrq_el0":"=r"(frequency));last=ticks91();
    for (;;) {
        qcom_usb_debug_poll();++smcdc91_polls;
        uint64_t now=ticks91();
        if (smcdc91_polls==1 || (frequency && now-last>=frequency)) {
            uint64_t daif;last=now;++smcdc91_heartbeats;qcom_usb_debug_get_status(&s);
            line91(1,"CDC PHASE=",s.phase," ERROR=",s.error);
            line91(2,"PREP=",s.prepare_result," STEP=",s.prepare_stage);
            line91(3,"DMA=",s.dma_mode," DOMAIN=",s.domain_result);
            __asm__ volatile("mrs %0,daif":"=r"(daif));line91(5,"HEARTBEAT=",smcdc91_heartbeats," DAIF=",daif);
            kprintf("SMCDC91 init=%d phase=%u err=%u prep=%u stage=%u dma=%u domain=%u polls=%llu pending=%llu dropped=%llu\n",ok,s.phase,s.error,s.prepare_result,s.prepare_stage,s.dma_mode,s.domain_result,smcdc91_polls,s.buffer_pending,s.dropped);
        }
        uint64_t start=ticks91();while (frequency && ticks91()-start<frequency/1000u) __asm__ volatile("yield":::"memory");
    }
}
