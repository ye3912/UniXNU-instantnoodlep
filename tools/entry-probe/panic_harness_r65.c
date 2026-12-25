/* Functional stubs for the extracted function; not a kernel ABI/layout test. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define PLATFORM_PANIC_LOG_PADDR 0x3c0fc000
#define PLATFORM_PANIC_LOG_SIZE 16384
#define XNU_DT_PANIC_REGION 1
#define DEVELOPMENT 0
#define kSuccess 0
#define TRUE 1
#define EMBEDDED_PANIC_MAGIC 'FUNK'
typedef int DTEntry;
struct embedded_panic_header { uint32_t eph_magic; };
static uintptr_t gPanicBase,reg_value[2];
static unsigned gPanicSize,panic_text_len;
static struct embedded_panic_header *panic_info;
static int panic_console_available,scenario,map_calls,zero_calls,print_calls;
static uint32_t panic_length;
static uintptr_t mapped_pa;
static size_t mapped_size;
static unsigned char buffer[32768];
static int SecureDTLookupEntry(int root,const char *name,DTEntry *entry) {
    (void)root;
    if (!strcmp(name,"pram")) { if(scenario==0)return -1;*entry=1;return 0; }
    if(scenario==7)return -1;*entry=2;return 0;
}
static int SecureDTGetProperty(DTEntry entry,const char *name,const void **value,unsigned *size) {
    (void)name;
    if(entry==1) { if(scenario==1)return -1;*value=reg_value;*size=scenario==2?8:sizeof(reg_value);return 0; }
    if(scenario==8)return -1;*value=&panic_length;*size=scenario==9?2:4;return 0;
}
static uintptr_t ml_io_map_wcomb(uintptr_t pa,size_t size) {
    ++map_calls;mapped_pa=pa;mapped_size=size;
    return scenario==12?0:(uintptr_t)buffer;
}
static void observed_bzero(void *p,size_t n) { ++zero_calls;memset(p,0,n); }
static void observed_printf(const char *s) { (void)s;++print_calls; }
#define bzero observed_bzero
#define printf observed_printf
/* EXTRACTED_FUNCTION */
#undef printf
int main(void) {
    const char *names[]={"missing-pram","missing-reg","short-reg","zero-address","short-region","address-overflow","zero-region","missing-chosen","missing-length","short-length-property","short-log","log-exceeds-region","mapping-failure","valid-clear","shared-console","boot-trace","old-panic"};
    for(scenario=0;scenario<17;++scenario) {
        gPanicBase=gPanicSize=panic_text_len=0;panic_info=0;panic_console_available=0;map_calls=zero_calls=print_calls=0;mapped_pa=mapped_size=0;
        reg_value[0]=0x12340000;reg_value[1]=8192;panic_length=4096;memset(buffer,0xa5,sizeof(buffer));
        if(scenario==3)reg_value[0]=0;
        if(scenario==4)reg_value[1]=sizeof(struct embedded_panic_header)-1;
        if(scenario==5)reg_value[0]=UINTPTR_MAX-1024;
        if(scenario==6)reg_value[1]=0;
        if(scenario==10)panic_length=sizeof(struct embedded_panic_header)-1;
        if(scenario==11)panic_length=16384;
        if(scenario==14)((struct embedded_panic_header*)buffer)->eph_magic='SHMC';
        if(scenario==15)((struct embedded_panic_header*)buffer)->eph_magic='BTRC';
        if(scenario==16)((struct embedded_panic_header*)buffer)->eph_magic='FUNK';
        check_for_panic_log();
        int ok;
        if(scenario<12)ok=map_calls==0 && zero_calls==0 && !gPanicBase && !gPanicSize && !panic_info;
        else if(scenario==12)ok=map_calls==1 && !gPanicBase && !gPanicSize && !panic_info && zero_calls==0;
        else {
            ok=map_calls==1 && mapped_pa==reg_value[0] && mapped_size==panic_length && gPanicBase==(uintptr_t)buffer && gPanicSize==panic_length && panic_text_len==panic_length-sizeof(struct embedded_panic_header) && panic_info==(void*)buffer;
            if(scenario==14 || scenario==15)ok=ok && zero_calls==0 && buffer[100]==0xa5 && panic_console_available==(scenario==14);
            else { ok=ok && zero_calls==1 && print_calls==(scenario==16);for(unsigned i=0;i<panic_length;i++)ok=ok && buffer[i]==0; }
        }
        fprintf(stdout,"%s: %s\n",names[scenario],ok?"PASS":"FAIL");
        if(!ok)return 1;
    }
    return 0;
}
