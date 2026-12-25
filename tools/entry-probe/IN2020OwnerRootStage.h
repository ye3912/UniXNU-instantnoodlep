/* SPDX-License-Identifier: MIT */
#include "RootOwnerAudit.h"
#define in2020_native_root_auth_result in2020_native_root_auth_diagnostic_only
#include "IN2020NativeRootStageBase.h"
#undef in2020_native_root_auth_result

volatile uint32_t in2020_native_owner_accepted;
volatile int in2020_native_devfs_error = -1;

static void in2020_owner_print(const struct SmUfsOwnerAudit *v)
{
    printf("SMOWNER114 en=%u policy=%u sig=%u imm=%u bound=%u unique=%u uuid=%u typed=%u chain=%u ro=%u self=%u trust=%u units=%llu checked=%llu bad=%llu\n",
           v->enabled,v->policy,v->signature_status,v->immutable,v->bound,v->unique,v->uuid,
           v->typed,v->chain,v->readonly,v->selftests,v->trust_requested,
           (unsigned long long)v->units,(unsigned long long)v->verified,(unsigned long long)v->failures);
}

static uint32_t in2020_native_root_auth_result(int autherr)
{
    in2020_native_root_auth_error = autherr;
    in2020_native_root_stage = 4;
    mount_t mp = vnode_mount(rootvnode);
    const uint32_t readonly = mp && (vfs_flags(mp) & MNT_RDONLY) ? 1 : 0;
    struct SmUfsOwnerAudit audit;
    smufs_owner_root_audit(in2020_native_root_selected,in2020_native_root_mounted,&audit);
    in2020_owner_print(&audit);
    const uint32_t owner = autherr ? smufs_owner_root_accept(in2020_native_root_selected,
        in2020_native_root_mounted,readonly,autherr) : 0;
    in2020_native_owner_accepted = owner;
    printf("SMROOT114 AUTH native_errno=%d owner=%u readonly=%u selected=0x%x mounted=0x%x\n",
           autherr,owner,readonly,in2020_native_root_selected,in2020_native_root_mounted);
    if (autherr && !owner) in2020_native_root_stop("native-and-owner-rejected",autherr);
    return owner;
}

static void __attribute__((noreturn)) in2020_owner_devfs_stop(int error)
{
    in2020_native_devfs_error = error;
    in2020_native_root_stage = 5;
    printf("SMROOT114 DEVFS RESULT errno=%d native_auth=%d owner=%u\n",
           error,in2020_native_root_auth_error,in2020_native_owner_accepted);
    in2020_native_root_stop(error ? "devfs-failed" : "after-devfs",error);
}
