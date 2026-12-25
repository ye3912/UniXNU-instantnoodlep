/* SPDX-License-Identifier: MIT */
/* Execute the real diagnostic guard header with host stand-ins for kernel APIs. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
namespace test {
using dev_t = uint32_t;
constexpr dev_t NODEV=~dev_t(0);
constexpr unsigned MNT_RDONLY=1, MFSNAMELEN=16, DEVMAXNAMESIZE=64;
struct Stat { char f_fstypename[16]="apfs"; };
struct Mount { unsigned flags=MNT_RDONLY; Stat stat; };
using mount_t = Mount *;
struct Vnode { mount_t mount; dev_t device; bool directory; };
using vnode_t = Vnode *;
constexpr vnode_t NULLVP=nullptr;
Mount rootMount;
Vnode deviceNode{&rootMount,0x1000006,false}, rootNode{&rootMount,0,true};
struct List { Mount *tqh_first; } mountlist{};
#define TAILQ_EMPTY(list) ((list)->tqh_first==nullptr)
vnode_t rootvnode=nullptr;
dev_t rootdev=0x1000006;
char rootdevice[]="disk3s1";
const char *IN2020_OS_UUID="DADD93F8-DBBF-4B17-A1DF-0F11E64172F7";
bool enabled=true, identity=true;
bool PE_parse_boot_argn(const char *, void *out, size_t) { *static_cast<unsigned *>(out)=enabled; return true; }
bool in2020_userdata_select(const char *, dev_t *out, char *name, size_t) {
    *out=0x1000006; strcpy(name,"disk3s1"); return identity;
}
unsigned vfs_flags(mount_t mp) { return mp->flags; }
Stat *vfs_statfs(mount_t mp) { return &mp->stat; }
vnode_t vfs_devvp(mount_t) { return &deviceNode; }
dev_t vnode_specrdev(vnode_t vp) { return vp->device; }
void vnode_put(vnode_t) {}
bool vnode_isdir(vnode_t vp) { return vp->directory; }
mount_t vnode_mount(vnode_t vp) { return vp->mount; }
struct Held {};
void __attribute__((noreturn)) smcdc92_pre_root_hold(void) { throw Held{}; }
#include "IN2020NativeRootStage.h"
void reset() {
    mountlist={}; rootvnode=nullptr; rootdev=0x1000006; identity=true;
    rootMount.flags=MNT_RDONLY; deviceNode.device=rootdev;
    in2020_native_root_stage=0; in2020_native_root_error=-1;
    in2020_native_root_auth_error=-1; in2020_native_root_selected=NODEV;
    in2020_native_root_mounted=NODEV;
}
template<class Action> void stopped(Action action, int error) {
    bool held=false;
    try { action(); } catch(Held &) { held=true; }
    assert(held && in2020_native_root_error==error);
}
void selected_and_mounted() {
    in2020_native_root_selected_check();
    mountlist.tqh_first=&rootMount;
    in2020_native_root_after_mount(0);
    rootvnode=&rootNode; in2020_native_root_vnode_published();
}
}
int main() {
    using namespace test;
    /* Reject invalid identities and writeable/wrong-device roots first. */
    reset(); identity=false; stopped([]{in2020_native_root_selected_check();},ENODEV);
    reset(); rootdev=0x1000007; stopped([]{in2020_native_root_selected_check();},ENODEV);
    reset(); stopped([]{in2020_native_root_after_mount(EIO);},EIO);
    reset(); in2020_native_root_selected_check(); mountlist.tqh_first=&rootMount;
    rootMount.flags=0; stopped([]{in2020_native_root_after_mount(0);},EROFS);
    reset(); in2020_native_root_selected_check(); mountlist.tqh_first=&rootMount;
    deviceNode.device=0x1000007; stopped([]{in2020_native_root_after_mount(0);},ENODEV);
    reset(); stopped([]{in2020_native_root_vnode_published();},ENODEV);
    /* Both a native rejection and native acceptance must remain terminal. */
    reset(); selected_and_mounted(); stopped([]{in2020_native_root_auth_result(80);},80);
    assert(in2020_native_root_auth_error==80 && in2020_native_root_stage==4);
    reset(); selected_and_mounted(); stopped([]{in2020_native_root_auth_result(0);},0);
    assert(in2020_native_root_auth_error==0 && in2020_native_root_stage==4);
    puts("ROOT_GUARDS_PASS negative=7 native_acceptance_terminal=1 native_error_preserved=1");
}
