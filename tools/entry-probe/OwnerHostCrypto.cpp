/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Host stand-in only for the kernel crypto callbacks. Policy/reader are real. */
#include <openssl/sha.h>
#include <openssl/rsa.h>
#include <openssl/objects.h>
#include <unistd.h>
#include <vector>
#include "RootOwnerRead.h"
static int digest(const void *data,size_t size,uint8_t out[32]) { return SHA256((const uint8_t *)data,size,out)!=nullptr; }
static int verify(const uint8_t key[VR_KEY_BYTES],const uint8_t hash[32],const uint8_t signature[VR_SIGNATURE_BYTES]) {
    RSA *rsa=RSA_new(); if(!rsa)return 0;
    BIGNUM *n=BN_bin2bn(key+8,384,nullptr),*e=BN_bin2bn(key+392,3,nullptr);
    if(!n||!e||RSA_set0_key(rsa,n,e,nullptr)!=1){BN_free(n);BN_free(e);RSA_free(rsa);return 0;}
    int good=RSA_verify(NID_sha256,hash,32,signature,384,rsa);RSA_free(rsa);return good==1;
}
static const vr_crypto crypto={digest,verify};
extern "C" int owner_host_open(const uint8_t *policy,size_t bytes,const uint8_t *key,uint64_t generation,vr_view *view) {
    return vr_open(policy,bytes,key,generation,&crypto,view);
}
extern "C" int owner_host_identity(const vr_view *view) { return SmUfsOwnerRead::identity(*view); }
extern "C" int owner_host_block(const vr_view *view,uint64_t index,const uint8_t *data,size_t bytes) {
    return vr_verify_block(view,index,data,bytes,&crypto);
}
extern "C" unsigned owner_host_selftests(uint8_t *policy,size_t bytes,const uint8_t *key,const uint8_t *wrong) {
    uint8_t backup[544];
    return SmUfsOwnerRead::envelopeSelfTest(policy,bytes,key,wrong,backup,&crypto);
}
extern "C" unsigned owner_host_accept(const SmUfsOwnerAudit *e,uint32_t selected,uint32_t mounted,unsigned ro,int error) {
    return smufs_owner_accept_evidence(e,selected,mounted,ro,error);
}
struct Physical {
    int fd;bool corrupt;unsigned reads=0;
    bool readPhysical(uint64_t lba,uint8_t *out) {
        if(lba<0x003f13a8)return false;
        ++reads;
        if(pread(fd,out,4096,(lba-0x003f13a8)*4096)!=4096)return false;
        if(corrupt&&reads==1)out[0]^=1;
        return true;
    }
};
extern "C" unsigned owner_host_read(const vr_view *view,int fd,uint64_t offset,uint64_t bytes,
    uint8_t *output,unsigned corrupt,uint64_t *verified,uint64_t *failures,unsigned *selftests,unsigned *physical) {
    uint8_t header[4096];
    if(pread(fd,header,4096,0)!=4096)return 99;
    auto hash=[](const uint8_t *p,uint64_t n,uint8_t out[32])->bool{return digest(p,n,out)!=0;};
    auto layout=SmUfsRoot::parse(header,(0x03ae47faULL-0x003f13a8+1)*4096,0x003f13a8,0x03ae47fa,hash);
    auto window=SmUfsRoot::find(layout,"OS");if(!window)return 98;
    Physical backend{fd,corrupt!=0};SmUfsOwnerRead::Counters counts{};
    SmUfsOwnerRead::Reader reader{view,&crypto,&counts};
    std::vector<uint8_t> scratch(reader.scratchBytes);
    unsigned result=(unsigned)reader.read(backend,layout,*window,{offset,bytes,output},scratch.data());
    *verified=counts.verified;*failures=counts.failures;*selftests=counts.selftests;*physical=backend.reads;
    return result;
}
