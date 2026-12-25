/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <assert.h>
#include <fcntl.h>
#include <openssl/sha.h>
#include <unistd.h>
#include <vector>
#include <stdio.h>
#include "RootWindowIo.h"
using Error = SmUfsBlockRead::Error;

struct Backend {
    int fd;
    uint64_t first, blocks;
    unsigned inflight=0, accepted=0, completedCount=0, rejected=0, reads=0, locked=0;
    bool online=true;
    uint64_t capacity() const { return blocks; }
    bool expired() const { return false; }
    void begin() {}
    void stage(unsigned) {}
    void lock() { assert(!locked); locked=1; }
    void unlock() { assert(locked); locked=0; }
    bool ready() const { return online; }
    void close() { online=false; }
    void reject() { ++rejected; }
    void accept(uint64_t) { ++accepted; ++inflight; }
    void completed() { ++completedCount; }
    void retired() { assert(inflight); --inflight; }
    uint8_t *allocate(uint64_t size) { return new uint8_t[size]; }
    void free(uint8_t *data, uint64_t) { delete[] data; }
    Error read(uint32_t lba, uint8_t *data) {
        assert(locked && lba >= first); ++reads;
        return pread(fd, data, 4096, (uint64_t(lba)-first)*4096) == 4096 ? Error::Success : Error::Io;
    }
};
struct Buffer {
    std::vector<uint8_t> bytes;
    bool input=true;
    bool present() const { return true; }
    bool inputOnly() const { return input; }
    uint64_t length() const { return bytes.size(); }
    uint64_t copy(const uint8_t *data, uint64_t size) { memcpy(bytes.data(),data,size); return size; }
};
struct Completion {
    Backend &backend;
    unsigned count=0;
    Error status=Error::Io;
    uint64_t actual=0;
    bool present() const { return true; }
    void finish(Error error, uint64_t bytes) {
        assert(!backend.locked); ++count; status=error; actual=bytes;
    }
};
static bool digest(const uint8_t *bytes, uint64_t size, uint8_t output[32]) {
    return SHA256(bytes,size,output)!=nullptr;
}
int main(int argc, char **argv) {
    assert(argc==2);
    const uint64_t first=0x003f13a8, last=0x03ae47fa, capacity=(last-first+1)*4096;
    Backend backend{open(argv[1],O_RDONLY),first,last+1};
    assert(backend.fd>=0);
    uint8_t header[4096]; assert(pread(backend.fd,header,sizeof(header),0)==sizeof(header));
    /* Bad input must be rejected before the positive fixture is accepted. */
    header[4064]^=1;
    assert(!SmUfsRoot::parse(header,capacity,first,last,digest).valid);
    header[4064]^=1;
    auto layout=SmUfsRoot::parse(header,capacity,first,last,digest);
    assert(layout.valid && layout.count==2 && layout.imageBytes==8380219392ULL);
    unsigned positive=0,negative=1;
    for (const char *name : {"OS","SystemOS"}) {
        const auto *window=SmUfsRoot::find(layout,name); assert(window);
        /* Rejection must neither submit physical reads nor call completion. */
        for (unsigned test=0;test<6;++test) {
            Buffer buffer{std::vector<uint8_t>(65536)}; Completion done{backend};
            SmUfsBlockRead::Request request{0,1};
            if(test==0)request.count=0;
            if(test==1)request.block=window->size/512;
            if(test==2)request.count=129;
            if(test==3)request.block=~uint64_t(0);
            if(test==4)buffer.input=false;
            if(test==5)request.attributes.options=~uint32_t(0);
            unsigned before=backend.reads;
            assert(SmUfsRootWindowIo::execute(backend,buffer,layout,*window,request,done)!=Error::Success);
            assert(backend.reads==before && done.count==0 && backend.inflight==0); ++negative;
        }
        const uint64_t sectors=window->size/512;
        const uint64_t cases[][2]={{0,1},{1,1},{7,8},{34,8},{0,128},{sectors-1,1}};
        for(auto &entry:cases) {
            Buffer buffer{std::vector<uint8_t>(entry[1]*512)}; Completion done{backend};
            SmUfsBlockRead::Request request{entry[0],entry[1]};
            assert(SmUfsRootWindowIo::execute(backend,buffer,layout,*window,request,done)==Error::Success);
            assert(done.count==1 && done.status==Error::Success && done.actual==entry[1]*512);
            assert(!backend.locked && backend.inflight==0 && backend.accepted==backend.completedCount);
            std::vector<uint8_t> expected(buffer.bytes.size());
            assert(pread(backend.fd,expected.data(),expected.size(),window->offset+entry[0]*512)==(ssize_t)expected.size());
            assert(expected==buffer.bytes); ++positive;
        }
    }
    close(backend.fd);
    printf("{\"passed\":true,\"positive_reads\":%u,\"negative_cases\":%u,\"physical_reads\":%u,\"host_only\":true}\n",positive,negative,backend.reads);
}
