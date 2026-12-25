// SPDX-License-Identifier: BSD-2-Clause
// SM8250 Hardware VoLTE RTP Engine: RFC 3550 RTP/RTCP + RFC 4867 AMR-WB/AMR-NB
// (both Octet-Aligned and Bandwidth-Efficient) + IPv6/IPv4 UDP packetizer/parser.
// Header-only, freestanding C++17 (no STL/heap allocation), safe in XNU kernel and host tests.
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace in2020_volte {

enum CodecKind : uint8_t {
    kCodecNone  = 0,
    kCodecAmrNb = 1, // 8 kHz, 160 samples / 20ms, Q6ASM 0x00010BEB
    kCodecAmrWb = 2, // 16 kHz, 320 samples / 20ms, Q6ASM 0x00010BEC
};

static inline uint16_t rd16be(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static inline uint32_t rd32be(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static inline void wr16be(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xffu);
}
static inline void wr32be(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)((v >> 16) & 0xffu);
    p[2] = (uint8_t)((v >> 8) & 0xffu); p[3] = (uint8_t)(v & 0xffu);
}

// RFC 4867 / 3GPP TS 26.101 & TS 26.201 speech frame bit counts by Frame Type (FT 0..15).
// Returns -1 for invalid/reserved FT, 0 for SID-less NO_DATA / SPEECH_LOST.
static inline int amrSpeechBits(CodecKind codec, uint8_t ft) {
    if (codec == kCodecAmrWb) {
        static const int16_t kWbBits[16] = {
            132, 177, 253, 285, 317, 365, 397, 461, 477, // FT 0..8 (6.60..23.85 kbps)
             40,  -1,  -1,  -1,  -1,   0,   0            // FT 9=SID, 14=SPEECH_LOST, 15=NO_DATA
        };
        return (ft < 16u) ? (int)kWbBits[ft] : -1;
    }
    if (codec == kCodecAmrNb) {
        static const int16_t kNbBits[16] = {
             95, 103, 118, 134, 148, 159, 204, 244,      // FT 0..7 (4.75..12.2 kbps)
             39,  -1,  -1,  -1,  -1,  -1,  -1,   0       // FT 8=SID, 15=NO_DATA
        };
        return (ft < 16u) ? (int)kNbBits[ft] : -1;
    }
    return -1;
}

static inline int amrSpeechBytes(CodecKind codec, uint8_t ft) {
    const int bits = amrSpeechBits(codec, ft);
    return (bits < 0) ? -1 : ((bits + 7) >> 3);
}

struct BitReader {
    const uint8_t *buf;
    uint32_t totalBits;
    uint32_t pos;
    bool readBits(uint32_t n, uint32_t *out) {
        if (pos + n > totalBits) return false;
        uint32_t v = 0;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t bit = (uint8_t)((buf[pos >> 3] >> (7u - (pos & 7u))) & 1u);
            v = (v << 1) | bit;
            ++pos;
        }
        *out = v;
        return true;
    }
    bool readAlignedBytes(uint32_t nbits, uint8_t *dst, uint32_t dstCap) {
        const uint32_t nbytes = (nbits + 7u) >> 3;
        if (pos + nbits > totalBits || nbytes > dstCap) return false;
        memset(dst, 0, nbytes);
        for (uint32_t i = 0; i < nbits; ++i) {
            const uint8_t bit = (uint8_t)((buf[pos >> 3] >> (7u - (pos & 7u))) & 1u);
            if (bit) dst[i >> 3] |= (uint8_t)(1u << (7u - (i & 7u)));
            ++pos;
        }
        return true;
    }
};

struct BitWriter {
    uint8_t *buf;
    uint32_t capBytes;
    uint32_t pos;
    void reset(uint8_t *b, uint32_t cap) {
        buf = b; capBytes = cap; pos = 0;
        if (b && cap) memset(b, 0, cap);
    }
    bool writeBits(uint32_t val, uint32_t n) {
        if (((pos + n + 7u) >> 3) > capBytes) return false;
        for (uint32_t i = 0; i < n; ++i) {
            const uint8_t bit = (uint8_t)((val >> (n - 1u - i)) & 1u);
            if (bit) buf[pos >> 3] |= (uint8_t)(1u << (7u - (pos & 7u)));
            ++pos;
        }
        return true;
    }
    bool writeAlignedBytes(const uint8_t *src, uint32_t nbits) {
        if (((pos + nbits + 7u) >> 3) > capBytes) return false;
        for (uint32_t i = 0; i < nbits; ++i) {
            const uint8_t bit = (uint8_t)((src[i >> 3] >> (7u - (i & 7u))) & 1u);
            if (bit) buf[pos >> 3] |= (uint8_t)(1u << (7u - (pos & 7u)));
            ++pos;
        }
        return true;
    }
    uint32_t bytesWritten() const { return (pos + 7u) >> 3; }
};

struct AmrFrame {
    uint8_t  fs[64]; // 3GPP File Storage frame: [0|FT:4|Q:1|00] + speech bytes (max 61B for WB MR2385)
    uint16_t len;    // 1 + speechBytes
    uint8_t  ft;
    uint8_t  q;
};

// Decode RFC 4867 RTP payload (Octet-Aligned or Bandwidth-Efficient) into 1..maxFrames 3GPP FS frames.
// Returns number of decoded frames (0 on malformed payload). Optionally outputs peer's 4-bit CMR.
static inline uint32_t rfc4867ToFs(CodecKind codec, bool octetAligned,
                                   const uint8_t *payload, uint32_t plen,
                                   AmrFrame *outFrames, uint32_t maxFrames,
                                   uint8_t *outCmr = nullptr) {
    if (!payload || plen < 2u || !outFrames || !maxFrames) return 0u;
    if (octetAligned) {
        if (outCmr) *outCmr = (uint8_t)(payload[0] >> 4);
        uint8_t tocs[8];
        uint32_t nToc = 0u;
        uint32_t off = 1u;
        while (off < plen && nToc < 8u) {
            const uint8_t toc = payload[off++];
            tocs[nToc++] = toc;
            if ((toc & 0x80u) == 0u) break; // F=0 -> last ToC
        }
        if (nToc == 0u || (tocs[nToc - 1u] & 0x80u) != 0u) return 0u;
        uint32_t produced = 0u;
        for (uint32_t i = 0; i < nToc && produced < maxFrames; ++i) {
            const uint8_t ft = (uint8_t)((tocs[i] >> 3) & 0x0fu);
            const uint8_t q  = (uint8_t)((tocs[i] >> 2) & 0x01u);
            const int sbytes = amrSpeechBytes(codec, ft);
            if (sbytes < 0 || off + (uint32_t)sbytes > plen) return produced;
            AmrFrame &fr = outFrames[produced++];
            fr.ft = ft; fr.q = q;
            fr.fs[0] = (uint8_t)((ft << 3) | (q << 2));
            if (sbytes > 0) memcpy(fr.fs + 1, payload + off, (size_t)sbytes);
            fr.len = (uint16_t)(1 + sbytes);
            off += (uint32_t)sbytes;
        }
        return produced;
    } else {
        BitReader br = { payload, plen * 8u, 0u };
        uint32_t cmr = 0u;
        if (!br.readBits(4u, &cmr)) return 0u;
        if (outCmr) *outCmr = (uint8_t)cmr;
        uint8_t fts[8], qs[8];
        uint32_t nToc = 0u;
        bool last = false;
        while (nToc < 8u) {
            uint32_t f = 0, ft = 0, q = 0;
            if (!br.readBits(1u, &f) || !br.readBits(4u, &ft) || !br.readBits(1u, &q)) return 0u;
            fts[nToc] = (uint8_t)ft;
            qs[nToc]  = (uint8_t)q;
            ++nToc;
            if (!f) { last = true; break; }
        }
        if (!last) return 0u;
        uint32_t produced = 0u;
        for (uint32_t i = 0; i < nToc && produced < maxFrames; ++i) {
            const int bits = amrSpeechBits(codec, fts[i]);
            if (bits < 0) return produced;
            const uint32_t sbytes = (uint32_t)((bits + 7) >> 3);
            AmrFrame &fr = outFrames[produced];
            fr.ft = fts[i]; fr.q = qs[i];
            fr.fs[0] = (uint8_t)((fts[i] << 3) | (qs[i] << 2));
            if (bits > 0 && !br.readAlignedBytes((uint32_t)bits, fr.fs + 1, sizeof(fr.fs) - 1u)) return produced;
            fr.len = (uint16_t)(1u + sbytes);
            ++produced;
        }
        return produced;
    }
}

// Encode a single 3GPP File Storage frame ([0|FT:4|Q:1|00] + speech) into RFC 4867 RTP payload.
// Returns encoded payload bytes (0 on error).
static inline uint32_t fsToRfc4867(CodecKind codec, bool octetAligned, uint8_t cmr,
                                   const uint8_t *fs, uint32_t fsLen,
                                   uint8_t *outPayload, uint32_t outCap) {
    if (!fs || fsLen < 1u || !outPayload) return 0u;
    const uint8_t ft = (uint8_t)((fs[0] >> 3) & 0x0fu);
    const uint8_t q  = (uint8_t)((fs[0] >> 2) & 0x01u);
    const int bits   = amrSpeechBits(codec, ft);
    if (bits < 0) return 0u;
    const uint32_t sbytes = (uint32_t)((bits + 7) >> 3);
    if (fsLen < 1u + sbytes) return 0u;
    if (octetAligned) {
        const uint32_t need = 2u + sbytes;
        if (need > outCap) return 0u;
        outPayload[0] = (uint8_t)((cmr & 0x0fu) << 4);
        outPayload[1] = (uint8_t)((ft << 3) | (q << 2)); // F=0
        if (sbytes > 0u) memcpy(outPayload + 2u, fs + 1u, sbytes);
        return need;
    } else {
        BitWriter bw;
        bw.reset(outPayload, outCap);
        if (!bw.writeBits(cmr & 0x0fu, 4u)) return 0u;
        if (!bw.writeBits(0u, 1u) || !bw.writeBits(ft, 4u) || !bw.writeBits(q, 1u)) return 0u;
        if (bits > 0 && !bw.writeAlignedBytes(fs + 1u, (uint32_t)bits)) return 0u;
        return bw.bytesWritten();
    }
}

// Internet one's-complement checksum helper (RFC 1071 / RFC 2460 / RFC 768)
static inline uint32_t csumAddBytes(uint32_t sum, const uint8_t *p, uint32_t n) {
    uint32_t i = 0;
    for (; i + 1u < n; i += 2u) sum += (uint32_t)(((uint32_t)p[i] << 8) | p[i + 1u]);
    if (i < n) sum += (uint32_t)p[i] << 8;
    return sum;
}
static inline uint16_t csumFinish(uint32_t sum) {
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    uint16_t res = (uint16_t)(~sum & 0xffffu);
    return res;
}

static inline uint16_t udpChecksumIpv6(const uint8_t src[16], const uint8_t dst[16],
                                       const uint8_t *udp, uint32_t udpLen) {
    uint32_t sum = 0;
    sum = csumAddBytes(sum, src, 16u);
    sum = csumAddBytes(sum, dst, 16u);
    sum += (udpLen >> 16) & 0xffffu;
    sum += udpLen & 0xffffu;
    sum += 17u; // Next Header = UDP
    sum = csumAddBytes(sum, udp, udpLen);
    uint16_t c = csumFinish(sum);
    return c ? c : 0xffffu; // RFC 2460: UDP checksum 0 transmitted as 0xffff
}

static inline uint16_t ipv4HeaderChecksum(const uint8_t hdr[20]) {
    return csumFinish(csumAddBytes(0u, hdr, 20u));
}

static inline uint16_t udpChecksumIpv4(const uint8_t src[4], const uint8_t dst[4],
                                       const uint8_t *udp, uint32_t udpLen) {
    uint32_t sum = 0;
    sum = csumAddBytes(sum, src, 4u);
    sum = csumAddBytes(sum, dst, 4u);
    sum += 17u; // Protocol = UDP
    sum += udpLen;
    sum = csumAddBytes(sum, udp, udpLen);
    uint16_t c = csumFinish(sum);
    return c ? c : 0xffffu;
}

struct RtpPacketView {
    uint8_t  pt;
    bool     marker;
    uint16_t seq;
    uint32_t ts;
    uint32_t ssrc;
    const uint8_t *payload;
    uint32_t payloadLen;
};

// Parse RFC 3550 RTP packet (handles CSRC list, header extension, and P padding bit).
static inline bool parseRtp(const uint8_t *buf, uint32_t len, RtpPacketView *out) {
    if (!buf || len < 12u || !out) return false;
    if ((buf[0] >> 6) != 2u) return false; // Version must be 2
    const bool pad = (buf[0] & 0x20u) != 0u;
    const bool ext = (buf[0] & 0x10u) != 0u;
    const uint32_t cc = buf[0] & 0x0fu;
    uint32_t off = 12u + cc * 4u;
    if (off > len) return false;
    if (ext) {
        if (off + 4u > len) return false;
        const uint32_t extWords = rd16be(buf + off + 2u);
        off += 4u + extWords * 4u;
        if (off > len) return false;
    }
    uint32_t end = len;
    if (pad) {
        const uint8_t padLen = buf[len - 1u];
        if (padLen == 0u || off + padLen > len) return false;
        end -= padLen;
    }
    out->marker = (buf[1] & 0x80u) != 0u;
    out->pt     = (uint8_t)(buf[1] & 0x7fu);
    out->seq    = rd16be(buf + 2u);
    out->ts     = rd32be(buf + 4u);
    out->ssrc   = rd32be(buf + 8u);
    out->payload    = buf + off;
    out->payloadLen = end - off;
    return true;
}

// Build complete IPv6/UDP/RTP packet ready for coachz_modem_data_send(mux, pkt, len).
// Returns total IPv6 packet size in bytes (0 on error).
static inline uint32_t buildIpv6UdpRtp(const uint8_t srcIp6[16], uint16_t srcPort,
                                       const uint8_t dstIp6[16], uint16_t dstPort,
                                       uint8_t dscp, uint8_t pt, bool marker,
                                       uint16_t seq, uint32_t ts, uint32_t ssrc,
                                       const uint8_t *rtpPayload, uint32_t payloadLen,
                                       uint8_t *outPkt, uint32_t outCap) {
    const uint32_t udpLen = 8u + 12u + payloadLen;
    const uint32_t totLen = 40u + udpLen;
    if (!outPkt || totLen > outCap || udpLen > 0xffffu) return 0u;
    // IPv6 header (40 B): Version=6, Traffic Class = DSCP<<2 (e.g. EF=46 -> 0xB8), Flow=0
    const uint8_t tc = (uint8_t)((dscp & 0x3fu) << 2);
    outPkt[0] = (uint8_t)(0x60u | (tc >> 4));
    outPkt[1] = (uint8_t)((tc << 4) & 0xf0u);
    outPkt[2] = 0; outPkt[3] = 0;
    wr16be(outPkt + 4, (uint16_t)udpLen);
    outPkt[6] = 17u; // Next Header = UDP
    outPkt[7] = 64u; // Hop Limit
    memcpy(outPkt + 8,  srcIp6, 16u);
    memcpy(outPkt + 24, dstIp6, 16u);
    // UDP header (8 B)
    uint8_t *udp = outPkt + 40;
    wr16be(udp + 0, srcPort);
    wr16be(udp + 2, dstPort);
    wr16be(udp + 4, (uint16_t)udpLen);
    wr16be(udp + 6, 0u);
    // RTP header (12 B)
    uint8_t *rtp = udp + 8;
    rtp[0] = 0x80u; // V=2, P=0, X=0, CC=0
    rtp[1] = (uint8_t)((marker ? 0x80u : 0u) | (pt & 0x7fu));
    wr16be(rtp + 2, seq);
    wr32be(rtp + 4, ts);
    wr32be(rtp + 8, ssrc);
    if (payloadLen) memcpy(rtp + 12, rtpPayload, payloadLen);
    // Compute UDP checksum over IPv6 pseudo-header + UDP + RTP
    wr16be(udp + 6, udpChecksumIpv6(srcIp6, dstIp6, udp, udpLen));
    return totLen;
}

// Build complete IPv4/UDP/RTP packet (for IPv4 IMS fallback).
static inline uint32_t buildIpv4UdpRtp(const uint8_t srcIp4[4], uint16_t srcPort,
                                       const uint8_t dstIp4[4], uint16_t dstPort,
                                       uint8_t dscp, uint16_t ipId, uint8_t pt, bool marker,
                                       uint16_t seq, uint32_t ts, uint32_t ssrc,
                                       const uint8_t *rtpPayload, uint32_t payloadLen,
                                       uint8_t *outPkt, uint32_t outCap) {
    const uint32_t udpLen = 8u + 12u + payloadLen;
    const uint32_t totLen = 20u + udpLen;
    if (!outPkt || totLen > outCap || totLen > 0xffffu) return 0u;
    outPkt[0] = 0x45u;
    outPkt[1] = (uint8_t)((dscp & 0x3fu) << 2);
    wr16be(outPkt + 2, (uint16_t)totLen);
    wr16be(outPkt + 4, ipId);
    wr16be(outPkt + 6, 0x4000u); // DF
    outPkt[8] = 64u;
    outPkt[9] = 17u; // UDP
    wr16be(outPkt + 10, 0u);
    memcpy(outPkt + 12, srcIp4, 4u);
    memcpy(outPkt + 16, dstIp4, 4u);
    wr16be(outPkt + 10, ipv4HeaderChecksum(outPkt));
    uint8_t *udp = outPkt + 20;
    wr16be(udp + 0, srcPort);
    wr16be(udp + 2, dstPort);
    wr16be(udp + 4, (uint16_t)udpLen);
    wr16be(udp + 6, 0u);
    uint8_t *rtp = udp + 8;
    rtp[0] = 0x80u;
    rtp[1] = (uint8_t)((marker ? 0x80u : 0u) | (pt & 0x7fu));
    wr16be(rtp + 2, seq);
    wr32be(rtp + 4, ts);
    wr32be(rtp + 8, ssrc);
    if (payloadLen) memcpy(rtp + 12, rtpPayload, payloadLen);
    wr16be(udp + 6, udpChecksumIpv4(srcIp4, dstIp4, udp, udpLen));
    return totLen;
}

// Build minimal RFC 3550 RTCP Receiver Report (PT=201, 32 B) wrapped in IPv6/UDP to keep VoLTE bearers alive.
static inline uint32_t buildIpv6UdpRtcpRr(const uint8_t srcIp6[16], uint16_t srcPort,
                                          const uint8_t dstIp6[16], uint16_t dstPort,
                                          uint32_t ourSsrc, uint32_t peerSsrc,
                                          uint32_t extHighSeq, uint32_t lsr, uint32_t dlsr,
                                          uint8_t *outPkt, uint32_t outCap) {
    const uint32_t rtcpLen = 32u; // 8B RR header + 24B 1 report block
    const uint32_t udpLen = 8u + rtcpLen;
    const uint32_t totLen = 40u + udpLen;
    if (!outPkt || totLen > outCap) return 0u;
    outPkt[0] = 0x60u; outPkt[1] = 0; outPkt[2] = 0; outPkt[3] = 0;
    wr16be(outPkt + 4, (uint16_t)udpLen);
    outPkt[6] = 17u; outPkt[7] = 64u;
    memcpy(outPkt + 8, srcIp6, 16u);
    memcpy(outPkt + 24, dstIp6, 16u);
    uint8_t *udp = outPkt + 40;
    wr16be(udp + 0, srcPort); wr16be(udp + 2, dstPort);
    wr16be(udp + 4, (uint16_t)udpLen); wr16be(udp + 6, 0u);
    uint8_t *rr = udp + 8;
    memset(rr, 0, rtcpLen);
    rr[0] = 0x81u; // V=2, P=0, RC=1
    rr[1] = 201u;  // PT=RR
    wr16be(rr + 2, 7u); // length = (32/4) - 1 = 7
    wr32be(rr + 4, ourSsrc);
    wr32be(rr + 8, peerSsrc);
    // fraction lost=0, cum lost=0 at rr+12
    wr32be(rr + 16, extHighSeq);
    // jitter=0 at rr+20
    wr32be(rr + 24, lsr);
    wr32be(rr + 28, dlsr);
    wr16be(udp + 6, udpChecksumIpv6(srcIp6, dstIp6, udp, udpLen));
    return totLen;
}

// Build minimal RFC 3550 RTCP Receiver Report (PT=201, 32 B) wrapped in IPv4/UDP.
static inline uint32_t buildIpv4UdpRtcpRr(const uint8_t srcIp4[4], uint16_t srcPort,
                                          const uint8_t dstIp4[4], uint16_t dstPort,
                                          uint16_t ipId, uint32_t ourSsrc, uint32_t peerSsrc,
                                          uint32_t extHighSeq, uint32_t lsr, uint32_t dlsr,
                                          uint8_t *outPkt, uint32_t outCap) {
    const uint32_t rtcpLen = 32u;
    const uint32_t udpLen = 8u + rtcpLen;
    const uint32_t totLen = 20u + udpLen;
    if (!outPkt || totLen > outCap) return 0u;
    outPkt[0] = 0x45u; outPkt[1] = 0u;
    wr16be(outPkt + 2, (uint16_t)totLen);
    wr16be(outPkt + 4, ipId);
    wr16be(outPkt + 6, 0x4000u);
    outPkt[8] = 64u; outPkt[9] = 17u; wr16be(outPkt + 10, 0u);
    memcpy(outPkt + 12, srcIp4, 4u);
    memcpy(outPkt + 16, dstIp4, 4u);
    wr16be(outPkt + 10, ipv4HeaderChecksum(outPkt));
    uint8_t *udp = outPkt + 20;
    wr16be(udp + 0, srcPort); wr16be(udp + 2, dstPort);
    wr16be(udp + 4, (uint16_t)udpLen); wr16be(udp + 6, 0u);
    uint8_t *rr = udp + 8;
    memset(rr, 0, rtcpLen);
    rr[0] = 0x81u; rr[1] = 201u; wr16be(rr + 2, 7u);
    wr32be(rr + 4, ourSsrc); wr32be(rr + 8, peerSsrc);
    wr32be(rr + 16, extHighSeq); wr32be(rr + 24, lsr); wr32be(rr + 28, dlsr);
    wr16be(udp + 6, udpChecksumIpv4(srcIp4, dstIp4, udp, udpLen));
    return totLen;
}

// RFC 4733 telephone-event 4-byte RTP payload builder (event 0..15, E bit, volume 0..63, duration ticks).
static inline void buildDtmfPayload(uint8_t event, bool endBit, uint8_t volume,
                                    uint16_t durationTicks, uint8_t out[4]) {
    out[0] = event;
    out[1] = (uint8_t)((endBit ? 0x80u : 0x00u) | (volume & 0x3fu));
    wr16be(out + 2, durationTicks);
}

static inline uint8_t parseDtmfEvent(uint8_t raw) {
    if (raw <= 15u) return raw;
    if (raw >= '0' && raw <= '9') return (uint8_t)(raw - '0');
    if (raw == '*') return 10u;
    if (raw == '#') return 11u;
    if (raw >= 'A' && raw <= 'D') return (uint8_t)(12u + (raw - 'A'));
    if (raw >= 'a' && raw <= 'd') return (uint8_t)(12u + (raw - 'a'));
    return 0xffu;
}

// Freestanding ASCII IPv4 parser (e.g. "10.20.30.40"). Strict validation, no heap/libc locale.
static inline bool parseIpv4Ascii(const char *s, size_t len, uint8_t out[4]) {
    if (!s || !out || len < 7u || len > 15u) return false;
    uint32_t oct = 0u, part = 0u, digits = 0u;
    for (size_t i = 0; i <= len; ++i) {
        const char c = (i < len) ? s[i] : '.';
        if (c >= '0' && c <= '9') {
            if (digits > 0u && part == 0u) return false; // reject leading zero like "01"
            part = part * 10u + (uint32_t)(c - '0');
            if (part > 255u || ++digits > 3u) return false;
        } else if (c == '.') {
            if (digits == 0u || oct >= 4u) return false;
            out[oct++] = (uint8_t)part;
            part = 0u; digits = 0u;
        } else {
            return false;
        }
    }
    return oct == 4u;
}

// Freestanding ASCII IPv6 parser (RFC 4291 / RFC 5952, supports "::" compression anywhere).
static inline bool parseIpv6Ascii(const char *s, size_t len, uint8_t out[16]) {
    if (!s || !out || len < 2u || len > 45u) return false;
    uint16_t words[8] = {};
    uint32_t nWords = 0u;
    int compressAt = -1;
    size_t i = 0u;
    if (s[0] == ':') {
        if (len < 2u || s[1] != ':') return false;
        compressAt = 0;
        i = 2u;
        if (i == len) { memset(out, 0, 16u); return true; }
    }
    while (i < len) {
        if (nWords >= 8u) return false;
        uint32_t val = 0u, digits = 0u;
        while (i < len && s[i] != ':') {
            const char c = s[i];
            int nib = -1;
            if (c >= '0' && c <= '9') nib = c - '0';
            else if (c >= 'a' && c <= 'f') nib = 10 + (c - 'a');
            else if (c >= 'A' && c <= 'F') nib = 10 + (c - 'A');
            else return false;
            if (++digits > 4u) return false;
            val = (val << 4) | (uint32_t)nib;
            ++i;
        }
        if (digits == 0u) return false;
        words[nWords++] = (uint16_t)val;
        if (i == len) break;
        // s[i] == ':'
        ++i;
        if (i == len) return false; // trailing single ':'
        if (s[i] == ':') {
            if (compressAt >= 0) return false; // multiple "::"
            compressAt = (int)nWords;
            ++i;
            if (i == len) break; // trailing "::"
        }
    }
    uint16_t full[8] = {};
    if (compressAt >= 0) {
        if (nWords >= 8u) return false;
        const uint32_t tail = nWords - (uint32_t)compressAt;
        const uint32_t zeros = 8u - nWords;
        for (uint32_t k = 0; k < (uint32_t)compressAt; ++k) full[k] = words[k];
        for (uint32_t k = 0; k < tail; ++k) full[(uint32_t)compressAt + zeros + k] = words[(uint32_t)compressAt + k];
    } else {
        if (nWords != 8u) return false;
        for (uint32_t k = 0; k < 8u; ++k) full[k] = words[k];
    }
    for (uint32_t k = 0; k < 8u; ++k) wr16be(out + k * 2u, full[k]);
    return true;
}

// Parse incoming IPv6 or IPv4 UDP packet and return UDP payload view if dstPort matches.
static inline bool extractUdpPayload(const uint8_t *ip, uint32_t len, uint32_t version,
                                     uint16_t *outSrcPort, uint16_t *outDstPort,
                                     const uint8_t **outUdpPayload, uint32_t *outUdpPayloadLen) {
    if (!ip || !outSrcPort || !outDstPort || !outUdpPayload || !outUdpPayloadLen) return false;
    uint32_t hdrLen = 0;
    if (version == 6u) {
        if (len < 48u || (ip[0] >> 4) != 6u || ip[6] != 17u) return false;
        const uint32_t pLen = rd16be(ip + 4);
        if (40u + pLen > len) return false;
        hdrLen = 40u;
    } else if (version == 4u) {
        if (len < 28u || (ip[0] >> 4) != 4u || ip[9] != 17u) return false;
        hdrLen = (uint32_t)(ip[0] & 0x0fu) * 4u;
        if (hdrLen < 20u || hdrLen + 8u > len) return false;
    } else {
        return false;
    }
    const uint8_t *udp = ip + hdrLen;
    const uint32_t ulen = rd16be(udp + 4);
    if (ulen < 8u || hdrLen + ulen > len) return false;
    *outSrcPort = rd16be(udp + 0);
    *outDstPort = rd16be(udp + 2);
    *outUdpPayload = udp + 8;
    *outUdpPayloadLen = ulen - 8u;
    return true;
}

} // namespace in2020_volte
