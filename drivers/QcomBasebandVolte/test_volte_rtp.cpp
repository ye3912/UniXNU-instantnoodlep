#include "in2020_volte_rtp.h"
#include <assert.h>
#include <stdio.h>

using namespace in2020_volte;

static void testCodecRoundtrip(CodecKind codec, bool octetAligned, uint8_t ft) {
    const int bits = amrSpeechBits(codec, ft);
    assert(bits >= 0);
    const uint32_t sbytes = (uint32_t)((bits + 7) >> 3);
    uint8_t fs[64] = {};
    fs[0] = (uint8_t)((ft << 3) | (1u << 2)); // Q=1
    for (uint32_t i = 0; i < sbytes; ++i) fs[1 + i] = (uint8_t)(0xA5u ^ (i * 19u + ft * 7u));
    // Clear trailing unused bits in last speech byte (as 3GPP FS does)
    if (bits % 8 != 0) {
        const uint8_t mask = (uint8_t)(0xffu << (8 - (bits % 8)));
        fs[sbytes] &= mask;
    }
    uint8_t rtpPay[80] = {};
    const uint32_t plen = fsToRfc4867(codec, octetAligned, 0x0fu, fs, 1u + sbytes, rtpPay, sizeof(rtpPay));
    assert(plen > 0u);
    if (octetAligned) {
        assert(plen == 2u + sbytes);
        assert(rtpPay[0] == 0xf0u);
        assert(rtpPay[1] == fs[0]);
    } else {
        assert(plen == (uint32_t)((4 + 6 + bits + 7) / 8));
    }
    AmrFrame out[4] = {};
    uint8_t cmr = 0;
    const uint32_t nf = rfc4867ToFs(codec, octetAligned, rtpPay, plen, out, 4, &cmr);
    assert(nf == 1u);
    assert(cmr == 0x0fu);
    assert(out[0].ft == ft && out[0].q == 1u);
    assert(out[0].len == 1u + sbytes);
    assert(memcmp(out[0].fs, fs, 1u + sbytes) == 0);
}

int main() {
    // 1. Test ALL AMR-WB frame types (0..9, 14, 15) in both OA and BE
    const uint8_t wbFts[] = {0,1,2,3,4,5,6,7,8,9,14,15};
    for (uint8_t ft : wbFts) {
        testCodecRoundtrip(kCodecAmrWb, true, ft);
        testCodecRoundtrip(kCodecAmrWb, false, ft);
    }
    // 2. Test ALL AMR-NB frame types (0..8, 15) in both OA and BE
    const uint8_t nbFts[] = {0,1,2,3,4,5,6,7,8,15};
    for (uint8_t ft : nbFts) {
        testCodecRoundtrip(kCodecAmrNb, true, ft);
        testCodecRoundtrip(kCodecAmrNb, false, ft);
    }
    // 3. Test multi-frame OA bundling (2 AMR-WB MR2385 frames in 1 RTP packet)
    {
        uint8_t pay[1 + 2 + 60 + 60] = {};
        pay[0] = 0x80u; // CMR=8
        pay[1] = 0x80u | (8u << 3) | 4u; // F=1, FT=8, Q=1
        pay[2] = (8u << 3) | 4u;         // F=0, FT=8, Q=1
        for (int i = 0; i < 60; ++i) { pay[3 + i] = (uint8_t)(i + 1); pay[63 + i] = (uint8_t)(0xf0 - i); }
        AmrFrame out[4] = {}; uint8_t cmr = 0;
        const uint32_t nf = rfc4867ToFs(kCodecAmrWb, true, pay, sizeof(pay), out, 4, &cmr);
        assert(nf == 2u && cmr == 8u);
        assert(out[0].len == 61u && out[0].fs[0] == 0x44u && out[0].fs[1] == 1u);
        assert(out[1].len == 61u && out[1].fs[0] == 0x44u && out[1].fs[1] == 0xf0u);
    }
    // 4. Test IPv6/UDP/RTP build -> extract -> checksum verify -> RTP parse -> RFC 4867 decode
    {
        const uint8_t src6[16] = {0x24,0x0e,0x00,0x01,0,0,0,0,0,0,0,0,0,0,0,1};
        const uint8_t dst6[16] = {0x24,0x0e,0x00,0x02,0,0,0,0,0,0,0,0,0,0,0,2};
        uint8_t fs[61] = {}; fs[0] = 0x44u; // AMR-WB FT=8 Q=1
        for (int i = 1; i < 61; ++i) fs[i] = (uint8_t)(i * 3u);
        fs[60] &= 0xf8u; // 477 % 8 == 5 bits
        uint8_t pay[64] = {};
        const uint32_t plen = fsToRfc4867(kCodecAmrWb, false, 0x0fu, fs, 61, pay, sizeof(pay));
        assert(plen == 61u); // (4+6+477+7)/8 = 494/8 = 61 bytes!
        uint8_t pkt[256] = {};
        const uint32_t tot = buildIpv6UdpRtp(src6, 49120, dst6, 50000, 46, 104, true, 1234, 32000, 0x11223344u, pay, plen, pkt, sizeof(pkt));
        assert(tot == 40u + 8u + 12u + plen);
        // Verify IPv6 UDP checksum folds to 0xffff (valid!)
        uint32_t sum = csumAddBytes(0, src6, 16); sum = csumAddBytes(sum, dst6, 16);
        const uint32_t ulen = tot - 40u;
        sum += ulen + 17u; sum = csumAddBytes(sum, pkt + 40, ulen);
        assert(csumFinish(sum) == 0u);
        uint16_t sp = 0, dp = 0; const uint8_t *up = nullptr; uint32_t upl = 0;
        assert(extractUdpPayload(pkt, tot, 6u, &sp, &dp, &up, &upl));
        assert(sp == 49120 && dp == 50000 && upl == 12u + plen);
        RtpPacketView rtp = {};
        assert(parseRtp(up, upl, &rtp));
        assert(rtp.pt == 104 && rtp.marker && rtp.seq == 1234 && rtp.ts == 32000 && rtp.ssrc == 0x11223344u);
        AmrFrame dec[2] = {};
        assert(rfc4867ToFs(kCodecAmrWb, false, rtp.payload, rtp.payloadLen, dec, 2) == 1u);
        assert(dec[0].len == 61u && memcmp(dec[0].fs, fs, 61u) == 0);
    }
    // 5. Test IPv4/UDP/RTP checksum & extract + IPv6 RTCP RR
    {
        const uint8_t s4[4] = {10,0,0,1}, d4[4] = {10,0,0,2};
        uint8_t pay[4] = {0xf0, 0x7c, 0, 0};
        uint8_t pkt[128] = {};
        const uint32_t tot = buildIpv4UdpRtp(s4, 49120, d4, 50000, 46, 7, 104, false, 1, 320, 0xdeadbeefu, pay, 2, pkt, sizeof(pkt));
        assert(tot == 20u + 8u + 12u + 2u);
        assert(ipv4HeaderChecksum(pkt) == 0u);
        uint16_t sp = 0, dp = 0; const uint8_t *up = nullptr; uint32_t upl = 0;
        assert(extractUdpPayload(pkt, tot, 4u, &sp, &dp, &up, &upl));
        assert(sp == 49120 && dp == 50000 && upl == 14u);
    }
    {
        const uint8_t src6[16] = {0x24,0x0e,0,1,0,0,0,0,0,0,0,0,0,0,0,1};
        const uint8_t dst6[16] = {0x24,0x0e,0,2,0,0,0,0,0,0,0,0,0,0,0,2};
        uint8_t pkt[128] = {};
        const uint32_t tot = buildIpv6UdpRtcpRr(src6, 49121, dst6, 50001, 0x11111111u, 0x22222222u, 42, 0x12345678u, 0x100u, pkt, sizeof(pkt));
        assert(tot == 40u + 8u + 32u);
        uint32_t sum = csumAddBytes(0, src6, 16); sum = csumAddBytes(sum, dst6, 16);
        sum += (tot - 40u) + 17u; sum = csumAddBytes(sum, pkt + 40, tot - 40u);
        assert(csumFinish(sum) == 0u);
    }
    // 6. Test IPv4 RTCP RR + RFC 4733 DTMF payload + parseIpv6Ascii / parseIpv4Ascii
    {
        const uint8_t s4[4] = {10,1,2,3}, d4[4] = {10,4,5,6};
        uint8_t pkt[128] = {};
        const uint32_t tot = buildIpv4UdpRtcpRr(s4, 49121, d4, 50001, 9, 0x11111111u, 0x22222222u, 7, 0xabcdu, 0, pkt, sizeof(pkt));
        assert(tot == 20u + 8u + 32u && ipv4HeaderChecksum(pkt) == 0u);
        uint8_t dtmf[4] = {};
        buildDtmfPayload(1u, true, 10u, 800u, dtmf);
        assert(dtmf[0] == 1u && dtmf[1] == 0x8au && dtmf[2] == 0x03u && dtmf[3] == 0x20u);
        assert(parseDtmfEvent(0u) == 0u && parseDtmfEvent(11u) == 11u && parseDtmfEvent('9') == 9u && parseDtmfEvent('*') == 10u && parseDtmfEvent('#') == 11u && parseDtmfEvent('Z') == 0xffu);
        uint8_t ip4[4] = {};
        assert(parseIpv4Ascii("10.0.255.42", 11, ip4) && ip4[0]==10 && ip4[1]==0 && ip4[2]==255 && ip4[3]==42);
        assert(!parseIpv4Ascii("256.0.0.1", 9, ip4) && !parseIpv4Ascii("10.0.1", 6, ip4) && !parseIpv4Ascii("01.2.3.4", 8, ip4));
        uint8_t ip6[16] = {};
        const uint8_t exp1[16] = {0x20,0x01,0x0d,0xb8,0x90,0x00,0,0,0,0,0,0,0x00,0x0a,0x00,0x04};
        assert(parseIpv6Ascii("2001:db8:9000::a:4", 18, ip6) && memcmp(ip6, exp1, 16) == 0);
        const uint8_t exp2[16] = {0x20,0x01,0x0d,0xb8,0x00,0x01,0x00,0x02,0x00,0x03,0x00,0x04,0x00,0x05,0x00,0x06};
        assert(parseIpv6Ascii("2001:db8:1:2:3:4:5:6", 20, ip6) && memcmp(ip6, exp2, 16) == 0);
        const uint8_t exp3[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
        assert(parseIpv6Ascii("::1", 3, ip6) && memcmp(ip6, exp3, 16) == 0);
        const uint8_t exp4[16] = {0xfe,0x80,0,0,0,0,0,0,0,0,0,0,0,0,0,0};
        assert(parseIpv6Ascii("fe80::", 6, ip6) && memcmp(ip6, exp4, 16) == 0);
        const uint8_t exp5[16] = {};
        assert(parseIpv6Ascii("::", 2, ip6) && memcmp(ip6, exp5, 16) == 0);
        assert(!parseIpv6Ascii("240e:::1", 8, ip6) && !parseIpv6Ascii("1:2:3:4:5:6:7:8:9", 17, ip6) && !parseIpv6Ascii("240e::1::2", 10, ip6) && !parseIpv6Ascii("240e:1:", 7, ip6));
    }
    printf("ALL in2020_volte_rtp unit tests PASSED!\n");
    return 0;
}
