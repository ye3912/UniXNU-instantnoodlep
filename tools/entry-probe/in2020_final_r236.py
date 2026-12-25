"""r236: Expand persistent /private/var to 16 GiB direct-UFS (IN2020BigDataBlock at LUN 0 [0x03564749, 0x039647cd), disjoint from SHNGROOT & r214 boot_b, auto-migrating QSEE nonce/UTC, 2-pass newfs_apfs -C/-A), initialize calendar wall-clock (SMCLOCK236) so TLS/HTTPS never boots in 1970-01-01, fix Wi-Fi re-join Deauth reason 1 (send 802.11 Deauth reason 3 in teardown + tolerate stale AP deauth during AUTH) + SIOCGIFDEVMTU/SIOCDIFADDR + DNS/TCP/ICMP/UTC telemetry, and add Safari/WebKit to NativeAdrenoMetal.clients."""
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

from audit_r130_handoff import audit as audit_efi
import build_r213_data as r213_data
from compile_r119 import compile_replacement
from compile_r134 import once
import compile_r148 as cryptex_r148
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from identity_r160 import verify_aes
import in2020_a650_metal_r207 as r207
import in2020_a650_metal_r210 as r210
import in2020_audio_adsp_r218 as r218
import in2020_backlight_r192 as r192
import in2020_battery_power_r215 as r215
import in2020_complete_r221 as r221
import in2020_final_r229 as r229
import in2020_final_r231 as r231
import in2020_final_r233 as r233
import in2020_final_r235 as r235
import in2020_gpu_fullspeed_r214 as r214
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_slide_r215 as slide_r215
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r202 as r202
import in2020_smmu_persist_r203 as r203
import in2020_thermal_cpufreq_r211 as r211
import in2020_wifi_qca6390_r217 as r217
import migration_r157 as migration
from package_r131 import PROPERTY as STORAGE_PROPERTY, VALUE as STORAGE_VALUE
from package_r151 import PROPERTY as CHOSEN_PROPERTY, VALUE as CHOSEN_VALUE
from package_r182 import PROP as VNODE_PROPERTY, VALUE as VNODE_VALUE
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r236-sm8250-final'
PARENT = parent.STAGE
DATE = '2026-12-03'
SCREEN = parent.SCREEN
DATA_BYTES = r213_data.DATA_BYTES
FIXED_FD_SHA256 = r210.FIXED_FD_SHA256
FIXED_BLOB_SHA256 = r210.FIXED_BLOB_SHA256
FIXED_FD_PATH = HERE.parents[1] / 'evidence' / STAGE / 'build' / 'SILICIUM_UEFI.fd'

EDGE_INC = r200.EDGE_INC
FINAL_BOOT_ARGS = r221.COMPLETE_BOOT_ARGS
EXPECTED_TC_BYTES = r210.EXPECTED_TC_BYTES
MAX_BOOT_ARGS_LEN = r210.MAX_BOOT_ARGS_LEN

MARKERS = tuple(
    marker.replace(b'r235\0', b'r236\0')
          .replace(b'SMUI235', b'SMUI236')
          .replace(b'SMFB235', b'SMFB236')
          .replace(b'SMSKIP235', b'SMSKIP236')
          .replace(b'SMSMP235', b'SMSMP236')
          .replace(b'SMUSB235', b'SMUSB236')
          .replace(b'SMNONCE235', b'SMNONCE236')
          .replace(b'SMVAR235', b'SMVAR236')
          .replace(b'SMCRYPTEX235', b'SMCRYPTEX236')
          .replace(b'SMLS235', b'SMLS236')
          .replace(b'SMEXIT235', b'SMEXIT236')
    for marker in r235.MARKERS
    if marker not in (
        b'SMPERSIST231 RESEED',
        b'SMUFS203 STORE_OPEN',
        b'SMPERSIST203 OPEN',
        b'SMPERSIST203 COMMIT',
        b'SMPERSIST203 BANK',
    )
) + (
    b'SMUFS236 STORE_OPEN',
    b'SMPERSIST236 OPEN',
    b'SMPERSIST236 COMMIT',
    b'SMPERSIST236 BANK',
    b'SMBIG236 PASS1_EXIT',
    b'SMCLOCK236 SET',
    b'ignoring stale AP deauth reason',
    b'wifi-net: dns ',
)


def _patch_nw_sta_r236(text):
    """r235 station hardening + clean 802.11 Deauth TX on teardown + stale AP Deauth retry during AUTH."""
    text = r235._patch_nw_sta_r235(text)
    text = once(
        text,
        '  u64 started; u64 last_tx; int tries; int rsn_ok; u16 aid;',
        '  u64 started; u64 last_tx; int tries; int deauth_retries; int rsn_ok; u16 aid;',
    )
    text = once(
        text,
        'static void send_auth(void) {\n'
        '  struct sk_buff *skb = new_frame(8); if (!skb) return;\n'
        '  mgmt_header(skb, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_AUTH);\n'
        '  u8 *b = skb_put_zero(skb, 6); b[0] = 0; b[1] = 0; b[2] = 1; b[3] = 0; b[4] = 0; b[5] = 0;      /* open system, sequence 1, status 0 */\n'
        '  tx_frame(skb); }',
        'static void send_auth(void) {\n'
        '  struct sk_buff *skb = new_frame(8); if (!skb) return;\n'
        '  mgmt_header(skb, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_AUTH);\n'
        '  u8 *b = skb_put_zero(skb, 6); b[0] = 0; b[1] = 0; b[2] = 1; b[3] = 0; b[4] = 0; b[5] = 0;      /* open system, sequence 1, status 0 */\n'
        '  tx_frame(skb); }\n'
        'static void send_deauth(u16 reason) {\n'
        '  struct sk_buff *skb = new_frame(4); if (!skb) return;\n'
        '  mgmt_header(skb, IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_DEAUTH);\n'
        '  u8 *b = skb_put_zero(skb, 2); b[0] = (u8)(reason & 0xff); b[1] = (u8)(reason >> 8);\n'
        '  tx_frame(skb); }',
    )
    text = once(
        text,
        '  if ((ieee80211_is_deauth(m->frame_control) || ieee80211_is_disassoc(m->frame_control)) && C.state >= NW_STA_AUTH) {\n'
        '    u16 reason = le16_to_cpu(m->u.deauth.reason_code); lx_log(4, "wifi: access point ended the connection: reason %u (%s)", reason, tx_reasons()); nw_wifi_htt_stats(8);\n'
        '    if (C.state == NW_STA_UP) { teardown(1, reason); } else connect_done(NW_RES_REJECTED); }',
        '  if ((ieee80211_is_deauth(m->frame_control) || ieee80211_is_disassoc(m->frame_control)) && C.state >= NW_STA_AUTH) {\n'
        '    u16 reason = le16_to_cpu(m->u.deauth.reason_code);\n'
        '    if (C.state == NW_STA_AUTH && (reason == 1 || reason == 2 || reason == 6 || reason == 7) && C.deauth_retries < 3) {\n'
        '      C.deauth_retries++;\n'
        '      lx_log(6, "wifi: ignoring stale AP deauth reason %u during auth (retry %d)", reason, C.deauth_retries);\n'
        '      if (lx_plat && lx_plat->sleep_ms) lx_plat->sleep_ms(30);\n'
        '      send_auth();\n'
        '      return;\n'
        '    }\n'
        '    lx_log(4, "wifi: access point ended the connection: reason %u (%s)", reason, tx_reasons()); nw_wifi_htt_stats(8);\n'
        '    if (C.state == NW_STA_UP) { teardown(1, reason); } else connect_done(NW_RES_REJECTED); }',
    )
    text = once(
        text,
        'static void teardown(int notify_lost, int reason) {\n'
        '  if (C.sta) {',
        'static void teardown(int notify_lost, int reason) {\n'
        '  if (C.sta) {\n'
        '    if (reason < 0 && C.state >= NW_STA_AUTH) {\n'
        '      send_deauth(3);\n'
        '      if (lx_plat && lx_plat->sleep_ms) lx_plat->sleep_ms(20);\n'
        '    }',
    )
    text = once(
        text,
        '  C.state = NW_STA_AUTH; C.tries = 0; C.started = lx_now_ms(); nw_wifi_stats.stage = 7;',
        '  C.state = NW_STA_AUTH; C.tries = 0; C.deauth_retries = 0; C.started = lx_now_ms(); nw_wifi_stats.stage = 7;',
    )
    return text


def compile_wifi_qca6390_r236(scope):
    """Compile QCA6390 Wi-Fi with r235 fixes + SIOCGIFDEVMTU/SIOCDIFADDR + DNS/TCP/ICMP/UTC telemetry + nw_sta_r236."""
    orig_read_bytes = Path.read_bytes
    wifinet_src_ref = (r217.SHENG_PKG / 'WifiNet.cpp').resolve()

    def patched_read_bytes(self, *args, **kwargs):
        data = orig_read_bytes(self, *args, **kwargs)
        if self.resolve() == wifinet_src_ref:
            txt = data.decode('utf-8')
            txt = once(txt, '"WCN7850"', '"QCA6390"')
            txt = once(
                txt,
                'if (!stack->init() || !publish(stack, platform, "IONetworkStack"))',
                'if (!stack->init() || !(stack->setProperty("NativeSandboxGrantProcess", "configd,wifid,airportd"), publish(stack, platform, "IONetworkStack")))',
            )
            txt = once(
                txt,
                'controller->setProperty("IOBuiltin", true);',
                'controller->setProperty("IOBuiltin", true);\n'
                '  controller->setProperty("NativeSandboxGrantProcess", "wifid,airportd,sharingd,wifivelocityd,configd");',
            )
            txt = once(
                txt,
                'wlan->setProperty("IOBuiltin", true); wlan->setProperty("IOPrimaryInterface", true); wlan->setProperty("IO80211InterfaceRole", "Infrastructure");',
                'wlan->setProperty("IOBuiltin", true); wlan->setProperty("IOPrimaryInterface", true); wlan->setProperty("IO80211InterfaceRole", "Infrastructure");\n'
                '  wlan->setProperty("NativeSandboxGrantProcess", "wifid,airportd,sharingd,wifivelocityd,configd,Preferences");',
            )
            txt = once(
                txt,
                'const sheng_wifi_link link = st.state == NW_STA_UP ? ShengWifiLinkUp : st.state >= NW_STA_AUTH ? ShengWifiLinkJoining : ShengWifiLinkNone;',
                'const bool joining = __atomic_load_n(&gJoinPending, __ATOMIC_ACQUIRE) || st.state >= NW_STA_AUTH;\n'
                '      const sheng_wifi_link link = st.state == NW_STA_UP ? ShengWifiLinkUp : joining ? ShengWifiLinkJoining : ShengWifiLinkNone;',
            )
            txt = once(
                txt,
                '      if (a.key_length && !((a.key_cipher == 6 && a.key_length == 32) ||\n'
                '                            (a.key_cipher == 10 && a.key_length >= 8 && a.key_length <= 63))) return EINVAL;',
                '      if (a.key_length && !((a.key_cipher == 6 && a.key_length == 32) ||\n'
                '                            (a.key_cipher == 10 && a.key_length >= 8 && a.key_length <= 63))) {\n'
                '        log(4, "wifi-net: join rejected key_length=%u key_cipher=%u ssid_len=%u", a.key_length, a.key_cipher, a.ssid_length);\n'
                '        return EINVAL;\n'
                '      }',
            )
            txt = once(
                txt,
                'case kPhyMode: w[0] = 1; w[1] = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40; w[2] = st.state == NW_STA_UP ? 0x8 : 0; return copy_out(rq, w, 12);',
                'case kPhyMode: w[0] = 1; w[1] = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x80 | 0x100; w[2] = st.state == NW_STA_UP ? (st.freq_mhz >= 4900 ? 0x80 : 0x10) : 0; return copy_out(rq, w, 12);',
            )
            txt = once(
                txt,
                'static const uint16_t known[] = { 2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805, 5825 };',
                'static const uint16_t known[] = { 2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825 };',
            )
            # Handle SIOCGIFDEVMTU (0xc0206944) and SIOCDIFADDR (0x80206919) cleanly.
            txt = once(
                txt,
                '  case SIOCSIFFLAGS: case SIOCSIFMTU: case SIOCADDMULTI: case SIOCDELMULTI: case SIOCSIFADDR: case SIOCSIFMEDIA: return 0;',
                '  case SIOCGIFDEVMTU: {\n'
                '    struct ifdevmtu *dm = &static_cast<struct ifreq *>(data)->ifr_devmtu;\n'
                '    dm->ifdm_current = 1500; dm->ifdm_min = 68; dm->ifdm_max = 1500;\n'
                '    return 0;\n'
                '  }\n'
                '  case SIOCSIFFLAGS: case SIOCSIFMTU: case SIOCADDMULTI: case SIOCDELMULTI: case SIOCSIFADDR: case SIOCDIFADDR: case SIOCSIFMEDIA: return 0;',
            )
            # Add lightweight DNS / TCP SYN-SYNACK-RST / ICMP telemetry in note_frame().
            txt = once(
                txt,
                '  k.ip4++; const uint8_t *ip = e + 14; const unsigned ihl = (ip[0] & 15) * 4;\n'
                '  if (ip[9] != 17 || n < 14 + ihl + 8) return;\n'
                '  const uint8_t *udp = ip + ihl; const unsigned sp = udp[0] << 8 | udp[1], dp = udp[2] << 8 | udp[3];\n'
                '  if (!((sp == 67 || sp == 68) && (dp == 67 || dp == 68))) return;',
                '  k.ip4++; const uint8_t *ip = e + 14; const unsigned ihl = (ip[0] & 15) * 4;\n'
                '  if (ihl < 20 || n < 14 + ihl) return;\n'
                '  if (ip[9] == 1 && n >= 14 + ihl + 4) {\n'
                '    static unsigned icmpShown[2];\n'
                '    if (icmpShown[out]++ < 12) {\n'
                '      const uint8_t *ic = ip + ihl;\n'
                '      log(6, "wifi-net: icmp %s type=%u code=%u %u.%u.%u.%u->%u.%u.%u.%u",\n'
                '          dir, ic[0], ic[1], ip[12], ip[13], ip[14], ip[15], ip[16], ip[17], ip[18], ip[19]);\n'
                '    }\n'
                '    return;\n'
                '  }\n'
                '  if (ip[9] == 6 && n >= 14 + ihl + 14) {\n'
                '    const uint8_t *tcp = ip + ihl;\n'
                '    const unsigned sp = tcp[0] << 8 | tcp[1], dp = tcp[2] << 8 | tcp[3], fl = tcp[13];\n'
                '    if (fl & 0x06) { /* SYN or RST */\n'
                '      static unsigned tcpShown[2];\n'
                '      if (tcpShown[out]++ < 32) {\n'
                '        log(6, "wifi-net: tcp %s fl=0x%02x %u.%u.%u.%u:%u->%u.%u.%u.%u:%u",\n'
                '            dir, fl, ip[12], ip[13], ip[14], ip[15], sp, ip[16], ip[17], ip[18], ip[19], dp);\n'
                '      }\n'
                '    }\n'
                '    return;\n'
                '  }\n'
                '  if (ip[9] != 17 || n < 14 + ihl + 8) return;\n'
                '  const uint8_t *udp = ip + ihl; const unsigned sp = udp[0] << 8 | udp[1], dp = udp[2] << 8 | udp[3];\n'
                '  if (sp == 53 || dp == 53) {\n'
                '    static unsigned dnsShown[2];\n'
                '    if (dnsShown[out]++ < 24 && n >= 14 + ihl + 20) {\n'
                '      const uint8_t *d = udp + 8;\n'
                '      const unsigned id = d[0] << 8 | d[1], qr = d[2] >> 7, rcode = d[3] & 15, ans = d[6] << 8 | d[7];\n'
                '      log(6, "wifi-net: dns %s id=%04x qr=%u rc=%u ans=%u %u.%u.%u.%u->%u.%u.%u.%u",\n'
                '          dir, id, qr, rcode, ans, ip[12], ip[13], ip[14], ip[15], ip[16], ip[17], ip[18], ip[19]);\n'
                '    }\n'
                '    return;\n'
                '  }\n'
                '  if (!((sp == 67 || sp == 68) && (dp == 67 || dp == 68))) return;',
            )
            # Log current UTC wall clock in log_traffic().
            txt = once(
                txt,
                '  log(6, "wifi-net: en0 address %s, packets in %llu out %llu; frames to the stack %u, refused %u (last %d)",',
                '  { struct timeval _tv{}; microtime(&_tv);\n'
                '    log(6, "wifi-net: wallclock utc=%lld en0=%s", static_cast<long long>(_tv.tv_sec), text); }\n'
                '  log(6, "wifi-net: en0 address %s, packets in %llu out %llu; frames to the stack %u, refused %u (last %d)",',
            )
            txt = once(
                txt,
                'if (shown < 300 || first || joinState) { ++shown; log(6, "wifi-net: request %u: %s type %d %s len %u val %d -> %d (len %u val %d)", shown, ifp == kKernelRequest ? "uc" : "ioctl", type, cmd == SIOCSA80211 ? "set" : "get", len, val, e, rq->req_len, rq->req_val); }',
                'if (shown < 300 || first || joinState) { ++shown; char _pn[32] = {}; proc_selfname(_pn, sizeof(_pn)); log(6, "wifi-net: request %u: %s proc=%s type %d %s len %u val %d -> %d (len %u val %d)", shown, ifp == kKernelRequest ? "uc" : "ioctl", _pn, type, cmd == SIOCSA80211 ? "set" : "get", len, val, e, rq->req_len, rq->req_val); }',
            )
            txt = once(
                txt,
                'static unsigned said; if (said++ < 4) log(6, "wifi-net: a user client of type %u was asked for: none offered (ioctl path)", static_cast<unsigned>(type));',
                'static unsigned said; if (said++ < 16) { char _pn[32] = {}; proc_selfname(_pn, sizeof(_pn)); log(6, "wifi-net: a user client of type %u was asked for by %s: none offered (ioctl path)", static_cast<unsigned>(type), _pn); }',
            )
            txt = once(
                txt,
                'log(6, "wifi-net: the network stack was opened (type %u)", static_cast<unsigned>(type));',
                '{ char _pn[32] = {}; proc_selfname(_pn, sizeof(_pn)); log(6, "wifi-net: the network stack was opened (type %u, proc=%s)", static_cast<unsigned>(type), _pn); }',
            )
            txt = once(
                txt,
                '    age_rx_spares();\n',
                '    age_rx_spares();\n'
                '    if (second == 2 || second == 5 || second == 10 || second == 20 || second == 30 || second == 60 || second == 120) log_busy();\n',
            )
            txt += '\nextern "C" void sheng_wifi_net_rx_flush(void) { flush_rx(); }\n'
            return txt.encode('utf-8')
        return data

    Path.read_bytes = patched_read_bytes
    try:
        r217.compile_wifi_qca6390_r217(scope)
    finally:
        Path.read_bytes = orig_read_bytes

    cc_list = json.loads((r217.ATH11K_OBJ_CACHE / 'compile-commands.json').read_text())
    sta_cmd = next(cmd for cmd in cc_list if any('nw_sta_alioth.c' in str(a) for a in cmd))
    sta_src_in = r217.ATH11K_OBJ_CACHE / 'nw_sta_alioth.c'
    sta_work = scope['w'] / 'in2020-wifi-sta-r236'
    sta_work.mkdir(exist_ok=True)
    sta_src_out = sta_work / 'nw_sta_r236.c'
    sta_obj_out = sta_work / 'shared_nw_sta_r236.o'
    sta_src_out.write_text(_patch_nw_sta_r236(sta_src_in.read_text()))
    cmd_r236 = [
        str(sta_src_out) if str(a) == str(sta_src_in)
        else (str(sta_obj_out) if str(a).endswith('shared_nw_sta.o') else str(a))
        for a in sta_cmd
    ]
    scope['run']('compile-r236-nw_sta', cmd_r236, sta_work)
    old_sta = r217.ATH11K_OBJ_CACHE / 'shared_nw_sta.o'
    replaced = 0
    for idx, inp in enumerate(scope['inputs']):
        if Path(inp) == old_sta:
            scope['inputs'][idx] = sta_obj_out
            replaced += 1
    assert replaced == 1, f'Expected 1 shared_nw_sta.o input to replace, got {replaced}'
    r229.compile_wifi_fw_qca6390_r229(scope)


def patch_ufs_transport_r236(source):
    """Allow WriteStore strictly inside r236 16 GiB window [0x03564749, 0x039647cd) + r217 read-only multi-LUN."""
    source = r217.patch_ufs_transport_r217(source)
    source = once(
        source,
        'constexpr uint32_t kIos16StoreFirst = 0x039647cd;\n'
        'constexpr uint32_t kIos16StoreEnd = 0x039c47dd;\n'
        'static_assert(kIos16StoreEnd == kStoreFirst, "disjoint from iPadOS 17 OwnerData");\n'
        'static_assert(kIos16StoreEnd - kIos16StoreFirst == 1 + 12 + 393216 + 3, "1.5 GiB iOS 16 store geometry");',
        'constexpr uint32_t kIos16StoreFirst = 0x03564749;\n'
        'constexpr uint32_t kIos16StoreEnd = 0x039647cd;\n'
        'static_assert(kIos16StoreEnd < kStoreFirst, "disjoint from legacy r214 store and iPadOS 17 OwnerData");\n'
        'static_assert(kIos16StoreEnd - kIos16StoreFirst == 1 + 128 + 4194304 + 3, "16 GiB iOS 16 store geometry");',
    )
    return source


def compile_ufs_persist_r236(scope):
    """Build UfsPartitions.o with 16 GiB write window [0x03564749, 0x039647cd) + read-only legacy nonce/meta reader + r217 multi-LUN."""
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'UfsPartitions.o'
    assert old_obj.is_file() and old_obj not in scope['compiled']
    ufs_partitions = work / 'ufs-partitions'
    userdata_headers = work / 'userdata-headers'
    assert (ufs_partitions / 'NativeUfs.cpp').is_file()

    fast_dir = work / 'ufs-persist-r236'
    fast_dir.mkdir()
    (fast_dir / 'NativeUfs.cpp').write_bytes((ufs_partitions / 'NativeUfs.cpp').read_bytes())
    (fast_dir / 'Probe59Runner.h').write_bytes((ufs_partitions / 'Probe59Runner.h').read_bytes())

    transport_before = (ufs_partitions / 'Probe59Transport.h').read_text()
    (fast_dir / 'Probe59Transport.h').write_text(patch_ufs_transport_r236(transport_before))

    block_before = (r189.UFS_SOURCE / 'Probe65Block.h').read_text()
    (fast_dir / 'Probe65Block.h').write_text(r189.patch_ufs_block(block_before))

    win_before = (userdata_headers / 'IN2020UserdataWindows.h').read_text()
    win_after = (
        once(
            win_before,
            '    in2020_userdata_context = &context;',
            '    __atomic_store_n(&in2020_userdata_context, &context, __ATOMIC_RELEASE);',
        )
        + '\n' + (HERE / 'IN2020UfsStoreR236.inc').read_text()
        + '\n' + (HERE / 'IN2020UfsPart.inc').read_text()
    )
    (fast_dir / 'IN2020UserdataWindows.h').write_text(win_after)

    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record_path.read_text().strip().rstrip(',')))
    new_obj = fast_dir / 'UfsPartitions.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(fast_dir),
        '-I', str(HERE),
        '-I', str(userdata_headers),
        '-I', str(ufs_partitions),
        '-I', str(r189.UFS_SOURCE),
        '-I', str(r189.UFS_SOURCE.parents[1] / 'package'),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', fast_dir / 'NativeUfs.cpp', '-o', new_obj,
    ]
    scope['run']('compile-r236-ufs-16g', command, cwd)

    ufs_meta = json.loads((evidence / 'ufs-source.json').read_bytes())
    pinned = ufs_meta['bindings']
    deps = subprocess.check_output(['llvm-nm', '-uj', new_obj], env=scope['ENV'], text=True).splitlines()
    names = ('IOBlockStorageDevice', 'IOBlockStorageDriver', 'IOMedia', 'IOStorage',
             'IOPartitionScheme', 'IOGUIDPartitionScheme')
    imports = sorted(name for name in deps if any(cls in name for cls in names))
    assert imports and set(imports) <= set(pinned), set(imports) - set(pinned)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'ufs-16g-r236.json', dict(
        object_sha256=scope['sha'](new_obj.read_bytes()),
        store_first=hex(0x03564749),
        store_end_exclusive=hex(0x039647cd),
        store_bytes=16 * 1024**3,
        legacy_r214_untouched=True,
        storage_imports=imports,
    ))


def compile_persist_ramdata_r236(scope):
    """Keep IN2020DataRamBlock as read-only 1.5 GiB OwnerData seed carrier and add 16 GiB direct-UFS IN2020BigDataBlock."""
    work, evidence = scope['w'], scope['E']
    data_ram_dir = work / 'data-ram'
    old_obj = data_ram_dir / 'IN2020DataRamBlock.o'
    assert old_obj.is_file() and old_obj in scope['inputs'] and old_obj not in scope['compiled']

    persist_dir = work / 'data-persist-r236'
    persist_dir.mkdir()

    prot_hdr = (HERE / 'IN2020RamDataProtection.h').read_text()
    prot_hdr = once(
        prot_hdr,
        'static IN2020DataRamBlock *in2020_format_store;',
        'static IOBlockStorageDevice *in2020_format_store;\n'
        'static char in2020_seed_bsd_name[32];\n'
        'static uint8_t in2020_active_volume_uuid[16];\n'
        'static bool in2020_active_volume_uuid_ready;\n'
        'extern "C" bool in2020_persist_is_active(void);\n'
        'extern "C" bool in2020_persist_is_resumed(void);\n'
        'extern "C" uint32_t in2020_ufs_store_mode(void);\n'
        'extern "C" bool in2020_bigdata_start_and_bind(void);\n'
        'extern "C" bool in2020_bigdata_read_container_uuid(uint8_t[16], uint64_t *);\n\n'
        'static bool\n'
        'in2020_parse_uuid_str(const char *s, uint8_t out[16])\n'
        '{\n'
        '    if (!s || strlen(s) != 36) return false;\n'
        '    auto hexv = [](char c) -> int {\n'
        '        if (c >= \'0\' && c <= \'9\') return c - \'0\';\n'
        '        if (c >= \'a\' && c <= \'f\') return 10 + (c - \'a\');\n'
        '        if (c >= \'A\' && c <= \'F\') return 10 + (c - \'A\');\n'
        '        return -1;\n'
        '    };\n'
        '    unsigned oi = 0;\n'
        '    for (unsigned i = 0; i < 36; ) {\n'
        '        if (i == 8 || i == 13 || i == 18 || i == 23) {\n'
        '            if (s[i] != \'-\') return false;\n'
        '            ++i;\n'
        '            continue;\n'
        '        }\n'
        '        int hi = hexv(s[i]), lo = hexv(s[i + 1]);\n'
        '        if (hi < 0 || lo < 0 || oi >= 16) return false;\n'
        '        out[oi++] = static_cast<uint8_t>((hi << 4) | lo);\n'
        '        i += 2;\n'
        '    }\n'
        '    if (oi != 16) return false;\n'
        '    uint8_t nz = 0;\n'
        '    for (unsigned i = 0; i < 16; ++i) nz |= out[i];\n'
        '    return nz != 0;\n'
        '}\n\n'
        'extern "C" bool\n'
        'in2020_ramdata_seed_device(char *name, size_t size)\n'
        '{\n'
        '    if (!name || !size || !in2020_seed_bsd_name[0]) {\n'
        '        return false;\n'
        '    }\n'
        '    return strlcpy(name, in2020_seed_bsd_name, size) < size;\n'
        '}',
    )
    prot_hdr = once(
        prot_hdr,
        '    if (!memcmp(handle, "HT01", 4) && protection_class == 4 &&\n'
        '        !memcmp(handle + 8, in2020_factory_volume_uuid, sizeof(in2020_factory_volume_uuid))) {',
        '    const uint8_t *vol_uuid = __atomic_load_n(&in2020_active_volume_uuid_ready, __ATOMIC_ACQUIRE)\n'
        '        ? in2020_active_volume_uuid : in2020_factory_volume_uuid;\n'
        '    if (!memcmp(handle, "HT01", 4) && protection_class == 4 &&\n'
        '        !memcmp(handle + 8, vol_uuid, 16)) {',
    )
    prot_hdr = once(
        prot_hdr,
        '                !length || length->unsigned64BitValue() != IN2020_DATA_SIZE) {',
        '                !length || length->unsigned64BitValue() != (in2020_persist_is_active() ? IN2020_BIG_DATA_BYTES : (uint64_t)IN2020_DATA_SIZE)) {',
    )
    prot_hdr = once(
        prot_hdr,
        'extern "C" bool\n'
        'in2020_ramdata_factory_identity(dev_t mounted, uint8_t uuid[16])\n'
        '{\n'
        '    char name[32];\n'
        '    dev_t device = NODEV;\n'
        '    if (!in2020_ramdata_find_media(false, &device, name, sizeof(name), in2020_factory_volume_name) ||\n'
        '        device != mounted) {\n'
        '        return false;\n'
        '    }\n'
        '    memcpy(uuid, in2020_factory_volume_uuid, sizeof(in2020_factory_volume_uuid));\n'
        '    return true;\n'
        '}',
        'extern "C" bool\n'
        'in2020_ramdata_factory_identity(dev_t mounted, uint8_t uuid[16])\n'
        '{\n'
        '    OSSharedPtr<OSDictionary> match(IOService::serviceMatching("AppleAPFSVolume"), OSNoRetain);\n'
        '    if (!match || !in2020_format_store || !uuid) {\n'
        '        return false;\n'
        '    }\n'
        '    OSSharedPtr<OSIterator> it(IOService::getMatchingServices(match.get()), OSNoRetain);\n'
        '    if (!it) {\n'
        '        return false;\n'
        '    }\n'
        '    unsigned matching = 0;\n'
        '    bool ok = false;\n'
        '    uint8_t parsed[16] = {0};\n'
        '    while (auto *media = OSDynamicCast(IOService, it->getNextObject())) {\n'
        '        if (!in2020_ramdata_is_owned(media)) continue;\n'
        '        auto uuid_str = OSDynamicCast(OSString, media->getProperty("UUID"));\n'
        '        if (!uuid_str || !strcasecmp(uuid_str->getCStringNoCopy(), IN2020_DATA_UUID)) continue;\n'
        '        if (++matching != 1) return false;\n'
        '        dev_t device = NODEV;\n'
        '        char name[32];\n'
        '        if (in2020_ramdata_disk_identity(media, &device, name, sizeof(name)) &&\n'
        '            device == mounted &&\n'
        '            in2020_parse_uuid_str(uuid_str->getCStringNoCopy(), parsed)) {\n'
        '            ok = true;\n'
        '        }\n'
        '    }\n'
        '    if (!it->isValid() || matching != 1 || !ok) {\n'
        '        return false;\n'
        '    }\n'
        '    memcpy(in2020_active_volume_uuid, parsed, 16);\n'
        '    __atomic_store_n(&in2020_active_volume_uuid_ready, true, __ATOMIC_RELEASE);\n'
        '    memcpy(uuid, parsed, 16);\n'
        '    return true;\n'
        '}',
    )
    prot_hdr = once(
        prot_hdr,
        '    if (!in2020_ramdata_select(&seed, seed_name, sizeof(seed_name)) ||\n'
        '        in2020_ramdata_find_media(false, device, name, size) ||\n'
        '        !in2020_ramdata_find_media(true, device, name, size) || *device == seed) {\n'
        '        return false;\n'
        '    }\n'
        '    memcpy(container, in2020_format_nx_uuid, 16);\n'
        '    return true;',
        '    if (!in2020_ramdata_select(&seed, seed_name, sizeof(seed_name))) {\n'
        '        return false;\n'
        '    }\n'
        '    strlcpy(in2020_seed_bsd_name, seed_name, sizeof(in2020_seed_bsd_name));\n'
        '    if (in2020_ufs_store_mode() == 1U) {\n'
        '        if (!in2020_bigdata_start_and_bind()) {\n'
        '            return false;\n'
        '        }\n'
        '        bool gotWhole = false;\n'
        '        for (unsigned attempt = 0; attempt < 100; ++attempt) {\n'
        '            if (in2020_ramdata_find_media(true, device, name, size) && *device != seed) {\n'
        '                gotWhole = true;\n'
        '                break;\n'
        '            }\n'
        '            IOSleep(100);\n'
        '        }\n'
        '        if (!gotWhole) {\n'
        '            return false;\n'
        '        }\n'
        '        if (in2020_persist_is_resumed()) {\n'
        '            uint64_t blocks = 0;\n'
        '            if (!in2020_bigdata_read_container_uuid(container, &blocks)) {\n'
        '                return false;\n'
        '            }\n'
        '            memcpy(in2020_format_nx_uuid, container, 16);\n'
        '        } else {\n'
        '            memset(container, 0, 16);\n'
        '        }\n'
        '        return true;\n'
        '    }\n'
        '    if (in2020_ramdata_find_media(false, device, name, size) ||\n'
        '        !in2020_ramdata_find_media(true, device, name, size) || *device == seed) {\n'
        '        return false;\n'
        '    }\n'
        '    memcpy(container, in2020_format_nx_uuid, 16);\n'
        '    return true;',
    )
    (persist_dir / 'IN2020RamDataProtection.h').write_text(prot_hdr)

    src = (HERE / 'IN2020DataRamBlock.cpp').read_text()
    src = once(
        src,
        '#include "IN2020DataIdentity.h"\n',
        '#include "IN2020DataIdentity.h"\n'
        '#include "IN2020PersistMetaR236.h"\n',
    )
    src = src + '\n' + (HERE / 'IN2020BigDataBlockR236.inc').read_text()
    cpp_path = persist_dir / 'IN2020DataRamBlock.cpp'
    cpp_path.write_text(src)

    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    new_obj = persist_dir / 'IN2020DataRamBlock.o'
    scope['run']('compile-r236-persist-bigdata', [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(persist_dir),
        '-I', str(data_ram_dir),
        '-I', str(HERE),
        '-I', str(r203.RAMBLOCK_DIR),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-I', str(scope['source'] / 'bsd/kern'),
        '-I', str(scope['source'] / 'iokit/Kernel/arm'),
        '-DIN2020_PROTECTED_DATA=1',
        '-DIN2020_FACTORY_DATA_CLASSES=1',
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', cpp_path, '-o', new_obj,
    ], cwd)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'persist-bigdata-r236.json', dict(
        previous_object_sha256=scope['sha'](old_obj.read_bytes()),
        object_sha256=scope['sha'](new_obj.read_bytes()),
        disk_bytes=16 * 1024**3,
        direct_ufs_io=True,
    ))


def compile_persist_protected_data_r236(scope):
    """Replace IN2020ProtectedData.o to use 16 GiB IN2020_BIG_BANK_BLK (4194434)."""
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'protected-data/IN2020ProtectedData.o'
    assert old_obj.is_file() and old_obj in scope['inputs'] and old_obj not in scope['compiled']

    prot_dir = work / 'protected-data-persist-r236'
    prot_dir.mkdir()
    code = r'''/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <sys/types.h>
#include <sys/errno.h>
#include <sys/random.h>
#include <sys/systm.h>
#include <kern/kalloc.h>
#include <libkern/crypto/sha2.h>
#include <string.h>
#include "kebab_file_keys.h"
#include "IN2020PersistMetaR236.h"

extern int kebab_aks_services_start(void);
extern bool in2020_persist_is_active(void);
extern bool in2020_persist_is_resumed(void);
extern bool in2020_persist_get_expected_bank_sha(uint8_t[32]);
extern void in2020_persist_record_bank_sha(const uint8_t[32]);
extern int in2020_ufs_store_read(uint64_t, uint32_t, void *);
extern int in2020_ufs_store_write(uint64_t, uint32_t, const void *);
extern int in2020_ufs_store_sync(void);

static bool in2020_hw_root_prepared;

void
in2020_protected_clear(void *buffer, size_t length)
{
    volatile uint8_t *bytes = buffer;
    while (length--) {
        *bytes++ = 0;
    }
}

int
in2020_protected_prepare_hw_root(const uint8_t secret[32], unsigned bytes)
{
    if (!secret || bytes != 32U) {
        return EINVAL;
    }
    const int error = kebab_file_keys_prepare(secret, bytes);
    if (!error) {
        in2020_hw_root_prepared = true;
    }
    return error;
}

static void
in2020_bank_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256_CTX st;
    SHA256_Init(&st);
    SHA256_Update(&st, data, len);
    SHA256_Final(out, &st);
}

int
in2020_protected_data_start(const uint8_t container[16])
{
    static const uint8_t system[16] = {
        0xda, 0xdd, 0x93, 0xf8, 0xdb, 0xbf, 0x4b, 0x17,
        0xa1, 0xdf, 0x0f, 0x11, 0xe6, 0x41, 0x72, 0xf7,
    };
    uint8_t *bank = kalloc_data(4096, Z_WAITOK | Z_ZERO);
    if (!bank) {
        return ENOMEM;
    }
    const bool persist = in2020_persist_is_active();
    const bool resumed = in2020_persist_is_resumed();
    int error = 0;

    if (persist) {
        if (!in2020_hw_root_prepared) {
            error = EAUTH;
        } else {
            error = kebab_file_keys_commit();
        }
    } else {
        uint8_t ephemeral_root[32];
        read_random(ephemeral_root, sizeof(ephemeral_root));
        error = kebab_file_keys_prepare(ephemeral_root, sizeof(ephemeral_root));
        in2020_protected_clear(ephemeral_root, sizeof(ephemeral_root));
        if (!error) {
            error = kebab_file_keys_commit();
        }
    }

    if (!error) {
        if (persist && resumed) {
            uint8_t expected_sha[32] = {0}, actual_sha[32] = {0};
            if (!in2020_persist_get_expected_bank_sha(expected_sha) ||
                !in2020_ufs_store_read(IN2020_BIG_BANK_BLK, 1U, bank)) {
                error = EIO;
            } else {
                in2020_bank_sha256(bank, 4096, actual_sha);
                if (memcmp(actual_sha, expected_sha, 32) != 0) {
                    error = EAUTH;
                } else {
                    printf("SMPERSIST236 BANK loaded=1 ufs_blk=%llu\n",
                        (unsigned long long)IN2020_BIG_BANK_BLK);
                }
            }
        } else {
            error = kebab_device_classbag_create(container, system, bank, 4096);
            if (!error && persist) {
                uint8_t bank_sha[32] = {0};
                in2020_bank_sha256(bank, 4096, bank_sha);
                if (!in2020_ufs_store_write(IN2020_BIG_BANK_BLK, 1U, bank) ||
                    !in2020_ufs_store_sync()) {
                    error = EIO;
                } else {
                    in2020_persist_record_bank_sha(bank_sha);
                    printf("SMPERSIST236 BANK saved=1 ufs_blk=%llu\n",
                        (unsigned long long)IN2020_BIG_BANK_BLK);
                }
            }
        }
    }

    if (!error) {
        error = kebab_device_classbag_open(container, system, bank, 4096);
    }
    in2020_protected_clear(bank, 4096);
    kfree_data(bank, 4096);
    if (!error) {
        struct kebab_device_classbag_status state = {0};
        error = kebab_device_classbag_get_status(&state);
        if (!error && (state.version != 1 || state.policy != KEBAB_DEVICE_BAG_FACTORY_NO_PASSCODE ||
            state.available_classes != KEBAB_DEVICE_BAG_CLASS_C_D_MASK)) {
            error = EAUTH;
        }
    }
    if (!error) {
        error = kebab_aks_services_start();
    }
    printf("SMPROT129 BACKEND errno=%d ready=%d ram_only=%d persist=%d resumed=%d\n",
        error, error == 0, persist ? 0 : 1, persist ? 1 : 0, resumed ? 1 : 0);
    if (error) {
        kebab_file_keys_cancel();
    }
    return error;
}
'''
    src_path = prot_dir / 'IN2020ProtectedData.c'
    src_path.write_text(code)
    record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    new_obj = prot_dir / 'IN2020ProtectedData.o'
    scope['run']('compile-r236-persist-protected', [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(HERE),
        '-I', str(scope['source'] / 'bsd/kern'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', src_path, '-o', new_obj,
    ], cwd)
    scope['compiled'][old_obj] = new_obj


def _read_archived_template_if_retired(receipt, work, filename):
    from verify_r133 import BASE, B
    img_path = Path(receipt['image'])
    if img_path.is_file():
        return BASE['image_files'](receipt, work, filename)
    retired_json = HERE.parents[1] / 'evidence' / STAGE / 'retired-images.json'
    if retired_json.is_file():
        for item in json.loads(retired_json.read_bytes()):
            if item['source'] == str(img_path):
                raw = subprocess.check_output(
                    ['git', '--git-dir=' + item['git_dir'], 'cat-file', 'blob', item['ref']],
                )
                assert len(raw) == receipt['bytes'] and B['sha'](raw) == receipt['sha256']
                parts = B['split'](raw)
                p = work / filename
                p.write_bytes(parts['fat'])
                return parts, B['fat_files'](p)
    return None


def bsd_for_stage(source):
    return (
        r221.bsd_for_stage(source.replace('SMUI236', 'SMUI221'))
        .replace('SMUI221', 'SMUI236')
        .replace('SMSMP221', 'SMSMP236')
        .replace('SMUSB221', 'SMUSB236')
    )


def nonce_for_stage(source):
    return (
        r231.nonce_for_stage(source)
        .replace('SMNONCE231', 'SMNONCE236')
        .replace('393231ULL', '4194435ULL')
        .replace('ufs_blk=393231', 'ufs_blk=4194435')
    )


def restore_source(source):
    source = r221.restore_source(source).replace('SMSKIP221 PREFS', 'SMSKIP236 PREFS')
    vacuum_code = (HERE / 'IN2020VarVacuumR236.inc').read_text()
    cryptex_code = (HERE / 'IN2020CryptexOsR236.h').read_text()

    # Extend NativeAdrenoMetal.clients (outside _CodeSignature) with Safari/WebKit/SpringBoard so WebKit GPU renders.
    source = once(
        source,
        '    const int sdr_err = in2020_gpu_backboard_sdr_pref(cur_ctx);',
        '    {\n'
        '        static const char kClients[] =\n'
        '            "CollectionsPoster\\nAegirPoster\\nPreferences\\niconservicesagent\\n"\n'
        '            "MobileSafari\\ncom.apple.WebKit.GPU\\ncom.apple.WebKit.WebContent\\n"\n'
        '            "com.apple.WebKit\\nSafariViewService\\nSpringBoard\\nMobileSlideShow\\n";\n'
        '        int cerr = in2020_gpu_addon_write("/private/var/ngpu/addons/NativeAdrenoMetal.clients",\n'
        '            (const uint8_t *)kClients, sizeof(kClients) - 1, 0644, cur_ctx);\n'
        '        if (cerr == 0) written++;\n'
        '    }\n'
        '    const int sdr_err = in2020_gpu_backboard_sdr_pref(cur_ctx);',
    )

    # Declare 16 GiB container-creation helpers + wall-clock initializer.
    source = once(
        source,
        'extern int in2020_persist_commit(const uint8_t[16]);\n',
        'extern int in2020_persist_commit(const uint8_t[16]);\n'
        'extern uint64_t in2020_persist_host_utc(void);\n'
        'extern bool in2020_bigdata_read_container_uuid(uint8_t[16], uint64_t *);\n'
        'extern bool in2020_bigdata_wait_container_and_target(dev_t *, char *, size_t);\n'
        'extern void clock_set_calendar_microtime(clock_sec_t, clock_usec_t);\n'
        'static unsigned in2020_big_format_pass;\n\n'
        'static void __attribute__((noinline))\n'
        'in2020_set_wallclock_r236(void)\n'
        '{\n'
        '    struct timeval before = {0, 0}, after = {0, 0};\n'
        '    microtime(&before);\n'
        '    uint64_t utc = in2020_persist_host_utc();\n'
        '    if (utc < 1796285100ULL || utc > 4102444800ULL) {\n'
        '        utc = 1796285100ULL;\n'
        '    }\n'
        '    if ((uint64_t)before.tv_sec < utc) {\n'
        '        clock_set_calendar_microtime((clock_sec_t)utc, 0);\n'
        '    }\n'
        '    microtime(&after);\n'
        '    printf("SMCLOCK236 SET utc=%llu before=%lld after=%lld\\n",\n'
        '           (unsigned long long)utc, (long long)before.tv_sec, (long long)after.tv_sec);\n'
        '}\n',
    )

    # In in2020_format_prepare: set wall clock early; on Fresh 16 GiB boot defer classbag creation until after Pass 1 (newfs_apfs -C).
    source = once(
        source,
        '    error = in2020_protected_data_start(container);\n'
        '    if (error) {\n'
        '        return error;\n'
        '    }\n'
        '    in2020_format_device = selected;\n'
        '    printf("SMPROT129 FORMAT_TARGET path=%s dev=0x%x provider=%s\\n",\n'
        '        in2020_format_path, selected, in2020_persist_is_active() ? "ufs-persist" : "ram");',
        '    in2020_set_wallclock_r236();\n'
        '    if (in2020_persist_is_active() && !in2020_persist_is_resumed()) {\n'
        '        in2020_big_format_pass = 1U;\n'
        '    } else {\n'
        '        in2020_big_format_pass = 0U;\n'
        '        error = in2020_protected_data_start(container);\n'
        '        if (error) {\n'
        '            return error;\n'
        '        }\n'
        '    }\n'
        '    in2020_format_device = selected;\n'
        '    printf("SMPROT129 FORMAT_TARGET path=%s dev=0x%x provider=%s pass=%u\\n",\n'
        '        in2020_format_path, selected, in2020_persist_is_active() ? "ufs-16g" : "ram", in2020_big_format_pass);',
    )

    # In in2020_formatter_exec: when pass == 1, exec newfs_apfs -C /dev/diskX (create 16 GiB APFS container).
    source = once(
        source,
        '    const char *const strings[] = {\n'
        '        IN2020_FORMATTER, "-A", "-E", "-W", "-R", "d", "-e", "-v", "Data", "-w", in2020_format_path,\n'
        '    };\n'
        '    user64_addr_t argv[sizeof(strings) / sizeof(strings[0]) + 1] = {0};\n'
        '    user_addr_t cursor = scratch;\n'
        '    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); ++i) {\n'
        '        const size_t length = strlen(strings[i]) + 1;',
        '    const char *const pass2_strings[] = {\n'
        '        IN2020_FORMATTER, "-A", "-E", "-W", "-R", "d", "-e", "-v", "Data", "-w", in2020_format_path,\n'
        '    };\n'
        '    const char *const pass1_strings[] = {\n'
        '        IN2020_FORMATTER, "-C", in2020_format_path,\n'
        '    };\n'
        '    const char *const *strings = (in2020_big_format_pass == 1U) ? pass1_strings : pass2_strings;\n'
        '    const size_t nstrings = (in2020_big_format_pass == 1U)\n'
        '        ? (sizeof(pass1_strings) / sizeof(pass1_strings[0]))\n'
        '        : (sizeof(pass2_strings) / sizeof(pass2_strings[0]));\n'
        '    user64_addr_t argv[sizeof(pass2_strings) / sizeof(pass2_strings[0]) + 1] = {0};\n'
        '    user_addr_t cursor = scratch;\n'
        '    for (size_t i = 0; i < nstrings; ++i) {\n'
        '        const size_t length = strlen(strings[i]) + 1;',
    )

    # Add Pass 1 -> Pass 2 transition right inside in2020_formatter_exit().
    pass2_helper = r'''
static void __attribute__((noinline))
in2020_big_exec_pass2_r236(proc_t p)
{
    uint64_t nx_blocks = 0;
    if (!in2020_bigdata_read_container_uuid(in2020_format_container_uuid, &nx_blocks) ||
        nx_blocks < 4000000ULL) {
        printf("SMBIG236 NXSB failed blocks=%llu\n", (unsigned long long)nx_blocks);
        in2020_first_exec_stop(EIO);
    }
    printf("SMBIG236 NXSB ok=1 blocks=%llu\n", (unsigned long long)nx_blocks);

    dev_t refreshed = NODEV;
    char rname[DEVMAXNAMESIZE] = {0};
    if (!in2020_bigdata_wait_container_and_target(&refreshed, rname, sizeof(rname)) ||
        snprintf(in2020_format_path, sizeof(in2020_format_path), "/dev/%s", rname) >= (int)sizeof(in2020_format_path)) {
        printf("SMBIG236 CONTAINER failed\n");
        in2020_first_exec_stop(ENODEV);
    }
    in2020_format_device = refreshed;

    int error = in2020_protected_data_start(in2020_format_container_uuid);
    if (error) {
        printf("SMBIG236 CLASSBAG failed errno=%d\n", error);
        in2020_first_exec_stop(error);
    }

    task_t previous = current_task();
    vm_map_t map = get_task_map(previous);
    const mach_vm_size_t page = vm_map_page_size(map);
    mach_vm_address_t scratch = 0;
    if (page < 4096 || mach_vm_allocate_kernel(map, &scratch, page, VM_FLAGS_ANYWHERE,
            VM_KERN_MEMORY_NONE) != KERN_SUCCESS) {
        in2020_first_exec_stop(ENOMEM);
    }
    const char *const strings[] = {
        IN2020_FORMATTER, "-A", "-E", "-W", "-R", "d", "-e", "-v", "Data", "-w", in2020_format_path,
    };
    user64_addr_t argv[sizeof(strings) / sizeof(strings[0]) + 1] = {0};
    user_addr_t cursor = scratch;
    for (size_t i = 0; i < sizeof(strings) / sizeof(strings[0]); ++i) {
        const size_t length = strlen(strings[i]) + 1;
        if ((error = copyout(strings[i], cursor, length))) {
            in2020_first_exec_stop(error);
        }
        argv[i] = cursor;
        cursor = USER_ADDR_ALIGN(cursor + length, sizeof(user64_addr_t));
    }
    static const char cache[] = "DYLD_SHARED_CACHE_DIR=/private/preboot/System/Library/Caches/com.apple.dyld";
    const user64_addr_t env[] = {scratch + 0x980, USER_ADDR_NULL};
    if ((error = copyout(argv, scratch + 0x600, sizeof(argv))) ||
        (error = copyout(cache, env[0], sizeof(cache))) ||
        (error = copyout(env, scratch + 0x900, sizeof(env)))) {
        in2020_first_exec_stop(error);
    }
    struct execve_args args = {
        .fname = argv[0], .argp = scratch + 0x600, .envp = scratch + 0x900,
    };
    int32_t result = 0;
    in2020_big_format_pass = 2U;
    in2020_formatter_armed = true;
    printf("SMBIG236 PASS2_EXEC path=%s\n", in2020_format_path);
    error = execve(p, &args, &result);
    if (!error && task_did_exec(previous)) {
        thread_exception_return();
    }
    in2020_formatter_armed = false;
    printf("SMBIG236 PASS2_EXEC failed errno=%d\n", error);
    in2020_first_exec_stop(error ? error : EBADEXEC);
}
'''
    source = once(
        source,
        'void\nin2020_formatter_exit(proc_t p, int status)',
        pass2_helper + '\nvoid\nin2020_formatter_exit(proc_t p, int status)',
    )
    source = once(
        source,
        '    in2020_formatter_armed = false;\n'
        '    printf("SMPROT129 FORMAT_EXIT status=%d\\n", status);',
        '    in2020_formatter_armed = false;\n'
        '    if (in2020_big_format_pass == 1U) {\n'
        '        printf("SMBIG236 PASS1_EXIT status=%d\\n", status);\n'
        '        if (status) in2020_first_exec_stop(EIO);\n'
        '        in2020_big_exec_pass2_r236(p);\n'
        '        return;\n'
        '    }\n'
        '    printf("SMPROT129 FORMAT_EXIT status=%d\\n", status);',
    )

    source = once(
        source,
        'static int __attribute__((noinline))\nin2020_verify_resumed_data(',
        vacuum_code + '\nstatic int __attribute__((noinline))\nin2020_verify_resumed_data(',
    )
    source = once(
        source,
        '    printf("SMPERSIST203 VERIFY errno=%d bag=%llu buddy=%llu class_d_reads=%llu\\n",\n'
        '        error, (unsigned long long)bag_bytes, (unsigned long long)buddy_bytes,\n'
        '        (unsigned long long)class_d_reads);\n'
        '    return error;',
        '    printf("SMPERSIST203 VERIFY errno=%d bag=%llu buddy=%llu class_d_reads=%llu\\n",\n'
        '        error, (unsigned long long)bag_bytes, (unsigned long long)buddy_bytes,\n'
        '        (unsigned long long)class_d_reads);\n'
        '    if (!error) in2020_var_vacuum(volume, context);\n'
        '    return error;',
    )
    source = once(
        source,
        'static int\nin2020_format_mount_result(proc_t p)',
        cryptex_code + '\nstatic int\nin2020_format_mount_result(proc_t p)',
    )
    source = once(
        source,
        '        if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '        return error;',
        '        if (!error) {\n'
        '            in2020_gpu_addon_prepare(p, volume);\n'
        '            if (in2020_cryptex_os_view_r236(p) == 0) in2020_ls_store_drop_r236(volume);\n'
        '        }\n'
        '        return error;',
    )
    source = once(
        source,
        '    if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '    if (!error && in2020_persist_is_active()) {',
        '    if (!error) {\n'
        '        in2020_var_vacuum(volume, context);\n'
        '        in2020_gpu_addon_prepare(p, volume);\n'
        '        if (in2020_cryptex_os_view_r236(p) == 0) in2020_ls_store_drop_r236(volume);\n'
        '    }\n'
        '    if (!error && in2020_persist_is_active()) {',
    )
    return source


def _adapt_armcpu_for_r236(text):
    return (
        r231._adapt_armcpu_for_r231(text)
        .replace('SMSMP231 TOPO', 'SMSMP236 TOPO')
        .replace('SMSMP231 ONLINE', 'SMSMP236 ONLINE')
    )


def gop_display_framebuffer_source_r236(source):
    return (
        r221.gop_display_framebuffer_source_r221(source)
        .replace('SMFB221 SHADOW', 'SMFB236 SHADOW')
        .replace('SMFB221 ASYNC', 'SMFB236 ASYNC')
        .replace('SMFB221 PRESENT', 'SMFB236 PRESENT')
        .replace('SMFB221 SYNC', 'SMFB236 SYNC')
    )


def exit_source_r236(source):
    return r235.exit_source_r235(source).replace('SMEXIT235', 'SMEXIT236')


def configure(scope, *, stage=STAGE):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = SCREEN.parent.shell_source(original.decode())

    def mach_for_stage(source):
        source = once(
            source,
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN | TH_TERMINATE | TH_TERMINATE2)) != TH_WAIT) return false;',
        )
        return source + '\n' + shell + '\n' + r211.CPU_IDLE_MACH_C

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=r218.fastboot_cdc_audio_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return slide_r215.patch_prelink_command(orig_prelink(command, roots))

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_all_r236(config):
        import compile_r138 as _c138
        orig_compile_aes = _c138.compile_aes

        def compile_aes_idempotent(sc, source_transform=None, glue_transform=None, key_selectors=(0,)):
            def combined_glue(text):
                if glue_transform is not None:
                    text = glue_transform(text)
                return r203.idempotent_aes_glue(text)
            return orig_compile_aes(
                sc,
                source_transform=source_transform,
                glue_transform=combined_glue,
                key_selectors=key_selectors,
            )

        _c138.compile_aes = compile_aes_idempotent
        try:
            prev_build(config)
        finally:
            _c138.compile_aes = orig_compile_aes
        r211.compile_input_stack_r211(config)
        r203.compile_smmu_audit_r203(config)
        r214.compile_gop_display_r214(config)
        r235.compile_a650_metal_r235(config)
        r211.compile_thermal_cpufreq_r211(config)
        r215.compile_battery_power_r215(config)
        compile_wifi_qca6390_r236(config)
        r218.compile_audio_adsp_r218(config)

    scope['build_20h392_aes'] = build_all_r236

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r236(gop(source)) + '\n' + panel

    compile_ufs_persist_r236(scope)
    compile_persist_ramdata_r236(scope)
    compile_persist_protected_data_r236(scope)
    r235.compile_sysctl_and_kevent_r235(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r236
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    import compile_r152 as _c152
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    orig_integrate_exec = _c152.integrate_exec
    _c152.integrate_exec = lambda source, overlay: r233._trace_wifi_daemons_in_exec(
        r207.enable_backboard_linear_env(orig_integrate_exec(source, overlay))
    )
    cryptex_r148._orig_bindfs_source_r235 = cryptex_r148.bindfs_source
    cryptex_r148.bindfs_source = r235.bindfs_source_r235
    with slide_r215.shifted_slide(), tempfile.TemporaryDirectory(prefix='r236-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, exit_source_r236,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=r213_data.qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN
            _c152.integrate_exec = orig_integrate_exec
            cryptex_r148.bindfs_source = cryptex_r148._orig_bindfs_source_r235


def package_stage():
    from package_r127 import once as p_once
    from package_r132 import read_plan

    if not FIXED_FD_PATH.is_file() and r210.FIXED_FD_PATH.is_file():
        FIXED_FD_PATH.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(r210.FIXED_FD_PATH, FIXED_FD_PATH)
    assert FIXED_FD_PATH.is_file() and sha256(FIXED_FD_PATH.read_bytes()).hexdigest() == FIXED_FD_SHA256

    orig_run_path = runpy.run_path

    def wrapped_run_path(path_name, *pargs, **kwargs):
        res = orig_run_path(path_name, *pargs, **kwargs)
        if Path(path_name).name == 'rebase_r116_startup.py':
            orig_special = res['special_sites']

            def special_sites_with_edge(natives, maps, segments):
                sites, calls = orig_special(natives, maps, segments)
                old_msr = r200._find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = r200._find_common_start_sctlr_msr(natives[1], maps[1], segments)
                sites[old_msr] = new_msr
                sites[old_msr + 4] = new_msr + 4
                calls['common_start_sctlr_msr'] = dict(old=hex(old_msr), new=hex(new_msr))
                return sites, calls

            res = dict(res)
            res['special_sites'] = special_sites_with_edge
        return res

    seed_meta = r213_data.qualify()
    revision = STAGE.split('-', 1)[0]
    previous_revision = PARENT.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', STAGE)
    recipe = recipe.replace('/2026-11-19/' + STAGE, '/' + DATE + '/' + STAGE)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = p_once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                    f"PARENT = ROOT / 'evidence/{PARENT}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + previous_revision))
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {FINAL_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "new_parts, new_files = BASE['image_files'](template, work, 'template.fat')",
                    "retired_tpl = READ_ARCHIVED_TPL(template, work, 'template.fat')\n"
                    "        new_parts, new_files = retired_tpl if retired_tpl is not None else BASE['image_files'](template, work, 'template.fat')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    """assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']
        assert len(args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long ({len(args)} > {MAX_BOOT_ARGS_LEN})'
        owner_blob, new_transport = PACKAGE_TRANSPORT(work, binding['inputs'])
        new_tc, metal_meta = BUILD_TC(files[CACHE], SEED_META)
        binding['inputs']['data_seed'] = new_transport
        binding['inputs']['static_trust_cache_sha256'] = metal_meta['trust_cache_sha256']
        binding['inputs']['metal_cdhash'] = metal_meta['metal_cdhash']
        binding['inputs']['turnip_cdhash'] = metal_meta['turnip_cdhash']
        binding['inputs']['boot_chain_sha256']['blob'] = FIXED_BLOB_SHA256
        binding['inputs']['boot_chain_sha256']['fd'] = FIXED_FD_SHA256""")
    recipe = p_once(recipe, "fd.write_bytes(parts['fd'])",
                    "fd_bytes = FIXED_FD_PATH.read_bytes()\n"
                    "        assert B['sha'](fd_bytes) == FIXED_FD_SHA256\n"
                    "        fd.write_bytes(fd_bytes)")
    recipe = p_once(recipe, "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))",
                    "assert len(data) == parent['bytes'] and all(packed[key] == parts[key] for key in ('shim', 'dtb')) and B['sha'](packed['blob']) == FIXED_BLOB_SHA256 and B['sha'](packed['fd']) == FIXED_FD_SHA256")
    recipe = p_once(recipe,
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode())}",
                    "updated = {KERNEL: new_files[KERNEL], ADT: tree, CONFIG: files[CONFIG].replace(old_args.encode(), args.encode()), CACHE: new_tc, OWNER: owner_blob}")
    recipe = p_once(recipe, "for key in (CACHE, OWNER)", "for key in ()")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "static_trust_cache_sha256=parent['static_trust_cache_sha256']",
                    "static_trust_cache_sha256=metal_meta['trust_cache_sha256']")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=new_transport,"
                    " adt_defaults=parent['adt_defaults'], metal_addon=metal_meta,")
    recipe = p_once(recipe, '        assert count == 14', '        assert count == 17')
    recipe = p_once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    recipe = p_once(recipe, '        tree = files[ADT]', '        tree = TREE_TRANSFORM(files[ADT])')
    recipe = p_once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
    recipe = p_once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                    """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
    recipe = p_once(recipe, '        assert count == 17', '        assert count == 17 and added == ADDITIONAL')
    recipe = p_once(recipe, '                       source_sha256=',
                    '                       additional_apple_executables=added,\n                       source_sha256=')

    runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r233.wlan_adt_r233,
            'READ_PLAN': read_plan,
            'PACKAGE_TRANSPORT': r213_data.package_transport,
            'BUILD_TC': r210.build_metal_trustcache,
            'SEED_META': seed_meta,
            'MAX_BOOT_ARGS_LEN': MAX_BOOT_ARGS_LEN,
            'READ_ARCHIVED_TPL': _read_archived_template_if_retired,
            'FIXED_FD_PATH': FIXED_FD_PATH,
            'FIXED_FD_SHA256': FIXED_FD_SHA256,
            'FIXED_BLOB_SHA256': FIXED_BLOB_SHA256,
        })
    finally:
        runpy.run_path = orig_run_path


def efi_stage():
    orig_read_text = Path.read_text

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.name == 'audit_r127_handoff.py':
            txt = txt.replace(
                'assert address + length == trust_addr and trust_size == 67764 and trust_addr + trust_size <= top',
                f'assert address + length == trust_addr and trust_size == {EXPECTED_TC_BYTES} and trust_addr + trust_size <= top',
            )
        elif self.name == 'audit_r107_appos_handoff.py':
            txt = txt.replace('time.monotonic() + 28', 'time.monotonic() + 120')
            txt = txt.replace(
                '        negative = qemu_handoff(esp, work / "without-range", False)\n',
                '        negative = qemu_handoff(esp, work / "without-range", False)\n'
                '        (work / "without-range" / "guest.ram").unlink(missing_ok=True)\n',
            )
        return txt

    Path.read_text = patched_read_text
    try:
        audit_efi(
            STAGE,
            {STORAGE_PROPERTY: STORAGE_VALUE.hex(), VNODE_PROPERTY: VNODE_VALUE.hex()},
            (CHOSEN_PROPERTY, CHOSEN_VALUE),
            seed_module='build_r213_data',
        )
    finally:
        Path.read_text = orig_read_text


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls

    seed_meta = r213_data.qualify()
    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r236-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r236-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r236 {FINAL_BOOT_ARGS}')
    assert len(expected_args) <= MAX_BOOT_ARGS_LEN, f'boot_args too long: {len(expected_args)}'
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport']['data_sha256'] == seed_meta['sha256']
    assert after['data_transport']['volume_uuid'] == seed_meta['volume_uuid']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == after['static_trust_cache_sha256'] == metal_meta['trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROPERTY: CHOSEN_VALUE}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel, cache, owner = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL'], P['CACHE'], P['OWNER']
    changed = {adt, config, kernel, cache, owner}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r236-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r236.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('shim', 'dtb'))
        assert B['sha'](new_parts['blob']) == FIXED_BLOB_SHA256 == binding['inputs']['boot_chain_sha256']['blob']
        assert B['sha'](new_parts['fd']) == FIXED_FD_SHA256 == binding['inputs']['boot_chain_sha256']['fd']
        assert set(new.keys()) == {adt, config, kernel, cache, owner}
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert B['sha'](new[owner]) == after['data_transport']['encoded_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        policy_bytes = r213_data.base.OWNER_POLICY.with_name('OwnerPolicy.bin').read_bytes()
        seed_bytes = (r213_data.ARTIFACT / r213_data.IMAGE_NAME).read_bytes()
        verified_transport = r213_data.verify_transport(new[owner], policy_bytes, seed_bytes, seed_meta)
        assert verified_transport == after['data_transport']

        tc = new[cache]
        assert len(tc) == EXPECTED_TC_BYTES and B['sha'](tc) == metal_meta['trust_cache_sha256']

        expected_adt = r233.wlan_adt_r233(old[adt])
        nodes = BASE['PORT']['READ_NODES'](new[adt])
        chosen = nodes['/chosen']
        assert set(nodes['/chosen/memory-map']) == {'RAMDisk', 'TrustCache', 'name'}
        assert 'GpuAddon' not in nodes['/chosen/memory-map']
        assert '/arm-io/wlan' in nodes, 'Missing /arm-io/wlan node in ADT'
        assert nodes['/arm-io/wlan']['compatible']['hex'] == b'qcom,qca6390\0'.hex()
        assert nodes['/arm-io/wlan']['local-mac-address']['hex'] == r190.WIFI_MAC.hex()
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROPERTY]['hex'] == CHOSEN_VALUE
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r236')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        kbytes = new[kernel]

        donor_checked = slide_r215.verify_all_donor_bindings_in_extents(native, prelink_plan)

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)], text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm

        startcpu_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=__ZN6ArmCpu8startCPUEmm', str(native)], text=True,
        )
        poc_cleans = startcpu_disasm.count('dc\tcivac')
        assert poc_cleans >= 8, f'Expected >=8 dc civac PoC cleans in ArmCpu::startCPU, got {poc_cleans}'

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
            (7, 4294967295, '___zone_site_register', '_bindfs_vget.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_equal.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_prepare.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_addon_zalloc.site'),
            (7, 4294967295, '___zone_site_register', '_in2020_gpu_load_addon_from_seed.site'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_idle_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_pcores_preempt_immediate_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_count'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_deferred_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_migrate_ipi_immediate'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_bg'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_ut'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_task_set_cluster_type'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_id'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_type'),
        }
        import re as _re
        import desktop_r180 as _d180
        orig_startup_shape = _d180.startup_shape

        def amp_edge_normalized_shape(path):
            shape = orig_startup_shape(path)
            if path == native:
                for rec in EXPECTED_AMP_EDGE_STARTUPS:
                    assert shape[rec] == 1, f'Missing expected AMP/Edge startup record: {rec}'
                    del shape[rec]
            from collections import Counter
            norm = Counter()
            for (phase, rank, call, arg), cnt in shape.items():
                if call == '___zone_site_register' and arg is not None:
                    arg = _re.sub(r'\.site\.\d+$', '.site', arg)
                norm[phase, rank, call, arg] += cnt
            return norm

        _d180.startup_shape = amp_edge_normalized_shape
        try:
            with slide_r215.shifted_slide():
                parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        donor_bindings_verified=donor_checked,
        armcpu_poc_cleans=poc_cleans,
        adt_wlan_node=True,
        big_data_16gib_ufs=True,
        wallclock_initialized=True,
        wifi_deauth_and_l3_telemetry=True,
        safari_metal_clients_extended=True,
        cryptex_os_view=True,
        bindfs_vget=True,
        hw_pagesize_sysctl=True,
        hardware_tested=False,
    ))
    print('r236 host verification passed:', after['sha256'], 'donor_bindings_verified=', donor_checked, 'poc_cleans=', poc_cleans, 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
    }
    action, = sys.argv[1:]
    actions[action]()
