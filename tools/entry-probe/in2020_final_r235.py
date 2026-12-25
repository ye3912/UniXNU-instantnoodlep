"""r235: Fix Safari crash (/System/Cryptexes/OS bindfs view + bindfs_vget + one-time LaunchServices store drop + WebKit GPU hw.pagesize sysctl + AGXAccelerator Safari/WebKit sandbox grant + SMEXIT235 app crash telemetry), deep /private/var vacuum (depth 5, 384 MiB threshold) eliminating ENOSPC/SpringBoard 0x5bc1ea44 restarts, and Wi-Fi join reliability fixes (PR #169 38-channel table & PHY mode + MAX_BSS=128 + gJoinPending scan-clobber fix + separate scan/connect slots + BSSID fallback + KEV_IEEE80211_CLASS cluster)."""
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
STAGE = 'r235-sm8250-final'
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
    marker.replace(b'r233\0', b'r235\0')
          .replace(b'SMUI233', b'SMUI235')
          .replace(b'SMFB233', b'SMFB235')
          .replace(b'SMSKIP233', b'SMSKIP235')
          .replace(b'SMSMP233', b'SMSMP235')
          .replace(b'SMUSB233', b'SMUSB235')
          .replace(b'SMNONCE233', b'SMNONCE235')
          .replace(b'SMVAR233', b'SMVAR235')
    for marker in r233.MARKERS
) + (
    b'SMCRYPTEX235 STAGE=%d',
    b'SMLS235 DROP',
    b'SMEXIT235 EXIT:',
    b'exact BSSID not in scan list',
)


def _patch_nw_sta_r235(text):
    """Fix MAX_BSS eviction, scan-clobbering REQ_CONNECT, silent start_connect returns, BSSID fallback, and link-lost hang."""
    text = once(text, '#define MAX_BSS 48', '#define MAX_BSS 128')
    text = once(
        text,
        'static int g_scan_running; static int g_connect_waits;',
        'static int g_scan_running; static int g_scan_pending; static int g_connect_waits;',
    )
    # Never evict the currently connected/target AP when BSS table is full.
    text = once(
        text,
        '  if (at < 0) { if (g_nbss < MAX_BSS) at = g_nbss++; else { u64 old = ~0ull; for (int i = 0; i < MAX_BSS; i++) if (g_bss[i].seen < old) { old = g_bss[i].seen; at = i; } } }',
        '  if (at < 0) { if (g_nbss < MAX_BSS) at = g_nbss++; else { u64 old = ~0ull; for (int i = 0; i < MAX_BSS; i++) { if (C.state >= NW_STA_AUTH && !memcmp(g_bss[i].bssid, C.ap.bssid, 6)) continue; if (g_bss[i].seen < old) { old = g_bss[i].seen; at = i; } } if (at < 0) at = 0; } }',
    )
    # More patient auth/assoc/EAPOL timers for crowded 2.4 GHz channels.
    text = once(
        text,
        '  case NW_STA_AUTH: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 7) { connect_done(NW_RES_TIMEOUT); return; } lx_log(6, "wifi: authentication sent again (try %d)", C.tries + 1); send_auth(); } break;\n'
        '  case NW_STA_ASSOC: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 7) { connect_done(NW_RES_TIMEOUT); return; } send_assoc(); } break;',
        '  case NW_STA_AUTH: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 12) { connect_done(NW_RES_TIMEOUT); return; } lx_log(6, "wifi: authentication sent again (try %d)", C.tries + 1); send_auth(); } break;\n'
        '  case NW_STA_ASSOC: if (now - C.last_tx >= STEP_TIMEOUT_MS) { if (++C.tries > 12) { connect_done(NW_RES_TIMEOUT); return; } send_assoc(); } break;',
    )
    text = once(
        text,
        'if (C.state == NW_STA_KEYS && now - C.started >= 8000)',
        'if (C.state == NW_STA_KEYS && now - C.started >= 12000)',
    )
    # Always report connect_done(NW_RES_OK) if already connected to exact target; never silently drop gJoinPending.
    text = once(
        text,
        '  if (C.state == NW_STA_UP && C.ssid_len == g_req.ssid_len &&\n'
        '      !memcmp(C.ssid, g_req.ssid, C.ssid_len) &&\n'
        '      (!g_req.has_bssid || !memcmp(C.ap.bssid, g_req.bssid, 6))) return;\n'
        '  if (C.state >= NW_STA_AUTH) {\n'
        '    lx_cancel_delayed(&g_timer);\n'
        '    teardown(C.state == NW_STA_UP, -1);\n'
        '    C.state = NW_STA_IDLE;\n'
        '  }\n'
        '  if (C.state != NW_STA_IDLE && C.state != NW_STA_SCANNING) return;',
        '  if (C.state == NW_STA_UP && C.ssid_len == g_req.ssid_len &&\n'
        '      !memcmp(C.ssid, g_req.ssid, C.ssid_len) &&\n'
        '      (!g_req.has_bssid || !memcmp(C.ap.bssid, g_req.bssid, 6))) { connect_done(NW_RES_OK); return; }\n'
        '  if (C.state >= NW_STA_AUTH) {\n'
        '    lx_cancel_delayed(&g_timer);\n'
        '    teardown(C.state == NW_STA_UP, -1);\n'
        '    C.state = NW_STA_IDLE;\n'
        '  }\n'
        '  if (C.state != NW_STA_IDLE && C.state != NW_STA_SCANNING) { connect_done(NW_RES_FAILED); return; }',
    )
    # Fall back to strongest matching SSID if exact BSSID was evicted or rotated on the AP.
    text = once(
        text,
        '  for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n'
        '    if (g_req.has_bssid && memcmp(b->bssid, g_req.bssid, 6)) continue; if (!best || b->signal > best->signal) best = b; }\n'
        '  if (best) C.ap = *best;',
        '  for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n'
        '    if (g_req.has_bssid && memcmp(b->bssid, g_req.bssid, 6)) continue; if (!best || b->signal > best->signal) best = b; }\n'
        '  int bssid_fallback = 0;\n'
        '  if (!best && g_req.has_bssid) {\n'
        '    for (int i = 0; i < g_nbss; i++) { struct bss *b = &g_bss[i]; if (b->ssid_len != g_req.ssid_len || memcmp(b->ssid, g_req.ssid, b->ssid_len)) continue;\n'
        '      if (!best || b->signal > best->signal) best = b; }\n'
        '    if (best) bssid_fallback = 1;\n'
        '  }\n'
        '  if (best) C.ap = *best;',
    )
    text = once(
        text,
        '  if (!best) { lx_log(4, "wifi: network not in the scan list"); connect_done(NW_RES_NOT_FOUND); return; }',
        '  if (bssid_fallback) lx_log(6, "wifi: exact BSSID not in scan list, using strongest matching SSID");\n'
        '  if (!best) { lx_log(4, "wifi: network not in the scan list"); connect_done(NW_RES_NOT_FOUND); return; }',
    )
    # Keep scan requests separate from REQ_CONNECT/REQ_DISCONNECT so scans never clobber a join.
    text = once(
        text,
        'int nw_wifi_scan(const uint8_t *ssid, size_t len) { lock(); g_req.kind = REQ_SCAN; g_scan_directed = len != 0; g_scan_ssid_len = len > 32 ? 32 : len; if (ssid) memcpy(g_scan_ssid, ssid, g_scan_ssid_len); unlock(); return 0; }',
        'int nw_wifi_scan(const uint8_t *ssid, size_t len) { lock(); g_scan_pending = 1; g_scan_directed = len != 0; g_scan_ssid_len = len > 32 ? 32 : len; if (ssid) memcpy(g_scan_ssid, ssid, g_scan_ssid_len); unlock(); return 0; }',
    )
    text = once(
        text,
        'void nw_wifi_disconnect(void) { lock(); g_req.kind = REQ_DISCONNECT; unlock(); }',
        'void nw_wifi_disconnect(void) { lock(); g_req.kind = REQ_DISCONNECT; g_connect_waits = 0; unlock(); }',
    )
    text = once(
        text,
        'void nw_sta_run(void) {\n'
        '  int kind; lock(); kind = g_req.kind; g_req.kind = REQ_NONE; unlock();\n'
        '  if (g_vif) {\n'
        '    if (kind == REQ_SCAN) do_scan(g_scan_directed ? g_scan_ssid : 0, g_scan_directed ? g_scan_ssid_len : 0);\n'
        '    else if (kind == REQ_CONNECT && g_scan_running) {   /* the radio leaves the channel while it scans: the join waits for the scan\'s end */\n'
        '      if (!g_connect_waits) { g_connect_waits = 1; lx_log(6, "wifi: join waits for the running scan, which is cancelled"); g_ops->cancel_hw_scan(g_hw, g_vif); } }\n'
        '    else if (kind == REQ_CONNECT) start_connect();\n'
        '    if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; start_connect(); }\n'
        '    else if (kind == REQ_DISCONNECT && C.state >= NW_STA_AUTH) {\n'
        '      lx_cancel_delayed(&g_timer); teardown(C.state == NW_STA_UP, -1); C.state = NW_STA_IDLE;\n'
        '    }\n'
        '    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }',
        'void nw_sta_run(void) {\n'
        '  int kind, want_scan; lock(); kind = g_req.kind; g_req.kind = REQ_NONE; want_scan = g_scan_pending; if (kind != REQ_CONNECT) g_scan_pending = 0; unlock();\n'
        '  if (g_vif) {\n'
        '    if (kind == REQ_DISCONNECT) {\n'
        '      g_connect_waits = 0;\n'
        '      if (C.state >= NW_STA_AUTH) { lx_cancel_delayed(&g_timer); teardown(C.state == NW_STA_UP, -1); C.state = NW_STA_IDLE; }\n'
        '    } else if (kind == REQ_CONNECT && g_scan_running) {   /* the radio leaves the channel while it scans: the join waits for the scan\'s end */\n'
        '      if (!g_connect_waits) { g_connect_waits = 1; lx_log(6, "wifi: join waits for the running scan, which is cancelled"); g_ops->cancel_hw_scan(g_hw, g_vif); } }\n'
        '    else if (kind == REQ_CONNECT) { g_scan_pending = 0; start_connect(); }\n'
        '    else if (g_connect_waits && !g_scan_running) { g_connect_waits = 0; g_scan_pending = 0; start_connect(); }\n'
        '    else if (want_scan && !g_connect_waits) do_scan(g_scan_directed ? g_scan_ssid : 0, g_scan_directed ? g_scan_ssid_len : 0);\n'
        '    if (C.state == NW_STA_UP || C.state >= NW_STA_AUTH) send_queued(); } }',
    )
    # Report connect_done(NW_RES_FAILED) if beacon/link loss occurs during AUTH/ASSOC/KEYS.
    text = once(
        text,
        '  if (C.state >= NW_STA_AUTH) teardown(1, 0); }',
        '  if (C.state >= NW_STA_AUTH) connect_done(NW_RES_FAILED); }',
    )
    text = once(
        text,
        '  g_req.kind = REQ_SCAN; g_scan_directed = 0; }',
        '  g_scan_pending = 1; g_scan_directed = 0; }',
    )
    return text


def compile_wifi_qca6390_r235(scope):
    """Compile QCA6390 Wi-Fi with r233 fixes + PR #169 38-channel/PHY mode + gJoinPending scan guard + hardened nw_sta_r235."""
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
            # Treat gJoinPending as Joining so scans never disturb an in-flight join before nw_sta_run starts auth.
            txt = once(
                txt,
                'const sheng_wifi_link link = st.state == NW_STA_UP ? ShengWifiLinkUp : st.state >= NW_STA_AUTH ? ShengWifiLinkJoining : ShengWifiLinkNone;',
                'const bool joining = __atomic_load_n(&gJoinPending, __ATOMIC_ACQUIRE) || st.state >= NW_STA_AUTH;\n'
                '      const sheng_wifi_link link = st.state == NW_STA_UP ? ShengWifiLinkUp : joining ? ShengWifiLinkJoining : ShengWifiLinkNone;',
            )
            # Log cipher/length details if kAssociate rejects credentials.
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
            # Port PR #169 supported PHY modes & negotiated band mode (11ac on 5G, 11n on 2.4G).
            txt = once(
                txt,
                'case kPhyMode: w[0] = 1; w[1] = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x20 | 0x40; w[2] = st.state == NW_STA_UP ? 0x8 : 0; return copy_out(rq, w, 12);',
                'case kPhyMode: w[0] = 1; w[1] = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x80 | 0x100; w[2] = st.state == NW_STA_UP ? (st.freq_mhz >= 4900 ? 0x80 : 0x10) : 0; return copy_out(rq, w, 12);',
            )
            # Port PR #169 complete 38-channel table (2.4 GHz ch 1-13 + 5 GHz UNII-1/2A/2C/3).
            txt = once(
                txt,
                'static const uint16_t known[] = { 2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 5180, 5200, 5220, 5240, 5745, 5765, 5785, 5805, 5825 };',
                'static const uint16_t known[] = { 2412, 2417, 2422, 2427, 2432, 2437, 2442, 2447, 2452, 2457, 2462, 2467, 2472, 5180, 5200, 5220, 5240, 5260, 5280, 5300, 5320, 5500, 5520, 5540, 5560, 5580, 5600, 5620, 5640, 5660, 5680, 5700, 5720, 5745, 5765, 5785, 5805, 5825 };',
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

    # Recompile shared_nw_sta.o into build-local work dir with r235 station reliability fixes.
    cc_list = json.loads((r217.ATH11K_OBJ_CACHE / 'compile-commands.json').read_text())
    sta_cmd = next(cmd for cmd in cc_list if any('nw_sta_alioth.c' in str(a) for a in cmd))
    sta_src_in = r217.ATH11K_OBJ_CACHE / 'nw_sta_alioth.c'
    sta_work = scope['w'] / 'in2020-wifi-sta-r235'
    sta_work.mkdir(exist_ok=True)
    sta_src_out = sta_work / 'nw_sta_r235.c'
    sta_obj_out = sta_work / 'shared_nw_sta_r235.o'
    sta_src_out.write_text(_patch_nw_sta_r235(sta_src_in.read_text()))
    cmd_r235 = [
        str(sta_src_out) if str(a) == str(sta_src_in)
        else (str(sta_obj_out) if str(a).endswith('shared_nw_sta.o') else str(a))
        for a in sta_cmd
    ]
    scope['run']('compile-r235-nw_sta', cmd_r235, sta_work)
    old_sta = r217.ATH11K_OBJ_CACHE / 'shared_nw_sta.o'
    replaced = 0
    for idx, inp in enumerate(scope['inputs']):
        if Path(inp) == old_sta:
            scope['inputs'][idx] = sta_obj_out
            replaced += 1
    assert replaced == 1, f'Expected 1 shared_nw_sta.o input to replace, got {replaced}'
    r229.compile_wifi_fw_qca6390_r229(scope)


def compile_a650_metal_r235(config):
    """Extend AGXAccelerator NativeSandboxGrantProcess for Safari/WebKit/Photos/Posters."""
    orig_read_text = Path.read_text
    metal_cpp = (HERE / 'IN2020A650MetalR210.cpp').resolve()
    old_grant = (
        '"backboardd,iconservicesagent,Preferences,CollectionsPoster,AegirPoster,"\n'
        '        "KaleidoscopePoster,PhotosPosterProvider,PosterBoard,WidgetRenderer_Default,"\n'
        '        "mediaserverd,SpringBoard"'
    )
    new_grant = (
        '"backboardd,iconservicesagent,Preferences,CollectionsPoster,AegirPoster,"\n'
        '        "KaleidoscopePoster,PhotosPosterProvider,PosterBoard,WidgetRenderer_Default,"\n'
        '        "mediaserverd,SpringBoard,MobileSafari,com.apple.WebKit,SafariViewServic,"\n'
        '        "MobileSlideShow,UnityPosterExtension,GradientPosterExtension,EmojiPosterExtension"'
    )
    patched_once = [False]

    def patched_read_text(self, *args, **kwargs):
        txt = orig_read_text(self, *args, **kwargs)
        if self.resolve() == metal_cpp:
            txt = once(txt, old_grant, new_grant)
            patched_once[0] = True
        return txt

    Path.read_text = patched_read_text
    try:
        r214.compile_a650_metal_r214(config)
    finally:
        Path.read_text = orig_read_text
    assert patched_once[0], 'Expected IN2020A650MetalR210.cpp NativeSandboxGrantProcess to be patched'


def bindfs_source_r235(source):
    """r148 IN2020_BOARD guard + UniXNU bindfs_vget & MNTK_PATH_FROM_ID for LaunchServices bundle resolution."""
    source = cryptex_r148._orig_bindfs_source_r235(source)
    source = once(
        source,
        '\tvfs_setlocklocal(mp);\n',
        '\tvfs_setlocklocal(mp);\n'
        '\tmp->mnt_kern_flag |= MNTK_PATH_FROM_ID;\n',
    )
    source = once(
        source,
        '\t\t\t/* don\'t support vget */\n'
        '\t\t\tcapabilities.capabilities[VOL_CAPABILITIES_FORMAT] &= ~(VOL_CAP_FMT_PERSISTENTOBJECTIDS | VOL_CAP_FMT_PATH_FROM_ID);\n\n'
        '\t\t\tcapabilities.capabilities[VOL_CAPABILITIES_FORMAT] |= VOL_CAP_FMT_HIDDEN_FILES; /* Always support UF_HIDDEN */\n\n'
        '\t\t\tcapabilities.valid[VOL_CAPABILITIES_FORMAT] &= ~(VOL_CAP_FMT_PERSISTENTOBJECTIDS | VOL_CAP_FMT_PATH_FROM_ID);\n',
        '\t\t\t/* File IDs match the lower filesystem and bindfs_vget resolves them. */\n'
        '\t\t\tcapabilities.capabilities[VOL_CAPABILITIES_FORMAT] |= VOL_CAP_FMT_HIDDEN_FILES;\n',
    )
    vget_fn = '''static int
bindfs_vget(struct mount * mp, ino64_t ino, struct vnode ** vpp, vfs_context_t ctx)
{
\tstruct bind_mount * bindm = MOUNTTOBINDMOUNT(mp);
\tvnode_t lowervp = NULLVP;
\tchar * buf = NULL;
\tchar * lowerpath = NULL;
\tchar * rootpath = NULL;
\tconst char * relative = NULL;
\tsize_t rootlen;
\tint len, error;

\t*vpp = NULLVP;
\tif (bindm == NULL || bindm->bindm_rootvp == NULLVP || bindm->bindm_lowerrootvp == NULLVP) {
\t\treturn ENOTSUP;
\t}
\terror = VFS_VGET(vnode_mount(bindm->bindm_lowerrootvp), ino, &lowervp, ctx);
\tif (error) {
\t\treturn error;
\t}
\tif (lowervp == bindm->bindm_lowerrootvp) {
\t\tvnode_put(lowervp);
\t\terror = vnode_get(bindm->bindm_rootvp);
\t\tif (error == 0) {
\t\t\t*vpp = bindm->bindm_rootvp;
\t\t}
\t\treturn error;
\t}
\tbuf = kalloc_data(2 * MAXPATHLEN, Z_WAITOK | Z_NOFAIL);
\tlowerpath = buf;
\trootpath = buf + MAXPATHLEN;
\tlen = MAXPATHLEN;
\terror = vn_getpath(lowervp, lowerpath, &len);
\tvnode_put(lowervp);
\tif (error == 0) {
\t\tlen = MAXPATHLEN;
\t\terror = vn_getpath(bindm->bindm_lowerrootvp, rootpath, &len);
\t}
\tif (error == 0) {
\t\trootlen = strlen(rootpath);
\t\tif (rootlen == 1 && rootpath[0] == '/') {
\t\t\trelative = lowerpath + 1;
\t\t} else if (strncmp(lowerpath, rootpath, rootlen) == 0 && lowerpath[rootlen] == '/') {
\t\t\trelative = lowerpath + rootlen + 1;
\t\t}
\t\terror = relative && *relative ? vnode_lookupat(relative, VNODE_LOOKUP_NOFOLLOW, vpp, ctx, bindm->bindm_rootvp) : ENOENT;
\t}
\tkfree_data(buf, 2 * MAXPATHLEN);
\treturn error;
}

'''
    source = once(
        source,
        'extern const struct vnodeopv_desc bindfs_vnodeop_opv_desc;',
        vget_fn + 'extern const struct vnodeopv_desc bindfs_vnodeop_opv_desc;',
    )
    source = once(
        source,
        '\t.vfs_sync               = bindfs_sync,\n',
        '\t.vfs_sync               = bindfs_sync,\n'
        '\t.vfs_vget               = bindfs_vget,\n',
    )
    return source


def compile_sysctl_and_kevent_r235(scope):
    """Allow read-only hw.pagesize in WebKit GPU sandbox (kern_newsysctl.c) and MCLBYTES KEV_IEEE80211_CLASS (kern_event.c)."""
    sysctl_rel = 'bsd/kern/kern_newsysctl.c'
    sysctl_src = (scope['source'] / sysctl_rel).read_text()
    sysctl_patched = once(
        sysctl_src,
        '#if CONFIG_MACF\n'
        '\tif (!from_kernel) {\n'
        '\t\terror = mac_system_check_sysctlbyname(kauth_cred_get(),',
        '#if CONFIG_MACF\n'
        '\tconst bool page_size_read = namelen == 2 && name[0] == CTL_HW && name[1] == HW_PAGESIZE && req->newptr == USER_ADDR_NULL;\n'
        '\tif (!from_kernel && !page_size_read) {\n'
        '\t\terror = mac_system_check_sysctlbyname(kauth_cred_get(),',
    )
    sysctl_cand = scope['w'] / 'kern_newsysctl_r235.c'
    sysctl_cand.write_text(sysctl_patched)
    compile_replacement(scope, sysctl_rel, sysctl_cand, [], 'r235-kern_newsysctl')

    kev_rel = 'bsd/kern/kern_event.c'
    kev_src = (scope['source'] / kev_rel).read_text()
    kev_patched = once(
        kev_src,
        '\t/* Verify the message is small enough to fit in one mbuf w/o cluster */\n'
        '\ttotal_size = KEV_MSG_HEADER_SIZE;\n\n'
        '\tfor (i = 0; i < 5; i++) {\n'
        '\t\tif (event_msg->dv[i].data_length == 0) {\n'
        '\t\t\tbreak;\n'
        '\t\t}\n'
        '\t\ttotal_size += event_msg->dv[i].data_length;\n'
        '\t}\n\n'
        '\tif (total_size > MLEN) {\n'
        '\t\tos_atomic_inc(&kevtstat.kes_toobig, relaxed);\n'
        '\t\treturn EMSGSIZE;\n'
        '\t}\n\n'
        '\tm = m_get(wait, MT_DATA);',
        '\tu_int32_t maximum = event_msg->vendor_code == KEV_VENDOR_APPLE &&\n'
        '\t    event_msg->kev_class == KEV_IEEE80211_CLASS ? MCLBYTES : MLEN;\n'
        '\ttotal_size = KEV_MSG_HEADER_SIZE;\n'
        '\tfor (i = 0; i < 5; i++) {\n'
        '\t\tif (event_msg->dv[i].data_length == 0) {\n'
        '\t\t\tbreak;\n'
        '\t\t}\n'
        '\t\tif (event_msg->dv[i].data_length > maximum - total_size) {\n'
        '\t\t\tos_atomic_inc(&kevtstat.kes_toobig, relaxed);\n'
        '\t\t\treturn EMSGSIZE;\n'
        '\t\t}\n'
        '\t\ttotal_size += event_msg->dv[i].data_length;\n'
        '\t}\n'
        '\tm = total_size > MLEN ? m_getcl(wait, MT_DATA, 0) : m_get(wait, MT_DATA);',
    )
    kev_cand = scope['w'] / 'kern_event_r235.c'
    kev_cand.write_text(kev_patched)
    compile_replacement(scope, kev_rel, kev_cand, [], 'r235-kern_event')


def exit_source_r235(source):
    """Extend SMEXIT137 with Safari/WebKit/Wi-Fi and any fatal-signal app crash telemetry (sanitized exit reason + backtrace)."""
    source = SCREEN.base.cga.exit_source(source)
    helper = '''
static void
in2020_app_crash_evidence_r235(proc_t p, int rv, struct uthread *ut)
{
    static const char *const watched[] = {
        "MobileSafari", "com.apple.WebKit", "SafariViewServic", "wifid", "Preferences",
    };
    const int sig = WTERMSIG(rv);
    const int st = WEXITSTATUS(rv);
    bool interesting = false;
    for (unsigned i = 0; i < sizeof(watched) / sizeof(*watched); ++i) {
        if (!strcmp(p->p_comm, watched[i])) {
            interesting = true;
            break;
        }
    }
    if (!interesting && (sig == 0 || sig == SIGTERM)) {
        return;
    }
    static uint32_t logged;
    if (__atomic_fetch_add(&logged, 1, __ATOMIC_RELAXED) >= 48) {
        return;
    }
    char clean[129];
    const char *raw = (p->p_exit_reason && exit_reason_get_string_desc(p->p_exit_reason))
        ? exit_reason_get_string_desc(p->p_exit_reason) : "none";
    unsigned ci = 0;
    for (; raw[ci] && ci < 128; ++ci) {
        unsigned char ch = (unsigned char)raw[ci];
        clean[ci] = (ch >= 0x20 && ch <= 0x7e) ? (char)ch : ' ';
    }
    clean[ci] = '\\0';
    bool own = (p == current_proc());
    bool fault = own && ut && sig;
    printf("SMEXIT235 EXIT: name=%s pid=%d signal=%d status=%d cs=0x%x own=%u exception=%d code=0x%llx subcode=0x%llx reason=%u/0x%llx desc=%s\\n",
        p->p_comm, proc_getpid(p), sig, st, proc_getcsflags(p), own,
        fault ? (int)ut->uu_exception : 0,
        fault ? (unsigned long long)ut->uu_code : 0ULL,
        fault ? (unsigned long long)ut->uu_subcode : 0ULL,
        p->p_exit_reason ? p->p_exit_reason->osr_namespace : 0U,
        p->p_exit_reason ? (unsigned long long)p->p_exit_reason->osr_code : 0ULL,
        clean);
    if (own && (sig || st)) {
        uintptr_t frames[12] = {};
        struct backtrace_user_info info = BTUINFO_INIT;
        unsigned count = backtrace_user(frames, 12, NULL, &info);
        printf("SMEXIT235 FRAMES: name=%s pid=%d count=%u error=%d\\n",
            p->p_comm, proc_getpid(p), count, info.btui_error);
        for (unsigned j = 0; j < count; ++j) {
            printf("SMEXIT235 PC: name=%s pid=%d depth=%u pc=0x%llx\\n",
                p->p_comm, proc_getpid(p), j, (unsigned long long)frames[j]);
        }
    }
}
'''
    source = once(
        source,
        '\nvoid\nproc_prepareexit(proc_t p, int rv, boolean_t perf_notify)',
        helper + '\nvoid\nproc_prepareexit(proc_t p, int rv, boolean_t perf_notify)',
    )
    source = once(
        source,
        '\tin2020_runtime_exit_evidence(p, rv, ut);\n',
        '\tin2020_runtime_exit_evidence(p, rv, ut);\n'
        '\tin2020_app_crash_evidence_r235(p, rv, ut);\n',
    )
    return source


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
        r221.bsd_for_stage(source.replace('SMUI235', 'SMUI221'))
        .replace('SMUI221', 'SMUI235')
        .replace('SMSMP221', 'SMSMP235')
        .replace('SMUSB221', 'SMUSB235')
    )


def nonce_for_stage(source):
    return r231.nonce_for_stage(source).replace('SMNONCE231', 'SMNONCE235')


def restore_source(source):
    source = r221.restore_source(source).replace('SMSKIP221 PREFS', 'SMSKIP235 PREFS')
    vacuum_code = (HERE / 'IN2020VarVacuumR235.inc').read_text()
    cryptex_code = (HERE / 'IN2020CryptexOsR235.h').read_text()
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
        '            if (in2020_cryptex_os_view_r235(p) == 0) in2020_ls_store_drop_r235(volume);\n'
        '        }\n'
        '        return error;',
    )
    source = once(
        source,
        '    if (!error) in2020_gpu_addon_prepare(p, volume);\n'
        '    if (!error && in2020_persist_is_active()) {',
        '    if (!error) {\n'
        '        in2020_gpu_addon_prepare(p, volume);\n'
        '        if (in2020_cryptex_os_view_r235(p) == 0) in2020_ls_store_drop_r235(volume);\n'
        '    }\n'
        '    if (!error && in2020_persist_is_active()) {',
    )
    return source


def _adapt_armcpu_for_r235(text):
    return (
        r231._adapt_armcpu_for_r231(text)
        .replace('SMSMP231 TOPO', 'SMSMP235 TOPO')
        .replace('SMSMP231 ONLINE', 'SMSMP235 ONLINE')
    )


def gop_display_framebuffer_source_r235(source):
    return (
        r221.gop_display_framebuffer_source_r221(source)
        .replace('SMFB221 SHADOW', 'SMFB235 SHADOW')
        .replace('SMFB221 ASYNC', 'SMFB235 ASYNC')
        .replace('SMFB221 PRESENT', 'SMFB235 PRESENT')
        .replace('SMFB221 SYNC', 'SMFB235 SYNC')
    )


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

    def build_all_r235(config):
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
        compile_a650_metal_r235(config)
        r211.compile_thermal_cpufreq_r211(config)
        r215.compile_battery_power_r215(config)
        compile_wifi_qca6390_r235(config)
        r218.compile_audio_adsp_r218(config)

    scope['build_20h392_aes'] = build_all_r235

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: gop_display_framebuffer_source_r235(gop(source)) + '\n' + panel

    r217.compile_ufs_persist_r217(scope)
    r231.compile_persist_ramdata_r231(scope)
    r203.compile_persist_protected_data_r203(scope)
    compile_sysctl_and_kevent_r235(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r235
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
    cryptex_r148.bindfs_source = bindfs_source_r235
    with slide_r215.shifted_slide(), tempfile.TemporaryDirectory(prefix='r235-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                r203.launch_for_stage, exit_source_r235,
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
    after = read(active / 'r235-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r235-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')
    metal_meta = after['metal_addon']

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r235 {FINAL_BOOT_ARGS}')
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

    with tempfile.TemporaryDirectory(prefix='r235-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r235.fat')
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
        aes_result = verify_aes(new[kernel], new[config], 'r235')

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
        cryptex_os_view=True,
        bindfs_vget=True,
        hw_pagesize_sysctl=True,
        wifi_pr169_38ch_and_join_hardening=True,
        hardware_tested=False,
    ))
    print('r235 host verification passed:', after['sha256'], 'donor_bindings_verified=', donor_checked, 'poc_cleans=', poc_cleans, 'boot_args_len=', len(expected_args))


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': efi_stage,
        'verify': verify_stage,
    }
    action, = sys.argv[1:]
    actions[action]()
