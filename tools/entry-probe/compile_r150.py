"""Include the original 20H392 Sandbox using GF's watchdog-class mapping."""
from hashlib import sha256
import json
import runpy

from compile_r133 import build_restore
from compile_r134 import finish_stage, live_provider
from compile_r149 import (HERE, MEDIA, compile_observers, exit_with_observer,
                          integrate_exec, launch, overlay_source)

STAGE = 'r150-sandbox-container'
SANDBOX = 'com.apple.security.sandbox'
GF_POLICY = HERE.parents[2] / 'desktop-r39/reference/gf/scripts/boot123-20261029/adapt-watchdog-sandbox-policy.py'
GF_POLICY_SHA = '8c8c190f1ea11206ce60d3836a181fb87686f0f5e005449f72f806b96c145c50'
WATCHDOG_CLASS = 'SmUfsPlatformWatchdog'


def gf_adapter():
    assert sha256(GF_POLICY.read_bytes()).hexdigest() == GF_POLICY_SHA
    adapt = runpy.run_path(str(GF_POLICY))['adapt']
    adapt.__globals__['NATIVE'] = WATCHDOG_CLASS
    return adapt


def compile_sandbox(scope):
    compile_observers(scope)
    scope['extra_prelink_roots'] += (SANDBOX,)
    original_prelink = scope['PRELINK']

    def prelink_with_sandbox(inner, native, candidate):
        original_prelink(inner, native, candidate)
        report = candidate.with_suffix('.json')
        before = json.loads(report.read_bytes())
        base = candidate.read_bytes()
        adapt = gf_adapter()
        # A wrong incoming digest must fail before the policy bytes change.
        invalid = dict(before, candidate_sha256='0' * 64)
        try:
            adapt(base, invalid)
        except AssertionError:
            pass
        else:
            raise AssertionError('GF adapter accepted a mismatched incoming digest')
        result, facts = adapt(base, before)
        candidate.write_bytes(result)
        report.write_text(json.dumps(facts, indent=2) + '\n')
        scope['new'](scope['E'] / 'sandbox-policy.json', dict(
            **facts['owner_sandbox_policy'], gf_policy_sha256=GF_POLICY_SHA,
            candidate_sha256=facts['candidate_sha256'],
            wrong_candidate_digest_rejected=True))

    scope['PRELINK'] = prelink_with_sandbox


if __name__ == '__main__':
    from verify_r143 import XNU

    media = (XNU.parents[1] / MEDIA).read_text()
    overlay = overlay_source(media)
    build_restore(STAGE,
                  lambda source: finish_stage(source, lambda code: launch(code).replace('SMLAUNCH146', 'SMLAUNCH150')),
                  live_provider, compile_sandbox, exit_with_observer,
                  lambda source: integrate_exec(source, overlay))
