# iOS16 bootstrap capacity guard, r36

On 2026-11-14, the r35 host negative case exposed a unit mismatch: pages_used was
compared with BOOTSTRAP_TABLE_SIZE, which expands to 65,536 bytes (16 x 4,096).
9009 compares page count with BOOTSTRAP_TABLE_SIZE / ARM_PGBYTES. It follows the
existing 408 patches without changing board configuration, firmware, ADT or data.

This is an incremental source rebuild: the changed translation unit was compiled
with its actual original compilation record, then the full native kernel was
linked with the unchanged baseline objects and archives. Replaying the old link
first reproduced the original native byte-for-byte; replaying its prelink also
reproduced the original candidate byte-for-byte. The original build tree and
objects remain unchanged. A clean full rebuild has not been performed here.

The seven host cases compare the old guard and the newly compiled guard with the
same 22-page injected window. Old code reaches the hold and only the independent
checker rejects it; new code enters the real native panic before allocating any
page table. Valid 14-page and 16-page windows and a 1.5-GiB cap (10 pages) pass.
A55 and A76 models are covered. Existing bootstrap table contents and MMU roots
remain unchanged. This is host runtime evidence, not a hardware qualification.

The packaged diagnostic keeps the r35 hold before new page-table allocation.
The source fix is compiler-generated; prior diagnostic ranges are carried only
when their old-byte preconditions match. All other runtime bytes are checked.
LINKEDIT shrinks by 104 file bytes, with the same mapped size and addresses;
the regenerated prelink KCID is verified against SHA256(native + donor)[:16].

Evidence: planning repository analysis/ios16-migration/evidence/r36-guard-fix/,
including native-build.json, link-inputs.json, prelink-fixed.json,
final-checks.json and each invocation.json. Patch hashes are in manifest.json.
The baseline source/object records are required for this incremental procedure;
do not call these scripts a proven clean-checkout full build.

r35 was reported stable by the user. r36 hardware remains untested at delivery;
P2, private ABI, signature bridging, PGZ, VM allocation/switch and later drivers
are not qualified. The existing porting record's earlier sections describe the
historical iPadOS port; the ios16-bootstrap-capacity area is scoped to this fix.
