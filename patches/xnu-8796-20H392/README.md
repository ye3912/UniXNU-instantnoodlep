# xnu-8796-20H392 patch series (donor-derived, not yet IN2020-specific)

399 patches taken from GF's OnePlus 8T iOS 16 port (commit `d5c9c62db752f225a288b88959d3754edc94138a`, BSD-2-Clause-Patent), applied to
Apple XNU `xnu-8796.141.3` (`1b191cb58250d0705d8a51287127505aa4bc0789`).

Classification and the list of what must be replaced for IN2020 is in
`docs/ios16/gf-patch-audit.md`. **This series is reference material, not the IN2020
port**: 224 of the 399 patches are board-specific to the 8T.

Line endings were converted CRLF -> LF; per-patch digests for both forms are in
`manifest.json`.
