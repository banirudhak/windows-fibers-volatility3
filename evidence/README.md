# FiberScan and FlsScan results

We ran both plugins against a Windows 11 x64 memory image from build 26300. The demo recorded its fiber addresses and slot values before capture, giving us a reference for checking the results.

![FiberScan shows one active fiber and seven candidates. FlsScan shows three demo indices with 5, 5 and 2 nonzero slots.](a25-results.png)

*Screenshot of selected columns from the A25 JSON output. Demo IDs replace addresses. The lower table shows only the three callbacks registered by the demo.*

**FiberScan** found the current fiber through the thread environment block (TEB). The other seven rows are saved contexts. All eight addresses matched the demo, and neither deleted address appeared. A candidate row alone cannot tell us whether that fiber ever ran.

**FlsScan** counted 5, 5 and 2 nonzero slots across the three indices. We also checked each stored value against its expected fiber and index. All 12 matched.

**Why does every fiber say `partial`?** FiberScan skipped content checks inside recognized image mappings. The slot counts were complete for these indices, but the scan could not establish code integrity.

[Replay this sample](../docs/VALIDATION.md#replay-the-positive-sample) · [A25 results and control](A25.json) · [Original A24 measurements](A24.json)
