# FiberScan and FlsScan in the terminal

We ran both plugins on `FiberDemo.exe` (PID 1028) in a Windows 11 x64 memory image from build 26300. The terminal shows selected columns from Volatility 3 Framework 2.28.2. [Open the full-size screenshot](a25-terminal.webp).

![FiberScan shows one active fiber and seven candidates. FlsScan shows five indices, with counts of 5, 5 and 2 at demo indices 4, 5 and 6.](a25-terminal.webp)

**FiberScan** identified the active fiber through the thread environment block (TEB) of thread 9372. It found one candidate by following a pointer and six more through a deep scan. These seven rows cannot establish whether the candidates ever ran. All eight rows show `partial` because the scanner skipped content checks in recognized image mappings.

**FlsScan** shows five indices. The demo registered indices **4, 5 and 6**, with **5, 5 and 2** nonzero slots respectively. Indices 1 and 3 each have one additional observation outside the demo comparison. The [separate validation](../docs/VALIDATION.md#a25-paired-replay) confirmed all 12 demo values against the recorded fiber and index for each slot.

[Replay the sample](../docs/VALIDATION.md#replay-the-positive-sample) · [A25 results and control](A25.json) · [Original A24 measurements](A24.json)
