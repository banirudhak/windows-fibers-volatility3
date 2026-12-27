# Windows Fibers for Volatility 3

A Windows thread can switch between several user-mode stacks. **FiberScan** identifies the current fiber and searches for other saved contexts. **FlsScan** reports Fiber Local Storage (FLS) callbacks and counts the nonzero slot values it can observe at each index.

[Contest paper (PDF)](docs/Volatility%20contest%20submission%20document.pdf) · [Investigator guide](docs/USAGE.md) · [Windows support](docs/LIMITATIONS.md) · [Validation](docs/VALIDATION.md) · [Windows demo](demo/README.md)

## What the paired test showed

On Windows 11 x64 build 26300, A25 matched **eight live fiber addresses, three callback registrations and twelve slot values**. Neither deleted address appeared. The control showed a clear fiber flag on the expected thread and returned no fibers.

All eight positive rows remained **partial**. FiberScan skipped content checks for recognized image mappings. The [recorded replay](evidence/A25.json) covers one benign workload. See [validation and limitations](docs/VALIDATION.md#a25-paired-replay) before interpreting the results.

[View the FiberScan and FlsScan screenshot and interpretation](evidence/README.md)

## Try it without a memory image

Use Python 3.12 or 3.13 from the repository root. These commands use a new virtual environment and leave the system Python installation alone.

**Windows PowerShell**

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest fibers.test_fibers
.\.venv\Scripts\vol.exe -p . fibers.plugin.FiberScan --help
.\.venv\Scripts\vol.exe -p . fibers.plugin.FlsScan --help
```

**Linux**

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest fibers.test_fibers
.venv/bin/vol -p . fibers.plugin.FiberScan --help
.venv/bin/vol -p . fibers.plugin.FlsScan --help
```

The [test suite](fibers/test_fibers.py) contains 456 tests. To reproduce the recorded comparison, follow the [sample replay instructions](docs/VALIDATION.md#replay-the-positive-sample).

## Examine a process

With the [environment on your PATH](docs/USAGE.md#install-and-verify), use a private working copy of an authorised system-memory image and matching symbols. Replace `memory.raw` and the example PID `4242` with your own. Run from the directory containing `fibers/`.

```text
vol -f memory.raw windows.info.Info
vol -f memory.raw windows.pslist.PsList
vol -p . -f memory.raw fibers.plugin.FiberScan --pid 4242 --all --verbose --deep
vol -p . -f memory.raw fibers.plugin.FlsScan --pid 4242 --all
```

| Question | Fields to read together |
| --- | --- |
| Where did this candidate come from? | `Discovery`, `DiscoveryConfidence`, `ContextIP` and `TargetSource` |
| Can I associate a slot with this fiber? | `FlsAssociation`, `FlsSlots` and the [per-slot manifest](docs/USAGE.md#read-the-results) |
| Can I trust the count at this index? | `RegistrationStatus`, `SlotCountStatus` and [`RingStatus`](docs/USAGE.md#reading-an-fls-tail-mismatch) |

A saved context may be stale. A callback registration alone cannot show that the routine ran. Check [build and architecture limits](docs/LIMITATIONS.md) before interpreting an empty result.

## Prior work and contribution

Daniel Jary’s [Black Hat USA 2023 presentation on Weetabix](https://i.blackhat.com/BH-US-23/Presentations/US-23-Jary-From-Dead-Data-to-Digestion.pdf#page=19) relates fiber objects, threads, FLS slots and callbacks in a running process. This plugin examines those relationships in a captured Windows memory image. No comparative performance or accuracy study was conducted.

A snapshot may contain a readable callback registration even when the FLS list is incomplete. In an [earlier capture](docs/VALIDATION.md#earlier-image-with-inconsistent-links), FlsScan retained three additional observations and marked the counts partial. FiberScan records the source of each candidate and flags competing thread references or shared storage. This lets an examiner distinguish a value read from memory from an inference about its owner.

## Source and reproducibility

A25 includes [FiberScan 2.9.0 and FlsScan 1.7.0](fibers/plugin.py) in one [four-file package](fibers/). See the [scanner implementation](fibers/core.py), [verification steps](docs/VALIDATION.md#reproduce-the-checks) and [release checksums](SHA256SUMS.txt).

Keep memory images, raw output and exported bytes outside the checkout.
