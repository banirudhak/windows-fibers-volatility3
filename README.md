# Windows Fibers for Volatility 3

**Which fiber does a thread reference, and what other saved contexts can an examiner recover?** A Windows thread can switch between several user-mode stacks. `FiberScan` finds the current fiber and searches for other saved contexts. `FlsScan` reads Fiber Local Storage (FLS) registrations and counts the nonzero values it can observe at each index.

[Contest paper (PDF)](docs/Volatility%20contest%20submission%20document.pdf) · [Investigator guide](docs/USAGE.md) · [Windows support](docs/LIMITATIONS.md) · [Validation](docs/VALIDATION.md) · [A25 results](evidence/A25.json) · [Windows demo](demo/README.md)

## A25 contest release

Use the two commands together. Start with the current thread reference in FiberScan. Inspect additional candidates and their source addresses, then check the process-wide FLS registrations and the consistency of the FLS list in FlsScan. If two threads claim the same fiber, A25 displays `Ambiguous(TEB)`. If two candidates share storage, the manifest keeps the raw values and the scanner withholds slot-derived score contributions.

[Changes and verification](docs/A25.md) · [Prior work and contribution](docs/MOTIVATION.md) · [Reproduce the checks](docs/VALIDATION.md#reproduce-the-checks)

## What the paired test showed

**A25 passed both comparisons on the original Windows 11 x64 build 26300 captures.** The [operator’s replay](docs/VALIDATION.md#a25-paired-replay) checked one process against a clear fiber flag and a second against the program’s record of its own fibers and storage.

| Test | A25 result |
| --- | --- |
| Negative control | The expected thread’s fiber flag was clear. No fiber addresses were returned. |
| Fiber workload | All eight live addresses matched. Neither deleted address appeared. |
| Fiber Local Storage | Three harness registrations and twelve raw slot values matched. Nonzero counts were 5, 5 and 2. |

**Why do all eight rows say partial?** The scanner skipped content checks inside mapped images. The address and slot comparisons still passed. This run cannot establish the integrity of the mapped code or a general detection rate.

An [earlier A24 example](docs/VALIDATION.md#earlier-image-with-inconsistent-links) illustrates a different problem. A list with inconsistent links yielded counts of 6, 6 and 3. The scanner kept those observations and marked the counts partial. The A25 paired replay did not include that third capture.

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

The pinned environment runs [456 tests](docs/A25.md#software-verification). Compare the [original A24 measurements](evidence/A24.json) with the [A25 replay](evidence/A25.json). For a supplied sample, follow the [positive replay procedure](docs/VALIDATION.md#replay-the-positive-sample). The [Windows demo](demo/README.md) creates a new workload with different addresses.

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

## Source and reproducibility

The [four-file package](fibers/) contains [command definitions](fibers/plugin.py), [scanner logic](fibers/core.py), [tests and the capture comparator](fibers/test_fibers.py), and [package exports](fibers/__init__.py). A25 pairs FiberScan 2.9.0 with FlsScan 1.7.0. The [design notes](docs/MOTIVATION.md) explain how they complement Volatility’s thread and memory-region views.

[Verify this checkout](docs/VALIDATION.md#reproduce-the-checks) · [Release checksums](SHA256SUMS.txt)

Keep acquisitions, raw output and exported bytes outside the checkout. Share only reviewed, redacted results.
