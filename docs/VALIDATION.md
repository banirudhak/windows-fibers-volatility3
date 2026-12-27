# Validation and FLS interpretation

See [A25 software verification](A25.md) for the regression and performance results. The paired replay below used the same captures as the original A24 experiment.

[Paper](Volatility%20contest%20submission%20document.pdf) · [Paired test](#paired-windows-validation) · [Earlier discrepancy](#earlier-image-with-inconsistent-links) · [Software tests](#software-validation) · [Reproduction](#reproduce-the-checks) · [Replay the sample](#replay-the-positive-sample)

## A25 paired replay

**21 December 2026** · [Operator-reported summary](../evidence/A25.json) · [Tested plugin source](../fibers/)

The operator reran both A24 captures on the Windows host. The staged demonstration archive matched the positive input. The runner confirmed a common pair identity, distinct images, acquisition order and integrity after analysis. All 456 software tests passed. The repository contains a transcription of the reported summary with provenance. The images and raw output remain private.

| Check | Control | Fiber workload |
| --- | --- | --- |
| Ground truth comparison | Observed the expected thread with a clear TEB fiber flag | Matched all eight live addresses and excluded the two deleted addresses |
| Harness registrations | None expected | Three matched |
| Stored slot values | No comparison requested | Twelve matched at the expected indices and contexts |
| Nonzero values by harness index | No harness indices | 5, 5 and 2 |
| Rows with partial analysis | 0 of 0 | 8 of 8 |
| Scanner times, FiberScan / FlsScan | 1.896 s / 1.576 s | 1.739 s / 1.566 s |

The timings cover one run in the reported environment. Both commands, Windows information lookup and comparison exited 0 on each input. The control establishes that the target was observed with a clear flag. It makes no claim about other processes or runtime registrations.

### Why the rows are partial

All eight rows recorded a skipped image-content check. When a target lies in a recognized module, [FiberScan](../fibers/core.py) skips that content scan. Header checks cannot prove code integrity. Three rows also recorded an inferred startup context and three recorded an unavailable target. The categories can overlap. The summary cannot identify which rows share those notes.

The comparator checks raw slot values and their associations separately. A match establishes agreement with this workload's recorded values. It does not establish liveness, execution history, acquisition completeness or code integrity.

### First attempt and retry

The first control stopped at `windows.info` with exit 1 before either scanner ran. The positive case passed. The retry recognized layer, symbol requirement and retrieval messages in the earlier logs, copied one kernel symbol file and created a new index. The control then passed. These observations are consistent with a symbol retrieval issue. They cannot isolate the cause.

Both runs used the same plugin archive. The earlier capture with inconsistent list links was outside this replay. The original acquisition caveats, including WinPmem exit 1, still apply. The original A24 counters below describe that revision only.

## Paired Windows validation

**20 December 2026** · [Recorded A24 results](../evidence/A24.json)

**Both strict comparisons passed on Windows 11 x64 build 26300.** The operator captured two separate processes in the same VMware guest session. The first ran the negative control. The second created eight fibers and populated twelve slots. The operator ran the A24 source (`124df0d`) with Volatility 3 version 2.28.2. These results come from the R2 summary and the packaged comparison logic. The raw images remain private.

| Measurement | Negative control | Fiber workload |
| --- | --- | --- |
| Strict comparison | Passed, observed negative TEB | Passed, addresses, registrations and slot values |
| Fiber addresses returned | 0 | 8 of 8 live, 0 of 2 deleted, 0 unexpected |
| Discovery | No candidates returned | 1 current TEB, 6 deep scan, 1 pointer reference |
| FLS list | Closed after 1 node | Closed after 5 nodes |
| Harness registrations | None expected | 3 of 3 complete |
| Nonzero counts in harness index order | No harness indices | 5, 5, 2, all three complete |
| Rows with partial overall analysis | 0 of 0 | 8 of 8 |

### What passed

The control requires an observed thread environment block (TEB) with a clear fiber flag for the recorded process, thread and architecture. The scanner must return zero fibers and the callback scan must confirm its target process. An empty result alone cannot pass. The single FLS list node in this control is compatible with runtime use of FLS. The result makes no claim that the process registered no callbacks.

The positive comparison joined each result to its manifest record by address and evidence ID. Five populated contexts were members of the closed list. Their per-fiber slot counts were 3, 2, 2, 2 and 3. The other three had known null FLS contexts. All twelve expected fiber, index and raw pointer relationships matched, including the callback associated with each index. The comparator checked the stored pointers. It did not dereference their marker contents or infer execution history.

Both scanners completed on each image and both comparisons exited 0. The host verified distinct images, a shared pair identifier, acquisition order, image and truth hashes, log digests, and post-analysis integrity. The demo returned 0 and WinPmem Mini returned 1 on both runs. The latter matches the earlier acquisition. Log and range checks passed. Matching hashes and stable thread sets at the two endpoints cannot establish an atomic or complete capture.

### What remains partial

The comparison tests a finite set of known objects. The overall analysis flag covers additional evidence about each row. Matching all expected objects leaves uncertainty about unexamined memory and the liveness of other candidate structures. The summary does not identify every reason for each row's flag.

| Deep traversal in bytes | Control | Fiber workload |
| --- | ---: | ---: |
| Virtual span examined | 67,108,864 | 67,108,864 |
| Readable bytes | 159,744 | 131,072 |
| Missing bytes within that span | 66,949,120 | 66,977,792 |
| Additional bytes recorded as unscanned | 4,281,540,608 | 4,398,981,120 |

Readable and missing bytes sum to the examined span for each run. These counters describe bounded deep traversal. They do not measure the fraction of physical RAM acquired or the total I/O of all analysis stages. Both runs reached a range limit. This pair supports a controlled result on one build and workload. It cannot estimate general recall or false-positive rates.

## Earlier image with inconsistent links

The earlier image provides a useful comparison. The same A24 scanners found every expected address and registration, yet the strict comparison exited 2. The process-wide list was inconsistent. That outcome stands alongside the later passing pair.

On this earlier Windows 11 x64 build 26300 image, the operator ran the A24 scanner revision (`124df0d`). Both scanners completed, and the host reported successful input integrity checks before and after analysis. The figures below come from the operator’s shareable summary. The raw image stayed on the host.

| Question | Recorded result |
| --- | --- |
| Which addresses were recovered? | Eight of eight live addresses, neither deleted control and no unexpected address. All eight rows were partial |
| How did the scanner find them? | One via the current thread, one via a pointer reference and six through the deep search |
| Were the expected registrations present? | Three of three, with complete registration rows |
| Did the separate check corroborate the scanner? | It matched all three totals and all six subtotals. It also matched the twelve expected index/value pairs and all twelve marker contents |
| Were the process-wide counts complete? | No. All three were partial. The strict comparator exited 2 and rejected the sample as a complete positive |

The A24 scanner preserved the discrepancy. Agreement with the auxiliary walk tests the reported observations under the same assumed Windows layout. The two runs used the same image and are not independent acquisitions. Neither proves a detection rate or the cause of the inconsistent list.

### What the separate walk established

The operator repeated the A23 replay on the same Windows 11 x64 build 26300 sample. The two scans and the repaired auxiliary check completed. The integrity checks passed. The strict comparator still rejected the incomplete process-wide count. The auxiliary check used the reported context address and the same layout assumption, so it cannot independently certify the layout.

| Forward position | Demo context matched by address | Index 4 | Index 5 | Index 6 |
| --- | --- | --- | --- | --- |
| 1 | Current fiber | Expected | Expected | Expected |
| 2–4 | Three suspended fibers | Expected on each | Expected on each | Zero on each |
| 5 | Fourth suspended fiber | Expected | Expected | Expected |
| 6 | No demo context match | Other value | Other value | Other value |
| 7 | No demo context match | Zero | Zero | Zero |

The head's backward link named node 5. Node 5 pointed forward to node 6, so the reverse walk stopped before accepting its first node. The forward walk returned to the head from node 7. Five distinct populated contexts matched by address, three other demo fibers had known null contexts, and all twelve expected index/value pairs and marker contents matched. The diagnostic found no repeated expected pair or duplicate chunk address. Node 6 accounts for the three additional observations. Its owner, liveness and the timing of the discrepancy are unknown. Neither corruption nor manipulation can be inferred from this pattern alone.

### How A24 reports the discrepancy

The five new fields describe the walk in each process view. They require no additional memory reads. The following **A24 results from the operator replay** agree with both the separate walk and the earlier synthetic reproduction.

| Slot | ObservedNonzeroSlots | NonzeroThroughBlink | NonzeroAfterBlink | SlotCountStatus |
| --- | ---: | ---: | ---: | --- |
| 4 | 6 | 5 | 1 | partial |
| 5 | 6 | 5 | 1 | partial |
| 6 | 3 | 2 | 1 | partial |

The head link provides a boundary for inspection. It cannot authenticate the first five nodes or invalidate the last two. A24 does not subtract observations, promote partial counts to complete, relax association checks or score the inconsistency. The original comparator checked harness indices. A25 extends the consistency check to runtime registrations, rejects missing current ring diagnostics and keeps a separate historical counts-only mode.

## Software validation

Run `python -m unittest fibers.test_fibers.A24RingTests` to exercise the 12 new tests. They cover varying link positions, an absent tail, a consistent list, early failure, hop limits, missing reads, overlapping storage, x86 view isolation, rendering and strict comparison. A separate local check constructed 150 deterministic synthetic lists with varying positions and compared all 450 index totals and subtotals to direct sums.

| Environment | Result |
| --- | --- |
| CPython 3.12.16 and 3.13.5, Volatility 2.28.2, both YARA bindings | 428 tests passed on each |
| CPython 3.12.16, Volatility 2.28.0, no YARA binding | 427 passed, one optional skip |
| Production coverage on 3.12, excluding the test module | 4,585/5,024 statements (91.26%) and 1,785/2,120 branch outcomes (84.20%) |

The paired experiment and the earlier incomplete list exercise both outcomes of the strict comparator. Any sample selected for delivery requires a separate privacy and authorization review.

## A23 validation and corrections

### Earlier replay result

The operator ran A23 (`0603ce1`) on the same Windows 11 x64 build 26300 workload used for A22. The shared summary reported successful pre-scan and post-scan integrity checks. Both scanners completed. Strict comparison exited with status 2 because slot counts were incomplete. The raw image remained local to the operator.

| Measure | A22 | A23 |
| --- | --- | --- |
| Live addresses observed | 2 of 8 | 8 of 8 |
| Current / referenced / deep | 1 / 1 / 0 | 1 / 1 / 6 |
| Deleted controls returned | 0 of 2 | 0 of 2 |
| Other unexpected addresses | 0 | 0 |
| Rows marked partial | 2 of 2 | 8 of 8 |
| Harness registrations matched | 3 of 3 | 3 of 3 |
| Expected raw index and value pairs seen | 3 of 12 | 12 of 12 |
| Nonzero counts across the three indices | 6, 6, 3 partial | 6, 6, 3 partial |
| Readable bytes within 64 MiB | 61,440 | 176,128 |
| Missing bytes within that traversal | 67,047,424 | 66,932,736 |
| Unscanned bytes reported | 4,398,981,120 | 4,398,981,120 |

The six additional addresses include the four suspended fibers and two of the three never-started fibers according to the harness. Discovery alone cannot establish prior execution. A23 prioritized one private region. The same virtual budget reached 112 KiB more readable data. This is one paired observation, with no general recall estimate.

Both commands use the same walker. Each reported seven nodes followed by a head backlink that differed from the last visited node. The five populated contexts remained unverified. The other three recorded a known null FLS context. All three harness registrations were complete and **zero** of the three slot counts were complete. The summary reports the presence of the expected raw pairs. It cannot exclude additional pairs or verify list membership. The harness expects 5, 5, 2. The [follow-up walk](#what-the-separate-walk-established) located the excess observations at node six. Their ownership remains unresolved.

The first separate diagnostic process exited with status 1. The corrected auxiliary check later completed as described above. That process had no role in scanning or deciding the verdict. A fresh-interpreter test reproduced a missing Windows stacker when stackers were selected before automagic registration. The original run supplied no exception trace, so this is a plausible explanation for the diagnostic failure only.

### Correction and remaining uncertainty

A22 could exhaust the virtual byte allowance on a sparse early region. The new default prioritizes eligible private regions containing an already discovered address within their capped prefix. The list is fixed before deep scanning. The original overlap exclusions, byte limits, candidate checks and evidence labels still apply. The search never receives the demo truth. A very large priority region can still starve another region. See the [usage guide](USAGE.md) for the alternative ordering.

The previous ring result exposed only a Boolean. Each walk now counts its retained nodes and reports how it ended. A closed walk requires a matching tail. An incomplete prefix can contain relevant observations, but cannot establish complete membership or slot counts. No count has been adjusted to fit the demo.

### Reproducible checks

Run `python -m unittest fibers.test_fibers.A23CoverageTests` for the seven new checks. A Volatility BufferDataLayer fixture holds a known address and one additional candidate in a later private region. Under a one-page limit, an unseeded sweep returns no candidate and the seeded sweep finds the second header. Both examine 4,096 bytes and leave 131,072 unscanned. Other tests cover overlapping ranges, unreachable seeds, stable ordering, the explicit size override and every ring termination reason in the walker. The historical tests and strict comparator are unchanged.

With Volatility 2.28.2 and both YARA bindings, 416 tests passed under CPython 3.12 and 3.13. With Volatility 2.28.0 and neither binding, 415 passed and one optional test was skipped. Production statement coverage was 4,544/4,985 (91.15%) and branch outcome coverage was 1,773/2,110 (84.03%) on Python 3.12. These software checks are separate from the operator replay above.

## Historical checks

The development workflow checked two archived A20 output sets. Both predate per-slot manifests, so their aggregate counts cannot prove slot ownership. This release contains the A24 and A25 summaries and the synthetic tests. The original development history, older fixtures and memory images remain private.

## Reproduce the checks

Install the [pinned environment](USAGE.md#install-and-verify) and run these commands from the checkout root. The [manifest](../SHA256SUMS.txt) covers every tracked file except itself, including both paired summaries. Use a trusted commit to establish provenance. A checksum alone cannot establish who supplied a file.

**Linux**

```bash
sha256sum --strict --check SHA256SUMS.txt
```

**Windows PowerShell**

```powershell
$rows = Get-Content -LiteralPath SHA256SUMS.txt -ErrorAction Stop
if (-not $rows) { throw "Empty checksum manifest" }
foreach ($row in $rows) {
    if ($row -notmatch '^([0-9a-f]{64})  (.+)$') { throw "Invalid checksum row" }
    $expected = $Matches[1]
    $file = $Matches[2]
    $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actual -ne $expected) { throw "Hash mismatch for $file" }
}
Write-Output "Verified $($rows.Count) files"
```

### Tests and coverage

The full suite includes the focused A23, A24 and A25 checks below. Coverage excludes the test module. The [workflow](../.github/workflows/checks.yml) also checks that the manifest and the Git index cover the same files and that the package contains exactly four files. The public checks run without access to the development repository or any private memory images.

```text
python -m pip install coverage==7.18.0 ruff==0.17.8 pyflakes==4.1.0
python -m pip check
python -m compileall -q fibers
python -m unittest fibers.test_fibers
python -m unittest fibers.test_fibers.A23CoverageTests
python -m unittest fibers.test_fibers.A24RingTests
python -m unittest fibers.test_fibers.A25AttributionTests fibers.test_fibers.A25ComparisonTests fibers.test_fibers.A25SparseTraversalTests
python -m coverage run --branch --source=fibers -m unittest fibers.test_fibers
python -m coverage report --omit="*/test_fibers.py"
python -m coverage json --omit="*/test_fibers.py" -o coverage.json
python -m ruff check --select E9,F63,F7,F82 fibers
python -m pyflakes fibers
```

### Replay the positive sample

Keep the sample outside this repository. Verify its SHA-256 against the digest received separately from its provider. The bundled `REPLAY.txt` describes the archived release. For A25, extract the sample into a private folder and run this release against the matching ground truth. Use the recorded PID, enable deep discovery and write a new metadata manifest. The same analysis is shown in the [demo guide](../demo/README.md#run-the-scanners).

Compare the output against [the A25 positive result](../evidence/A25.json) under `fibers.result`. The comparator must report `scope=addresses_registrations_and_slot_values`, `matched_fibers=8`, `matched_callbacks=3`, `verified_slot_values=12` and the actual `partial_fibers` value. A24 and A25 both reported eight partial rows. Document any difference separately. The three complete nonzero counts are 5, 5 and 2. Additional runtime registrations can be present. Partial analysis flags must remain visible.

The positive sample cannot reproduce either the negative control or the earlier inconsistent list. Each used a different image. The comparison concerns forensic observations. Output paths, symbol-cache messages, run times and JSON formatting can vary.

## Limits of the experiment

The next useful measurements would cover a multithreaded benign application, a second build and repeated acquisitions across fresh boots. Record per-index values, omitted work, acquisition status, application routine addresses, processing time and peak memory. The available results cannot establish a general Windows accuracy or malware detection rate. See the [Windows support matrix](LIMITATIONS.md) for the current architecture and layout checks.
