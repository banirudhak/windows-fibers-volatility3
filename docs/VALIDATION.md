# Validation and FLS interpretation

[Paired replay](#a25-paired-replay) · [Earlier discrepancy](#earlier-image-with-inconsistent-links) · [Software verification](#software-verification) · [Reproduce the checks](#reproduce-the-checks) · [Replay the sample](#replay-the-positive-sample)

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

Both runs used the same plugin archive. The earlier capture with inconsistent list links was outside this replay. The original acquisition caveats, including WinPmem exit 1, still apply.

## Paired Windows validation

**20 December 2026** · [Original A24 measurements](../evidence/A24.json)

The operator captured the control and fiber workload in the same Windows 11 x64 build 26300 VMware guest session. A24 and A25 used the same two acquisitions. The following discovery and traversal measurements come from A24 with Volatility 3 version 2.28.2. The A25 summary does not report these counters.

The control yielded one FLS list node and no fiber addresses. The positive run found one address through the thread environment block (TEB), one through a pointer reference and six through the bounded search. Five populated contexts formed a closed list, with 3, 2, 2, 2 and 3 nonzero harness slots respectively. The other three fibers had null FLS context pointers. The comparator checked stored values and callback associations without dereferencing the marker contents.

The host verified distinct images, a shared pair identifier, acquisition order, image and ground truth hashes, log digests and post-analysis integrity. The demo returned 0 and WinPmem Mini returned 1 for both acquisitions. Log and range checks passed. Matching hashes cannot establish an atomic or complete capture.

| Deep traversal in bytes | Control | Fiber workload |
| --- | ---: | ---: |
| Virtual span examined | 67,108,864 | 67,108,864 |
| Readable bytes | 159,744 | 131,072 |
| Missing bytes within that span | 66,949,120 | 66,977,792 |
| Additional bytes recorded as unscanned | 4,281,540,608 | 4,398,981,120 |

Readable and missing bytes sum to the examined span for each run. These counters describe bounded deep traversal. They do not measure the fraction of physical RAM acquired or the total I/O of all analysis stages. Both runs reached a range limit. This pair supports a controlled result on one build and workload. It cannot estimate general recall or false-positive rates.

## Earlier image with inconsistent links

On a separate Windows 11 x64 build 26300 image, the A24 scanners recovered all eight expected addresses and three callback registrations. Neither deleted address appeared. All eight rows were partial. The strict comparison exited 2 because the FLS list was inconsistent. **A25 has not been replayed on this image.**

### What the separate walk established

An auxiliary walk on the same image used the same Windows layout assumptions. It corroborated the counts and marker values, but cannot independently validate the layout.

| Forward position | Demo context matched by address | Index 4 | Index 5 | Index 6 |
| --- | --- | --- | --- | --- |
| 1 | Current fiber | Expected | Expected | Expected |
| 2–4 | Three suspended fibers | Expected on each | Expected on each | Zero on each |
| 5 | Fourth suspended fiber | Expected | Expected | Expected |
| 6 | No demo context match | Other value | Other value | Other value |
| 7 | No demo context match | Zero | Zero | Zero |

The head's backward link named node 5. Node 5 pointed forward to node 6, so the reverse walk stopped before accepting its first node. The forward walk returned to the head from node 7. Five distinct populated contexts matched by address, three other demo fibers had known null contexts, and all twelve expected index/value pairs and marker contents matched. The diagnostic found no repeated expected pair or duplicate chunk address. Node 6 accounts for the three additional observations. Its owner, liveness and the timing of the discrepancy are unknown. Neither corruption nor manipulation can be inferred from this pattern alone.

### How A24 reports the discrepancy

| Slot | ObservedNonzeroSlots | NonzeroThroughBlink | NonzeroAfterBlink | SlotCountStatus |
| --- | ---: | ---: | ---: | --- |
| 4 | 6 | 5 | 1 | partial |
| 5 | 6 | 5 | 1 | partial |
| 6 | 3 | 2 | 1 | partial |

The head link provides a boundary for inspection. It cannot authenticate the first five nodes or invalidate the last two. A24 does not subtract observations, promote partial counts to complete, relax association checks or score the inconsistency. The original comparator checked harness indices. A25 extends the consistency check to runtime registrations, rejects missing current ring diagnostics and keeps a separate historical counts-only mode.

## Software verification

These measurements used Linux x86-64 and exclude private image replay. The historical A20 fixtures remain private.

| Check | A24 | A25 |
| --- | --- | --- |
| CPython 3.12.16 and 3.13.5 with Volatility 2.28.2 | 428 passed on each | 456 passed on each |
| CPython 3.12.16 with Volatility 2.28.0 and no YARA | 427 passed, one skip | 455 passed, one skip |
| Production statements on 3.12 | 4,585 / 5,024 (91.26%) | 4,773 / 5,219 (91.45%) |
| Production branch outcomes | 1,785 / 2,120 (84.20%) | 1,872 / 2,206 (84.86%) |
| Independent comparison probes | Seven of eight contradictory or incomplete records accepted | All eight rejected |
| Valid comparison controls | Both accepted | Both accepted |

Both commands loaded in all three environments. A new test sends synthetic records through Volatility's actual JSON renderer and then through the comparator. Two historical A20 fixtures each matched eight addresses, three harness registrations and twelve aggregate observations. Those records support counts only. They do not verify raw slot values. The current comparison reports version 2 and requires the verbose FiberScan export and schema 2 manifest for positive workloads.

The [test module](../fibers/test_fibers.py) contains 28 further tests grouped under A25ComparisonTests, A25AttributionTests and A25SparseTraversalTests. The comparison probes use constructed records. Failures on these records identify gaps in validation logic, without implying that the original observations were contradictory.

## Performance and search coverage

In a synthetic 2 MiB contiguous region supplied as separate page mappings, A25 combined adjacent reads. The same known header was recovered with 32 calls instead of 512. Median time over 15 trials fell from 3.2314 ms to 1.8399 ms. Traced Python allocations at peak increased from 3,263,209 to 3,279,297 bytes. This measures traversal and candidate validation only. It excludes annotation, exports and disk I/O.

A separate set of 200 seeded synthetic checks exercised page accounting, skipped ranges and virtual, I/O and attempt limits. Under a 2 MiB budget, the optional `--deep-spread` pass recovered a header in a later region but missed a different fixture's header in the first region's tail. The original order produced the reverse results. At 4 MiB all modes found the expected header in both fixtures. Keep the default order for historical comparisons. Run the alternative in a separate output folder.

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
