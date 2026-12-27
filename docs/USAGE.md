# Investigator guide

## Install and verify

Run from the checkout root. The [quick start](../README.md#try-it-without-a-memory-image) installs the tested dependencies from [requirements.txt](../requirements.txt) and runs the suite. If you already created `.venv`, skip the first command below. To use `python` and `vol` in the rest of this guide, put that environment first on your PATH for the current terminal.

**Windows PowerShell**

```powershell
python -m venv .venv
$env:Path = "$(Resolve-Path .\.venv\Scripts)$([IO.Path]::PathSeparator)$env:Path"
```

**Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
```

**Both platforms**

```text
python -m pip install -r requirements.txt
python -m pip check
python -c "import fibers; print(fibers.__file__)"
vol -p . fibers.plugin.FiberScan --help
vol -p . fibers.plugin.FlsScan --help
```

Check that the printed path belongs to this checkout. The declared framework minimum is 2.28.0. Both YARA bindings are optional for scanning. Record any unavailable analysis stages. Use the fully qualified names below because the retained alias `AKBFiberScan` makes the shorthand `FiberScan` ambiguous.

## Collect a baseline

Verify the acquisition hash independently. Record the capture tool, time, exit status, build, image hash, Python and framework versions, source revision, exact arguments and stderr. A usable translation layer and matching Windows symbols are required. The PowerShell examples assume a system-memory acquisition. Substitute the path to your private working copy for `memory.raw`. Keep the image and export directory outside the repository.

```powershell
Get-FileHash -Algorithm SHA256 memory.raw
vol -f memory.raw windows.info.Info
vol -f memory.raw windows.pslist.PsList
vol -p . -f memory.raw fibers.plugin.FiberScan --all --verbose
vol -p . -f memory.raw fibers.plugin.FlsScan --all
```

For an in-depth review, substitute the process ID from the capture. The example uses PID 4242 for illustration. Use a new output directory for each case.

```powershell
New-Item -ItemType Directory -Path ../case01 -ErrorAction Stop | Out-Null
vol -p . -f memory.raw -r json -o ../case01 fibers.plugin.FiberScan --pid 4242 --all --deep --verbose --manifest-only
vol -p . -f memory.raw -r json fibers.plugin.FlsScan --pid 4242 --all
```

The JSON renderer writes to stdout. The output directory receives plugin-created files. The [demo guide](../demo/README.md) shows how to save both streams without changing JSON encoding.

## Options

| Shared option | Behavior |
| --- | --- |
| `--pid` | Require at least one listed process ID. Omit the option for all processes |
| `--psscan` | Use pool objects in place of active process enumeration. Failed copies can produce error rows even when a later copy succeeds |
| `--all` | Include otherwise suppressed complete, zero-score rows. Detached candidates and executable mapped data leads remain visible. Use for inventory, slot comparisons and custom rule review |
| `--dump` | Request eligible suspicious artifacts. Set the global output directory with `-o` |
| `--yara-file` | Load a separate trusted, self-contained rule source. Custom matches have the `custom:` prefix and add zero points |
| `--entropy-threshold` | Shannon entropy cutoff in [0, 8], default 6.5 |

| FiberScan option | Behavior |
| --- | --- |
| `--verbose` | Expand 17 columns to 33 |
| `--deep` | Add bounded private-memory discovery |
| `--deep-spread` | With bounded `--deep`, defer a sparse suffix once after a full unmapped 1 MiB window beyond reachable seeds. Disabled by small-first ordering or unlimited traversal |
| `--deep-small-first` | Override the default priority and visit small private VADs first |
| `--deep-max-bytes` | Virtual traversal per process, default 64 MiB. Zero removes this limit |
| `--deep-max-vad-bytes` | Traversal per private VAD, default 64 MiB. Zero restores the default |
| `--deep-max-read-bytes` | Fresh readable bytes during deep discovery per process, zero disables the limit |
| `--deep-max-read-attempts` | Calls to read memory during deep discovery per process, zero disables the limit |
| `--sample-size` | Entropy sample length from 256 to 1048576 bytes, default 4096 |
| `--manifest-only` | Write master JSON without binary extraction. Takes precedence over `--dump` |
| `--no-dump-pe` | Suppress embedded PE extraction during binary export |

## Read the results

1. Separate `SUMMARY`, `ERROR` and `COVERAGE_GAP` records from artifact rows. Check build and architecture against the [matrix](LIMITATIONS.md). A successful process exit can coexist with partial coverage.
2. Identify each fiber by process and evidence ID. Inspect `Discovery`, `DiscoveryConfidence`, `State` and TEB association. A pointer-graph or deep candidate can be stale. Keep discovery confidence distinct from the heuristic score.
3. Compare `ContextIP` with `TargetAddr` and `TargetSource`. The selected lead may come from a stack or slot. A trap IP, saved continuation and inferred initialized stack top have different meanings. A missing IP must stay unknown. Check `StackBase`, `StackLimit`, `TargetProtection`, `ScopeLimits`, `Notes` and `Analysis` in verbose mode.
4. Check `FlsStatus` and `FlsIndices` against the separate 27-column FlsScan output. Read `RegistrationStatus`, `SlotCountStatus`, `ProtectionStatus` and `AnalysisStatus` independently. `ObservedNonzeroSlots` counts readable nonzero values for that index. A partial count can omit values or include observations unrelated to the workload. It cannot prove callback execution.
5. Compare the per-slot records in `fiberscan_all_fibers.json`. Each `fls_slot_observations` entry retains the context, slot index, raw value, pointer interpretation and associated callback when available. Scalar values can be legitimate. Never zip the older index and pointer lists together. Check `fls_value_source`, `fls_context_status`, `fls_data_offset` and `fls_offset_basis` before relying on a saved association.

### Resolving conflicting references

For a thread conflict, inspect `thread_references` in the manifest. Each claim retains its TID, TEB, available stack bounds, FLS pointer and captured registers. A25 leaves the selected TID blank and withholds the current stack and live target. A saved register still describes the stored context. The current thread view cannot settle that conflict.

Use `reference_sources` to trace a pointer to a parent's fiber data, an FLS index and context, or a stack address. The list preserves up to 32 observed references per candidate. Check `references_omitted` and the scan budgets. The parent address records the discovery edge. Neither that edge nor a shared pointer proves ownership.

Group observations by `fls_group_id` inside the same acquisition and process view. A value of `single_reference` under `fls_ownership` means one observed candidate referenced that context within the search limits. A value of `shared` withholds slot-derived scores for the group. Check `fls_reference_count` before treating two rows as separate observations. A `member` result describes the linked list only.

A completed analysis can still report `allocation_liveness_unknown`. Consult `ScopeLimits`, discovery confidence, status and score separately. The nullable legacy field `possibly_freed` remains unknown without independent allocation evidence. An empty, fully read callback table reports complete registration coverage and a slot count status of `not_applicable`. An unresolved process view reports unknown architecture.

### Reading an FLS tail mismatch

FlsScan 1.7.0 retains the five list diagnostics introduced in 1.6.0. Read the following fields together with the process, architecture and slot index.

| Column | Meaning |
| --- | --- |
| RingStatus | How the forward walk stopped. Only `closed` establishes a return to the same head and a consistent tail |
| RingNodesWalked | Number of accepted forward nodes in this view, including any retained partial prefix |
| HeadBlinkPosition | One-based position of the node named by the head’s backward link, when observed |
| NonzeroThroughBlink | Observed nonzero values up to and including that node |
| NonzeroAfterBlink | Observed nonzero values after that node and before the forward return to the head |

The last two fields appear only for an earlier observed tail on a forward return to the head. A read failure affecting that index or conflicting storage suppresses the split. A null or dash means unavailable. A numeric zero means the corresponding part was inspected and no nonzero value was counted there. Where present, both values sum to `ObservedNonzeroSlots`. The overall count remains partial. Neither side can be assigned to a particular thread, fiber or moment from list position alone.

### Interpretation details

| Field or flag | Interpretation |
| --- | --- |
| `FlsStatus` | Location and layout resolution. RESOLVED can coexist with incomplete registration reads |
| `FlsRegistration` | Whether the callback table is complete, partial or unavailable |
| `FlsSlots` | Complete, partial, unavailable or known_null. A dash under FlsIndices alone is insufficient |
| `FlsAssociation` | Slot-derived scoring requires membership and a process-wide reference review without a competing reference. Other states include outside_ring, overlap, duplicate_nodes, ring_incomplete, ring_check_limited, ranges_unverified, no_context and unavailable |
| `FLS_CALLBACK_PRIVATE_NONEXEC_NX` | A private, initially non-executable callback mapping with an observed NX leaf. Visible for review even at zero points |
| `EntropyWindow` | Recovered half-open sample interval and target containment. A short read missing the target cannot support a target entropy assessment |
| `STACK_EVIDENCE_TRUNCATED` | Check the manifest dictionaries stack_hits, stack_records_omitted and stack_addresses_omitted by observation type |

When the active TEB has a known null slot pointer, its saved fiber field cannot seed process-wide context discovery. The manifest records `fls_seed_source` if the fiber stage tries a seed. Slot records may retain table lookups for unverified contexts. Establish association status before attributing them to a fiber. A raw value can be a scalar.

`MAPPED_NONIMAGE_EXEC_FLS_CALLBACK` and `MAPPED_NONIMAGE_EXEC_TARGET` distinguish executable non-image mappings from private execution. A mapped data file may have a name. The mapping distinction alone contributes zero points.

A registered address outside a complete VAD map is flagged for follow-up. Missing VAD data is a different condition. Protection can be initial-only, leaf-only, both, unavailable, unknown or unmapped. Module membership does not authenticate executable bytes.

## Triage policy

The highest weight in each correlated family contributes. See `SCORING` and `_SCORE_FAMILIES` for exact flag weights. These are ordinal priorities.

| Family | Examples and maximum contribution |
| --- | --- |
| Execution | Anonymous executable target, executable callback or protection discrepancy up to 20. Non-executable PE section 15 |
| Image | PE evidence up to 20, missing loader entry or header pattern 5 |
| Structure | Invalid stack bounds 15, TEB mismatch 10 |
| YARA | Low 0, medium 10, high 15. Shipped rules reach medium. Custom rules always contribute 0 |

Positive scores below 20 remain visible. Review begins at 20, suspicious at 30. The high-severity floors are 50 for fibers and 35 for callbacks. FlsScan currently draws only from execution and YARA, so the shipped maximum is 30. Its high band is reserved. Adding an unrelated valid custom rule preserves the built-in weight. A custom match alone cannot trigger a dump. Check source loading, truncation and failure metadata. YARA bytes reflect work per source and may include the same memory twice.

Both summaries report `yara_backend`, `yara_custom` and `yara_source_bytes_scanned`. A rejected source marks the summary partial even if zero callbacks qualified. FlsScan counts eligible and out-of-scope callback rows. FiberScan counts eligible windows and skipped images. A missing counter may mean the corresponding path did not run.

A suspicious row may also be partial. Conversely, a zero score can reflect missing evidence. Check independent module, stack and acquisition evidence before escalating a finding.

## Budgets and exports

By default, `--deep` visits private VADs containing current or referenced fiber addresses first, if the address lies within the capped prefix. Other eligible ranges retain their relative order. With no prior discoveries, the original order applies. The summary gives the number of prioritized regions in `deep_seed_vads_prioritized`. This is a scheduling count. Earlier ranges may still consume the available bytes. Compare `deep_headers_probed` (structural checks) with `deep_candidate_attempts` (additional read attempts). A cached header may require no additional read.

FLS summary counters distinguish `fls_ring_closed` from invalid or unreadable heads, invalid links, unreadable nodes, cycles, backlink or tail mismatches and the hop limit. `fls_ring_nodes_walked` counts nodes across walks, including partial prefixes. A matching callback address cannot resolve a broken link or prove that cleanup occurred.

```powershell
vol -p . -f memory.raw fibers.plugin.FiberScan --pid 4242 --all --deep --deep-small-first --deep-max-bytes 8388608 --deep-max-vad-bytes 4194304 --deep-max-read-bytes 262144 --deep-max-read-attempts 4096
```

Inspect the following counters. Missing keys can mean a path never ran.

| Summary fields | Meaning |
| --- | --- |
| `deep_bytes_requested`, `deep_bytes_examined`, `deep_bytes_unscanned` | Planned bounded spans, virtual traversal and ranges omitted within the observed scope |
| `deep_bytes_read`, `deep_bytes_missing` | Readable traversal bytes and examined gaps. Missing pages do not become zero evidence |
| `deep_io_bytes`, `deep_read_attempts` | Combined fresh reads and calls for deep traversal and candidate validation. Excludes enumeration, annotation, YARA and export |
| `deep_candidate_bytes`, `deep_candidate_attempts`, `deep_candidate_reused_bytes` | Candidate share of fresh I/O and separately reported reuse of buffered bytes |
| `deep_optional_fields_skipped`, `stack_unscanned_bytes`, `stack_missing_bytes` | Deferred optional reads, unexamined stack suffixes and missing stack data |

Stack analysis retains up to 16 distinct addresses per category list and 48 detailed slot records. The two counts do not share a denominator. `stack_qualifying_slots` equals retained plus omitted records. Repeated pointers are distinct slot observations. When SP is unknown, the fallback window also accounts for the excluded prefix of committed bounds. An unexamined prefix is separate from missing pages within the window.

A targeted `--pid` scan reports `teb_read_x64` or `teb_read_x86` and can retain up to 128 thread-specific negative observations. These record the clear fiber flag, process ID, thread ID and view needed by the controlled comparison. A target without a readable user TEB marks the summary partial.

Other caps still apply. The standalone seed search considers up to four unique FLS seeds and 256 live user-thread attempts per view. The stack analysis window is 64 KiB. Traversal budgets cannot establish whole-process coverage.

For binary extraction use a separate destination for each run. FiberScan can export eligible stacks, target regions and embedded images. FlsScan can export eligible callback regions. Empty output can be expected for benign data. Check dump errors, omitted records, `scan_overview`, `coverage_gaps` and the scan summary in the master manifest where available. The `suspicious_fibers` array is a subset of `fibers`. Do not count it twice. The plugin does not verify acquisition hashes. Keep exported bytes and address metadata private and never execute recovered code.
