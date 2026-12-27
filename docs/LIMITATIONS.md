# Windows feature matrix and interpretation limits

**Targeted** means the scanner may attempt a layout on that kernel build. **Provisional** means the layout still needs independent confirmation. The table describes the A25 implementation in [core.py](../fibers/core.py). The [paired A25 replay](VALIDATION.md#a25-paired-replay) used the same two images as A24 on one native x64 Windows 11 build.

| Kernel build | Ordinary fiber discovery | FLS callback layout | Evidence and limits |
| --- | --- | --- | --- |
| 10240, 10586, 14393, 15063, 16299, 17134 | Targeted | Provisional legacy Process Environment Block (PEB) layout, one pointer per entry | No retained controlled image validation. Confirm indices independently. |
| 17763 | Targeted | Legacy PEB, two-pointer stride with high index for x64 and WOW64. Native x86 provisional | Earlier layout observations and A20 command runs. No measured recall. |
| 18362, 18363, 19041, 19042, 19043, 19044, 19045, 20348 | Targeted | Modern callback table unsupported | No fallback to legacy PEB fields. |
| 22000 | Targeted | Modern 64-bit view with structural checks | Historical A20 command run. Higher chunks tested synthetically. |
| 22621, 22631, 25398, 26100, 26200 | Targeted | Modern callback table unsupported | Fiber layout still needs independent image validation. |
| 26300 | Targeted, with a special check for initialized contexts on native x64 | Modern 64-bit view, first chunk only, highest index at most 6 | A24 and A25 observed the clear TEB fiber flag and matched 8/8 live addresses and 12/12 raw slot values. All eight positive rows were partial. An earlier capture had incomplete slot counts. |
| 28000 | Targeted | Modern callback table unsupported | No controlled image evidence. |
| Other detected builds from 10240 onward | Untargeted | No supported layout | Expect a coverage gap. |
| Earlier than 10240 or undetected | Analysis refused | Analysis refused | The historical Windows 7 check exercised refusal behavior. |

## Architecture and layout boundaries

Use the kernel build, architecture and process view recorded for the image. Microsoft [warns that the TEB layout can change](https://learn.microsoft.com/en-us/windows/win32/api/winternl/ns-winternl-teb). The interface accepts Intel32 and Intel64 kernels. A readable 64-bit view of a WOW64 process gives no assurance about its 32-bit view. Modern 32-bit callback parsing is disabled. ARM64 is outside the tested and supported scope.

On build 26300 a highest FLS index of **7** is enough to reject the modern callback table, even if the analyst wants only index 4. The same applies to an additional chunk. The limit belongs to this reader. It says nothing about the number of slots Windows permits. An unsupported layout leaves the registration count unknown.

The native x64 check for an initialized context on 26300 examines the saved RAX, RCX and RDX fields, stack bounds and the apparent runtime startup path. A zero saved instruction pointer alone is insufficient. A plausible startup path cannot establish the application's entry point or whether the fiber ran. The [controlled program](../demo/fiber_contest_demo.c) records its own routine addresses for separate comparison.

| Diagnostic | Interpretation |
| --- | --- |
| `FLS_LAYOUT_UNSUPPORTED` | This build or pointer width has no enabled parser for the proposed layout. |
| `FLS_HIGH_INDEX_UNSUPPORTED`, `FLS_EXTRA_CHUNK_UNSUPPORTED` | The proposed 26300 table exceeds the supported range. |
| `FLS_NO_SEED_OBSERVED`, `FLS_SEED_SEARCH_INCOMPLETE` | No usable starting context was found, or the search was incomplete. |
| `FLS_RING_HEAD_UNRESOLVED` | The search did not establish the list head. |
| `FLS_LAYOUT_UNREADABLE_OR_INCONSISTENT` | The candidate failed structural or readability checks. This can occur before the high-index check. |

## What a snapshot can establish

| Observation | Remaining uncertainty |
| --- | --- |
| Current TEB reference or plausible saved structure | Lifetime, prior scheduling, exclusive ownership, deleted or reused addresses and missed candidates |
| Trap instruction pointer, saved continuation or stack lead | Past execution and the original application entry point |
| Callback registration and readable nonzero values | Slot integrity, callback invocation and the number of live fibers |
| Initial memory-region protection and leaf page-table state | Historical transitions, parent permissions and effective access. The production decoder reports executable indication, NX or unknown. |
| Loader and executable image metadata | Authenticity of the image and integrity of its bytes |
| Weighted indicators | Malware probability, sensitivity, specificity and a clean-system conclusion |

Compare process identity, architecture, acquisition and evidence identifiers before joining rows. PID and creation time help distinguish process instances. A fallback object address can leave multiple records for the same process. Evidence IDs are local to the acquisition.

## FLS membership and scope

[Windows assigns each fiber a slot for each FLS index](https://learn.microsoft.com/en-us/windows/win32/api/fibersapi/nf-fibersapi-flssetvalue). Two candidate records pointing to the same context and index may describe a single observation. Count it once when assessing corroboration. Even a closed list cannot prove that a candidate still owns that storage. Distinct contexts may legitimately store identical raw values.

Slot association checks inspect membership and overlapping storage. Missing pages, duplicate nodes, overlapping ranges or an incomplete list can leave the association unresolved. The initial thread search considers up to four distinct starting contexts and attempts up to 256 live user threads per view. The list walk has a separate 4,096-hop limit. The slot cache holds up to 1,024 contexts. Association checks can read other contexts during annotation, outside the deep-discovery byte budget.

A control with a confirmed clear fiber flag establishes one observation on the recorded thread. FLS can still be in use. A positive slot comparison checks raw values and their recorded relationships. It cannot authenticate code, prove execution or verify the contents at the stored addresses.

## Release risks

The paired corpus covers one benign harness on one build. Performance on full images, native x86 precision, broad WOW64 recovery and application-independent error rates remain unmeasured. A useful next experiment would repeat synchronized switches on several threads, include an application that uses FLS without switching fibers and record per-view results on a second build.

WinPmem returned exit code 1 on both A24 captures. The demo returned 0. Keep those outcomes separate. Matching hashes establish agreement with the recorded bytes. They cannot establish that every page was captured at the same instant or explain an inconsistent list. [Vömel and Freiling (2012)](https://doi.org/10.1016/j.diin.2012.04.005) distinguish correctness, atomicity and integrity in memory acquisition. Preserve the originals, keep raw memory out of the repository and review privacy and authorization before sharing any sample.
