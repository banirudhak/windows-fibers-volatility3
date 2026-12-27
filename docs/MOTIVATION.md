# Why examine fibers and FLS together?

A thread list can leave an investigator with a practical question. When a thread switches stacks, what evidence remains of the work it suspended? A Windows process can retain several user-mode execution contexts for a single thread. A saved stack and instruction pointer can survive long after the thread has switched to another fiber.

[Microsoft’s fiber documentation](https://learn.microsoft.com/en-us/windows/win32/procthread/fibers) explains two important qualifications. With synchronization, one thread can schedule a fiber created by another. An application can also use Fiber Local Storage (FLS) without switching fibers. A current thread reference therefore says little about ownership over time, and a callback registration alone cannot establish that a switch occurred.

## Prior work and contribution

Daniel Jary’s [Black Hat USA 2023 presentation, *From Dead Data to Digestion*](https://i.blackhat.com/BH-US-23/Presentations/US-23-Jary-From-Dead-Data-to-Digestion.pdf#page=19) describes how to relate dormant fiber objects, thread identifiers, FLS slots and callbacks. Slides 19–26 present the analysis and **Weetabix**, a C++ proof of concept that examines running threads and exports enriched observations as newline-delimited JSON. This comparison describes the published method. No comparative accuracy or speed test against Weetabix was performed.

**FiberScan and FlsScan bring this line of inquiry to an acquired Windows memory image in Volatility 3.** Missing pages, incomplete lists and stale allocations affect which conclusions survive examination. The two commands let the examiner check three questions separately.

| Question | Evidence to examine |
| --- | --- |
| Where did a candidate come from? | FiberScan distinguishes a Thread Environment Block (TEB) reference, a pointer from another candidate and a bounded search of private memory. |
| What value did a particular slot contain? | The FiberScan manifest preserves the context address, slot index, raw value and available callback address. A raw value may be a scalar. |
| How much of the process-wide count can I trust? | FlsScan reports registration status, list termination, the observed tail position and per-index count status. A readable registration can survive an incomplete count. |

Both commands share layout assumptions and parsing code. Agreement between them is a consistency check. Independent ground truth comes from the controlled program’s own records.

## One investigative workflow

The [A24 experiments](VALIDATION.md) illustrate why these distinctions matter. The demo maintained eight live fibers on one thread. The positive run recovered one address from the TEB, one through a pointer and six through the bounded search. Neither deleted control address appeared. Only the demo log established which three fibers had never run.

Two captures yielded the same number of expected fiber addresses. In one, the FLS list closed consistently and all twelve expected slot values matched their fiber and index. In the other, the forward links led past the node that the list head identified as its tail. Three additional nonzero observations changed the totals from **5, 5, 2** to **6, 6, 3**. FlsScan retained the extra observations and marked the counts partial. The examiner can explain the discrepancy without assigning those values to a particular fiber or guessing why the links disagree.

## Where these commands fit

In the [Volatility 3 version 2.28.2](https://pypi.org/project/volatility3/2.28.2/) workflow, start with the process and its address space.

| Volatility command | Question answered | What to examine next |
| --- | --- | --- |
| `windows.pslist.PsList` | Which processes are listed? | Select a PID and verify the process identity. |
| `windows.threads.Threads` | Which thread objects are available? | Compare the current TEB reference with the candidates in FiberScan. |
| `windows.vadinfo.VadInfo` | Which mapped ranges contain the relevant addresses? | Compare initial protection, the observed page-table entry, callback registration and slot association. |

For example, a registered callback may point into a private read/write region with the no-execute bit set in its leaf page-table entry. The examiner can review that registration even when an apparent slot belongs to a context outside the observed FLS list. The registration and the proposed link to a particular fiber require different evidence.

## Contest case

Evaluate **FiberScan and FlsScan together as one entry**. Their practical contribution is the ability to trace a finding back to the observations that support it and to show where the evidence runs out. A reviewer can follow the [investigator guide](USAGE.md), inspect the [recorded A24 measurements](../evidence/A24.json) and repeat the [controlled workload](../demo/README.md) with its own live addresses, deleted controls and per-index expectations. The [support matrix](LIMITATIONS.md) identifies the exact build and architecture limits of that demonstration.
