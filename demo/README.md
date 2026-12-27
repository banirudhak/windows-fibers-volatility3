# Reproduce the benign Windows experiment

Use a disposable x64 Windows VM and nonpersonal local account. The paired experiment used build 26300. Keep the VM isolated and record the exact OS, compiler, acquisition tool, commands and timestamps. A disposable VM can still expose sensitive information.

## Generate independent ground truth

From this directory on Windows, build with x64 MinGW GCC. Record the executable hash.

```powershell
gcc -std=c11 -O0 -Wall -Wextra -Werror fiber_contest_demo.c -o fiber_contest_demo.exe
Get-FileHash -Algorithm SHA256 fiber_contest_demo.exe
.\fiber_contest_demo.exe ground_truth.json
```

Wait for READY, preserve the JSON and leave the process paused until acquisition completes. Pressing Enter releases the workload. Use a separate run, output directory and image for the control.

```powershell
.\fiber_contest_demo.exe control.json --control
```

| Ground truth | Workload | Control |
| --- | ---: | ---: |
| Current, suspended, never-run fibers | 1, 4, 3 | 0, 0, 0 |
| Deleted addresses for comparison | 2 | 0 |
| Harness callbacks | 3 | 0 |
| Nonzero harness slots | 12, distributed 5, 5, 2 | 0 |

The control checks that the current thread is not already a fiber and creates no harness fibers or callbacks. Runtime callbacks may still exist. The workload records addresses, run counts, slot indices, value addresses and markers. Compare `worker_address` and `unused_worker_address` to any claimed application entry point. A runtime stub or saved continuation can legitimately differ. The [paired run](../docs/VALIDATION.md) captured the control first and the eight-fiber workload second. Both strict comparisons passed. Each had its own image and truth file.

## Preserve the capture

Acquire system memory with a trusted tool under the applicable authorization. Record the tool version, exit status, byte count and SHA-256. Investigate nonzero exits. Compare the hash after transfer. Keep the original unchanged and restrict access to memory, JSON and derived artifacts. Never add the image to the repository.

## Run the scanners

Use the [installation instructions](../docs/USAGE.md). Run the example from the folder containing `fibers/`. Keep each authorized image and truth file in its own private directory outside the project. At the prompt, supply the directory containing `memory.raw` and `ground_truth.json` for that run. If the control file is named `control.json`, the example uses it when `ground_truth.json` is absent. Use one truth file per directory. Run the following block in Python. It saves standard output and diagnostics separately to avoid PowerShell encoding differences.

```python
import json
import subprocess
from pathlib import Path
from fibers.test_fibers import compare_capture

case = Path(input("Private case directory: ").strip().strip('"')).resolve(strict=True)
paths = [case / n for n in ("ground_truth.json", "control.json") if (case / n).is_file()]
if len(paths) != 1:
    raise ValueError("Expected exactly one truth file for this image")
truth = json.loads(paths[0].read_text(encoding="utf-8-sig"))
image = (case / "memory.raw").resolve(strict=True)
out = case.parent / f"run-{truth['pid']}"
out.mkdir(exist_ok=False)

def scan(name, *options):
    args = ["vol", "-q", "-p", ".", "-f", str(image), "-o", str(out), "-r", "json",
            "fibers.plugin." + name, "--pid", str(truth["pid"]), "--all", *options]
    result = subprocess.run(args, capture_output=True, check=False)
    (out / (name + ".json")).write_bytes(result.stdout)
    (out / (name + ".log")).write_bytes(result.stderr)
    result.check_returncode()
    return json.loads(result.stdout)

fibers = scan("FiberScan", "--deep", "--verbose", "--manifest-only")
callbacks = scan("FlsScan")
manifest = (json.loads((out / "fiberscan_all_fibers.json").read_bytes())
            if truth["mode"] == "fibers" else None)
comparison = compare_capture(truth, fibers, callbacks, manifest)
(out / "comparison.json").write_text(json.dumps(comparison, indent=2), encoding="utf-8")
print(comparison)
```

The snippet creates a new output directory next to the case directory. If two acquisitions reuse a PID, give each case a separate parent directory. Choose a private parent directory. For saved output, use the command for the corresponding experiment. Replace the illustrative process IDs and paths. Keep each truth file with its own image. The control requires no fiber manifest.

```powershell
python -m fibers.test_fibers --compare ground_truth.json run-4242/FiberScan.json run-4242/FlsScan.json --manifest run-4242/fiberscan_all_fibers.json
python -m fibers.test_fibers --compare control.json run-5252/FiberScan.json run-5252/FlsScan.json
```

A new positive run requires a master manifest. The helper checks the single process, view, address set, active thread, candidate classifications, deleted controls and callback registration and count by index. It matches evidence IDs and checks the raw value and callback address for every populated harness index on every fiber. Ambiguous or incomplete observations fail comparison. Unrelated runtime indices remain separate. A successful comparison does not evaluate marker contents or independently infer execution history.

The control requires a readable user TEB with a clear fiber flag for the exact PID, TID and view, zero recovered fibers and confirmation of the selected callback process. Inspect the logs and coverage flags even after a successful comparison. Missing proof or a coverage gap must be investigated. The result covers the observed thread only.

For the original paired run, compare the results with the [A24 summary](../evidence/A24.json). The positive sample corresponds to the `fibers` section. A separate control image is required for `control`. Use the [sample instructions](../docs/VALIDATION.md#replay-the-positive-sample) to replay the supplied case.
