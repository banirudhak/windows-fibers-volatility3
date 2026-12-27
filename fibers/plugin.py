"""Expose FiberScan and FlsScan through Volatility's TreeGrid interface.

FiberScan follows the current thread association and looks for additional
candidate contexts. FlsScan examines process-wide cleanup registrations and
counts the nonzero slot values it can read. A registration alone cannot tell
us whether the callback ran.

The scanners in core.py own the evidence and scoring decisions. This module
parses options, manages export lifetime and maps observations to columns.

Searches are bounded. Missing pages and search limits can hide evidence.
A score ranks leads for review. It cannot establish malicious intent,
execution history or the integrity of the mapped image.
"""

import logging
from typing import Any

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows import pslist, psscan, vadinfo

from .core import (
    ENTROPY_SAMPLE_BYTES,
    ENTROPY_THRESHOLD,
    FIBER_PLUGIN_VERSION,
    FLS_PLUGIN_VERSION,
    FRAMEWORK_MIN_VERSION,
    MIN_ENTROPY_SAMPLE,
    FiberDumper,
    FiberResult,
    FiberScanner,
    FlsCallbackResult,
    FlsScanner,
    HeuristicEngine,
    YaraScanner,
    _validated_pids,
)

vollog = logging.getLogger(__name__)

_MAX_SAMPLE = 1 << 20
_META_VERDICTS = frozenset({"SUMMARY", "ERROR"})


def _plugin_dependency(name: str, plugin_cls: Any, version: tuple) -> Any:
    return requirements.VersionRequirement(name=name, component=plugin_cls, version=version)


def _parse_entropy_threshold(raw: Any) -> float:
    if raw is None:
        return ENTROPY_THRESHOLD
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        vollog.warning("--entropy-threshold %r is not a number; using %s", raw, ENTROPY_THRESHOLD)
        return ENTROPY_THRESHOLD
    if not 0.0 <= value <= 8.0:
        vollog.warning(
            "--entropy-threshold %s is outside [0, 8]; using %s", value, ENTROPY_THRESHOLD
        )
        return ENTROPY_THRESHOLD
    return value


def _parse_sample_size(raw: Any) -> int:
    if raw is None:
        return ENTROPY_SAMPLE_BYTES
    try:
        value = int(raw)
    except (TypeError, ValueError, OverflowError):
        value = -1
    if not MIN_ENTROPY_SAMPLE <= value <= _MAX_SAMPLE:
        vollog.warning(
            "--sample-size %r is outside [%s, %s]; using %s",
            raw,
            MIN_ENTROPY_SAMPLE,
            _MAX_SAMPLE,
            ENTROPY_SAMPLE_BYTES,
        )
        return ENTROPY_SAMPLE_BYTES
    return value


# Both scanners report the bytes actually sampled. The right endpoint is exclusive.
def _sample_description(row):
    if not row.entropy_sample_va:
        return "-"
    first = row.entropy_sample_va
    last = first + row.entropy_sample_size
    included = "yes" if row.entropy_contains_target else "no"
    return f"[{first:#x},{last:#x}) contains_target={included}"


class FiberScan(interfaces.plugins.PluginInterface):
    """Enumerate Windows fibers and triage anonymous execution candidates, permission discrepancies, and FLS evidence."""

    _required_framework_version = FRAMEWORK_MIN_VERSION
    _version = FIBER_PLUGIN_VERSION

    @classmethod
    def get_requirements(cls) -> list[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            _plugin_dependency("pslist", pslist.PsList, (3, 0, 0)),
            _plugin_dependency("psscan_plugin", psscan.PsScan, (2, 0, 0)),
            _plugin_dependency("vadinfo", vadinfo.VadInfo, (2, 0, 0)),
            requirements.ListRequirement(
                name="pid",
                min_elements=1,
                element_type=int,
                description="One or more process IDs. Omit this option to include all processes",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="psscan",
                description="Enumerate processes with psscan instead of pslist (finds unlinked processes)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Include complete zero-score rows (positive scores and coverage failures are always shown)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="verbose",
                description="Include context, stack bounds, FLS associations and coverage details",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="deep",
                description="Search private memory for fiber candidates, prioritizing regions with known fiber addresses (heuristic)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="deep-spread",
                description="With --deep, defer sparse tails to give other private ranges a turn (bounded default order only)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="deep-small-first",
                description="Use smallest private regions first instead of fiber-address priority within the same limits",
                default=False,
                optional=True,
            ),
            requirements.IntRequirement(
                name="deep-max-read-bytes",
                description="Maximum fresh readable deep-scan bytes per process (0 = disabled; traversal limit still applies)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="deep-max-read-attempts",
                description="Maximum deep scanner read calls per process (0 = disabled; excludes annotation reads)",
                default=0,
                optional=True,
            ),
            requirements.IntRequirement(
                name="deep-max-vad-bytes",
                description="Maximum traversal bytes per private VAD (0 = default 64 MiB)",
                default=64 * 1024 * 1024,
                optional=True,
            ),
            requirements.IntRequirement(
                name="deep-max-bytes",
                description="Maximum virtual-address bytes examined per process by --deep (0 = no byte limit; other safety limits apply)",
                default=64 * 1024 * 1024,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Write stacks, target regions, embedded PEs, and JSON manifests for suspicious fibers (use -o)",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="manifest-only",
                description="Write the full JSON manifest without binary exports, even if --dump is set",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="no-dump-pe",
                description="Do not write embedded PE images when --dump is enabled",
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="yara-file",
                description="Path to an external YARA rules file compiled alongside built-in rules",
                default=None,
                optional=True,
            ),
            requirements.StringRequirement(
                name="entropy-threshold",
                description=f"Shannon entropy threshold in [0, 8] for target code regions (default {ENTROPY_THRESHOLD})",
                default=str(ENTROPY_THRESHOLD),
                optional=True,
            ),
            requirements.IntRequirement(
                name="sample-size",
                description=f"Bytes sampled for entropy, {MIN_ENTROPY_SAMPLE}-{_MAX_SAMPLE} (default {ENTROPY_SAMPLE_BYTES})",
                default=ENTROPY_SAMPLE_BYTES,
                optional=True,
            ),
        ]

    def _generator(
        self,
        scanner: FiberScanner,
        dumper: FiberDumper | None,
        verbose: bool,
    ):
        formatter = self._format_verbose_row if verbose else self._format_compact_row
        try:
            for result in scanner.scan():
                # Wait for the last row so the manifest includes the final coverage counts.
                if result.verdict == "SUMMARY" and dumper is not None:
                    manifest_path = dumper.finalize(summary_row=result)
                    if manifest_path and manifest_path not in result.dump_paths:
                        result.dump_paths.append(manifest_path)
                    if not manifest_path:
                        result.flags.append("MASTER_MANIFEST_WRITE_FAILED")
                        if result.analysis_status == "complete":
                            result.analysis_status = "partial"
                yield 0, formatter(result)
        finally:
            # TreeGrid consumers can stop early, before the scanner yields its summary.
            if dumper is not None:
                dumper.close()

    def run(self) -> interfaces.renderers.TreeGrid:
        _validated_pids(self.config.get("pid"))
        kernel_name = str(self.config["kernel"])
        threshold = _parse_entropy_threshold(self.config.get("entropy-threshold", None))
        sample = _parse_sample_size(self.config.get("sample-size", None))
        yara_file = self.config.get("yara-file", None)
        yara_scanner = YaraScanner(str(yara_file) if yara_file else None)

        engine = HeuristicEngine(
            self.context, kernel_name, threshold, sample, yara_scanner=yara_scanner
        )

        dumper: FiberDumper | None = None
        # If both switches are present, metadata-only mode wins. No memory bytes are exported.
        manifest_only = bool(self.config.get("manifest-only", False))
        if self.config.get("dump", False) or manifest_only:
            dumper = FiberDumper(
                self.open,
                not bool(self.config.get("no-dump-pe", False)),
                config={
                    r.name: self.config.get(r.name, r.default)
                    for r in self.get_requirements()
                    if isinstance(
                        r,
                        (
                            interfaces.configuration.SimpleTypeRequirement,
                            requirements.ListRequirement,
                        ),
                    )
                },
                yara_metadata=yara_scanner.metadata,
                plugin_version=".".join(str(x) for x in self._version),
                dump_binaries=not manifest_only,
            )

        scanner = FiberScanner(self.context, self.config, kernel_name, engine, dumper)
        verbose = bool(self.config.get("verbose", False))
        columns = self._verbose_columns() if verbose else self._compact_columns()
        return renderers.TreeGrid(
            columns=columns,
            generator=self._generator(scanner, dumper, verbose),
        )

    @staticmethod
    def _compact_columns() -> list[tuple[str, Any]]:
        return [
            ("PID", int),
            ("Process", str),
            ("TID", int),
            ("State", str),
            ("Arch", str),
            ("Severity", str),
            ("Score", int),
            ("FiberAddr", format_hints.Hex),
            ("TargetAddr", format_hints.Hex),
            ("Flags", str),
            ("Verdict", str),
            ("DumpFiles", str),
            ("TargetSource", str),
            ("ContextIP", format_hints.Hex),
            ("EvidenceID", str),
            ("Analysis", str),
            ("DiscoveryConfidence", str),
        ]

    @staticmethod
    def _verbose_columns() -> list[tuple[str, Any]]:
        return [
            ("PID", int),
            ("Process", str),
            ("TID", int),
            ("State", str),
            ("Arch", str),
            ("Severity", str),
            ("Score", int),
            ("FiberAddr", format_hints.Hex),
            ("TargetAddr", format_hints.Hex),
            ("TargetSource", str),
            ("Module", str),
            ("Entropy", float),
            ("Flags", str),
            ("Discovery", str),
            ("DiscoveryConfidence", str),
            ("Context", str),
            ("Analysis", str),
            ("Notes", str),
            ("TEBAddr", format_hints.Hex),
            ("Verdict", str),
            ("DumpFiles", str),
            ("ContextIP", format_hints.Hex),
            ("EvidenceID", str),
            ("StackBase", format_hints.Hex),
            ("StackLimit", format_hints.Hex),
            ("FlsStatus", str),
            ("FlsIndices", str),
            ("ScopeLimits", str),
            ("TargetProtection", str),
            ("FlsRegistration", str),
            ("FlsSlots", str),
            ("FlsAssociation", str),
            ("EntropyWindow", str),
        ]

    @staticmethod
    def _state_label(r: FiberResult) -> str:
        # Only a current thread association warrants an active label. A saved context
        # cannot distinguish a suspended fiber from one that has never run.
        if r.verdict == "COVERAGE_GAP":
            return "-"
        if r.association_status == "ambiguous":
            return "Ambiguous(TEB)"
        if r.is_active:
            return "Active"
        if r.discovery_source == "pointer_graph":
            return "Candidate(Reference)"
        return "Candidate(Deep)"

    @classmethod
    def _format_compact_row(cls, r: FiberResult) -> tuple:
        na = renderers.NotApplicableValue
        # A summary has no PID or address. Zeroes here would look like real observations.
        if r.verdict in _META_VERDICTS:
            return (
                na(),
                r.proc_name,
                na(),
                "-",
                "-",
                r.severity,
                na(),
                na(),
                na(),
                ", ".join(r.flags),
                r.verdict,
                "; ".join(r.dump_paths),
                "-",
                na(),
                "-",
                r.analysis_status,
                "-",
            )
        return (
            r.pid,
            r.proc_name,
            r.tid if r.tid else na(),
            cls._state_label(r),
            "unknown" if r.is_32bit is None else ("x86" if r.is_32bit else "x64"),
            r.severity,
            r.score,
            format_hints.Hex(r.fiber_addr) if r.fiber_addr else na(),
            format_hints.Hex(r.target_addr) if r.target_addr else renderers.NotAvailableValue(),
            ", ".join(r.flags),
            r.verdict,
            "; ".join(r.dump_paths),
            r.target_source or "-",
            format_hints.Hex(r.entry_ip) if r.entry_ip else renderers.NotAvailableValue(),
            r.evidence_id or "-",
            r.analysis_status,
            r.discovery_confidence or "-",
        )

    @classmethod
    def _format_verbose_row(cls, r: FiberResult) -> tuple:
        # Keep the saved instruction pointer separate from the target selected for triage.
        na = renderers.NotApplicableValue
        if r.verdict in _META_VERDICTS:
            return (
                na(),
                r.proc_name,
                na(),
                "-",
                "-",
                r.severity,
                na(),
                na(),
                na(),
                "-",
                "-",
                na(),
                ", ".join(r.flags),
                "-",
                "-",
                "-",
                r.analysis_status,
                "; ".join(r.analysis_notes),
                na(),
                r.verdict,
                "; ".join(r.dump_paths),
                na(),
                "-",
                na(),
                na(),
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
            )
        return (
            r.pid,
            r.proc_name,
            r.tid if r.tid else na(),
            cls._state_label(r),
            "unknown" if r.is_32bit is None else ("x86" if r.is_32bit else "x64"),
            r.severity,
            r.score,
            format_hints.Hex(r.fiber_addr) if r.fiber_addr else na(),
            format_hints.Hex(r.target_addr) if r.target_addr else renderers.NotAvailableValue(),
            r.target_source,
            r.module_name,
            round(r.entropy, 2) if r.entropy_known else renderers.NotAvailableValue(),
            ", ".join(r.flags),
            r.discovery_source,
            r.discovery_confidence,
            r.context_source,
            r.analysis_status,
            "; ".join(r.analysis_notes),
            format_hints.Hex(r.teb_addr) if r.teb_addr else na(),
            r.verdict,
            "; ".join(r.dump_paths),
            format_hints.Hex(r.entry_ip) if r.entry_ip else renderers.NotAvailableValue(),
            r.evidence_id or "-",
            format_hints.Hex(r.effective_stack_base) if r.effective_stack_base else na(),
            format_hints.Hex(r.effective_stack_limit) if r.effective_stack_limit else na(),
            r.fls_context_status or "-",
            ",".join(map(str, r.fls_slot_indices)) or "-",
            ",".join(r.scope_limits) or "-",
            r.exec_vad_desc or "-",
            r.fls_registration_status,
            r.fls_slot_status,
            r.fls_association,
            _sample_description(r),
        )


class AKBFiberScan(FiberScan):
    """Backward-compatible alias for FiberScan."""


class FlsScan(interfaces.plugins.PluginInterface):
    """Audit Windows FLS callbacks using validated legacy and selected modern layouts."""

    _required_framework_version = FRAMEWORK_MIN_VERSION
    _version = FLS_PLUGIN_VERSION

    @classmethod
    def get_requirements(cls) -> list[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            _plugin_dependency("pslist", pslist.PsList, (3, 0, 0)),
            _plugin_dependency("psscan_plugin", psscan.PsScan, (2, 0, 0)),
            _plugin_dependency("vadinfo", vadinfo.VadInfo, (2, 0, 0)),
            requirements.ListRequirement(
                name="pid",
                min_elements=1,
                element_type=int,
                description="One or more process IDs. Omit this option to include all processes",
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="psscan",
                description="Enumerate processes with psscan instead of pslist",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="all",
                description="Show all registered FLS callbacks, including benign in-module callbacks",
                default=False,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Dump memory regions for suspicious FLS callback targets (use -o)",
                default=False,
                optional=True,
            ),
            requirements.StringRequirement(
                name="yara-file",
                description="Path to an external YARA rules file compiled alongside built-in rules",
                default=None,
                optional=True,
            ),
            requirements.StringRequirement(
                name="entropy-threshold",
                description=f"Shannon entropy threshold in [0, 8] for callback regions (default {ENTROPY_THRESHOLD})",
                default=str(ENTROPY_THRESHOLD),
                optional=True,
            ),
        ]

    @staticmethod
    def _columns() -> list[tuple[str, Any]]:
        return [
            ("PID", int),
            ("Process", str),
            ("Arch", str),
            ("Mechanism", str),
            ("FlsContext", format_hints.Hex),
            ("SlotIndex", int),
            ("CallbackAddr", format_hints.Hex),
            ("ObservedNonzeroSlots", int),
            ("Module", str),
            ("Section", str),
            ("Protection", str),
            ("Severity", str),
            ("Score", int),
            ("Flags", str),
            ("Verdict", str),
            ("DumpFiles", str),
            ("EvidenceID", str),
            ("AnalysisStatus", str),
            ("RegistrationStatus", str),
            ("SlotCountStatus", str),
            ("ProtectionStatus", str),
            ("EntropyWindow", str),
            ("RingStatus", str),
            ("RingNodesWalked", int),
            ("HeadBlinkPosition", int),
            ("NonzeroThroughBlink", int),
            ("NonzeroAfterBlink", int),
        ]

    @staticmethod
    def _format_row(r: FlsCallbackResult) -> tuple:
        # A callback may be readable even when some of its slots are missing. Report
        # the two statuses separately so an observed count of zero can be interpreted.
        na = renderers.NotApplicableValue
        if r.verdict in _META_VERDICTS:
            return (
                na(),
                r.proc_name,
                "-",
                "-",
                na(),
                na(),
                na(),
                na(),
                "-",
                "-",
                "-",
                r.severity,
                na(),
                ", ".join(r.flags),
                r.verdict,
                "; ".join(r.dump_paths),
                r.evidence_id or "-",
                r.analysis_status,
                "-",
                "-",
                "-",
                "-",
                "-",
                na(),
                na(),
                na(),
                na(),
            )
        return (
            r.pid,
            r.proc_name,
            "unknown" if r.is_32bit is None else ("x86" if r.is_32bit else "x64"),
            r.fls_mechanism or "-",
            format_hints.Hex(r.fls_context_addr) if r.fls_context_addr else na(),
            r.slot_index if r.slot_index >= 0 else na(),
            format_hints.Hex(r.callback_addr) if r.callback_addr else na(),
            na() if r.slot_index < 0 else r.armed_slots_count,
            r.module_name,
            r.section_name or "-",
            r.vad_desc or "-",
            r.severity,
            r.score,
            ", ".join(r.flags),
            r.verdict,
            "; ".join(r.dump_paths),
            r.evidence_id or "-",
            r.analysis_status,
            r.registration_status,
            r.slot_count_status,
            r.protection_status,
            _sample_description(r),
            r.ring_status,
            r.ring_nodes_walked if r.ring_nodes_walked is not None else na(),
            r.head_blink_position if r.head_blink_position is not None else na(),
            r.nonzero_through_blink if r.nonzero_through_blink is not None else na(),
            r.nonzero_after_blink if r.nonzero_after_blink is not None else na(),
        )

    def _generator(self, scanner: FlsScanner):
        for result in scanner.scan():
            yield 0, self._format_row(result)

    def run(self) -> interfaces.renderers.TreeGrid:
        _validated_pids(self.config.get("pid"))
        kernel_name = str(self.config["kernel"])
        threshold = _parse_entropy_threshold(self.config.get("entropy-threshold", None))
        yara_file = self.config.get("yara-file", None)
        yara_scanner = YaraScanner(str(yara_file) if yara_file else None)
        engine = HeuristicEngine(
            self.context, kernel_name, threshold, ENTROPY_SAMPLE_BYTES, yara_scanner=yara_scanner
        )
        open_method = self.open if self.config.get("dump", False) else None
        scanner = FlsScanner(self.context, self.config, kernel_name, engine, open_method)
        return renderers.TreeGrid(
            columns=self._columns(),
            generator=self._generator(scanner),
        )
