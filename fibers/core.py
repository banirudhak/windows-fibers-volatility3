"""Recover Windows fiber contexts and inspect Fiber Local Storage registrations.

Start with FiberScanner.scan for thread and candidate discovery, or FlsScanner.scan
for process-wide callbacks. ProcessCache holds the memory maps and FLS state for
one process. HeuristicEngine records how each fiber was found and evaluated.
FiberDumper preserves those observations when the analyst requests an export.

An unreadable pointer, an observed NULL and a pointer outside a verified list
have different meanings. Keep those distinctions through parsing and reporting.
"""

import array
import bisect
import collections
import copy
import dataclasses
import enum
import hashlib
import itertools
import json
import logging
import math
import re
import struct
import sys
import tempfile
from collections.abc import Generator
from dataclasses import dataclass, field
from importlib import metadata
from types import ModuleType
from typing import Any, BinaryIO, NamedTuple, cast

from volatility3.framework import exceptions, renderers
from volatility3.framework.objects import utility
from volatility3.plugins.windows import pslist, psscan, vadinfo

log = logging.getLogger(__name__)

FIBER_PLUGIN_VERSION = (2, 9, 0)
FLS_PLUGIN_VERSION = (1, 7, 0)
FRAMEWORK_MIN_VERSION = (2, 28, 0)

# The scanners can still enumerate fibers and registrations without a YARA backend.
yara_x_backend: ModuleType | None
_YARA_X_IMPORT_ERROR: str | None
yara_backend: ModuleType | None
_YARA_IMPORT_ERROR: str | None

try:
    import yara_x as yara_x_backend
except (ImportError, OSError, RuntimeError) as exc:
    yara_x_backend = None
    _YARA_X_IMPORT_ERROR = f"yara_x unavailable: {exc}"
else:
    _YARA_X_IMPORT_ERROR = None

try:
    import yara

    yara_backend = yara
except (ImportError, OSError, RuntimeError) as exc:
    yara_backend = None
    _YARA_IMPORT_ERROR = f"yara unavailable: {exc}"
else:
    _YARA_IMPORT_ERROR = None


# --- Result models and evidence serialization ---


class ReadStatus(enum.Enum):
    READABLE = "readable"
    TEB_UNREADABLE = "teb_unreadable"
    FIBER_PAGED_OUT = "fiber_paged_out"
    STACK_PAGED_OUT = "stack_paged_out"
    TEB_FLAGS_UNAVAILABLE = "teb_flags_unavailable"
    PROCESS_UNREADABLE = "process_unreadable"
    THREAD_UNREADABLE = "thread_unreadable"
    INVALID_FIBER = "invalid_fiber"
    ENUMERATION_INCOMPLETE = "enumeration_incomplete"


@dataclass
class PEHit:
    region: str = ""
    offset: int = 0
    va: int = 0
    has_pe_sig: bool = False

    def __str__(self) -> str:
        return f"MZ+PE @ 0x{self.va:x} ({self.region}+0x{self.offset:x})"


@dataclass
class WipedHeaderHit:
    region: str = ""
    wiped_page_va: int = 0
    code_page_va: int = 0
    wiped_entropy: float = 0.0
    code_entropy: float = 0.0
    has_prologues: bool = False

    def __str__(self) -> str:
        return f"zero-header@0x{self.wiped_page_va:x}(e={self.wiped_entropy:.2f}) -> adjacent-code(e={self.code_entropy:.2f})"


@dataclass
class YaraHit:
    region: str = ""
    rule_name: str = ""
    confidence: str = "medium"
    tags: list[str] = field(default_factory=list)
    offset: int | None = None
    va: int | None = None
    strings: list[str] = field(default_factory=list)
    truncated: bool = False
    instance_offsets: list[int] = field(default_factory=list)

    def __str__(self) -> str:
        location = f"0x{self.va:x}" if self.va is not None else f"region {self.region}"
        return f"{self.rule_name} [{self.confidence}] @ {location}"


def _yara_near_target(hit: YaraHit, target: int, distance: int = 4096) -> bool:
    """Association heuristic, not proof of execution or maliciousness."""
    if hit.va is None or hit.offset is None:
        return False
    base = hit.va - hit.offset
    offsets = hit.instance_offsets or [hit.offset]
    return any(abs(base + offset - target) <= distance for offset in offsets)


def _yara_evidence_weight(hit: YaraHit, target: int, start: int, end: int) -> int:
    """Score only complete, local evidence in the same bounded scan window."""
    if hit.truncated or not start <= target < end:
        return 0
    if hit.va is None or hit.offset is None:
        return 0
    base = hit.va - hit.offset
    if not any(
        start <= base + off < end and abs(base + off - target) <= PAGE
        for off in (hit.instance_offsets or [hit.offset])
    ):
        return 0
    return SCORING.get("YARA_" + hit.confidence.upper(), SCORING["YARA_LOW"])


@dataclass
class StackEvidence:
    stack_slot_va: int = 0
    pointer: int = 0
    kind: str = "pointer"


_ADDR_FIELDS = frozenset(
    {
        "fiber_addr",
        "parent_fiber_addr",
        "fiber_data",
        "fiber_fls_data",
        "teb_fls_data",
        "peb_fls_callback",
        "rtlp_fls_context",
        "fls_context_addr",
        "stack_base",
        "stack_limit",
        "dealloc_stack",
        "teb_stack_base",
        "teb_stack_limit",
        "teb_dealloc_stack",
        "teb_addr",
        "saved_ip",
        "initialized_stack_target",
        "saved_sp",
        "live_ip",
        "live_sp",
        "entry_ip",
        "target_addr",
        "region_start",
        "region_end",
        "module_base",
        "va",
        "wiped_page_va",
        "code_page_va",
        "stack_slot_va",
        "slot_va",
        "pointer",
        "entropy_sample_va",
        "user_address_max",
    }
)
_ADDR_LIST_FIELDS = frozenset(
    {
        "fls_slot_pointers",
        "fls_callback_pointers",
        "fls_exec_callbacks",
        "fls_exec_slot_pointers",
        "fls_nonexec_pe_callbacks",
        "fls_nonexec_pe_slot_pointers",
        "unbacked_ret_addrs",
        "unbacked_stack_ptrs",
        "unbacked_rw_ret_addrs",
        "unbacked_rw_low_ent_ret_addrs",
        "perm_flip_sleep_addrs",
        "noaccess_sleep_addrs",
        "perm_flip_stack_ptrs",
        "noaccess_stack_ptrs",
    }
)


def _jsonable(value: Any, key: str = "") -> Any:
    # Hexadecimal strings preserve full address precision in JSON consumers that
    # store numbers as doubles. Counts and booleans keep their native types.
    if isinstance(value, enum.Enum):
        return value.value
    if (
        isinstance(value, int)
        and not isinstance(value, bool)
        and (key in _ADDR_FIELDS or key.endswith(("_va", "_addr")))
    ):
        return f"0x{value:x}"
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {
            f.name: _jsonable(getattr(value, f.name), f.name) for f in dataclasses.fields(value)
        }
    if isinstance(value, dict):
        return {
            str(k): _jsonable(v, "va" if key == "saved_registers" else str(k))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_jsonable(v, "va" if key in _ADDR_LIST_FIELDS else "") for v in value]
    return value


def _evidence_id(kind: str, *identity: Any) -> str:
    """Stable correlation key, not an acquisition hash or proof of uniqueness."""
    payload = json.dumps([kind, *identity], ensure_ascii=True, separators=(",", ":"))
    return kind + ":" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


@dataclass
class FiberResult:
    pid: int = 0
    proc_name: str = ""
    tid: int = 0
    is_active: bool = True
    is_32bit: bool | None = False
    discovery_source: str = "teb"  # teb | pointer_graph | deep_scan
    parent_fiber_addr: int = 0
    discovery_confidence: str = ""
    process_identity: str = ""
    user_address_max: int = 0
    analysis_status: str = "complete"
    analysis_notes: list[str] = field(default_factory=list)
    analysis_notes_omitted: int = 0
    possibly_freed: bool | None = None
    context_source: str = ""
    saved_context_source: str = ""

    fiber_addr: int = 0
    teb_addr: int = 0
    fiber_data: int = 0
    fiber_fls_data: int = 0
    fiber_fls_data_known: bool = False
    teb_fls_data: int = 0
    teb_fls_data_known: bool = False
    peb_fls_callback: int = 0
    fls_slot_indices: list[int] = field(default_factory=list)
    fls_slot_observations: list[dict[str, Any]] = field(default_factory=list)
    fls_data_offset: int = 0
    fls_offset_basis: str = "nominal"
    fls_context_status: str = ""
    fls_value_source: str = ""
    fls_seed_source: str = ""
    fls_association: str = "unavailable"
    fls_slot_status: str = "unavailable"
    fls_registration_status: str = "unavailable"
    scope_limits: list[str] = field(default_factory=list)
    fls_slot_pointers: list[int] = field(default_factory=list)
    fls_slots_attempted: bool = False
    fls_slots_complete: bool = False
    fls_callback_indices: list[int] = field(default_factory=list)
    fls_callback_pointers: list[int] = field(default_factory=list)
    fls_callbacks_complete: bool = False
    fls_exec_callbacks: list[int] = field(default_factory=list)
    fls_exec_slot_pointers: list[int] = field(default_factory=list)
    fls_nonexec_pe_callbacks: list[int] = field(default_factory=list)
    fls_nonexec_pe_slot_pointers: list[int] = field(default_factory=list)
    fls_callback_confidence: str = ""
    fls_mechanism: str = ""  # rtlp_fls_context | peb_legacy
    rtlp_fls_context: int = 0
    fiber_teb_fls_mismatch: bool = False
    stack_base: int = 0
    stack_limit: int = 0
    dealloc_stack: int = 0
    teb_stack_base: int = 0
    teb_stack_limit: int = 0
    teb_dealloc_stack: int = 0
    current_teb_observed: bool = False
    teb_stack_known: bool | None = None
    initialized_stack_target: int = 0
    saved_ip: int = 0
    saved_sp: int = 0
    saved_registers: dict[str, int] = field(default_factory=dict)

    live_ip: int = 0
    live_sp: int = 0
    live_ctx_unavailable: bool = False
    sp_unknown: bool = False

    entry_ip: int = 0
    target_addr: int = 0
    target_source: str = ""  # trap_ip | saved_ip | stack_ret | sleep_mask_perm_flip | sleep_mask_noaccess | stack_rw_candidate | fls_callback | fls_slot | stack_rw_low_entropy | stack_ptr
    unbacked_ret_addrs: list[int] = field(default_factory=list)
    unbacked_stack_ptrs: list[int] = field(default_factory=list)
    unbacked_rw_ret_addrs: list[int] = field(default_factory=list)
    unbacked_rw_low_ent_ret_addrs: list[int] = field(default_factory=list)
    perm_flip_sleep_addrs: list[int] = field(default_factory=list)
    noaccess_sleep_addrs: list[int] = field(default_factory=list)
    perm_flip_stack_ptrs: list[int] = field(default_factory=list)
    noaccess_stack_ptrs: list[int] = field(default_factory=list)
    sleep_mask_detected: bool = False
    perm_flip_sleep_detected: bool = False
    noaccess_sleep_detected: bool = False
    stack_hits: dict[str, int] = field(default_factory=dict)
    stack_records_omitted: dict[str, int] = field(default_factory=dict)
    stack_addresses_omitted: dict[str, int] = field(default_factory=dict)
    stack_excluded_prefix: int = 0
    stack_excluded_suffix: int = 0
    stack_evidence: list[StackEvidence] = field(default_factory=list)

    region_start: int = 0
    region_end: int = 0

    target_mapping: str = "unavailable"
    target_initial: str = ""
    target_leaf: str = "unknown"
    target_rw_leaf_clear: bool = False
    protection_missing: bool = False
    entropy_contains_target: bool = False
    exec_vad_desc: str = ""
    stack_vad_desc: str = ""
    exec_vad_suspicious: bool = False
    stack_vad_suspicious: bool = False
    teb_stack_mismatch: bool = False

    start_in_module: bool = False
    module_name: str = "-"
    module_base: int = 0
    module_size: int = 0
    image_loader_absent: bool = False
    nonexec_section_target: bool = False
    nonexec_section_name: str = ""
    pe_header_paged_out: bool = False

    entropy: float = 0.0
    entropy_sample_va: int = 0
    entropy_sample_size: int = 0
    entropy_complete: bool = False
    entropy_known: bool = False
    stack_entropy: float = 0.0
    high_entropy: bool = False
    start_outside_module_high_entropy: bool = False

    pe_hits: list[PEHit] = field(default_factory=list)
    embedded_pe: bool = False
    wiped_header_hits: list[WipedHeaderHit] = field(default_factory=list)
    wiped_header: bool = False
    wiped_header_skipped_reason: str = ""

    yara_hits: list[YaraHit] = field(default_factory=list)
    yara_matched: bool = False
    yara_available: bool = False
    yara_note: str | None = None
    yara_metadata: dict[str, Any] = field(default_factory=dict)

    read_status: ReadStatus = ReadStatus.READABLE
    stack_paged_out: bool = False
    invalid_stack_ptr: bool = False
    coverage_gap: bool = False

    score: int = 0
    score_components: dict[str, int] = field(default_factory=dict)
    severity: str = "NONE"
    flags: list[str] = field(default_factory=list)
    verdict: str = "NO_INDICATORS_DETECTED"
    suspicious: bool = False
    review: bool = False
    heuristic_errors: list[str] = field(default_factory=list)
    dump_paths: list[str] = field(default_factory=list)
    dump_notes: list[str] = field(default_factory=list)
    dump_errors: list[str] = field(default_factory=list)

    # A reference is an observation within this acquisition, never proof of ownership.
    association_status: str = "unobserved"
    thread_references: list[dict[str, int | bool]] = field(default_factory=list)
    fls_ownership: str = "unobserved"
    fls_reference_count: int = 0
    fls_group_id: str = ""
    reference_sources: list[dict[str, Any]] = field(default_factory=list)
    references_omitted: int = 0
    summary_metrics: dict[str, Any] = field(default_factory=dict)
    discovery_only_partial: bool = False

    @property
    def unlinked_module(self) -> bool:
        """Backward-compatible read-only alias for ``image_loader_absent``."""
        return self.image_loader_absent

    @property
    def _uses_current_teb(self) -> bool:
        return self.is_active and (self.current_teb_observed or bool(self.teb_addr))

    @property
    def current_stack_valid(self) -> bool:
        ceiling = self.user_address_max or (0xFFFFFFFF if self.is_32bit else 0x7FFFFFFFFFFF)
        return (
            self.teb_stack_known is not False
            and 0x10000 <= self.teb_stack_limit < self.teb_stack_base <= ceiling + 1
            and not (self.teb_stack_base & 0xFFF or self.teb_stack_limit & 0xFFF)
        )

    @property
    def _has_teb_stack_bounds(self) -> bool:
        return (
            self.is_active
            and self.teb_stack_known is not False
            and bool(self.teb_stack_base)
            and bool(self.teb_stack_limit)
        )

    @property
    def effective_stack_base(self) -> int:
        return self.teb_stack_base if self._has_teb_stack_bounds else self.stack_base

    @property
    def effective_stack_limit(self) -> int:
        return self.teb_stack_limit if self._has_teb_stack_bounds else self.stack_limit

    @property
    def stack_size(self) -> int:
        return max(0, self.effective_stack_base - self.effective_stack_limit)

    @property
    def stack_low(self) -> int:
        """Lowest address the stack may legitimately occupy (allocation base if known)."""
        lim = self.effective_stack_limit
        dealloc = self.teb_dealloc_stack if self._has_teb_stack_bounds else self.dealloc_stack
        if (0x10000 <= dealloc <= lim and not (dealloc & 0xFFFF)) and (
            not self._uses_current_teb or self.current_stack_valid
        ):
            return dealloc
        return lim

    @property
    def active_sp(self) -> int:
        """Live SP for an active fiber, saved SP for a dormant fiber; never mix them."""
        if self.association_status == "ambiguous" or (
            self._uses_current_teb and not self.current_stack_valid
        ):
            return 0
        sp = self.live_sp if self.is_active else self.saved_sp
        if self.stack_low >= 0x10000 and self.stack_low <= sp < self.effective_stack_base:
            return sp
        return 0

    def stack_scan_window(self, max_bytes: int, backtrack: int = 0) -> tuple[int, int]:
        """Bounded committed-stack window shared by analysis and dumping.

        Uses ``stack_low`` as the lower floor when a valid ``active_sp`` is present
        (consistent with ``active_sp`` validation), and falls back to the committed
        stack's top (``effective_stack_limit``) when no usable SP is available.
        The backtrack bytes count toward the total byte budget.
        """
        if self.association_status == "ambiguous" or (
            self._uses_current_teb and not self.current_stack_valid
        ):
            return 0, 0
        commit_low, high = self.effective_stack_limit, self.effective_stack_base
        floor = self.stack_low
        ceiling = self.user_address_max or (0xFFFFFFFF if self.is_32bit else 0x7FFFFFFFFFFF)
        if max_bytes <= 0 or not 0x10000 <= commit_low < high <= ceiling + 1:
            return 0, 0
        sp = self.active_sp
        if floor <= sp < high:
            start = max(floor, sp - min(max(0, backtrack), max_bytes - 1))
        else:
            start = max(commit_low, high - max_bytes)
        return start, min(max_bytes, high - start)

    @property
    def evidence_id(self) -> str:
        if not self.fiber_addr or self.coverage_gap:
            return ""
        return _evidence_id(
            "fiber", self.process_identity, self.pid, self.is_32bit, self.fiber_addr
        )

    def to_dict(self) -> dict[str, Any]:
        out = _jsonable(self)
        out.pop("discovery_only_partial", None)
        identity = self.evidence_id
        if identity:
            out["evidence_id"] = identity
            out["evidence_id_scope"] = "within_acquisition"
        out["active_sp"] = f"0x{self.active_sp:x}"
        return out

    def __str__(self) -> str:
        return (
            f"FiberResult(pid={self.pid}, proc={self.proc_name!r}, tid={self.tid}, "
            f"fiber=0x{self.fiber_addr:x}, verdict={self.verdict!r}, score={self.score})"
        )


@dataclass
class FlsCallbackResult:
    process_identity: str = ""
    pid: int = 0
    proc_name: str = ""
    is_32bit: bool | None = False
    fls_mechanism: str = ""
    fls_context_addr: int = 0
    registration_status: str = "unavailable"
    slot_count_status: str = "unavailable"
    protection_status: str = "unavailable"
    slot_index: int = -1
    callback_addr: int = 0
    armed_slots_count: int = 0
    entropy_sample_va: int = 0
    entropy_sample_size: int = 0
    entropy_contains_target: bool = False
    module_name: str = "-"
    section_name: str = ""
    vad_desc: str = ""
    unbacked_exec: bool = False
    nonexec_pe_section: bool = False
    entropy: float = 0.0
    entropy_known: bool = False
    yara_hits: list[YaraHit] = field(default_factory=list)
    score: int = 0
    score_components: dict[str, int] = field(default_factory=dict)
    severity: str = "NONE"
    flags: list[str] = field(default_factory=list)
    verdict: str = "NO_INDICATORS_DETECTED"
    suspicious: bool = False
    review: bool = False
    analysis_status: str = "complete"
    coverage_gap: bool = False
    dump_paths: list[str] = field(default_factory=list)

    # Keep new fields at the end for callers using positional construction.
    ring_status: str = "unavailable"
    ring_nodes_walked: int | None = None
    head_blink_position: int | None = None
    nonzero_through_blink: int | None = None
    nonzero_after_blink: int | None = None

    @property
    def evidence_id(self) -> str:
        if not self.callback_addr or self.slot_index < 0:
            return ""
        return _evidence_id(
            "fls",
            self.process_identity,
            self.pid,
            self.is_32bit,
            self.fls_context_addr,
            self.slot_index,
            self.callback_addr,
        )


# --- Memory sampling and parsing ---

MIN_ENTROPY_SAMPLE = 256


def calculate_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte. Returns 0.0 for samples shorter than 256 bytes."""
    if not data or len(data) < MIN_ENTROPY_SAMPLE:
        return 0.0
    length = len(data)
    entropy = 0.0
    for count in collections.Counter(data).values():
        p = count / length
        entropy -= p * math.log2(p)
    return max(0.0, entropy)


def _sample_window(vad, target, size):
    """Keep the page origin when possible, otherwise include the target."""
    start = max(vad.start, target & ~(PAGE - 1))
    if target >= start + size:
        start = max(start, min(target, vad.end + 1 - size))
    return start, min(size, vad.end + 1 - start)


def _complete_entropy_sample(recovered: int, requested: int) -> bool:
    """Only classify entropy from a full, sufficiently large sample."""
    return recovered >= MIN_ENTROPY_SAMPLE and recovered == requested


def sanitize_filename(name: str) -> str:
    """Keep only [A-Za-z0-9_-], strip leading dots, truncate to 48 characters."""
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", name or "").lstrip(".")
    return (safe or "unnamed")[:48]


MAX_PE_HEADER_BYTES = 0x10000
MAX_PE_IMAGE_BYTES = 0x40000000  # 1 GiB policy cap, not a Windows loader guarantee.
MAX_PE_SECTIONS = 96


@dataclass(frozen=True)
class PEInfo:
    """Validated x86/x64 PE metadata; sizes are relative to the DOS header.

    ``header_size`` is the end of the section table (bytes required to parse),
    whereas ``size_of_headers`` is the PE's declared, file-aligned header extent.
    No section bodies need to be present in the input buffer.
    """

    size_of_image: int
    size_of_headers: int
    header_size: int
    machine: int


def parse_pe_headers(data: bytes) -> PEInfo | None:
    """Validate bounded DOS/COFF/optional/section headers at buffer offset zero.

    Policy: x86 PE32 or x64 PE32+, 1..96 sections, at most 64 KiB of headers
    (including e_lfanew), at most 1 GiB for image/raw-file spans, conventional
    power-of-two alignments, and at most 16 data directories. Truncated tables,
    overlapping sections, or spans outside the declared image are rejected.
    This is structural evidence, not proof that Windows ever loaded the image.
    """
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None

    def u16(off: int) -> int:
        return int.from_bytes(data[off : off + 2], "little")

    def u32(off: int) -> int:
        return int.from_bytes(data[off : off + 4], "little")

    nt = u32(0x3C)
    if not (0x40 <= nt <= MAX_PE_HEADER_BYTES - 24) or nt + 24 > len(data):
        return None
    if data[nt : nt + 4] != b"PE\x00\x00":
        return None
    machine, sections, optional_size = u16(nt + 4), u16(nt + 6), u16(nt + 20)
    if not (1 <= sections <= MAX_PE_SECTIONS) or not (u16(nt + 22) & 0x2):
        return None
    opt = nt + 24
    table = opt + optional_size
    header_size = table + sections * 40
    if header_size > min(len(data), MAX_PE_HEADER_BYTES) or optional_size < 2:
        return None
    magic = u16(opt)
    minimum = {(0x14C, 0x10B): 96, (0x8664, 0x20B): 112}.get((machine, magic))
    if minimum is None or optional_size < minimum:
        return None
    directories = u32(opt + minimum - 4)
    if directories > 16 or minimum + directories * 8 > optional_size:
        return None
    section_align, file_align = u32(opt + 32), u32(opt + 36)
    if (
        not section_align
        or section_align & (section_align - 1)
        or not file_align
        or file_align & (file_align - 1)
        or section_align < file_align
    ):
        return None
    if section_align < 0x1000:
        if file_align != section_align:
            return None
    elif not (0x200 <= file_align <= 0x10000):
        return None
    image_size, headers_size = u32(opt + 56), u32(opt + 60)
    if (
        not (header_size <= headers_size <= MAX_PE_HEADER_BYTES)
        or not (headers_size <= image_size <= MAX_PE_IMAGE_BYTES)
        or image_size % section_align
        or headers_size % file_align
    ):
        return None
    entry = u32(opt + 16)
    if entry and entry >= image_size:
        return None

    virtual_spans = []
    raw_spans = []
    first_section = (headers_size + section_align - 1) // section_align * section_align
    for i in range(sections):
        sec = table + i * 40
        virtual_size, rva = u32(sec + 8), u32(sec + 12)
        raw_size, raw_offset = u32(sec + 16), u32(sec + 20)
        span = max(virtual_size, raw_size)
        if rva % section_align or rva > image_size:
            return None
        if span:
            if rva < first_section or span > image_size - rva:
                return None
            virtual_spans.append((rva, rva + span))
        if raw_size:
            if (
                raw_offset < headers_size
                or raw_offset % file_align
                or raw_offset + raw_size > MAX_PE_IMAGE_BYTES
            ):
                return None
            raw_spans.append((raw_offset, raw_offset + raw_size))
    for spans in (virtual_spans, raw_spans):
        spans.sort()
        if any(left[1] > right[0] for left, right in itertools.pairwise(spans)):
            return None
    for i in range(directories):
        off = opt + minimum + i * 8
        address, size = u32(off), u32(off + 4)
        # The security directory (4) is a file offset, not a mapped-image RVA.
        limit = MAX_PE_IMAGE_BYTES if i == 4 else image_size
        if size and (not address or address + size > limit):
            return None
    return PEInfo(image_size, headers_size, header_size, machine)


def scan_for_pe_headers(data: bytes, base_va: int) -> Generator[tuple[int, int, bool], None, None]:
    """Yield (offset, va, True) for structurally validated PE headers."""
    idx = 0
    while True:
        pos = data.find(b"MZ", idx)
        if pos == -1:
            break
        idx = pos + 2
        if parse_pe_headers(data[pos : pos + MAX_PE_HEADER_BYTES]) is not None:
            yield pos, base_va + pos, True


_X64_PROLOGUES = (
    b"\x48\x89\x5c\x24",  # mov [rsp+x], rbx
    b"\x48\x89\x74\x24",  # mov [rsp+x], rsi
    b"\x48\x89\x4c\x24",  # mov [rsp+x], rcx
    b"\x55\x48\x89\xe5",  # push rbp; mov rbp, rsp
    b"\x55\x48\x8b\xec",  # push rbp; mov rbp, rsp
    b"\x40\x53\x48\x83\xec",  # push rbx; sub rsp, x
    b"\x40\x55\x48\x83\xec",  # push rbp; sub rsp, x
    b"\x48\x83\xec\x28",  # sub rsp, 28h
    b"\x48\x8b\xc4\x48",  # mov rax, rsp; ...
)

_X86_PROLOGUES = (
    b"\x55\x8b\xec",  # push ebp; mov ebp, esp
    b"\x8b\xff\x55\x8b\xec",  # mov edi, edi; push ebp; mov ebp, esp
    b"\x55\x89\xe5",  # push ebp; mov ebp, esp
)


def has_x64_prologues(page: bytes) -> bool:
    """True if common x64 or x86 function prologues appear in ``page``."""
    return any(p in page for p in _X64_PROLOGUES) or any(p in page for p in _X86_PROLOGUES)


def is_wiped_header(
    page0: bytes, page1: bytes, page2: bytes
) -> tuple[bool, float, float, int, bool]:
    """
    Header-wiped PE heuristic for the first pages of an allocation.

    Requires BOTH:
    1. A zeroed full page0 (>= 98% zeros) OR a stomped PE header region (first 0x400
       bytes >= 95% zeros while the remainder of page0 contains section data), AND
    2. Actual x86/x64 function prologues on page1 or page2 with code entropy in [5.0, 7.8].
    """
    no = (False, 0.0, 0.0, 0, False)
    if not page0 or len(page0) < 0x1000 or page0.startswith(b"MZ"):
        return no

    page0 = page0[:0x1000]
    full_zero = page0.count(0) >= int(len(page0) * 0.98)
    head_slice = page0[:0x400]
    tail_slice = page0[0x400:]
    partial_zero = head_slice.count(0) >= int(0x400 * 0.95) and tail_slice.count(0) < int(
        len(tail_slice) * 0.85
    )
    if not (full_zero or partial_zero):
        return no

    ent0 = calculate_entropy(page0)
    for idx, p in ((1, page1), (2, page2)):
        if not p:
            continue
        ent = calculate_entropy(p)
        prologue = has_x64_prologues(p)
        if 5.0 <= ent <= 7.8 and prologue:
            return True, ent0, ent, idx, True
    return no


def pre_bytes(layer: Any, va: int, count: int = 7) -> bytes:
    """
    The ``count`` bytes immediately BEFORE ``va``, left-padded with zeros when the
    page before ``va`` is unmapped.
    """
    got = read_unpadded(layer, va - count, count)
    if len(got) == count:
        return got
    n = min(count, va & 0xFFF)
    if n <= 0:
        return b""
    tail = read_unpadded(layer, va - n, n)
    if len(tail) < n:
        return b""
    return b"\x00" * (count - n) + tail


def is_call_return(buf: bytes) -> bool:
    """
    Test for a complete default-address-size near CALL suffix (minimum 7 bytes).

    In x86 mode mod=0/rm=5 addresses abs32; in x64 it addresses RIP+disp32 (both 4 bytes).
    SIB base=5 with mod=0 requires disp32 in BOTH modes. REX register extension
    does not change the FF instruction's length. This is a suffix heuristic,
    not instruction-boundary proof or a decoder for operand/address overrides.
    """
    if len(buf) < 7:
        return False
    if buf[-5] == 0xE8:  # rel32 in the default operand size of either mode
        return True
    for start in range(max(0, len(buf) - 7), len(buf) - 1):
        if buf[start] != 0xFF:
            continue
        modrm = buf[start + 1]
        if (modrm >> 3) & 7 != 2:  # FF /2, not a JMP or far CALL
            continue
        mod, rm = modrm >> 6, modrm & 7
        end = start + 2
        if mod != 3:
            if rm == 4:
                if end >= len(buf):  # Missing SIB byte.
                    continue
                base = buf[end] & 7
                end += 1
                if mod == 0 and base == 5:
                    end += 4
            elif mod == 0 and rm == 5:
                end += 4  # abs32 (x86) or RIP-relative (x64).
            if mod == 1:
                end += 1
            elif mod == 2:
                end += 4
        if end == len(buf):
            return True
    return False


_U32_CODE = "I" if array.array("I").itemsize == 4 else "L"


def to_uint_array(data: bytes, size: int) -> "array.array":
    """Interpret ``data`` as little-endian unsigned ints of ``size`` (4 or 8) bytes."""
    if size not in (4, 8):
        raise ValueError("size must be 4 or 8")
    arr = array.array("Q" if size == 8 else _U32_CODE)
    arr.frombytes(data[: len(data) - (len(data) % size)])
    if sys.byteorder == "big":
        arr.byteswap()
    return arr


PAGE = 0x1000
_MAX_SINGLE_READ_BYTES = 8 * 1024 * 1024
_MAPPING_WINDOW = 0x100000  # Bound translation work even on layers that coalesce maps.


def _valid_read_range(va: int, length: int) -> bool:
    return (
        type(va) is int
        and type(length) is int
        and 0 <= va < 1 << 64
        and 0 <= length <= (1 << 64) - va
    )


# Use this for structure fields. Padding a missing pointer with zeroes would
# turn an unreadable field into an apparently valid NULL.
def read_unpadded(layer: Any, va: int, length: int) -> bytes:
    """Contiguous read that stops at the first unmapped page."""
    if not _valid_read_range(va, length):
        raise ValueError("Invalid memory read range")
    if length > _MAX_SINGLE_READ_BYTES:
        raise ValueError("Memory read exceeds single-read limit")
    buf = bytearray()
    cur = va
    left = length
    while left > 0:
        n = min(left, PAGE - (cur & 0xFFF))
        try:
            d = layer.read(cur, n, pad=False)[:n]
        except exceptions.InvalidAddressException:
            break
        if not d:
            break
        buf += d
        cur += len(d)
        left -= len(d)
        if len(d) < n:
            break
    return bytes(buf)


def _memory_spans(layer: Any, start: int, end: int, stats: dict[str, int], *, coalesce_pages=False):
    """Yield (VA, length, mapped-or-unknown); mapped=False denotes a known hole."""
    mapping = getattr(layer, "mapping", None)
    cur = start
    while cur < end:
        # Page-aligned window ends avoid charging a boundary page twice.
        stop = min(end, ((cur // PAGE) + _MAPPING_WINDOW // PAGE) * PAGE)
        cursor = cur
        # Translation layers can return one extent per page. During a deep
        # sweep batch only adjacent, whole mapped pages, within this window.
        pending = None
        if callable(mapping):
            try:
                previous = -1
                entries: Any = mapping(cur, stop - cur, ignore_errors=True)
                for index, entry in enumerate(entries):
                    if index >= _MAPPING_WINDOW // PAGE * 4:
                        raise ValueError("Mapping extent limit reached")
                    map_va, size, _, _, _ = entry
                    if (
                        type(map_va) is not int
                        or type(size) is not int
                        or not 0 <= map_va <= 0xFFFFFFFFFFFFFFFF
                        or not 0 < size <= 0x10000000000000000 - map_va
                    ):
                        raise ValueError("Invalid mapping extent")
                    if map_va < previous:
                        raise ValueError("Unsorted mapping extents")
                    previous = map_va
                    lo, hi = max(cursor, map_va), min(stop, map_va + size)
                    if hi <= lo:
                        continue
                    # A small batch avoids retaining another megabyte-sized
                    # buffer when the run assembler crosses its output limit.
                    batch = coalesce_pages and lo % PAGE == 0 and hi % PAGE == 0
                    full = pending is not None and hi - pending > 64 * 1024
                    if pending is not None and (lo > cursor or not batch or full):
                        yield pending, cursor - pending, True
                        pending = None
                    if lo > cursor:
                        yield cursor, lo - cursor, False
                    if batch:
                        if pending is None:
                            pending = lo
                    else:
                        yield lo, hi - lo, True
                    cursor = hi
                if pending is not None:
                    yield pending, cursor - pending, True
                if cursor < stop:
                    yield cursor, stop - cursor, False
                cur = stop
                continue
            except (
                AttributeError,
                TypeError,
                ValueError,
                NotImplementedError,
                exceptions.InvalidAddressException,
            ):
                if pending is not None:
                    yield pending, cursor - pending, True
                stats["mapping_fallbacks"] += 1
                mapping = None
        while cursor < stop:
            size = min(PAGE - (cursor % PAGE), stop - cursor)
            yield cursor, size, True
            cursor += size
        cur = stop


class _DeepReadLimit(Exception):
    """A required candidate field would exceed the shared process budget."""


class _CandidateReader:
    """Charge auxiliary reads without adding them to virtual range coverage."""

    def __init__(self, layer, stats, byte_limit, attempt_limit):
        self.layer = layer
        self.stats = stats
        self.byte_limit = byte_limit
        self.attempt_limit = attempt_limit
        self.window = b""
        self.base = 0

    def read(self, address, size, pad=False):
        stats = self.stats
        pos = address - self.base
        if pos >= 0 and pos + size <= len(self.window):
            stats["candidate_reused_bytes"] += size
            return self.window[pos : pos + size]
        if self.attempt_limit and stats["read_attempts"] >= self.attempt_limit:
            stats["read_attempt_budget_exhausted"] += 1
            raise _DeepReadLimit
        if self.byte_limit and stats["io_bytes"] + size > self.byte_limit:
            stats["budget_exhausted"] += 1
            raise _DeepReadLimit
        stats["read_attempts"] += 1
        stats["candidate_attempts"] += 1
        data = self.layer.read(address, size, pad=pad)[:size]
        stats["io_bytes"] += len(data)
        stats["candidate_bytes"] += len(data)
        return data


def iter_mapped_runs(
    layer: Any,
    va: int,
    length: int,
    max_run: int = 0x100000,
    overlap: int = 0x1000,
    max_pages: int | None = None,
    stats: dict[str, int] | None = None,
    max_read_bytes: int | None = None,
    max_read_attempts: int | None = None,
    *,
    coalesce_pages: bool = False,
    defer_hole_after: int | None = None,
) -> Generator[tuple[int, bytes], None, None]:
    """Yield address-faithful contiguous runs, each at most ``max_run`` bytes."""
    if (
        type(max_run) is not int
        or type(overlap) is not int
        or max_run <= 0
        or overlap < 0
        or overlap >= max_run
    ):
        raise ValueError("require max_run > 0 and 0 <= overlap < max_run")
    if not _valid_read_range(va, length) or (
        max_pages is not None and (type(max_pages) is not int or max_pages < 0)
    ):
        raise ValueError("va and max_pages must be nonnegative")
    for limit in (max_read_bytes, max_read_attempts):
        if limit is not None and (type(limit) is not int or limit < 0):
            raise ValueError("Read limits must be nonnegative integers")
    counters = stats if stats is not None else {}
    for key in (
        "pages_examined",
        "pages_probed",
        "bytes_read",
        "bytes_missing",
        "bytes_unscanned",
        "budget_exhausted",
        "mapping_fallbacks",
        "read_attempts",
        "read_attempt_budget_exhausted",
    ):
        counters.setdefault(key, 0)
    # A short bulk read may be retried page by page. Charge both transfers
    # to the I/O budget, while crediting each virtual byte at most once.
    counters.setdefault("io_bytes", counters["bytes_read"])
    initial_read = counters["bytes_read"]
    initial_missing = counters["bytes_missing"]
    if length <= 0:
        return
    end = va + length
    scan_end = end if max_pages is None else min(end, (va // PAGE + max_pages) * PAGE)
    scan_end = max(va, scan_end)
    counters["bytes_unscanned"] += end - scan_end
    counters["budget_exhausted"] += int(scan_end < end)
    if scan_end > va:
        counters["pages_examined"] += (scan_end - 1) // PAGE - va // PAGE + 1
    last_probed = -1

    def read_at(start: int, size: int) -> bytes:
        nonlocal last_probed
        counters["read_attempts"] += 1
        first, last = start // PAGE, (start + size - 1) // PAGE
        counters["pages_probed"] += max(0, last - max(first, last_probed + 1) + 1)
        last_probed = max(last_probed, last)
        try:
            data = layer.read(start, size, pad=False)[:size]
            counters["io_bytes"] += len(data)
            return data
        except exceptions.InvalidAddressException:
            return b""

    def pieces():
        for start, size, mapped in _memory_spans(
            layer, va, scan_end, counters, coalesce_pages=coalesce_pages
        ):
            stop = start + size
            if max_read_bytes is not None and counters["io_bytes"] >= max_read_bytes:
                counters["budget_exhausted"] += 1
                return
            if not mapped:
                yield start, b"", size
                # Only split after a whole unmapped window. No candidate
                # header can bridge it. Failed reads alone never trigger this.
                if (
                    defer_hole_after is not None
                    and start >= defer_hole_after
                    and size >= _MAPPING_WINDOW
                    and stop < scan_end
                ):
                    counters["defer_address"] = stop
                    return
                continue
            page_fallback = False
            while start < stop:
                remaining = (
                    None if max_read_bytes is None else max_read_bytes - counters["io_bytes"]
                )
                if remaining is not None and remaining <= 0:
                    counters["budget_exhausted"] += 1
                    return
                if max_read_attempts is not None and counters["read_attempts"] >= max_read_attempts:
                    counters["read_attempt_budget_exhausted"] += 1
                    return
                count = min(stop - start, max_run)
                if page_fallback:
                    count = min(count, PAGE - start % PAGE)
                if remaining is not None:
                    count = min(count, remaining)
                data = read_at(start, count)
                if not data and count > PAGE - start % PAGE:
                    page_fallback = True
                    continue
                if 0 < len(data) < count and not page_fallback:
                    # Keep the readable prefix. Retry from the first missing byte.
                    count = len(data)
                    page_fallback = True
                yield start, data, count
                start += count

    run_va = va
    run = bytearray()
    fresh = 0
    for start, data, size in pieces():
        counters["bytes_read"] += len(data)
        counters["bytes_missing"] += size - len(data)
        pos = 0
        while pos < len(data):
            if not run:
                run_va = start + pos
            count = min(max_run - len(run), len(data) - pos)
            run.extend(data[pos : pos + count])
            fresh += count
            pos += count
            if len(run) == max_run:
                yield run_va, bytes(run)
                keep = bytes(run[-overlap:]) if overlap else b""
                run_va += len(run) - len(keep)
                run, fresh = bytearray(keep), 0
        if len(data) < size:
            if run and fresh:
                yield run_va, bytes(run)
            run, fresh = bytearray(), 0
    if run and fresh:
        yield run_va, bytes(run)
    # Account for the unvisited suffix after a read budget stops iteration.
    counters["bytes_unscanned"] += max(
        0,
        scan_end
        - va
        - (counters["bytes_read"] - initial_read)
        - (counters["bytes_missing"] - initial_missing),
    )


# Exports need stable file offsets across holes. The gap list distinguishes
# bytes added for alignment from zeroes recovered from the image.
def read_with_gaps(layer: Any, va: int, length: int) -> tuple[bytes, list[tuple[int, int]]]:
    """Zero-filled read of exactly ``length`` bytes plus a merged list of (va, len) gaps."""
    if not _valid_read_range(va, length):
        raise ValueError("Invalid memory read range")
    if length > _MAX_SINGLE_READ_BYTES:
        raise ValueError("Memory read exceeds single-read limit")
    if length <= 0:
        return b"", []
    buf = bytearray(length)
    gaps: list[tuple[int, int]] = []
    cur, end = va, va + length
    while cur < end:
        n = min(PAGE - (cur & 0xFFF), end - cur)
        try:
            got = layer.read(cur, n, pad=False)[:n]
        except exceptions.InvalidAddressException:
            got = b""
        if got:
            buf[cur - va : cur - va + len(got)] = got
        if len(got) < n:
            g_start, g_len = cur + len(got), n - len(got)
            if gaps and gaps[-1][0] + gaps[-1][1] == g_start:
                gaps[-1] = (gaps[-1][0], gaps[-1][1] + g_len)
            else:
                gaps.append((g_start, g_len))
        cur += n
    return bytes(buf), gaps


@dataclass(frozen=True)
class FiberOffsets:
    """Byte offsets inside a raw _FIBER blob for one pointer width."""

    stack_base: int
    stack_limit: int
    dealloc_stack: int
    context_sp: int
    context_ip: int
    context_regs: tuple[int, ...]
    ptr_fmt: str
    ptr_size: int
    fls_data: int = 0
    context_flags: int = 0
    context_reg_names: tuple[str, ...] = ()
    preserved_reg_names: tuple[str, ...] = ()

    @property
    def preserved_reg_offsets(self) -> tuple[int, ...]:
        """Nonvolatile register slots; not evidence of an original fiber entry point."""
        if len(self.context_reg_names) != len(self.context_regs):
            return ()
        return tuple(
            off
            for name, off in zip(self.context_reg_names, self.context_regs, strict=True)
            if name in self.preserved_reg_names
        )

    @property
    def min_read_size(self) -> int:
        return max((self.context_sp, self.context_ip) + tuple(self.context_regs)) + self.ptr_size

    @property
    def user_max(self) -> int:
        return 0x7FFFFFFFFFFF if self.ptr_size == 8 else 0xFFFFFFFF


_CTX_X64 = 0x30
_CTX_X86 = 0x14
_FIBER_FLS_DATA_OFF = {False: 0x510, True: 0x2E8}

OFFSETS_X64 = FiberOffsets(
    stack_base=0x10,
    stack_limit=0x18,
    dealloc_stack=0x20,
    context_sp=_CTX_X64 + 0x98,
    context_ip=_CTX_X64 + 0xF8,
    context_regs=tuple(
        _CTX_X64 + o
        for o in (
            0x80,
            0x88,
            0xB8,
            0x90,
            0x78,
            0xC0,
            0xA0,
            0xA8,
            0xB0,
            0xC8,
            0xD0,
            0xD8,
            0xE0,
            0xE8,
            0xF0,
        )
    ),
    ptr_fmt="<Q",
    ptr_size=8,
    fls_data=_FIBER_FLS_DATA_OFF[False],
    context_flags=_CTX_X64 + 0x30,
    context_reg_names=(
        "Rcx",
        "Rdx",
        "R8",
        "Rbx",
        "Rax",
        "R9",
        "Rbp",
        "Rsi",
        "Rdi",
        "R10",
        "R11",
        "R12",
        "R13",
        "R14",
        "R15",
    ),
    preserved_reg_names=("Rbx", "Rbp", "Rsi", "Rdi", "R12", "R13", "R14", "R15"),
)

OFFSETS_X86 = FiberOffsets(
    stack_base=0x08,
    stack_limit=0x0C,
    dealloc_stack=0x10,
    context_sp=_CTX_X86 + 0xC4,
    context_ip=_CTX_X86 + 0xB8,
    context_regs=tuple(_CTX_X86 + o for o in (0xB0, 0xA4, 0xAC, 0xA8, 0xA0, 0x9C, 0xB4)),
    ptr_fmt="<I",
    ptr_size=4,
    fls_data=_FIBER_FLS_DATA_OFF[True],
    context_flags=_CTX_X86 + 0x00,
    context_reg_names=("Eax", "Ebx", "Ecx", "Edx", "Esi", "Edi", "Ebp"),
    preserved_reg_names=("Ebx", "Esi", "Edi", "Ebp"),
)


@dataclass
class ParsedFiber:
    stack_base: int
    stack_limit: int
    dealloc_stack: int
    saved_ip: int
    saved_sp: int
    fiber_data: int
    saved_regs: tuple[int, ...]
    saved_reg_names: tuple[str, ...] = ()
    fls_data: int = 0
    fls_data_known: bool = False
    context_flags: int = 0
    initialized_stack_target: int = 0


def parse_fiber(raw: bytes, offsets: FiberOffsets) -> ParsedFiber | None:
    """Parse a raw _FIBER blob; None if it is shorter than ``offsets.min_read_size``."""
    if not raw or len(raw) < offsets.min_read_size:
        return None
    try:

        def unpack(off: int) -> int:
            return struct.unpack_from(offsets.ptr_fmt, raw, off)[0]

        fls_data_known = len(raw) >= offsets.fls_data + offsets.ptr_size
        return ParsedFiber(
            stack_base=unpack(offsets.stack_base),
            stack_limit=unpack(offsets.stack_limit),
            dealloc_stack=unpack(offsets.dealloc_stack),
            saved_ip=unpack(offsets.context_ip),
            saved_sp=unpack(offsets.context_sp),
            fiber_data=unpack(0),
            saved_regs=tuple(unpack(o) for o in offsets.context_regs),
            saved_reg_names=offsets.context_reg_names,
            fls_data=unpack(offsets.fls_data) if fls_data_known else 0,
            fls_data_known=fls_data_known,
            context_flags=struct.unpack_from("<I", raw, offsets.context_flags)[0]
            if offsets.context_flags and len(raw) >= offsets.context_flags + 4
            else 0,
        )
    except struct.error:
        return None


def _read_fiber_fls_data(
    layer: Any,
    address: int,
    offsets: FiberOffsets,
    user_max: int,
    region_end: int | None = None,
    offset_override: int | None = None,
) -> tuple[int, bool]:
    """Read the optional _FIBER.FlsData field without extending the required header."""
    fls_off = offsets.fls_data if offset_override is None else offset_override
    field_address = address + fls_off
    field_end = field_address + offsets.ptr_size
    if (
        address < 0x10000
        or field_address < address
        or field_end > user_max + 1
        or (region_end is not None and field_end > region_end)
    ):
        return 0, False
    data = read_unpadded(layer, field_address, offsets.ptr_size)
    if len(data) != offsets.ptr_size:
        return 0, False
    return struct.unpack(offsets.ptr_fmt, data)[0], True


def bounds_plausible(
    stack_base: int,
    stack_limit: int,
    dealloc: int,
    offsets: FiberOffsets,
    user_max: int | None = None,
) -> bool:
    """Structural sanity check for _FIBER stack bounds."""
    limit = offsets.user_max if not user_max else min(user_max, (1 << (8 * offsets.ptr_size)) - 1)
    return (
        0x10000 <= dealloc <= stack_limit < stack_base <= limit
        and not (dealloc & 0xFFFF)
        and not (stack_base & 0xFFF)
        and not (stack_limit & 0xFFF)
    )


def is_plausible_fiber_blob(
    raw: bytes,
    offsets: FiberOffsets,
    user_max: int | None = None,
    *,
    allow_initialized: bool = False,
) -> bool:
    """O(1) structural check, with an optional process-specific user address limit."""
    pf = parse_fiber(raw, offsets)
    if pf is None:
        return False
    if not bounds_plausible(pf.stack_base, pf.stack_limit, pf.dealloc_stack, offsets, user_max):
        return False
    if not (pf.stack_limit <= pf.saved_sp < pf.stack_base):
        return False
    limit = offsets.user_max if not user_max else min(user_max, (1 << (8 * offsets.ptr_size)) - 1)
    initialized = (
        allow_initialized
        and offsets.ptr_size == 8
        and pf.saved_ip == 0
        and pf.context_flags == 0x10000B
        and pf.saved_sp % 16 == 0
    )
    if not initialized and not 0x10000 <= pf.saved_ip <= limit:
        return False
    # If CONTEXT.ContextFlags is populated, verify architecture tag bits (AMD64=0x100000, i386=0x10000)
    # while permitting upper winnt.h exception/service/unwound/reporting flags (0xF8000000).
    if pf.context_flags:
        arch_bit = 0x00100000 if offsets.ptr_size == 8 else 0x00010000
        valid_mask = 0xF81FFFFF if offsets.ptr_size == 8 else 0xF801FFFF
        if not (pf.context_flags & arch_bit) or (pf.context_flags & ~valid_mask):
            return False
    return True


_ZERO_PAGE = b"\x00" * PAGE


def candidate_positions(
    run: bytes,
    offsets: FiberOffsets,
    run_va: int = 0,
    user_max: int | None = None,
):
    """Yield pointer-aligned _FIBER start offsets via aligned word scanning with zero-page skipping.

    Avoids unaligned byte regexes across raw memory: full all-zero 4 KiB pages are
    skipped in bulk (a valid DeallocationStack >= 0x10000 can never lie inside an
    all-zero page), and only pointer-aligned (StackBase, StackLimit, DeallocationStack)
    triples satisfying Windows alignment and ordering invariants are yielded.
    """
    size = offsets.ptr_size
    base_off = offsets.stack_base
    lim_step = (offsets.stack_limit - base_off) // size
    dealloc_step = (offsets.dealloc_stack - base_off) // size
    ceiling = offsets.user_max if not user_max else min(user_max, (1 << (8 * size)) - 1)
    min_start = (-run_va) % size
    n = len(run)
    if n < offsets.min_read_size:
        return

    # Skip zero-filled blocks before decoding their contents as pointer-sized words.
    if not isinstance(run, (bytes, bytearray)):
        run = bytes(run)
    view = memoryview(run)
    cursor = 0
    while cursor < n:
        next_page = ((cursor // PAGE) + 1) * PAGE
        block_end = min(n, next_page)
        if block_end - cursor == PAGE and run.startswith(_ZERO_PAGE, cursor):
            cursor = block_end
            continue

        # Include up to dealloc_off bytes from the preceding slice so triples straddling
        # a page boundary are never missed.
        span_start = max(min_start, cursor - offsets.dealloc_stack)
        rem = (span_start - min_start) % size
        if rem:
            span_start += size - rem
        # Extend through consecutive non-zero pages before decoding to an integer array.
        span_end = block_end
        while span_end + PAGE <= n and not run.startswith(_ZERO_PAGE, span_end):
            span_end += PAGE
        if span_end < n and span_end + PAGE > n:
            span_end = n

        aligned_end = span_end - (span_end - span_start) % size
        if sys.byteorder == "little":
            words = view[span_start:aligned_end].cast("Q" if size == 8 else "I")
        else:
            words = to_uint_array(run[span_start:aligned_end], size)
        max_word = len(words) - max(lim_step, dealloc_step) - 1
        min_word = (base_off + size - 1) // size
        for i in range(min_word, max_word + 1):
            dealloc = words[i + dealloc_step]
            if dealloc < 0x10000 or (dealloc & 0xFFFF):
                continue
            stack_limit = words[i + lim_step]
            if stack_limit < dealloc or (stack_limit & 0xFFF):
                continue
            stack_base = words[i]
            if stack_limit < stack_base <= ceiling and not (stack_base & 0xFFF):
                start = span_start + i * size - base_off
                if start >= 0 and (run_va + start) % size == 0:
                    yield start
        cursor = span_end


# --- Windows build compatibility ---


class SupportLevel(enum.Enum):
    TARGETED = "targeted"
    UNTARGETED = "untargeted"
    UNSUPPORTED = "unsupported"
    UNDETECTED = "undetected"


TARGETED_BUILDS = (
    10240,
    10586,
    14393,
    15063,
    16299,
    17134,  # Windows 10 1507 - 1803 / Server 2016
    17763,  # Windows 10 1809 / Server 2019
    18362,
    18363,  # Windows 10 1903 / 1909
    19041,
    19042,
    19043,
    19044,
    19045,  # Windows 10 2004 - 22H2
    20348,  # Windows Server 2022
    22000,
    22621,
    22631,  # Windows 11 21H2 / 22H2 / 23H2
    25398,  # Windows Server 23H2 / Windows 11 Enterprise LTSC
    26100,
    26200,
    26300,  # Windows 11 24H2 / 25H2 / Insider
    28000,  # Windows 11 26H1
)
MIN_BUILD = 10240

_BUILD_TYPES = ("unsigned long", "unsigned int", "unsigned short")
_KUSER_SHARED_NTBUILD_VAs = (0xFFFFF78000000260, 0xFFDF0260)
_SHARED_ARCHITECTURES = (("Intel64", 9), ("Intel32", 0))


_ARCH_MAP = {
    "Intel64": "Intel64",
    "AMD64": "Intel64",
    "x64": "Intel64",
    "Intel32": "Intel32",
    "i386": "Intel32",
    "x86": "Intel32",
}


def _kernel_architecture(kernel: Any, layer: Any, ctx: Any) -> str | None:
    """Prefer the kernel layer's architecture, then the symbol pointer width."""
    try:
        architecture = layer.metadata.get("architecture")
        if architecture and architecture in _ARCH_MAP:
            return _ARCH_MAP[architecture]
    except (AttributeError, TypeError):
        pass
    bits = getattr(layer, "bits_per_register", None)
    if bits in (32, 64):
        return "Intel64" if bits == 64 else "Intel32"
    try:
        size = kernel.get_type("pointer").size
        if size in (4, 8):
            return "Intel64" if size == 8 else "Intel32"
    except Exception as exc:
        log.debug("Architecture pointer lookup failed: %s", exc)
    try:
        size = ctx.symbol_space.get_type(kernel.symbol_table_name + "!pointer").size
        if size in (4, 8):
            return "Intel64" if size == 8 else "Intel32"
    except Exception as exc:
        log.debug("Architecture pointer lookup failed: %s", exc)
    return None


def _read_build_number(kernel: Any, ctx: Any | None = None) -> int:
    """Read NtBuildNumber via symbol, untyped symbol address, or KUSER_SHARED_DATA fallback."""
    errors = []
    try:
        return int(kernel.object_from_symbol(symbol_name="NtBuildNumber"))
    except Exception as exc:
        errors.append(f"typed read: {type(exc).__name__}: {exc}")
    try:
        address = kernel.get_symbol("NtBuildNumber").address
        for type_name in _BUILD_TYPES:
            try:
                return int(kernel.object(object_type=type_name, offset=address))
            except Exception as exc:
                errors.append(f"{type_name} read: {type(exc).__name__}: {exc}")
    except Exception as exc:
        errors.append(f"symbol lookup: {type(exc).__name__}: {exc}")

    if ctx is not None:
        try:
            layer = ctx.layers[kernel.layer_name]
            architecture = _kernel_architecture(kernel, layer, ctx)
            if architecture not in ("Intel32", "Intel64"):
                raise ValueError(
                    "Kernel architecture unknown; shared-data address cannot be selected"
                )
            for va, (candidate_arch, native_arch) in zip(
                _KUSER_SHARED_NTBUILD_VAs, _SHARED_ARCHITECTURES, strict=True
            ):
                if architecture != candidate_arch:
                    continue
                try:
                    raw = layer.read(va, 0x14, pad=False)
                    if len(raw) != 0x14:
                        raise ValueError("truncated shared-data version fields")
                    val = struct.unpack_from("<I", raw)[0] & 0xFFFF
                    machine = struct.unpack_from("<H", raw, 0xA)[0]
                    major, minor = struct.unpack_from("<II", raw, 0xC)
                    version_ok = (major == 10 and minor == 0 and val >= MIN_BUILD) or (
                        major == 6 and minor <= 3 and 0 < val < MIN_BUILD
                    )
                    if val and machine == native_arch and version_ok:
                        return val
                    raise ValueError("invalid shared-data architecture/version/build")
                except Exception as exc:
                    errors.append(f"shared data at {va:#x}: {type(exc).__name__}: {exc}")
        except Exception as exc:
            errors.append(f"KUSER_SHARED_DATA fallback: {exc}")

    raise RuntimeError("; ".join(errors))


# A build match selects candidate offsets. Each parser still has to check the
# process view and the structure it actually reads.
def check_build(kernel: Any, ctx: Any | None = None) -> tuple[SupportLevel, int, str]:
    try:
        build = _read_build_number(kernel, ctx) & 0xFFFF
    except Exception as exc:
        return SupportLevel.UNDETECTED, 0, f"Could not read NtBuildNumber: {exc}"
    if build == 0:
        return SupportLevel.UNDETECTED, 0, "NtBuildNumber read as 0; build is unknown."

    if build < MIN_BUILD:
        return (
            SupportLevel.UNSUPPORTED,
            build,
            f"Windows build {build} predates Windows 10 and is unsupported.",
        )
    if build in TARGETED_BUILDS:
        return (
            SupportLevel.TARGETED,
            build,
            f"Windows build {build} detected (intended Windows 10/11 layout target; image validation still required).",
        )
    return (
        SupportLevel.UNTARGETED,
        build,
        f"Windows build {build} is an untargeted Windows 10/11 build; raw layout validation required.",
    )


_RULES_SOURCE = r"""
rule Reflective_Loader_Hashes
{
    meta:
        confidence  = "low"
        description = "ROR13 API hash constants associated with reflective loaders; not proof of maliciousness"
        reference   = "https://github.com/stephenfewer/ReflectiveDLLInjection"
    strings:
        $h1 = { 8E 4E 0E EC }
        $h2 = { AA FC 0D 7C }
        $h3 = { 54 CA AF 91 }
    condition:
        2 of them
}

rule Sleepmask_Timer_ROP_Indicators
{
    meta:
        confidence  = "low"
        description = "API string combinations associated with Ekko/Foliage/Sleepmask BOF timer-ROP sleep obfuscation"
    strings:
        $rc4a = "SystemFunction032" ascii wide
        $rc4b = "SystemFunction033" ascii wide
        $ntc  = "NtContinue" ascii wide
        $vp   = "VirtualProtect" ascii wide
        $tmr  = "CreateTimerQueueTimer" ascii wide
        $apc  = "NtQueueApcThread" ascii wide
    condition:
        ($rc4a or $rc4b) and ($ntc or $tmr or $apc) and $vp
}

rule Indirect_Syscall_Trampoline
{
    meta:
        confidence  = "medium"
        description = "x64 SSN setup followed by indirect register jump to an external ntdll syscall gadget"
    strings:
        $jmp_r8_r15 = { 4C 8B D1 B8 ?? ?? 00 00 49 FF ( E0 | E1 | E2 | E3 | E4 | E5 | E6 | E7 ) }
        $jmp_rax_rdi = { 4C 8B D1 B8 ?? ?? 00 00 FF ( E0 | E1 | E2 | E3 | E6 | E7 ) }
    condition:
        any of them
}

rule Modern_API_Hashing_DJB2_FNV1A
{
    meta:
        confidence  = "low"
        description = "PEB access paired with DJB2 (5381) or FNV-1a (0x811c9dc5 / 0x01000193) hash constants"
    strings:
        $peb64 = { 65 48 8B 04 25 60 00 00 00 }
        $peb32 = { 64 A1 30 00 00 00 }
        $djb2  = { 05 15 00 00 }
        $fnv1  = { C5 9D 1C 81 }
        $fnv2  = { 93 01 00 01 }
    condition:
        ($peb64 or $peb32) and ($djb2 or ($fnv1 and $fnv2))
}

rule Generic_PEB_Walk_Hashing
{
    meta:
        confidence  = "low"
        description = "Generic PEB access and ROR-13 pattern; may occur in legitimate code"
    strings:
        $peb64 = { 65 48 8B 04 25 60 00 00 00 }
        $peb32 = { 64 A1 30 00 00 00 }
        $ror13 = { C1 C? 0D [0-8] 01 [1-4] 75 }
    condition:
        ($peb64 or $peb32) and $ror13
}

rule Direct_Syscall_Stub
{
    meta:
        confidence  = "low"
        description = "Generic x64 direct syscall stub; also present in legitimate system code"
    strings:
        $sys1 = { 4C 8B D1 B8 ?? ?? 00 00 0F 05 C3 }
    condition:
        $sys1
}
"""

_MAX_RULE_BYTES = 4 * 1024 * 1024
_MAX_RULE_MATCHES = 1024


@dataclass
class RawYaraMatch:
    rule_name: str
    confidence: str = "medium"
    tags: list[str] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    offset: int | None = None
    truncated: bool = False
    instance_offsets: list[int] = field(default_factory=list)


def _string_instances(string_match: Any, data: bytes):
    """Normalize old/new yara-python strings and yara-x patterns lazily."""
    if isinstance(string_match, tuple):
        yield string_match[1], int(string_match[0]), bytes(string_match[2][:16])
        return
    ident = getattr(string_match, "identifier", "$")
    if hasattr(string_match, "instances"):
        for inst in string_match.instances:
            yield ident, int(inst.offset), bytes(inst.matched_data[:16])
    elif hasattr(string_match, "matches"):
        for match in string_match.matches:
            off = int(match.offset)
            length = max(0, min(int(getattr(match, "length", 16)), 16))
            yield ident, off, data[off : off + length]


# --- Signature scanning ---


class YaraScanner:
    """Own compiled rules, bounded scanning, warnings and counters for one run."""

    def __init__(self, custom_path=None, timeout_seconds=5, max_instances=256):
        timeout = float(timeout_seconds)
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout_seconds must be finite and positive")
        if int(max_instances) <= 0:
            raise ValueError("max_instances must be positive")
        self.timeout_seconds = min(60, max(1, math.ceil(timeout)))
        self.max_instances = min(4096, int(max_instances))
        self.available = False
        self.note: str | None = None
        self.failure_count = 0
        self.metadata: dict[str, Any] = {
            "backend": None,
            "version": None,
            "rule_source_hashes": {},
            "timeout_seconds": self.timeout_seconds,
            "max_instances": self.max_instances,
            "max_rule_matches": _MAX_RULE_MATCHES,
            "failure_count": 0,
            "truncation_count": 0,
            "bytes_attempted": 0,
            "bytes_scanned": 0,
            "bytes_failed": 0,
            "bytes_unavailable": 0,
            "bytes_reporting_truncated": 0,
        }
        self._backend = None
        self.metadata["custom_requested"] = bool(custom_path)
        self._custom = None
        self._compiled: Any = None
        self._scanner: Any = None
        warnings = []
        custom_source = None
        if custom_path:
            try:
                with open(custom_path, "rb") as handle:
                    source_bytes = handle.read(_MAX_RULE_BYTES + 1)
                if len(source_bytes) > _MAX_RULE_BYTES:
                    raise ValueError("custom rules exceed the 4 MiB source limit")
                custom_source = source_bytes.decode("utf-8-sig")
                self.metadata["custom_path"] = str(custom_path)
                self.metadata["requested_custom_sha256"] = hashlib.sha256(source_bytes).hexdigest()
            except (OSError, UnicodeError, ValueError) as exc:
                warnings.append(
                    f"Custom YARA rules {custom_path!r} could not be read: {exc}; using embedded rules"
                )

        modules = []
        import_failures = {}
        if yara_x_backend is not None:
            modules.append(("yara_x", yara_x_backend))
        elif _YARA_X_IMPORT_ERROR:
            import_failures["yara_x"] = _YARA_X_IMPORT_ERROR
        if yara_backend is not None:
            modules.append(("yara", yara_backend))
        elif _YARA_IMPORT_ERROR:
            import_failures["yara"] = _YARA_IMPORT_ERROR

        for backend, module in modules:
            try:
                compiled, scanner = self._compile(backend, module, _RULES_SOURCE)
            except Exception as exc:
                warnings.append(f"{backend} embedded rules failed: {exc}")
                continue
            self._backend, self._compiled, self._scanner = backend, compiled, scanner
            digest = hashlib.sha256(_RULES_SOURCE.encode("utf-8")).hexdigest()
            version = getattr(module, "__version__", getattr(module, "YARA_VERSION", None))
            if version is None:
                try:
                    version = metadata.version("yara-x" if backend == "yara_x" else "yara-python")
                except metadata.PackageNotFoundError:
                    version = "unknown"
            self.metadata.update(
                backend=backend,
                version=str(version),
                rule_source_hashes={"embedded": digest},
                compiled_source_sha256=digest,
                custom_rules_loaded=False,
            )
            self.available = True
            break
        if self.available and custom_source is not None:
            # Compile independently. Custom matches cannot change the provenance,
            # confidence, or instance budget of the shipped rules.
            for backend, module in modules:
                try:
                    compiled, scanner = self._compile(backend, module, custom_source)
                except Exception as exc:
                    warnings.append(f"{backend} custom rules failed: {exc}")
                    continue
                self._custom = (backend, compiled, scanner)
                self.metadata["rule_source_hashes"]["custom"] = hashlib.sha256(
                    custom_source.encode("utf-8")
                ).hexdigest()
                self.metadata.update(custom_rules_loaded=True, custom_backend=backend)
                break
            if self._custom is None:
                warnings.append("Custom YARA rules rejected; using embedded rules only")
        if not self.available:
            warnings.extend(import_failures.values())
            warnings.append("YARA scanning disabled: no usable backend and compiled rules")
        self.metadata["configuration_warnings"] = warnings
        self.note = (
            ("; ".join(warnings) or None)
            if (
                not self.available or (custom_path and not self.metadata.get("custom_rules_loaded"))
            )
            else None
        )
        if self.note:
            log.info("YARA configuration: %s", self.note)

    def _compile(self, backend, module, source):
        if backend == "yara_x":
            compiled = module.compile(source)
            scanner = module.Scanner(compiled)
            scanner.set_timeout(self.timeout_seconds)
            return compiled, scanner
        return module.compile(source=source), None

    def scan(self, data: bytes) -> list[RawYaraMatch]:
        matches = self._scan_source(data, self._backend, self._compiled, self._scanner)
        if self._custom is not None and data:
            matches.extend(self._scan_source(data, *self._custom, custom=True))
        return matches

    def _scan_source(self, data, backend, compiled, scanner, *, custom=False):
        if not data:
            return []
        if not self.available:
            self.metadata["bytes_unavailable"] += len(data)
            return []
        self.metadata["bytes_attempted"] += len(data)
        try:
            if backend == "yara_x":
                matches = scanner.scan(data).matching_rules
            else:
                matches = compiled.match(data=data, timeout=self.timeout_seconds)
            results: list[RawYaraMatch] = []
            remaining = self.max_instances
            scan_truncated = False
            for match in matches:
                if len(results) >= _MAX_RULE_MATCHES:
                    scan_truncated = True
                    if results:
                        results[-1].truncated = True
                    break
                raw_meta = getattr(match, "metadata", None) or getattr(match, "meta", {})
                meta = dict(raw_meta) if raw_meta else {}
                offsets, summaries = [], []
                truncated = False
                patterns = getattr(match, "patterns", None) or getattr(match, "strings", [])
                for pattern in patterns:
                    for ident, off, blob in _string_instances(pattern, data):
                        if remaining <= 0:
                            truncated = True
                            break
                        if not 0 <= off < len(data):
                            raise ValueError(f"YARA returned an out-of-buffer offset: {off}")
                        offsets.append(off)
                        summaries.append(f"{str(ident)[:128]}@+0x{off:x}:{blob.hex()}")
                        remaining -= 1
                    if truncated:
                        break
                results.append(
                    RawYaraMatch(
                        rule_name=("custom:" if custom else "")
                        + str(
                            getattr(match, "identifier", None) or getattr(match, "rule", "unknown")
                        )[:256],
                        confidence=(
                            str(meta.get("confidence", "low")).lower() if not custom else "low"
                        ),
                        tags=[str(tag)[:128] for tag in list(getattr(match, "tags", []))[:32]],
                        strings=summaries,
                        offset=min(offsets) if offsets else None,
                        instance_offsets=sorted(set(offsets)),
                        truncated=truncated,
                    )
                )
                scan_truncated = scan_truncated or truncated
            if scan_truncated:
                self.metadata["truncation_count"] += 1
                self.metadata["bytes_reporting_truncated"] += len(data)
                self.metadata["last_truncation"] = (
                    "YARA match/string summaries exceeded configured limits"
                )
                log.warning("%s", self.metadata["last_truncation"])
            self.metadata["bytes_scanned"] += len(data)
            return results
        except Exception as exc:
            self.metadata["bytes_failed"] += len(data)
            self.failure_count += 1
            self.metadata["failure_count"] = self.failure_count
            self.metadata["last_failure"] = f"{type(exc).__name__}: {exc}"[:2048]
            log.warning("YARA scan failed: %s", self.metadata["last_failure"])
            return []


_default_scanner: YaraScanner | None = None


def _default() -> YaraScanner:
    global _default_scanner
    if _default_scanner is None:
        _default_scanner = YaraScanner()
    return _default_scanner


def configure_yara(custom_path: str | None = None) -> YaraScanner:
    return YaraScanner(custom_path)


def scan_buffer(data: bytes, scanner: YaraScanner | None = None) -> list[RawYaraMatch]:
    return (scanner if scanner is not None else _default()).scan(data)


def scan_failure_count(scanner: YaraScanner | None = None) -> int:
    return (scanner if scanner is not None else _default()).failure_count


def __getattr__(name: str):
    if name == "YARA_AVAILABLE":
        return _default().available
    if name == "YARA_ERROR_MSG":
        return _default().note or ""
    raise AttributeError(name)


ENTROPY_THRESHOLD = 6.5
SLEEP_MASK_ENTROPY_THRESHOLD = 6.2
ENTROPY_SAMPLE_BYTES = 4096
USER_MAX_64 = 0x7FFFFFFFFFFF
MAX_STACK_SCAN = 0x10000
MAX_RET_ADDRS = 16
MAX_REGION_BYTES = 0x100000
MAX_REGION_HITS = 128
MAX_SECTIONS = 96
MAX_LOADER_ENTRIES = 4096
MAX_VADS = 16384
MAX_PTE_CACHE_PAGES = 65536
MAX_FLS_SLOTS = 128
MAX_FLS_SLOT_CACHES = 1024
MAX_FLS_PE_HEADER_READS = 32
_FLS_CHUNKED_MIN_BUILD = 18362  # Win10 1903+ / Win11 chunked ntdll!RtlpFlsContext
_MODERN_FLS_BUILDS = frozenset({22000, 26300})
_FLS_MAX_CHUNKS = 8
_FLS_BASE_CHUNK_SLOTS = 16
_FLS_MAX_SLOTS_CHUNKED = 4080  # sum(16 << i for i in range(8))
_MAX_FLS_RING_HOPS = 4096
_MAX_FLS_SEED_THREADS = 256
_TEB_FLS_DATA_OFF = {False: 0x17C8, True: 0xFB4}
_PEB_FLS_CALLBACK_OFF = {False: 0x320, True: 0x20C}
_VAD_NODE_TYPES = frozenset(
    {
        "_MMVAD",
        "_MMVAD_SHORT",
        "_MMADDRESS_NODE",
        "_RTL_BALANCED_NODE",
        "_MM_AVL_NODE",
    }
)
MAX_CACHE_ERRORS = 32
MAX_ANALYSIS_NOTES = 64
MAX_DIAGNOSTIC_CHARS = 512
MAX_PE_REREADS = 16
MAX_PE_REREAD_BYTES = 0x20000
_DIAGNOSTICS_CAPPED = "Additional diagnostics omitted (reporting limit reached)"

SCORING: dict[str, int] = {
    "ANON_EXEC_TARGET": 20,
    "EXEC_STACK": 15,
    "UNBACKED_RET_ADDR": 20,
    "UNBACKED_STACK_PTR": 5,
    "SLEEP_MASK_PERM_FLIP": 20,
    "SLEEP_MASK_PERM_FLIP_LOW": 10,
    "SLEEP_MASK_PERM_FLIP_STACK_PTR": 10,
    "SLEEP_MASK_NOACCESS": 20,
    "SLEEP_MASK_NOACCESS_STACK_PTR": 10,
    "SLEEP_MASK_SUSPECTED": 20,
    "SLEEP_MASK_RW_LOW_ENTROPY": 15,
    "UNLINKED_MODULE": 5,
    "EXEC_FROM_NONEXEC_SECTION": 15,
    "EMBEDDED_PE": 20,
    "EMBEDDED_PE_NONEXEC": 5,
    "WIPED_HEADER": 5,
    "FIBER_TEB_STACK_MISMATCH": 10,
    "ANON_EXEC_FLS_CALLBACK": 20,
    "ANON_EXEC_FLS_SLOT_POINTER": 15,
    "FLS_CALLBACK_IN_NONEXEC_PE_SECTION": 15,
    "FIBER_TEB_FLS_MISMATCH": 10,
    "INVALID_FIBER_STACK_PTR": 15,
    "YARA_HIGH": 15,
    "YARA_MEDIUM": 10,
    "YARA_LOW": 0,
}
SUSPICIOUS_MIN = 30
HIGH_MIN = 50
REVIEW_MIN = 20
# A callback can earn 20 execution points. The bundled rules add at most 10.
# HIGH is reserved for a total of 35, which requires a high-confidence rule.
FLS_HIGH_MIN = 35


def _fls_severity(score: int) -> str:
    return (
        "HIGH"
        if score >= FLS_HIGH_MIN
        else "MEDIUM"
        if score >= SUSPICIOUS_MIN
        else "LOW"
        if score
        else "NONE"
    )


# Correlated observations contribute at most the strongest weight in their family.
# These are conservative triage weights, not probabilities of maliciousness.
_SCORE_FAMILIES = {
    "execution": frozenset(
        {
            "ANON_EXEC_CONTEXT_TARGET",
            "EXECUTABLE_STACK_VAD",
            "VAD_EXEC_LEAF_NX_DISCREPANCY",
            "TARGET_NOACCESS_PTE_INDICATION",
            "ANON_EXEC_CALL_SUFFIX_CANDIDATE",
            "WRITABLE_HIGH_ENTROPY_CALL_SUFFIX_CANDIDATE",
            "WRITABLE_CALL_SUFFIX_CANDIDATE",
            "VAD_EXEC_LEAF_NX_STACK_POINTER",
            "STACK_POINTER_NOACCESS_PTE_INDICATION",
            "ANON_EXEC_STACK_POINTER",
            "TARGET_IN_NONEXEC_PE_SECTION",
            "ANON_EXEC_FLS_CALLBACK",
            "ANON_EXEC_FLS_SLOT_POINTER",
            "FLS_CALLBACK_IN_NONEXEC_PE_SECTION",
        }
    ),
    "image": frozenset(
        {
            "IMAGE_ABSENT_FROM_OBSERVED_LOADER_LIST",
            "PE_SIGNATURE_OBSERVED",
            "ZERO_HEADER_ADJACENT_CODE_PATTERN",
        }
    ),
    "structure": frozenset(
        {"FIBER_TEB_STACK_MISMATCH", "FIBER_TEB_FLS_MISMATCH", "INVALID_FIBER_STACK_BOUNDS"}
    ),
}


def _record_score(components: dict[str, int], flag: str, weight: int) -> None:
    family = next((name for name, flags in _SCORE_FAMILIES.items() if flag in flags), flag)
    components[family] = max(components.get(family, 0), weight)


_NA_TYPES = tuple(
    t
    for t in (
        getattr(renderers, "NotApplicableValue", None),
        getattr(renderers, "NotAvailableValue", None),
    )
    if t
)


def _user_ptr(addr: int, is32: bool, maximum: int = 0) -> bool:
    ceiling = min(maximum or USER_MAX_64, 0xFFFFFFFF if is32 else USER_MAX_64)
    return type(addr) is int and 0x10000 <= addr <= ceiling


@dataclass
class _RingObservation:
    """One process view. The head's Blink indicates a position, never ownership."""

    status: str = "unavailable"
    walked: int | None = None
    blink_position: int | None = None

    def split_at(self, nodes: list[int], complete: bool) -> int | None:
        # Only a forward return to the head with an earlier observed tail
        # supports a split. A broken link before closure has no such boundary.
        position = self.blink_position
        if (
            not complete
            and self.status == "tail_mismatch"
            and self.walked == len(nodes)
            and position is not None
            and 0 < position < len(nodes)
        ):
            return position
        return None


# Keep the verified prefix if a link breaks. Only a return to the original
# head with a matching back link establishes a complete walk.
def _walk_fls_ring(
    layer: Any,
    head_va: int,
    is32: bool,
    max_hops: int = _MAX_FLS_RING_HOPS,
    *,
    stats: collections.Counter | None = None,
    observation: _RingObservation | None = None,
) -> tuple[list[int], bool]:
    """Record one termination reason per walk without publishing link addresses."""
    if type(max_hops) is not int or not 0 <= max_hops <= _MAX_FLS_RING_HOPS:
        raise ValueError("Invalid FLS ring hop limit")
    entry = struct.Struct("<II" if is32 else "<QQ")
    maximum = 0xFFFFFFFF if is32 else USER_MAX_64
    ring_nodes: list[int] = []
    blink_position = None

    def valid(address: int) -> bool:
        return (
            _user_ptr(address, is32, maximum)
            and address % (entry.size // 2) == 0
            and address <= maximum - entry.size + 1
        )

    def finish(reason: str) -> tuple[list[int], bool]:
        if observation is not None:
            observation.status = reason
            observation.walked = len(ring_nodes)
            observation.blink_position = blink_position
        if stats is not None:
            stats["fls_ring_nodes_walked"] += len(ring_nodes)
            stats["fls_ring_" + reason] += 1
        return ring_nodes, reason == "closed"

    if not valid(head_va):
        return finish("invalid_head")
    raw_head = read_unpadded(layer, head_va, entry.size)
    if len(raw_head) != entry.size:
        return finish("unreadable_head")
    curr, tail = entry.unpack(raw_head)
    prev = head_va
    seen_ring = set()
    while curr != head_va:
        if not valid(curr):
            return finish("invalid_link")
        if curr in seen_ring:
            return finish("cycle")
        if len(ring_nodes) >= max_hops:
            return finish("hop_limit")
        raw_entry = read_unpadded(layer, curr, entry.size)
        if len(raw_entry) != entry.size:
            return finish("unreadable_node")
        nxt, back = entry.unpack(raw_entry)
        if back != prev:
            return finish("backlink_mismatch")
        seen_ring.add(curr)
        ring_nodes.append(curr)
        if curr == tail:
            blink_position = len(ring_nodes)
        prev, curr = curr, nxt
    # The forward walk can close even when the head points to a different tail.
    return finish("closed" if tail == prev else "tail_mismatch")


def _bounded_diagnostic(messages: list[str], message: str, limit: int) -> int:
    message = str(message)
    if len(message) > MAX_DIAGNOSTIC_CHARS:
        message = message[: MAX_DIAGNOSTIC_CHARS - 3] + "..."
    if message in messages:
        return 0
    if len(messages) < limit - 1:
        messages.append(message)
        return 0
    omitted = 1 + sum(item != _DIAGNOSTICS_CAPPED for item in messages[limit - 1 :])
    del messages[limit - 1 :]
    messages.append(_DIAGNOSTICS_CAPPED)
    return omitted


def _note(r: FiberResult, message: str, status: str = "partial") -> None:
    omitted = _bounded_diagnostic(r.analysis_notes, message, MAX_ANALYSIS_NOTES)
    r.analysis_notes_omitted += omitted
    if omitted and r.analysis_status == "complete":
        r.analysis_status = "partial"
    if status == "unavailable" or (status == "partial" and r.analysis_status == "complete"):
        r.analysis_status = status


def _split_pe_candidates(data: bytes, base_va: int, previous_end: int, previous_byte: bytes):
    if previous_end == base_va and previous_byte == b"M" and data.startswith(b"Z"):
        yield base_va - 1
    pos = max(0, len(data) - MAX_PE_HEADER_BYTES)
    while True:
        pos = data.find(b"MZ", pos)
        if pos < 0:
            return
        tail = data[pos : pos + MAX_PE_HEADER_BYTES]
        candidate = pos
        pos += 2
        if len(tail) < 0x40:
            yield base_va + candidate
            continue
        nt = int.from_bytes(tail[0x3C:0x40], "little")
        if not 0x40 <= nt <= MAX_PE_HEADER_BYTES - 24:
            continue
        if len(tail) < nt + 24:
            yield base_va + candidate
            continue
        if tail[nt : nt + 4] != b"PE\x00\x00":
            continue
        sections = int.from_bytes(tail[nt + 6 : nt + 8], "little")
        optional_size = int.from_bytes(tail[nt + 20 : nt + 22], "little")
        needed = nt + 24 + optional_size + sections * 40
        if 1 <= sections <= MAX_SECTIONS and len(tail) < needed <= MAX_PE_HEADER_BYTES:
            yield base_va + candidate


class VadRec(NamedTuple):
    start: int
    end: int
    prot: str | None
    private: bool
    fname: str | None
    is_image: bool | None


# --- Process-local memory and FLS discovery ---


class ProcessCache:
    """Keep readable process records and track which lookups can establish absence."""

    def __init__(
        self,
        proc: Any,
        proc_layer: Any,
        is_wow64: bool,
        protect: dict,
        winnt: dict,
        stats: collections.Counter,
        raw_allowed: bool = False,
        build_number: int = 0,
        kernel_symbol_table: str = "",
        os_32bit: bool = False,
    ):
        self.modules: list[tuple[int, int, str]] = []
        self.vads: list[VadRec] = []
        self.modules_complete = True
        self.vads_complete = True
        self.module_errors: list[str] = []
        self.vad_errors: list[str] = []
        self.errors: list[str] = []
        self.errors_omitted = 0
        self.layer = proc_layer
        self.is_wow64 = is_wow64
        self._proc = proc
        self._stats = stats
        self._raw_allowed = raw_allowed
        self.fls_callback_tables: dict[bool, int] = {}
        self.fls_callbacks: dict[bool, dict[int, int]] = {}
        self.build_number = int(build_number or 0)
        self._kernel_symtab = kernel_symbol_table
        self._os32 = bool(os_32bit)
        self.fls_callbacks_complete: dict[bool, bool] = {}
        self.fls_mechanism: dict[bool, str] = {}
        self.fls_context_addrs: dict[bool, int] = {}
        self.fls_high_index: dict[bool, int] = {}
        self._ring_reviews = {}
        self.fls_ring_nodes: dict[bool, list[int]] = {}
        self.fls_ring_observations: dict[bool, _RingObservation] = {}
        self.fls_ring_complete: dict[bool, bool] = {}
        self.fls_seeds_found: dict[bool, int] = {}
        self.fls_resolution: dict[bool, str] = {}
        self._fls_values: dict[tuple[bool, int], array.array] = {}
        self.fls_live_user_threads: dict[bool, int] = {}
        self.fls_teb_unreadable: dict[bool, int] = {}
        self.fls_seed_incomplete: dict[bool, bool] = {}
        self.fiber_fls_offset_override: dict[bool, int] = {}
        self._fls_slot_cache_context: dict[tuple[bool, int], tuple] = {}
        self._fls_slots_cache: dict[tuple[bool, int], tuple[list[int], list[int], bool]] = {}
        self._fls_slot_ranges: dict[tuple[bool, int], list[tuple[int, int]]] = {}
        self._fls_slots_unreadable: dict[tuple[bool, int], list[tuple[int, int]]] = {}
        self._pte_state: collections.OrderedDict = collections.OrderedDict()
        self._fls_pe_sections: dict[int, list[tuple[int, int, str, bool]] | None] = {}
        self._fls_pe_header_reads = 0
        self._fls_pe_failures: dict[int, str] = {}
        self.fls_pe_section_status = "not_image"
        self._pte_ok = True
        self._load_modules(proc, stats)
        self._load_vads(proc, protect, winnt, stats)
        self.modules.sort(key=lambda m: m[0])
        self.vads.sort(key=lambda v: v.start)
        for left, right in zip(self.vads, self.vads[1:], strict=False):
            if left.end >= right.start:
                self._cache_error("vads", "VAD ranges overlap; address lookup misses are unknown")
                break
        self._mod_starts = [m[0] for m in self.modules]
        self._vad_starts = [v.start for v in self.vads]
        self._load_fls_callbacks(proc)

    def _cache_diagnostic(self, message: str) -> None:
        omitted = _bounded_diagnostic(self.errors, message, MAX_CACHE_ERRORS)
        self.errors_omitted += omitted
        self._stats["cache_diagnostics_omitted"] += omitted

    def _cache_error(self, kind: str, message: str) -> None:
        log.debug("CACHE_ERROR [%s] %s", kind, message)
        if kind == "modules":
            self.modules_complete = False
            _bounded_diagnostic(self.module_errors, message, MAX_CACHE_ERRORS)
        else:
            self.vads_complete = False
            _bounded_diagnostic(self.vad_errors, message, MAX_CACHE_ERRORS)
        self._cache_diagnostic(message)

    @staticmethod
    def _validated_module_name(name: str) -> str:
        """Validate decoded loader metadata before using it for attribution."""
        if not isinstance(name, str) or not name.strip():
            raise ValueError("empty or unavailable module name")
        if any(
            ord(c) < 32 or 0x7F <= ord(c) <= 0x9F or 0xD800 <= ord(c) <= 0xDFFF or ord(c) == 0xFFFD
            for c in name
        ):
            raise ValueError("malformed module name")
        return name.lower()

    def _read_module_name(self, length: int, maximum: int, buffer: int, user_max: int) -> str:
        """Read a bounded Windows UNICODE_STRING without replacement decoding."""
        if (
            not 0 < length <= maximum <= 0xFFFF
            or length % 2
            or maximum % 2
            or not 0x10000 <= buffer <= user_max
            or buffer + length - 1 > user_max
        ):
            raise ValueError("invalid UTF-16 descriptor")

        raw = read_unpadded(self.layer, buffer, length)
        if len(raw) != length:
            raise ValueError("truncated UTF-16 buffer")

        return self._validated_module_name(raw.decode("utf-16-le", errors="strict"))

    def _merge_module_name(self, identity, reader):
        """Reconcile repeated observations without trusting the first name."""
        _, base, end = identity
        key = (base, end)
        if not hasattr(self, "_module_observations"):
            self._module_observations: dict[tuple[int, int, int], str | None] = {}
            self._module_indices = {}
            self._module_conflicts = set()
        previous = self._module_observations.get(identity)
        try:
            name = reader()
        except Exception as exc:
            name = None
            if identity not in self._module_observations or previous is not None:
                self._stats["module_name_errors"] += 1
                self._cache_error(
                    "modules", f"module name at 0x{base:x}: {type(exc).__name__}: {exc}"
                )
        if previous is not None and name is not None and previous != name:
            self._module_conflicts.add(key)
        self._module_observations[identity] = name if name is not None else previous
        if key not in self._module_ranges:
            self._module_ranges.add(key)
            self._module_indices[key] = len(self.modules)
            self.modules.append((base, end, name or f"<unreadable_0x{base:x}>"))
        else:
            index = self._module_indices[key]
            old = self.modules[index][2]
            if key not in self._module_conflicts and name is not None:
                if old == f"<unreadable_0x{base:x}>":
                    self.modules[index] = (base, end, name)
                elif old != name:
                    self._module_conflicts.add(key)
        if key in self._module_conflicts:
            index = self._module_indices[key]
            marker = f"<conflicting_0x{base:x}>"
            if self.modules[index][2] != marker:
                self._stats["module_name_conflicts"] += 1
                self._cache_error("modules", f"conflicting module names at 0x{base:x}")
                self.modules[index] = (base, end, marker)

    def _module_record(self, m: Any) -> tuple[int, int, int]:
        base, size = int(m.DllBase), int(m.SizeOfImage)
        if base <= 0 or size <= 0 or base + size - 1 > USER_MAX_64:
            raise ValueError("invalid module range")
        identity = (int(m.vol.offset), base, base + size)

        def reader():
            descriptor = m.FullDllName
            return self._read_module_name(
                int(descriptor.Length),
                int(descriptor.MaximumLength),
                int(descriptor.Buffer),
                USER_MAX_64,
            )

        self._merge_module_name(identity, reader)
        return identity

    def _strict_loader_walk_32(self, ldr_va: int, getter: str) -> collections.Counter:
        """Walk a 32-bit _PEB_LDR_DATA.InLoadOrderModuleList via explicit 4-byte reads."""
        found: collections.Counter = collections.Counter()
        if not 0x10000 <= ldr_va <= 0xFFFFFFFF:
            raise ValueError(f"invalid 32-bit PEB loader address 0x{ldr_va:x}")
        raw_ldr = read_unpadded(self.layer, ldr_va, 0x14)
        if len(raw_ldr) != 0x14:
            raise ValueError(f"unreadable 32-bit _PEB_LDR_DATA at 0x{ldr_va:x}")
        if not raw_ldr[0x04]:
            self._cache_error("modules", f"{getter} loader initialization incomplete")
        sentinel = ldr_va + 0x0C  # _PEB_LDR_DATA32.InLoadOrderModuleList
        first, tail = struct.unpack_from("<II", raw_ldr, 0x0C)
        current, previous = first, sentinel
        seen: set[int] = set()
        while current != sentinel:
            if not 0x10000 <= current <= 0xFFFFFFFF:
                raise ValueError(f"invalid 32-bit loader link 0x{current:x}")
            if current in seen:
                raise ValueError(f"loader cycle does not return to head (0x{current:x})")
            if len(seen) >= MAX_LOADER_ENTRIES:
                raise ValueError(f"loader entry limit reached ({MAX_LOADER_ENTRIES})")
            seen.add(current)
            raw_entry = read_unpadded(self.layer, current, 0x2C)
            if len(raw_entry) != 0x2C:
                raise ValueError(f"unreadable 32-bit _LDR_DATA_TABLE_ENTRY at 0x{current:x}")
            following, blink = struct.unpack_from("<II", raw_entry, 0x00)
            if blink != previous:
                raise ValueError(f"loader backlink mismatch at 0x{current:x}")
            base, _, size = struct.unpack_from("<III", raw_entry, 0x18)
            name_len, name_max, name_buf = struct.unpack_from("<HHI", raw_entry, 0x24)
            try:
                if base <= 0 or size <= 0 or base + size - 1 > 0xFFFFFFFF:
                    raise ValueError("invalid module range")
                self._merge_module_name(
                    (current, base, base + size),
                    lambda length=name_len, maximum=name_max, buffer=name_buf: (
                        self._read_module_name(length, maximum, buffer, 0xFFFFFFFF)
                    ),
                )
                found[(current, base, base + size)] += 1
            except Exception as exc:
                self._stats["module_walk_errors"] += 1
                self._cache_error(
                    "modules",
                    f"{getter} module entry at 0x{current:x}: {type(exc).__name__}: {exc}",
                )
            previous, current = current, following
        if tail != previous:
            raise ValueError("loader head/tail linkage mismatch")
        return found

    def _strict_loader_walk(self, proc: Any, getter: str) -> collections.Counter:
        """Traverse symbol-backed links directly; LIST_ENTRY.to_list may stop silently."""
        found: collections.Counter = collections.Counter()
        try:
            peb = getattr(proc, getter)()
            if peb is None:
                raise ValueError("required PEB unavailable")
            pointer = peb.Ldr
            ldr_addr = int(pointer)
            if not ldr_addr:
                raise ValueError("null PEB loader pointer")
            type_leaf = pointer.vol.type_name.split("!")[-1]
            if getter == "get_peb32" or type_leaf == "unsigned long":
                return self._strict_loader_walk_32(ldr_addr, getter)
            sym_table = proc.get_symbol_table_name()
            ldr = pointer.dereference()
            if not bool(ldr.Initialized):
                self._cache_error("modules", f"{getter} loader initialization incomplete")
            if "!" in ldr.vol.type_name:
                sym_table = ldr.vol.type_name.rsplit("!", 1)[0]
            head = ldr.member("InLoadOrderModuleList")
            context = proc._context
            module_type = f"{sym_table}!_LDR_DATA_TABLE_ENTRY"
            relative = context.symbol_space.get_type(module_type).relative_child_offset(
                "InLoadOrderLinks"
            )
            if relative < 0:
                raise ValueError("invalid loader link member offset")
            sentinel = int(head.vol.offset)
            if not 0x10000 <= sentinel <= USER_MAX_64:
                raise ValueError("invalid loader list head")
            first, tail = int(head.Flink), int(head.Blink)
            current, previous = first, sentinel
            seen: set[int] = set()
            while current != sentinel:
                if not 0x10000 <= current <= USER_MAX_64 or current < relative:
                    raise ValueError(f"invalid loader link 0x{current:x}")
                if current in seen:
                    raise ValueError(f"loader cycle does not return to head (0x{current:x})")
                if len(seen) >= MAX_LOADER_ENTRIES:
                    raise ValueError(f"loader entry limit reached ({MAX_LOADER_ENTRIES})")
                seen.add(current)
                m = context.object(
                    module_type,
                    layer_name=head.vol.layer_name,
                    offset=current - relative,
                    native_layer_name=head.vol.native_layer_name or head.vol.layer_name,
                )
                link = m.member("InLoadOrderLinks")
                if int(link.vol.offset) != current or int(link.Blink) != previous:
                    raise ValueError(f"loader backlink mismatch at 0x{current:x}")
                following = int(link.Flink)
                try:
                    found[self._module_record(m)] += 1
                except Exception as exc:
                    self._stats["module_walk_errors"] += 1
                    self._cache_error(
                        "modules",
                        f"{getter} module entry at 0x{current:x}: {type(exc).__name__}: {exc}",
                    )
                previous, current = current, following
            if tail != previous or int(head.Flink) != first or int(head.Blink) != tail:
                raise ValueError("loader head/tail linkage mismatch")
        except Exception as exc:
            self._stats["module_walk_errors"] += 1
            self._cache_error("modules", f"{getter} loader validation: {type(exc).__name__}: {exc}")
        return found

    def _load_modules(self, proc: Any, stats: collections.Counter) -> None:
        self._module_ranges: set = set()
        direct_native = self._strict_loader_walk(proc, "get_peb")
        direct_wow32 = (
            self._strict_loader_walk(proc, "get_peb32") if self.is_wow64 else collections.Counter()
        )
        direct_all = direct_native + direct_wow32
        upstream: collections.Counter = collections.Counter()
        try:
            for index, m in enumerate(proc.load_order_modules()):
                if index >= MAX_LOADER_ENTRIES * (2 if self.is_wow64 else 1):
                    raise ValueError("upstream loader entry limit reached")
                try:
                    upstream[self._module_record(m)] += 1
                except Exception as exc:
                    stats["module_walk_errors"] += 1
                    self._cache_error("modules", f"module entry: {type(exc).__name__}: {exc}")
        except Exception as exc:
            stats["module_walk_errors"] += 1
            self._cache_error("modules", f"loader enumeration: {type(exc).__name__}: {exc}")
        if upstream != direct_all and not (self.is_wow64 and upstream == direct_native):
            stats["module_walk_mismatches"] += 1
            self._cache_error(
                "modules",
                "Direct symbol-backed loader entries differ from load_order_modules; completion unproven",
            )
        del self._module_ranges
        for attr in ("_module_observations", "_module_indices", "_module_conflicts"):
            if hasattr(self, attr):
                delattr(self, attr)

    def _vad_record(
        self,
        v: Any,
        protect: dict,
        winnt: dict,
        *,
        bounds: tuple[int, int] | None = None,
    ) -> tuple[int, int, int]:
        if bounds is None:
            start, end = int(v.get_start()), int(v.get_end())
        else:
            start, end = bounds
        if not 0 <= start <= end <= USER_MAX_64:
            raise ValueError("invalid VAD range")
        key = (start, end)
        if key not in self._vad_ranges:
            if len(self.vads) >= MAX_VADS:
                raise ValueError(f"VAD cache limit reached ({MAX_VADS})")
            prot = None
            try:
                if winnt:
                    prot = str(v.get_protection(protect, winnt)) or None
            except Exception as exc:
                self._stats["vad_protection_errors"] += 1
                self._cache_diagnostic(
                    f"VAD protection at 0x{start:x}: {type(exc).__name__}: {exc}"
                )
            if prot is None:
                self._cache_diagnostic(f"VAD protection unavailable at 0x{start:x}")
            private = bool(v.get_private_memory())
            fname = self._file_name(v) if not private else None
            image = False if private else self._is_image(v, fname, self._stats)
            if image is None:
                self._cache_diagnostic(f"VAD image mapping type unknown at 0x{start:x}")
            self._vad_ranges.add(key)
            self.vads.append(VadRec(start, end, prot, private, fname, image))
        return int(v.vol.offset), start, end

    def _strict_vad_walk(self, root: Any, protect: dict, winnt: dict) -> collections.Counter:
        """Bounded, iterative validation independent of traverse's silent returns."""
        found: collections.Counter = collections.Counter()
        pending: list[tuple[Any, int | None, int, int]] = [(root, None, 0, USER_MAX_64 + 1)]
        seen: set[int] = set()
        while pending:
            if len(seen) >= MAX_VADS:
                self._stats["vad_walk_limits"] += 1
                self._cache_error("vads", f"VAD validation node limit reached ({MAX_VADS})")
                break
            obj, expected, low, high = pending.pop()
            try:
                address = expected if expected is not None else int(obj.vol.offset)
                if not 0 < address <= 0xFFFFFFFFFFFFFFFF or address % 4:
                    raise ValueError(f"invalid VAD node address 0x{address:x}")
                if address in seen:
                    raise ValueError(f"duplicate/cyclic VAD node at 0x{address:x}")
                seen.add(address)
                self._stats["vad_nodes_examined"] += 1
                node = obj.dereference() if expected is not None else obj
                if int(node.vol.offset) != address:
                    raise ValueError("VAD child dereference changed node address")
            except Exception as exc:
                self._stats["vad_parse_errors"] += 1
                origin = f"child 0x{expected:x}" if expected is not None else "root"
                self._cache_error(
                    "vads", f"VAD {origin} node validation: {type(exc).__name__}: {exc}"
                )
                continue
            try:
                type_name = node.vol.type_name
                if "!" not in type_name or type_name.rsplit("!", 1)[-1] not in _VAD_NODE_TYPES:
                    raise ValueError("VAD node type unavailable or unrecognized")
            except Exception as exc:
                self._stats["vad_parse_errors"] += 1
                self._cache_error("vads", f"VAD type at 0x{address:x}: {type(exc).__name__}: {exc}")
                continue
            left_high, right_low = high, low
            root_sentinel = False
            try:
                tag = node.get_tag()
                if tag in ("VadS", "VadF"):
                    target = "_MMVAD_SHORT"
                elif isinstance(tag, str) and tag.startswith("Vad"):
                    target = "_MMVAD"
                else:
                    if expected is not None:
                        self._stats["vad_parse_errors"] += 1
                        self._cache_error(
                            "vads",
                            f"Unrecognized VAD tag in child at 0x{address:x}: {tag!r}",
                        )
                        continue
                    root_sentinel = True
                    raise ValueError(f"unrecognized/unreadable VAD tag {tag!r}")
                v = node.cast(target)
                identity = (int(v.vol.offset), int(v.get_start()), int(v.get_end()))
                if identity[0] != address:
                    raise ValueError("VAD cast changed node address")
                _, start, end = identity
                if not low <= start <= end < high:
                    raise ValueError(f"VAD range order/overlap violation at 0x{address:x}")
                self._vad_record(v, protect, winnt, bounds=(start, end))
                found[identity] += 1
                left_high, right_low = min(high, start), max(low, end + 1)
            except Exception as exc:
                self._stats["vad_parse_errors"] += 1
                self._cache_error(
                    "vads", f"VAD validation at 0x{address:x}: {type(exc).__name__}: {exc}"
                )
                if not root_sentinel:
                    continue
            for side, getter, child_low, child_high in (
                ("right", "get_right_child", right_low, high),
                ("left", "get_left_child", low, left_high),
            ):
                try:
                    pointer = getattr(node, getter)()
                    child = int(pointer)
                    if child == 0:
                        continue
                    if not 0 < child <= 0xFFFFFFFFFFFFFFFF or child % 4:
                        raise ValueError(f"invalid VAD child address 0x{child:x}")
                    pending.append((pointer, child, child_low, child_high))
                except Exception as exc:
                    self._stats["vad_parse_errors"] += 1
                    self._cache_error(
                        "vads", f"VAD {side} child at 0x{address:x}: {type(exc).__name__}: {exc}"
                    )
        return found

    def _load_vads(self, proc: Any, protect: dict, winnt: dict, stats: collections.Counter) -> None:
        self._vad_ranges: set = set()
        try:
            root = proc.get_vad_root()
            if root is None:
                raise ValueError("VAD root unavailable")
            root_type = getattr(getattr(root, "vol", None), "type_name", "")
            if not isinstance(root_type, str):
                root_type = ""
            if root_type.rsplit("!", 1)[-1] == "pointer":
                if int(root) == 0:
                    return
                root = root.dereference()
                root_type = getattr(root.vol, "type_name", "")
                if not isinstance(root_type, str):
                    root_type = ""
            if (
                "!" in root_type
                and root_type.rsplit("!", 1)[-1] in _VAD_NODE_TYPES
                and int(root.vol.offset) == 0
            ):
                return
            direct = self._strict_vad_walk(root, protect, winnt)
            upstream: collections.Counter = collections.Counter()
            try:
                for index, v in enumerate(root.traverse()):
                    if index >= MAX_VADS:
                        stats["vad_walk_limits"] += 1
                        raise ValueError(f"upstream VAD node limit reached ({MAX_VADS})")
                    try:
                        upstream[(int(v.vol.offset), int(v.get_start()), int(v.get_end()))] += 1
                    except Exception as exc:
                        stats["vad_parse_errors"] += 1
                        self._cache_error("vads", f"VAD entry: {type(exc).__name__}: {exc}")
            except Exception as exc:
                stats["vad_parse_errors"] += 1
                self._cache_error("vads", f"VAD enumeration: {type(exc).__name__}: {exc}")
            if direct != upstream:
                stats["vad_walk_mismatches"] += 1
                self._cache_error(
                    "vads",
                    "Direct symbol-backed VAD entries differ from traverse; completion unproven",
                )
        except Exception as exc:
            stats["vad_parse_errors"] += 1
            self._cache_error("vads", f"VAD root/enumeration: {type(exc).__name__}: {exc}")
        finally:
            del self._vad_ranges

    @staticmethod
    def _file_name(v: Any) -> str | None:
        try:
            fn = v.get_file_name()
        except Exception as exc:
            log.debug("VAD filename unavailable: %s", exc)
            return None
        if fn is None or (_NA_TYPES and isinstance(fn, _NA_TYPES)) or str(fn) in ("N/A", ""):
            return None
        return str(fn).lower()

    @staticmethod
    def _is_image(v: Any, fname: str | None, stats: collections.Counter) -> bool | None:
        # Long VADs may embed MMVAD_SHORT in Core.
        for path in (
            ("u", "VadFlags", "VadType"),
            ("Core", "u", "VadFlags", "VadType"),
        ):
            try:
                field = v
                for member in path:
                    field = getattr(field, member)
                vad_type = int(field)
                if 0 <= vad_type <= 7:
                    return vad_type == 2
            except (AttributeError, TypeError, ValueError, exceptions.InvalidAddressException):
                continue
        try:
            return bool(v.Subsection.ControlArea.u.Flags.Image)
        except Exception:
            stats["image_type_unavailable"] += 1
        return None

    def _is_ntdll_module(self, addr: int, is32: bool) -> tuple[int, int, str] | None:
        mod = self.find_module(addr)
        if mod is None:
            return None
        base, _end, name = mod
        if not (name.endswith("\\ntdll.dll") or name == "ntdll.dll"):
            return None
        if is32 and base >= 0x100000000:
            return None
        if not is32 and self.is_wow64 and (base < 0x100000000 or "\\syswow64\\" in name):
            return None
        if is32 and self.is_wow64 and "\\system32\\" in name:
            return None
        return mod

    def _seed_fls_data_ptrs(self, proc: Any, is32: bool) -> list[int]:
        """Collect non-null TEB.FlsData pointers from live user threads to seed ring discovery."""
        seeds: list[int] = []
        self.fls_seeds_found[is32] = 0
        self.fls_live_user_threads[is32] = 0
        self.fls_teb_unreadable[is32] = 0
        self.fls_seed_incomplete[is32] = False
        if not self._kernel_symtab:
            self.fls_seed_incomplete[is32] = True
            return seeds
        maximum = 0xFFFFFFFF if is32 else USER_MAX_64
        ptr_size = 4 if is32 else 8
        ptr_fmt = "<I" if is32 else "<Q"
        ethread_sym = f"{self._kernel_symtab}!_ETHREAD"
        teb64_type = f"{self._kernel_symtab}!_TEB"
        teb_type_name = f"{self._kernel_symtab}!{'_TEB32' if is32 and not self._os32 else '_TEB'}"
        context = getattr(proc, "_context", None)
        live_attempted = 0
        try:
            for total_walked, thread in enumerate(
                proc.ThreadListHead.to_list(ethread_sym, "ThreadListEntry")
            ):
                if len(seeds) >= 4:
                    self.fls_seed_incomplete[is32] = True
                    break
                if total_walked >= _MAX_THREADS:
                    self.fls_seed_incomplete[is32] = True
                    break
                if _thread_terminated(thread):
                    continue
                try:
                    teb_va = int(thread.Tcb.Teb)
                except Exception:
                    self.fls_teb_unreadable[is32] += 1
                    continue
                if not _user_ptr(teb_va, self._os32, USER_MAX_64):
                    continue
                self.fls_live_user_threads[is32] += 1
                if live_attempted >= _MAX_FLS_SEED_THREADS:
                    self.fls_seed_incomplete[is32] = True
                    break
                live_attempted += 1
                target_teb = teb_va
                if is32 and not self._os32:
                    delta = None
                    if context is not None:
                        try:
                            teb64_obj = context.object(
                                teb64_type, layer_name=self.layer.name, offset=teb_va
                            )
                            delta = int(teb64_obj.WowTebOffset)
                        except Exception:
                            delta = None
                    if delta is None:
                        if not self._raw_allowed:
                            self.fls_teb_unreadable[is32] += 1
                            continue
                        raw_delta = read_unpadded(self.layer, teb_va + _WOW_TEB_OFFSET, 4)
                        if len(raw_delta) != 4:
                            self.fls_teb_unreadable[is32] += 1
                            continue
                        delta = struct.unpack("<i", raw_delta)[0]
                    try:
                        delta = _signed_wow_teb_offset(delta)
                    except ValueError:
                        self.fls_teb_unreadable[is32] += 1
                        continue
                    target_teb = teb_va + delta
                    if not delta or not 0x10000 <= target_teb <= 0xFFFFEFFF:
                        self.fls_teb_unreadable[is32] += 1
                        continue
                    self_raw = read_unpadded(self.layer, target_teb + 0x18, 4)
                    if len(self_raw) != 4 or struct.unpack("<I", self_raw)[0] != target_teb:
                        self.fls_teb_unreadable[is32] += 1
                        continue
                fls_va = 0
                fls_read_ok = False
                if context is not None:
                    try:
                        teb_obj = context.object(
                            teb_type_name, layer_name=self.layer.name, offset=target_teb
                        )
                        fls_va = int(teb_obj.FlsData)
                        fls_read_ok = True
                    except Exception:
                        fls_va = 0
                if not fls_read_ok and self._raw_allowed:
                    raw_fls = read_unpadded(
                        self.layer, target_teb + _TEB_FLS_DATA_OFF[is32], ptr_size
                    )
                    if len(raw_fls) == ptr_size:
                        fls_va = struct.unpack(ptr_fmt, raw_fls)[0]
                        fls_read_ok = True
                if not fls_read_ok:
                    self.fls_teb_unreadable[is32] += 1
                    continue
                if (
                    _user_ptr(fls_va, is32, maximum)
                    and fls_va % ptr_size == 0
                    and fls_va not in seeds
                ):
                    seeds.append(fls_va)
        except Exception as exc:
            self.fls_seed_incomplete[is32] = True
            log.debug("FLS seed thread peek stopped: %s", exc)
        if self.fls_teb_unreadable[is32]:
            self.fls_seed_incomplete[is32] = True
        self._stats["fls_seed_threads_attempted"] += live_attempted
        self._stats["fls_seed_threads_unreadable"] += self.fls_teb_unreadable[is32]
        self._stats["fls_seed_search_partial"] += int(self.fls_seed_incomplete[is32])
        self._stats["fls_unique_seeds"] += len(seeds)
        self.fls_seeds_found[is32] = len(seeds)
        return seeds

    def _validate_fls_layout(
        self,
        head_va: int,
        chunks_va: int,
        high_index_va: int,
        ntdll: tuple[int, int, str],
        is32: bool,
    ) -> tuple[int, list[int]] | None:
        """Validate a candidate GLOBAL_FLS_DATA layout relative to fls_list_head."""
        ptr_size = 4 if is32 else 8
        ptr_fmt = "<I" if is32 else "<Q"
        maximum = 0xFFFFFFFF if is32 else USER_MAX_64
        null_cb_sentinel = (1 << (8 * ptr_size)) - 1

        if not (ntdll[0] <= chunks_va and chunks_va + _FLS_MAX_CHUNKS * ptr_size <= ntdll[1]):
            return None
        if not (ntdll[0] <= high_index_va and high_index_va + 4 <= ntdll[1]):
            return None
        raw_hi = read_unpadded(self.layer, high_index_va, 4)
        if len(raw_hi) != 4:
            return None
        high_index = struct.unpack("<I", raw_hi)[0]
        if high_index >= _FLS_MAX_SLOTS_CHUNKED:
            return None
        raw_chunks = read_unpadded(self.layer, chunks_va, _FLS_MAX_CHUNKS * ptr_size)
        if len(raw_chunks) != _FLS_MAX_CHUNKS * ptr_size:
            return None
        chunk_ptrs = list(to_uint_array(raw_chunks, ptr_size))

        # Windows allocates FLS chunks monotonically from chunk 0 up to the chunk holding high_index:
        # chunk i covers [base_idx, base_idx + (16 << i) - 1], where max_chunk = (high_index + 16).bit_length() - 5.
        max_chunk = (high_index + _FLS_BASE_CHUNK_SLOTS).bit_length() - 5
        if max_chunk < 0 or max_chunk >= _FLS_MAX_CHUNKS:
            return None
        if chunk_ptrs[0] == 0 and any(chunk_ptrs[1:]):
            return None
        allocated_chunks = [ptr for ptr in chunk_ptrs if ptr]
        if len(allocated_chunks) != len(set(allocated_chunks)):
            return None
        for ci, cptr in enumerate(chunk_ptrs):
            if ci <= max_chunk:
                if ci == 0 and high_index == 0 and cptr == 0:
                    continue
                if (
                    not _user_ptr(cptr, is32, maximum)
                    or cptr % ptr_size
                    or (self.vads_complete and self.find_vad(cptr) is None)
                ):
                    return None
            elif cptr != 0:
                # Allow an empty pre-allocated next chunk only if it is a valid VAD pointer;
                # reject arbitrary adjacent globals masquerading as chunk pointers.
                if (
                    not _user_ptr(cptr, is32, maximum)
                    or cptr % ptr_size
                    or (self.vads_complete and self.find_vad(cptr) is None)
                ):
                    return None
                if ci > max_chunk + 1:
                    return None

        if chunk_ptrs[0] != 0:
            c0 = chunk_ptrs[0]
            raw_cnt = read_unpadded(self.layer, c0, 4)
            if len(raw_cnt) != 4:
                return None
            c0_count = struct.unpack("<I", raw_cnt)[0]
            if c0_count > _FLS_BASE_CHUNK_SLOTS:
                return None
            # Verify any non-zero, non-sentinel callback entry in chunk 0 is a valid user pointer
            # (and resolves to a known VAD when VAD enumeration is complete).
            entry_size = (
                3 * ptr_size if self.build_number in (22000, 26300) and not is32 else 2 * ptr_size
            )
            header_pad = ptr_size
            limit = min(_FLS_BASE_CHUNK_SLOTS, high_index + 1)
            need = header_pad + limit * entry_size
            if c0 > maximum - need + 1:
                return None
            c0_blob = read_unpadded(self.layer, c0, need)
            usable = min(limit, max(0, (len(c0_blob) - header_pad) // entry_size))
            for j in range(usable):
                cb = struct.unpack_from(ptr_fmt, c0_blob, header_pad + j * entry_size + ptr_size)[0]
                if cb in (0, null_cb_sentinel):
                    continue
                if not _user_ptr(cb, is32, maximum):
                    self.fls_resolution[is32] = "FLS_CALLBACK_POINTER_INVALID"
                    return None
                if self.vads_complete and self.find_vad(cb) is None:
                    self.fls_resolution[is32] = "FLS_CALLBACK_VAD_INCONSISTENT"
                    return None
        return high_index, chunk_ptrs

    def _observe_fls_ring(self, head_va: int, is32: bool) -> tuple[list[int], bool]:
        observation = _RingObservation()
        result = _walk_fls_ring(
            self.layer, head_va, is32, stats=self._stats, observation=observation
        )
        self.fls_ring_observations[is32] = observation
        return result

    def _parse_rtlp_fls_context(self, head_va: int, is32: bool) -> bool:
        """Dynamically locate and parse ntdll!RtlpFlsContext relative to fls_list_head."""
        ptr_size = 4 if is32 else 8
        ptr_fmt = "<I" if is32 else "<Q"
        maximum = 0xFFFFFFFF if is32 else USER_MAX_64
        null_cb_sentinel = (1 << (8 * ptr_size)) - 1

        ntdll = self._is_ntdll_module(head_va, is32)
        if ntdll is None or head_va % ptr_size:
            return False

        # Ensure head_va sits inside a non-executable data section of ntdll when PE headers are readable.
        sec = self.pe_section(head_va)
        if sec is not None and sec[1]:
            return False

        # Native x64 build 22000 and the observed low-index build 26300 layout.
        # Do not interpret shifted or unsupported layouts as callback evidence.
        if self.build_number not in _MODERN_FLS_BUILDS or is32:
            self.fls_resolution[is32] = "FLS_LAYOUT_UNSUPPORTED"
            self._stats["fls_layout_unsupported"] += 1
            return False
        chunks_va = head_va - _FLS_MAX_CHUNKS * ptr_size
        self.fls_resolution[is32] = "FLS_LAYOUT_UNREADABLE_OR_INCONSISTENT"
        matched = self._validate_fls_layout(head_va, chunks_va, head_va + 2 * ptr_size, ntdll, is32)
        if matched is None:
            return False

        high_index, chunk_ptrs = matched
        # Build 26300 evidence covers only indices 0 through 6 in chunk zero.
        if self.build_number == 26300 and (high_index > 6 or any(chunk_ptrs[1:])):
            self.fls_resolution[is32] = (
                "FLS_HIGH_INDEX_UNSUPPORTED" if high_index > 6 else "FLS_EXTRA_CHUNK_UNSUPPORTED"
            )
            self._stats["fls_layout_unsupported"] += 1
            return False
        ctx_va = chunks_va - ptr_size  # SRWLOCK precedes fls_callback_chunks[8]

        # Walk the full circular fls_list_head ring to inventory every thread/fiber TEB_FLS_DATA block.
        ring_nodes, ring_complete = self._observe_fls_ring(head_va, is32)

        callbacks: dict[int, int] = {}
        all_chunks_ok = self.build_number in (22000, 26300) and not is32
        # Compare only the ranges that the parser actually intends to read.
        ranges: list[tuple[int, int, int]] = []
        conflicts: set[int] = set()
        stride = (3 if all_chunks_ok else 2) * ptr_size
        for ci, ptr in enumerate(chunk_ptrs):
            capacity = _FLS_BASE_CHUNK_SLOTS << ci
            slots = min(capacity, max(0, high_index + 1 - (capacity - _FLS_BASE_CHUNK_SLOTS)))
            size = ptr_size + slots * stride
            if not ptr or not slots:
                continue
            if not _user_ptr(ptr, is32, maximum) or ptr % ptr_size or ptr > maximum - size + 1:
                continue
            end = ptr + size
            if ptr < head_va + 2 * ptr_size + 4 and ctx_va < end:
                conflicts.add(ci)
            for other, start, stop in ranges:
                if ptr < stop and start < end:
                    conflicts.update((ci, other))
            ranges.append((ci, ptr, end))
        if conflicts:
            self._stats["fls_callback_chunk_conflicts"] += len(conflicts)
            all_chunks_ok = False
        for chunk_idx, chunk_va in enumerate(chunk_ptrs):
            if not chunk_va:
                continue
            chunk_slots = _FLS_BASE_CHUNK_SLOTS << chunk_idx
            base_index = chunk_slots - _FLS_BASE_CHUNK_SLOTS
            verified_layout = self.build_number in (22000, 26300) and not is32
            entry_size = (3 if verified_layout else 2) * ptr_size
            chunk_slots = min(chunk_slots, max(0, high_index + 1 - base_index))
            if not chunk_slots:
                continue
            header_pad = ptr_size  # ULONG count padded to pointer alignment
            need = header_pad + chunk_slots * entry_size
            if (
                chunk_idx in conflicts
                or not _user_ptr(chunk_va, is32, maximum)
                or chunk_va % ptr_size
                or chunk_va > maximum - need + 1
            ):
                all_chunks_ok = False
                continue
            blob = read_unpadded(self.layer, chunk_va, need)
            self._stats["fls_callback_table_bytes"] += len(blob)
            if len(blob) < need:
                all_chunks_ok = False
            usable = min(chunk_slots, max(0, (len(blob) - header_pad) // entry_size))
            if len(blob) >= header_pad:
                count = struct.unpack_from("<I", blob)[0]
                occupied = sum(
                    struct.unpack_from(ptr_fmt, blob, header_pad + j * entry_size + ptr_size)[0]
                    != 0
                    for j in range(usable)
                )
                if count > chunk_slots or count != occupied:
                    all_chunks_ok = False
            for j in range(usable):
                cb = struct.unpack_from(ptr_fmt, blob, header_pad + j * entry_size + ptr_size)[0]
                if cb in (0, null_cb_sentinel) or (verified_layout and base_index + j == 0):
                    continue
                if _user_ptr(cb, is32, maximum):
                    callbacks[base_index + j] = cb
                else:
                    all_chunks_ok = False

        self.fls_resolution[is32] = "RESOLVED"
        self.fls_mechanism[is32] = "rtlp_fls_context"
        self.fls_context_addrs[is32] = ctx_va
        self.fls_callback_tables[is32] = ctx_va
        self.fls_high_index[is32] = high_index
        self.fls_ring_nodes[is32] = ring_nodes
        self.fls_ring_complete[is32] = ring_complete
        self.fls_callbacks[is32] = callbacks
        self.fls_callbacks_complete[is32] = all_chunks_ok
        self._stats["fls_rtlp_contexts_resolved"] += 1
        return True

    def ensure_rtlp_fls_from_seed(self, seed_va: int, is32: bool) -> bool:
        """Walk LIST_ENTRY.Flink from a TEB_FLS_DATA pointer until hitting ntdll!RtlpFlsContext.fls_list_head."""
        if self.fls_mechanism.get(is32) == "rtlp_fls_context":
            return True
        if self.build_number >= _FLS_CHUNKED_MIN_BUILD and (
            self.build_number not in _MODERN_FLS_BUILDS or is32
        ):
            self.fls_resolution[is32] = "FLS_LAYOUT_UNSUPPORTED"
            return False
        ptr_size = 4 if is32 else 8
        ptr_fmt = "<I" if is32 else "<Q"
        maximum = 0xFFFFFFFF if is32 else USER_MAX_64
        if not _user_ptr(seed_va, is32, maximum) or seed_va % ptr_size:
            return False
        curr = seed_va
        seen = set()
        for _ in range(_MAX_FLS_RING_HOPS):
            if curr in seen or not _user_ptr(curr, is32, maximum) or curr % ptr_size:
                break
            seen.add(curr)
            if self._is_ntdll_module(curr, is32) is not None:
                if self._parse_rtlp_fls_context(curr, is32):
                    return True
                break
            raw = read_unpadded(self.layer, curr, ptr_size)
            if len(raw) != ptr_size:
                break
            curr = struct.unpack(ptr_fmt, raw)[0]
        return False

    def _load_fls_callbacks(self, proc: Any) -> None:
        views: tuple[tuple[bool, str], ...]
        if self.is_wow64:
            views = ((False, "get_peb"), (True, "get_peb32"))
        else:
            is32 = getattr(self.layer, "bits_per_register", None) == 32
            views = ((is32, "get_peb"),)

        for is32, getter in views:
            self.fls_resolution[is32] = "FLS_CONTEXT_UNRESOLVED"
            self.fls_callback_tables[is32] = 0
            self.fls_callbacks[is32] = {}
            self.fls_callbacks_complete[is32] = False
            self.fls_mechanism[is32] = ""
            self.fls_context_addrs[is32] = 0
            self.fls_high_index[is32] = 0
            self.fls_ring_nodes[is32] = []
            self.fls_ring_observations.pop(is32, None)
            self.fls_ring_complete[is32] = False

            if self.build_number >= _FLS_CHUNKED_MIN_BUILD:
                seeds = self._seed_fls_data_ptrs(proc, is32)
                if is32 or self.build_number not in _MODERN_FLS_BUILDS:
                    self.fls_resolution[is32] = "FLS_LAYOUT_UNSUPPORTED"
                    self._stats["fls_layout_unsupported"] += 1
                elif not seeds:
                    self.fls_resolution[is32] = (
                        "FLS_SEED_SEARCH_INCOMPLETE"
                        if self.fls_seed_incomplete.get(is32)
                        else "FLS_NO_SEED_OBSERVED"
                    )
                else:
                    self.fls_resolution[is32] = "FLS_RING_HEAD_UNRESOLVED"
                for seed in seeds:
                    if self.ensure_rtlp_fls_from_seed(seed, is32):
                        break
                # Win10 1903+/Win11 removed _PEB.FlsCallback; never fall back to legacy PEB
                # offsets here so HeuristicEngine._fls() can still seed from fiber.fls_data.
                continue

            try:
                peb = getattr(proc, getter)()
                if peb is None:
                    raise ValueError("PEB unavailable")
                peb_address = int(peb.vol.offset)
                pointer_size = 4 if is32 else 8
                pointer_fmt = "<I" if is32 else "<Q"
                try:
                    callback_table = int(peb.FlsCallback)
                except (AttributeError, exceptions.SymbolError):
                    has_spare = (
                        peb.has_member("SparePointers")
                        if callable(getattr(peb, "has_member", None))
                        else hasattr(peb, "SparePointers")
                    )
                    if has_spare:
                        for seed in self._seed_fls_data_ptrs(proc, is32):
                            if self.ensure_rtlp_fls_from_seed(seed, is32):
                                break
                        continue
                    if not self._raw_allowed:
                        raise
                    raw = read_unpadded(
                        self.layer,
                        peb_address + _PEB_FLS_CALLBACK_OFF[is32],
                        pointer_size,
                    )
                    if len(raw) != pointer_size:
                        raise ValueError("PEB.FlsCallback field unreadable") from None
                    callback_table = struct.unpack(pointer_fmt, raw)[0]
                self.fls_resolution[is32] = "RESOLVED"
                self.fls_mechanism[is32] = "peb_legacy"
                self.fls_callback_tables[is32] = callback_table
                self.fls_context_addrs[is32] = callback_table
                # FlsListHead is an embedded LIST_ENTRY, not a pointer to one.
                # Resolve its address from the PEB symbols for this view.
                try:
                    head_va = int(peb.FlsListHead.vol.offset)
                    nodes, ring_complete = self._observe_fls_ring(head_va, is32)
                    self.fls_ring_nodes[is32] = nodes
                    self.fls_ring_complete[is32] = ring_complete
                except Exception as exc:
                    self._stats["fls_legacy_ring_read_errors"] += 1
                    self._cache_diagnostic(
                        f"{getter} FLS ring unavailable: {type(exc).__name__}: {exc}"
                    )
                if not callback_table:
                    self.fls_callbacks_complete[is32] = True
                    continue
                maximum = 0xFFFFFFFF if is32 else USER_MAX_64
                # Build 17763 native x64 and WOW64 tables have two-pointer
                # entries, corroborated by raw memory and PEB high indices.
                # Native x86 has not been independently verified.
                verified_layout = self.build_number == 17763 and (not is32 or self.is_wow64)
                stride = 2 * pointer_size if verified_layout else pointer_size
                count = MAX_FLS_SLOTS
                if verified_layout:
                    high = int(peb.FlsHighIndex)
                    if not 0 <= high < MAX_FLS_SLOTS:
                        raise ValueError("PEB.FlsHighIndex outside legacy slot range")
                    self.fls_high_index[is32] = high
                    count = high + 1
                table_size = count * stride
                if (
                    not _user_ptr(callback_table, is32, maximum)
                    or callback_table > maximum - table_size + 1
                ):
                    raise ValueError("PEB.FlsCallback array is outside user address space")
                data = read_unpadded(self.layer, callback_table, table_size)
                self._stats["fls_callback_table_bytes"] += len(data)
                callbacks: dict[int, int] = {}
                complete = len(data) == table_size
                # Other real legacy builds/views retain provisional recovery,
                # but must not claim verified callback index completeness.
                if self.build_number > 0 and not verified_layout:
                    complete = False
                    self._cache_diagnostic(f"{getter} legacy callback layout unverified")
                for index in range(min(count, len(data) // stride)):
                    pointer = struct.unpack_from(pointer_fmt, data, index * stride)[0]
                    if _user_ptr(pointer, is32, maximum):
                        callbacks[index] = pointer
                    elif pointer:
                        complete = False
                        self._stats["fls_legacy_callback_invalid"] += 1
                self.fls_callbacks[is32] = callbacks
                self.fls_callbacks_complete[is32] = complete
                if not complete:
                    self._stats["fls_callback_table_incomplete"] += 1
            except Exception as exc:
                self.fls_resolution[is32] = "FLS_LEGACY_TABLE_UNAVAILABLE"
                self._stats["fls_callback_read_errors"] += 1
                self._cache_diagnostic(
                    f"{getter} FLS callback table unavailable: {type(exc).__name__}: {exc}"
                )

    def fls_slot_index_unreadable(self, address: int, is32: bool, slot_idx: int) -> bool:
        """True if ``slot_idx`` falls inside an unreadable slot range for ``address``."""
        if not address:
            return False
        ranges = self._fls_slots_unreadable.get((is32, address))
        if not ranges:
            return False
        return any(lo <= slot_idx < hi for lo, hi in ranges)

    def fls_association_status(self, address: int, is32: bool, maximum: int) -> str:
        """Check ring membership and range ownership once per process view."""
        nodes = self.fls_ring_nodes.get(is32, [])
        # A node missing from a partial walk might be just beyond the last readable link.
        if not self.fls_ring_complete.get(is32, False):
            return "ring_incomplete"
        if len(nodes) > MAX_FLS_SLOT_CACHES:
            return "ring_check_limited"
        key = (is32, maximum, self.fls_context_addrs.get(is32), tuple(nodes))
        if key not in self._ring_reviews:
            members = set(nodes)
            if address not in members:
                return "outside_ring"
            # Populate cached ranges before testing for overlaps, including
            # other contexts that have not yet appeared in a fiber record.
            checked = True
            for node in nodes:
                _, _, readable = self.read_fls_slots(node, is32, maximum)
                if (is32, node) not in self._fls_slot_ranges or (
                    not readable and self.fls_mechanism.get(is32) == "rtlp_fls_context"
                ):
                    checked = False
            conflicts = self.fls_conflicting_contexts(is32, nodes)
            self._ring_reviews[key] = members, conflicts, checked
            self._stats["fls_association_rings_checked"] += 1
        members, conflicts, checked = self._ring_reviews[key]
        if address not in members:
            return "outside_ring"
        if address in conflicts:
            return "overlap"
        if len(members) != len(nodes):
            return "duplicate_nodes"
        return "member" if checked else "ranges_unverified"

    def fls_conflicting_contexts(self, is32: bool, nodes: list[int]) -> set[int]:
        """Identify distinct contexts with overlapping inspected virtual ranges."""
        ranges = sorted(
            (start, end, node)
            for node in set(nodes)
            for start, end in self._fls_slot_ranges.get((is32, node), [])
        )
        conflicts: set[int] = set()
        owners: set[int] = set()
        end = 0
        for start, stop, node in ranges:
            if start >= end:
                if len(owners) > 1:
                    conflicts.update(owners)
                owners = set()
                end = stop
            else:
                end = max(end, stop)
            owners.add(node)
        if len(owners) > 1:
            conflicts.update(owners)
        return conflicts

    def read_fls_slots(
        self, address: int, is32: bool, maximum: int
    ) -> tuple[list[int], list[int], bool]:
        if not address:
            return [], [], True
        key = (is32, address)
        maximum = min(maximum or USER_MAX_64, 0xFFFFFFFF if is32 else USER_MAX_64)
        context = (
            maximum,
            self.build_number,
            self.fls_mechanism.get(is32),
            self.fls_high_index.get(is32),
        )
        if key in self._fls_slots_cache:
            if self._fls_slot_cache_context.get(key) == context:
                return self._fls_slots_cache[key]
            del self._fls_slots_cache[key]
            self._fls_slot_cache_context.pop(key, None)
            self._fls_slots_unreadable.pop(key, None)
        self._fls_slot_ranges.pop(key, None)
        self._fls_values.pop(key, None)
        pointer_size = 4 if is32 else 8
        header_size = 2 * pointer_size
        use_chunked = (
            self.fls_mechanism.get(is32) == "rtlp_fls_context"
            or self.build_number >= _FLS_CHUNKED_MIN_BUILD
        )
        max_slots = _FLS_MAX_SLOTS_CHUNKED if use_chunked else MAX_FLS_SLOTS
        if not _user_ptr(address, is32, maximum) or address % pointer_size:
            self._stats["fls_slot_pointer_invalid"] += 1
            self._fls_slots_unreadable[key] = [(0, max_slots)]
            return [], [], False
        if len(self._fls_slots_cache) >= MAX_FLS_SLOT_CACHES:
            self._stats["fls_slot_cache_limit"] += 1
            self._fls_slots_unreadable[key] = [(0, max_slots)]
            return [], [], False

        values = array.array("I" if is32 else "Q")
        self._fls_values[key] = values
        if use_chunked:
            table_size = _FLS_MAX_CHUNKS * pointer_size
            if address > maximum - header_size - table_size + 1:
                self._stats["fls_slot_pointer_invalid"] += 1
                self._fls_slots_unreadable[key] = [(0, max_slots)]
                return [], [], False
            self._fls_slot_ranges[key] = [(address, address + header_size + table_size)]
            raw_ptrs = read_unpadded(self.layer, address + header_size, table_size)
            self._stats["fls_slot_bytes"] += len(raw_ptrs)
            if len(raw_ptrs) != _FLS_MAX_CHUNKS * pointer_size:
                self._stats["fls_slot_reads_incomplete"] += 1
                res: tuple[list[int], list[int], bool] = ([], [], False)
                self._fls_slots_cache[key] = res
                self._fls_slot_cache_context[key] = context
                self._fls_slots_unreadable[key] = [(0, _FLS_MAX_SLOTS_CHUNKED)]
                return res
            chunk_ptrs = list(to_uint_array(raw_ptrs, pointer_size))
            indices: list[int] = []
            pointers: list[int] = []
            unreadable_ranges: list[tuple[int, int]] = []
            all_ok = True
            chunk_ranges: list[tuple[int, int, int]] = []
            conflicting_chunks: set[int] = set()
            table_end = address + header_size + table_size
            verified_layout = (
                self.build_number in (22000, 26300)
                and not is32
                and self.fls_mechanism.get(is32) == "rtlp_fls_context"
            )

            for ci, cptr in enumerate(chunk_ptrs):
                if not cptr:
                    continue

                capacity = _FLS_BASE_CHUNK_SLOTS << ci
                base = capacity - _FLS_BASE_CHUNK_SLOTS
                slots = capacity

                if verified_layout:
                    slots = min(
                        capacity,
                        max(0, self.fls_high_index[is32] + 1 - base),
                    )

                if not slots:
                    continue

                size = (slots + 1) * pointer_size

                if (
                    not _user_ptr(cptr, is32, maximum)
                    or cptr % pointer_size
                    or cptr > maximum - size + 1
                ):
                    continue

                end = cptr + size

                if cptr < table_end and address < end:
                    conflicting_chunks.add(ci)

                for other_ci, other_start, other_end in chunk_ranges:
                    if cptr < other_end and other_start < end:
                        conflicting_chunks.update((ci, other_ci))

                chunk_ranges.append((ci, cptr, end))

            self._fls_slot_ranges[key] = [(address, table_end)] + [
                (start, end) for _, start, end in chunk_ranges
            ]
            if conflicting_chunks:
                self._stats["fls_slot_chunk_conflicts"] += len(conflicting_chunks)

            for chunk_idx, chunk_va in enumerate(chunk_ptrs):
                if not chunk_va:
                    continue
                chunk_slots = _FLS_BASE_CHUNK_SLOTS << chunk_idx
                base_index = chunk_slots - _FLS_BASE_CHUNK_SLOTS
                if verified_layout:
                    chunk_slots = min(
                        chunk_slots, max(0, self.fls_high_index[is32] + 1 - base_index)
                    )
                    if not chunk_slots:
                        continue
                if (
                    chunk_idx in conflicting_chunks
                    or not _user_ptr(chunk_va, is32, maximum)
                    or chunk_va % pointer_size
                ):
                    all_ok = False
                    unreadable_ranges.append((base_index, base_index + chunk_slots))
                    continue
                # Win10 1903+/Win11 reserves element [0] in each TEB_FLS_DATA chunk;
                # actual FLS slot values live at fls_data_chunks[chunk_idx][j + 1].
                need = (chunk_slots + 1) * pointer_size
                if chunk_va > maximum - need + 1:
                    all_ok = False
                    unreadable_ranges.append((base_index, base_index + chunk_slots))
                    continue
                blob = read_unpadded(self.layer, chunk_va, need)
                self._stats["fls_slot_bytes"] += len(blob)
                if len(blob) < need:
                    all_ok = False
                    readable_slots = max(0, (len(blob) // pointer_size) - 1)
                    if readable_slots < chunk_slots:
                        unreadable_ranges.append(
                            (base_index + readable_slots, base_index + chunk_slots)
                        )
                for j, val in enumerate(to_uint_array(blob, pointer_size)[1 : chunk_slots + 1]):
                    if val and not (verified_layout and base_index + j == 0):
                        indices.append(base_index + j)
                        values.append(val)
                        if _user_ptr(val, is32, maximum):
                            pointers.append(val)
            if not all_ok:
                self._stats["fls_slot_reads_incomplete"] += 1
            result = (indices, pointers, all_ok)
            self._fls_slots_cache[key] = result
            self._fls_slot_cache_context[key] = context
            self._fls_slots_unreadable[key] = unreadable_ranges
            return result

        slots_size = MAX_FLS_SLOTS * pointer_size
        if address > maximum - header_size - slots_size + 1:
            self._stats["fls_slot_pointer_invalid"] += 1
            self._fls_slots_unreadable[key] = [(0, MAX_FLS_SLOTS)]
            return [], [], False
        self._fls_slot_ranges[key] = [(address, address + header_size + slots_size)]
        data = read_unpadded(self.layer, address + header_size, slots_size)
        self._stats["fls_slot_bytes"] += len(data)
        indices, pointers = [], []
        for index, val in enumerate(to_uint_array(data, pointer_size)):
            if val:
                indices.append(index)
                values.append(val)
                if _user_ptr(val, is32, maximum):
                    pointers.append(val)
        complete = len(data) == slots_size
        unreadable_ranges = []
        if not complete:
            self._stats["fls_slot_reads_incomplete"] += 1
            readable_slots = len(data) // pointer_size
            if readable_slots < MAX_FLS_SLOTS:
                unreadable_ranges.append((readable_slots, MAX_FLS_SLOTS))
        result = (indices, pointers, complete)
        self._fls_slots_cache[key] = result
        self._fls_slot_cache_context[key] = context
        self._fls_slots_unreadable[key] = unreadable_ranges
        return result

    def pe_section(self, address: int, *, reader=None) -> tuple[str, bool] | None:
        self.fls_pe_section_status = "not_image"
        module = self.find_module(address)
        if module is not None:
            base, end = module[0], module[1]
        else:
            vad = self.find_vad(address)
            if vad is None or vad.private or vad.is_image is not True:
                return None
            base, end = vad.start, vad.end + 1
        if not base <= address < end:
            return None
        if base not in self._fls_pe_sections:
            if self._fls_pe_header_reads >= MAX_FLS_PE_HEADER_READS:
                self._stats["fls_pe_header_budget"] += 1
                self._fls_pe_sections[base] = None
                self._fls_pe_failures[base] = "header_budget"
                self.fls_pe_section_status = "header_budget"
                return None
            header_size = min(MAX_PE_HEADER_BYTES, end - base)
            data = read_unpadded(self.layer if reader is None else reader, base, header_size)
            self._stats["fls_pe_header_bytes"] += len(data)
            self._fls_pe_header_reads += 1
            info = parse_pe_headers(data)
            sections: list[tuple[int, int, str, bool]] | None = None
            if info is not None:
                nt = int.from_bytes(data[0x3C:0x40], "little")
                count = int.from_bytes(data[nt + 6 : nt + 8], "little")
                optional_size = int.from_bytes(data[nt + 20 : nt + 22], "little")
                offset = nt + 24 + optional_size
                sections = []
                for index in range(count):
                    entry = offset + index * 40
                    virtual_size, rva, raw_size = struct.unpack_from("<III", data, entry + 8)
                    characteristics = struct.unpack_from("<I", data, entry + 36)[0]
                    span = max(virtual_size, raw_size)
                    if span:
                        name = data[entry : entry + 8].decode("utf-8", "ignore").strip("\x00")
                        sections.append((rva, rva + span, name, bool(characteristics & 0x20000000)))
            if sections is None:
                self._fls_pe_failures[base] = "header_unreadable_or_invalid"
            self._fls_pe_sections[base] = sections
        sections = self._fls_pe_sections[base]
        if sections is None:
            self.fls_pe_section_status = self._fls_pe_failures[base]
            return None
        self.fls_pe_section_status = "outside_sections"
        for start, end_rva, name, executable in sections:
            if base + start <= address < base + end_rva:
                self.fls_pe_section_status = "classified"
                return name, executable
        return None

    @staticmethod
    def _classify_64bit_pte(entry: int) -> str:
        """Classify the present leaf NX bit. Non-present entries stay unknown."""
        if type(entry) is not int or not 0 <= entry < (1 << 64):
            return "unknown"
        if entry & 1:
            return "nx" if (entry & (1 << 63)) else "exec"
        # Software PTE layouts vary by build; do not infer protection from raw bits.
        return "unknown"

    def _raw_leaf_pte_state(self, page: int) -> str:
        """Inspect 64-bit leaf PTE, including non-present entries from PagedInvalidAddressException."""
        if not self._pte_ok:
            return "unknown"
        paged_exc_cls = getattr(exceptions, "PagedInvalidAddressException", None)
        try:
            fn = getattr(self.layer, "_translate_entry", None)
            fmt = getattr(self.layer, "_entry_format", "")
            if fn is None or not fmt or struct.calcsize(fmt) != 8:
                self._pte_ok = False
                self._stats["pte_check_unavailable"] += 1
                return "unknown"
            out = fn(page)
            entry = out[0] if isinstance(out, tuple) and out else out
            return self._classify_64bit_pte(entry)
        except exceptions.InvalidAddressException as exc:
            # Volatility 3's Intel._translate_entry raises PagedInvalidAddressException on
            # non-present PTEs (including PAGE_NOACCESS / PAGE_GUARD) and attaches the raw
            # entry on exc.entry with invalid_bits == 12 for 4 KiB leaf PTEs.
            if paged_exc_cls is not None and isinstance(exc, paged_exc_cls):
                raw_entry = getattr(exc, "entry", None)
                invalid_bits = getattr(exc, "invalid_bits", None)
                if isinstance(raw_entry, int) and invalid_bits == 12 and not (raw_entry & 1):
                    return self._classify_64bit_pte(raw_entry)
            return "unknown"
        except Exception as exc:
            self._pte_ok = False
            self._stats["pte_check_unavailable"] += 1
            log.debug("Leaf PTE check unavailable: %s", exc)
        return "unknown"

    def _leaf_executable(self, page: int) -> bool | None:
        """Present leaf NX bit only, NOT effective permissions through every level."""
        state = self._raw_leaf_pte_state(page)
        if state == "exec":
            return True
        if state == "nx":
            return False
        return None

    def page_pte_state(self, addr: int) -> str:
        """Cache leaf evidence. A noaccess state is reserved for future providers."""
        page = addr & ~(PAGE - 1)
        if page in self._pte_state:
            self._pte_state.move_to_end(page)
            return self._pte_state[page]
        state = self._raw_leaf_pte_state(page)
        if MAX_PTE_CACHE_PAGES > 0:
            while len(self._pte_state) >= MAX_PTE_CACHE_PAGES:
                self._pte_state.popitem(last=False)
                self._stats["pte_cache_evictions"] += 1
            self._pte_state[page] = state
        return state

    def dep_enforced(self) -> bool | None:
        """Process DEP policy is not established by leaf entries or architecture alone."""
        return None

    def page_exec(self, addr: int) -> bool | None:
        """Compatibility name: leaf NX evidence, not proof that execution is permitted."""
        state = self.page_pte_state(addr)
        if state == "exec":
            return True
        if state == "nx":
            return False
        return None

    def find_vad(self, addr: int) -> VadRec | None:
        i = bisect.bisect_right(self._vad_starts, addr) - 1
        if i >= 0 and self.vads[i].start <= addr <= self.vads[i].end:
            return self.vads[i]
        return None

    def find_module(self, addr: int) -> tuple[int, int, str] | None:
        i = bisect.bisect_right(self._mod_starts, addr) - 1
        if i >= 0 and self.modules[i][0] <= addr < self.modules[i][1]:
            return self.modules[i]
        return None


def _load_protect_tables(
    context: Any, kernel_name: str, stats: collections.Counter
) -> tuple[dict, dict]:
    winnt = (
        getattr(vadinfo, "winnt_protections", None)
        or getattr(vadinfo.VadInfo, "winnt_protections", None)
        or {}
    )
    if winnt:
        try:
            kernel = context.modules[kernel_name]
            fn = vadinfo.VadInfo.protect_values
            attempts = (
                lambda: fn(context, kernel.layer_name, kernel.symbol_table_name),
                lambda: fn(context, kernel_name),
            )
            for attempt in attempts:
                try:
                    return attempt(), winnt
                except TypeError:
                    continue
                except Exception as exc:
                    log.warning("VadInfo.protect_values failed: %s", exc)
                    break
        except Exception as exc:
            log.warning("VAD protection tables unavailable: %s", exc)
    stats["protect_tables_failed"] += 1
    return {}, {}


# --- Evidence evaluation ---


@dataclass(frozen=True)
class Protection:
    """Mapping evidence. Descriptions are for display only."""

    vad: VadRec | None
    leaf: str
    mapping: str

    @classmethod
    def observe(cls, cache, address):
        vad = cache.find_vad(address)
        if vad is None:
            return cls(None, "unknown", "unmapped" if cache.vads_complete else "unknown")
        return cls(vad, cache.page_pte_state(address), "mapped")

    @property
    def mapped_data_exec(self):
        v = self.vad
        return bool(
            v
            and not v.private
            and v.is_image is False
            and self.initial_exec
            and self.leaf == "exec"
        )

    @property
    def initial_exec(self):
        return bool(self.vad and self.vad.prot and "EXECUTE" in self.vad.prot)

    @property
    def changed(self):
        v = self.vad
        return bool(
            v
            and v.private
            and v.is_image is not True
            and v.prot == "PAGE_READWRITE"
            and self.leaf == "exec"
        )

    @property
    def private_nx(self):
        v = self.vad
        return bool(
            v
            and v.private
            and v.is_image is not True
            and v.prot
            and not self.initial_exec
            and self.leaf == "nx"
        )

    @property
    def status(self):
        if self.vad is None:
            return self.mapping
        known = self.leaf in ("exec", "nx", "noaccess")
        if self.vad.prot:
            return "initial_and_leaf" if known else "initial_only"
        return "leaf_only" if known else "unavailable"

    def describe(self, direct=False):
        v = self.vad
        if v is None:
            return False, "Unmapped" if self.mapping == "unmapped" else "VAD_LOOKUP_UNKNOWN"
        non_image = v.private and v.is_image is not True
        leaf = {
            "nx": "NX",
            "noaccess": "NOACCESS_OR_GUARD",
            "exec": "NX_CLEAR (effective permissions unverified)",
        }.get(self.leaf, "UNAVAILABLE")
        backing = v.fname or ("<anonymous>" if v.private else "<mapped>")
        if v.is_image is None and not v.private:
            backing += " (image type unknown)"
        if non_image and self.initial_exec and self.leaf == "unknown":
            leaf += " | PRIVATE_EXEC_VAD_UNVERIFIED"
        if self.changed:
            leaf += " | PRIVATE_RW_VAD_LEAF_NX_CLEAR"
        candidate = (non_image and self.initial_exec and self.leaf == "exec") or (
            direct and self.changed
        )
        return (
            candidate,
            f"{v.prot or 'VAD_PROTECTION_UNREADABLE'} (initial VAD) | {backing} | PTE_LEAF:{leaf}",
        )


class HeuristicEngine:
    """Attach observations to a fiber and combine related findings into a triage score."""

    def __init__(
        self,
        context: Any,
        kernel_name: str,
        entropy_threshold: float = ENTROPY_THRESHOLD,
        sample_size: int = ENTROPY_SAMPLE_BYTES,
        protect_tables: tuple[dict, dict] | None = None,
        *,
        yara_scanner: Any | None = None,
    ):
        self.ctx = context
        self.kernel_name = kernel_name
        self.e_thresh = entropy_threshold
        self.s_size = max(0, min(int(sample_size), MAX_REGION_BYTES))
        self.yara_scanner = yara_scanner if yara_scanner is not None else YaraScanner()
        self.stats: collections.Counter = collections.Counter()
        self.caches: dict[int, ProcessCache] = {}
        self._warned: set = set()
        self.raw_layout_allowed = False
        self.build_number = 0
        self.kernel_symbol_table = ""
        self.os_32bit = False
        if protect_tables is not None:
            self.protect, self.winnt = protect_tables
        else:
            self.protect, self.winnt = _load_protect_tables(context, kernel_name, self.stats)

    def get_cache(self, proc: Any, proc_layer: Any, is_wow64: bool) -> ProcessCache:
        key = int(proc.vol.offset)
        cache = self.caches.get(key)
        if cache is None:
            cache = ProcessCache(
                proc,
                proc_layer,
                is_wow64,
                self.protect,
                self.winnt,
                self.stats,
                raw_allowed=self.raw_layout_allowed,
                build_number=self.build_number,
                kernel_symbol_table=self.kernel_symbol_table,
                os_32bit=self.os_32bit,
            )
            self.caches[key] = cache
        return cache

    def drop_cache(self, proc: Any) -> None:
        try:
            self.caches.pop(int(proc.vol.offset), None)
        except Exception as exc:
            self.stats["cache_drop_errors"] += 1
            log.warning("Process cache key unavailable; clearing cached processes: %s", exc)
            self.caches.clear()

    def _record_error(self, r: FiberResult, stage: str, exc: Exception) -> None:
        if stage not in r.heuristic_errors:
            r.heuristic_errors.append(stage)
        _note(r, f"{stage}: {type(exc).__name__}: {exc}")
        self.stats["heuristic_errors"] += 1
        if stage not in self._warned:
            self._warned.add(stage)
            log.warning("Heuristic stage '%s' failed (%s: %s)", stage, type(exc).__name__, exc)
        else:
            log.debug("Heuristic stage '%s' failed again: %s", stage, exc, exc_info=exc)

    def annotate(self, r: FiberResult, proc: Any, proc_layer: Any, is_wow64: bool) -> FiberResult:
        if not r.discovery_confidence:
            r.discovery_confidence = {
                "teb": "high",
                "pointer_graph": "low" if not r.is_active else "medium",
                "deep_scan": "low",
            }.get(r.discovery_source, "low")
        if not r.user_address_max:
            r.user_address_max = 0xFFFFFFFF if r.is_32bit else USER_MAX_64
        if r.saved_ip or r.saved_sp or r.saved_registers:
            r.saved_context_source = r.saved_context_source or "fiber_saved_context"
        if not r.is_active and r.discovery_source in ("pointer_graph", "deep_scan"):
            # Historical uncertainty is intrinsic even if every requested read succeeds.
            if (
                r.analysis_status == "partial"
                and r.discovery_only_partial
                and len(r.analysis_notes) == 1
            ):
                r.analysis_status = "complete"
            r.scope_limits.append("allocation_liveness_unknown")
            _note(
                r,
                "Allocation liveness and execution history are unverified",
                "complete",
            )
        if r.coverage_gap:
            _note(r, "Fiber discovery coverage unavailable", "unavailable")
            self._score(r)
            return r
        try:
            r.yara_available = bool(self.yara_scanner.available)
            r.yara_note = self.yara_scanner.note
            r.yara_metadata = dict(self.yara_scanner.metadata)
            if not r.yara_available or r.yara_note:
                _note(r, r.yara_note or "YARA unavailable")
        except Exception as exc:
            self._record_error(r, "yara_metadata", exc)
        try:
            cache = self.get_cache(proc, proc_layer, is_wow64)
        except Exception as exc:
            self._record_error(r, "cache", exc)
            _note(r, "Process analysis cache unavailable", "unavailable")
            self._score(r)
            return r
        if not cache.modules_complete:
            _note(r, "Loader enumeration incomplete; loader misses are unknown")
        if not cache.vads_complete:
            _note(r, "VAD enumeration incomplete; VAD misses are unknown")
        for reason in cache.errors:
            _note(r, reason)
        if cache.errors_omitted:
            _note(
                r,
                f"Process cache omitted {cache.errors_omitted} diagnostic details (reporting limits)",
            )
        # Resolve a target before looking it up in the VAD and module maps. If one
        # stage fails, retain what the other stages can still establish.
        stages = (
            ("structure", lambda: self._structure(r, cache)),
            ("fls", lambda: self._fls(r, cache)),
            ("resolve", lambda: self._resolve(r, cache, proc_layer)),
            ("vad", lambda: self._vad(r, cache)),
            ("module", lambda: self._module(r, cache, proc_layer)),
            ("entropy", lambda: self._entropy(r, cache, proc_layer)),
            ("region", lambda: self._region(r, cache, proc_layer)),
        )
        for name, fn in stages:
            try:
                fn()
            except Exception as exc:
                self._record_error(r, name, exc)
        self._score(r)
        return r

    def _fls(self, r: FiberResult, cache: ProcessCache, *, discovery_only=False) -> None:
        if r.association_status == "ambiguous":
            _note(r, "Conflicting thread claims prevent FLS attribution")
            return
        is32 = r.is_32bit
        if not cache.fls_mechanism.get(is32):
            current = r.is_active and r.teb_fls_data_known
            seed = (
                r.teb_fls_data if current else (r.fiber_fls_data if r.fiber_fls_data_known else 0)
            )
            if seed and cache.build_number >= _FLS_CHUNKED_MIN_BUILD:
                r.fls_seed_source = "current_teb" if current else "fiber"
                cache.ensure_rtlp_fls_from_seed(seed, is32)
        if not r.is_active and is32 in getattr(cache, "fiber_fls_offset_override", {}):
            r.fls_data_offset = cache.fiber_fls_offset_override[is32]
            r.fls_offset_basis = "corroborated_tebs"
            _note(r, f"FLS offset {r.fls_data_offset:#x} inferred from multiple TEBs")
        r.fls_mechanism = cache.fls_mechanism.get(is32, "")
        r.fls_context_status = getattr(cache, "fls_resolution", {}).get(
            is32, "RESOLVED" if r.fls_mechanism else "FLS_CONTEXT_UNRESOLVED"
        )
        r.rtlp_fls_context = cache.fls_context_addrs.get(is32, 0)
        r.peb_fls_callback = cache.fls_callback_tables.get(is32, 0)
        callbacks = cache.fls_callbacks.get(is32, {})
        r.fls_callback_indices = list(callbacks)
        r.fls_callback_pointers = list(callbacks.values())
        r.fls_callbacks_complete = cache.fls_callbacks_complete.get(is32, False)
        r.fls_registration_status = (
            "complete"
            if r.fls_callbacks_complete
            else "partial"
            if r.fls_mechanism
            else "unavailable"
        )
        if not r.fls_callbacks_complete:
            if r.fls_mechanism == "rtlp_fls_context":
                msg = "One or more ntdll!RtlpFlsContext callback chunks were incomplete or inconsistent"
            elif r.fls_mechanism == "peb_legacy":
                msg = "PEB FLS callback table was partially readable"
            else:
                msg = f"FLS callback table unavailable ({r.fls_context_status})"
            _note(r, msg, "partial")

        effective_fls = 0
        if r.is_active and r.teb_fls_data_known:
            # A known NULL on the current TEB supersedes a stale saved pointer.
            effective_fls = r.teb_fls_data
            r.fls_value_source = "current_teb"
            if not effective_fls and r.fiber_fls_data:
                _note(r, "Current TEB has no FLS data. Saved pointer was not correlated")
        elif r.fiber_fls_data_known and r.fiber_fls_data:
            effective_fls = r.fiber_fls_data
            r.fls_value_source = "fiber"
            if r.is_active:
                _note(r, "TEB FLS unavailable. Correlation uses the saved fiber field")

        r.fls_slots_attempted = bool(effective_fls)
        slot_layout_supported = (
            r.fls_mechanism == "peb_legacy" and 0 < cache.build_number < _FLS_CHUNKED_MIN_BUILD
        ) or (
            r.fls_mechanism == "rtlp_fls_context"
            and cache.build_number in (22000, 26300)
            and not is32
        )
        if effective_fls and not slot_layout_supported:
            _note(r, "FLS slot layout unsupported or unresolved; correlation skipped")
        elif effective_fls:
            indices, pointers, complete = cache.read_fls_slots(
                effective_fls,
                is32,
                r.user_address_max or (0xFFFFFFFF if is32 else USER_MAX_64),
            )
            # A raw FLS value may be a small integer. Keep the original index with each
            # value even when it cannot be used as a pointer.
            r.fls_slot_indices = indices
            r.fls_slot_pointers = pointers
            r.fls_slots_complete = complete
            r.fls_slot_status = "complete" if complete else "partial"
            if complete or indices:
                r.fls_association = cache.fls_association_status(
                    effective_fls, is32, r.user_address_max or (0xFFFFFFFF if is32 else USER_MAX_64)
                )
            if r.fls_association != "member":
                _note(
                    r,
                    f"FLS association unverified ({r.fls_association}). Raw slots retained without scoring",
                )
            values = getattr(cache, "_fls_values", {}).get((is32, effective_fls))
            if values is not None:
                r.fls_slot_observations = [
                    {
                        "index": idx,
                        "context_addr": effective_fls,
                        "raw_value": hex(value),
                        "pointer_like": _user_ptr(value, is32, r.user_address_max),
                        "callback_addr": callbacks.get(idx),
                    }
                    for idx, value in zip(indices, values, strict=True)
                ]
            if not complete:
                if (
                    r.fls_mechanism == "rtlp_fls_context"
                    or cache.build_number >= _FLS_CHUNKED_MIN_BUILD
                ):
                    slot_note = "One or more chunked TEB_FLS_DATA slot ranges were unreadable or inconsistent"
                else:
                    slot_note = (
                        "Fiber FLS slot block ended before 128 slots "
                        "(typical for smaller FLS allocations)"
                    )
                _note(r, slot_note, "partial")
        elif (r.is_active and r.teb_fls_data_known) or (not r.is_active and r.fiber_fls_data_known):
            r.fls_slots_complete = True
            r.fls_slot_status = "known_null"
            r.fls_association = "no_context"
        else:
            _note(
                r,
                "Fiber FlsData pointer unavailable; per-fiber FLS slot correlation skipped",
                "partial",
            )

        if (
            r.is_active
            and r.fiber_fls_data_known
            and r.teb_fls_data_known
            and r.fiber_fls_data
            and r.teb_fls_data
            and r.fiber_fls_data != r.teb_fls_data
        ):
            r.fiber_teb_fls_mismatch = True

        if discovery_only:
            return
        if effective_fls and r.fls_ownership == "unobserved" and r.fiber_addr:
            # Isolated reads cannot establish whether another candidate uses this context.
            _note(r, "FLS attribution requires process-wide reference review")
            return
        if r.fls_ownership == "shared":
            _note(
                r, "FLS context has competing fiber references. Values retained without attribution"
            )
            return
        if r.fls_association != "member":
            return
        slot_index_set = set(r.fls_slot_indices)
        confidence_rank = {"low": 1, "medium": 2, "high": 3}
        for idx, callback in callbacks.items():
            if not r.fls_slots_attempted:
                break
            if idx not in slot_index_set:
                continue
            is_priv_exec, pte_state = self._vad_exec_pte_state(cache, callback)
            if self._unbacked_exec(cache, callback) or (is_priv_exec and pte_state == "exec"):
                if callback not in r.fls_exec_callbacks:
                    r.fls_exec_callbacks.append(callback)
                confidence = (
                    "low"
                    if (
                        not cache.vads_complete
                        or not r.fls_callbacks_complete
                        or not r.fls_slots_complete
                        or (r.is_active and not r.teb_fls_data_known)
                    )
                    else "high"
                    if pte_state == "exec"
                    else "medium"
                )
                if confidence_rank[confidence] > confidence_rank.get(r.fls_callback_confidence, 0):
                    r.fls_callback_confidence = confidence
            elif is_priv_exec and pte_state == "nx":
                r.perm_flip_sleep_detected = True
                if callback not in r.perm_flip_sleep_addrs:
                    r.perm_flip_sleep_addrs.append(callback)
            elif is_priv_exec and pte_state == "noaccess":
                r.noaccess_sleep_detected = True
                if callback not in r.noaccess_sleep_addrs:
                    r.noaccess_sleep_addrs.append(callback)
            else:
                section = cache.pe_section(callback)
                if (section is not None and not section[1]) and (
                    callback not in r.fls_nonexec_pe_callbacks
                ):
                    r.fls_nonexec_pe_callbacks.append(callback)

        stack_vad = cache.find_vad(r.effective_stack_limit)
        for pointer in r.fls_slot_pointers:
            if pointer in (r.fiber_fls_data, r.teb_fls_data):
                continue
            v = cache.find_vad(pointer)
            if v is None or (stack_vad and v.start == stack_vad.start):
                continue
            if self._unbacked_exec(cache, pointer):
                if pointer not in r.fls_exec_slot_pointers:
                    r.fls_exec_slot_pointers.append(pointer)
            else:
                section = cache.pe_section(pointer)
                if (section is not None and not section[1]) and (
                    pointer not in r.fls_nonexec_pe_slot_pointers
                ):
                    r.fls_nonexec_pe_slot_pointers.append(pointer)

    @staticmethod
    def _unbacked_exec(c: ProcessCache, addr: int) -> bool:
        return HeuristicEngine._describe(c, addr)[0]

    @staticmethod
    def _vad_exec_pte_state(c: ProcessCache, addr: int) -> tuple[bool, str]:
        """Return a non-image executable-VAD or direct NX-clear candidate and leaf state."""
        v = c.find_vad(addr)
        if v is None:
            return False, "unknown"
        non_image = v.private and v.is_image is not True
        vad_exec = bool(v.prot and "EXECUTE" in v.prot)
        if non_image and vad_exec:
            return True, c.page_pte_state(addr)
        # Only positive leaf evidence extends the initial-VAD classification.
        # Do not infer an NX transition from an initially writable mapping.
        if v.private and v.is_image is not True and v.prot == "PAGE_READWRITE":
            state = c.page_pte_state(addr)
            if state == "exec":
                return True, state
        return False, "unknown"

    @staticmethod
    def _describe(c: ProcessCache, addr: int, *, direct_target: bool = False) -> tuple[bool, str]:
        return Protection.observe(c, addr).describe(direct_target)

    def _structure(self, r: FiberResult, c: ProcessCache) -> None:
        base, limit = r.effective_stack_base, r.effective_stack_limit
        ceiling = r.user_address_max or (0xFFFFFFFF if r.is_32bit else USER_MAX_64)
        invalid = base <= limit or limit < 0x10000 or base - 1 > ceiling
        if not invalid and c.vads_complete:
            invalid = c.find_vad(limit) is None or c.find_vad(base - 1) is None
        r.invalid_stack_ptr = r.invalid_stack_ptr or invalid
        if (
            r.is_active
            and r.teb_stack_known is True
            and (r.stack_base, r.stack_limit) != (r.teb_stack_base, r.teb_stack_limit)
        ):
            r.teb_stack_mismatch = True

    def _resolve(self, r: FiberResult, c: ProcessCache, lay: Any) -> None:
        def valid_ptr(addr):
            return _user_ptr(addr, r.is_32bit, r.user_address_max)

        if r.association_status == "ambiguous":
            r.context_source = "ambiguous"
            r.sp_unknown = True
            return
        if r.is_active:
            use_live = not r.live_ctx_unavailable and valid_ptr(r.live_ip)
            r.entry_ip = r.live_ip if use_live else 0
            r.context_source = "captured_user_trap_frame" if use_live else "unavailable"
            if not use_live:
                _note(r, "Live active-fiber IP unavailable; saved IP is historical context only")
        else:
            r.entry_ip = r.saved_ip if valid_ptr(r.saved_ip) else 0
            r.context_source = "saved" if r.entry_ip else "unavailable"
            if not r.entry_ip:
                _note(r, "Dormant saved IP unavailable")
        r.target_addr = r.entry_ip
        r.target_source = ("trap_ip" if r.is_active else "saved_ip") if r.entry_ip else ""
        if not r.is_active and not r.entry_ip and r.initialized_stack_target:
            r.target_addr = r.initialized_stack_target
            r.target_source = "initialized_stack_top"
            r.context_source = "initialized_candidate"
            _note(
                r,
                "Inferred startup stack target; saved RIP is zero; execution and allocation liveness unverified",
            )
        r.sp_unknown = r.active_sp == 0
        if r.sp_unknown:
            _note(r, "Stack pointer unknown; scanning bounded committed stack top")

        # A discrepancy does not establish prior protection or a cause.
        direct_leaf_candidate = False
        if r.entry_ip:
            is_priv_exec, pte_state = self._vad_exec_pte_state(c, r.entry_ip)
            direct_leaf_candidate = is_priv_exec and pte_state == "exec"
            if is_priv_exec and pte_state == "nx":
                r.perm_flip_sleep_detected = True
                if r.entry_ip not in r.perm_flip_sleep_addrs:
                    r.perm_flip_sleep_addrs.append(r.entry_ip)
            elif is_priv_exec and pte_state == "noaccess":
                r.noaccess_sleep_detected = True
                if r.entry_ip not in r.noaccess_sleep_addrs:
                    r.noaccess_sleep_addrs.append(r.entry_ip)

        sp, length = r.stack_scan_window(MAX_STACK_SCAN)
        if length:
            self._scan_stack(r, c, lay, sp)
        else:
            _note(r, "No valid committed-stack scan window")

        if not (
            r.entry_ip
            and (
                self._unbacked_exec(c, r.entry_ip)
                or direct_leaf_candidate
                or r.entry_ip in r.perm_flip_sleep_addrs
                or r.entry_ip in r.noaccess_sleep_addrs
            )
        ):
            candidates = (
                (r.unbacked_ret_addrs, "stack_ret"),
                (r.perm_flip_sleep_addrs, "sleep_mask_perm_flip"),
                (r.noaccess_sleep_addrs, "sleep_mask_noaccess"),
                (r.unbacked_rw_ret_addrs, "stack_rw_candidate"),
                (r.fls_exec_callbacks, "fls_callback"),
                (r.fls_exec_slot_pointers, "fls_slot"),
                (r.unbacked_rw_low_ent_ret_addrs, "stack_rw_low_entropy"),
                (r.perm_flip_stack_ptrs, "sleep_mask_perm_flip_ptr"),
                (r.noaccess_stack_ptrs, "sleep_mask_noaccess_ptr"),
                (r.unbacked_stack_ptrs, "stack_ptr"),
            )
            for addresses, source in candidates:
                for address in addresses:
                    if valid_ptr(address):
                        r.target_addr, r.target_source = address, source
                        return
                    _note(r, "Execution-target candidate outside user address range")

    def _scan_stack(self, r: FiberResult, c: ProcessCache, lay: Any, sp: int) -> None:
        size = 4 if r.is_32bit else 8
        origin = sp if r.active_sp else max(0x10000, r.effective_stack_limit)
        sp = (sp + size - 1) & ~(size - 1)
        prefix = max(0, sp - origin)
        if prefix:
            r.stack_excluded_prefix = prefix
            self.stats["stack_unscanned_bytes"] += prefix
            self.stats["stack_prefix_excluded_bytes"] += prefix
            r.scope_limits.append("bounded_stack")
            _note(r, f"Stack window excludes {prefix} bytes before the first aligned sample")
        length = min(max(0, r.effective_stack_base - sp), MAX_STACK_SCAN)
        if not length:
            return
        excluded = r.effective_stack_base - sp - length
        if excluded > 0:
            self.stats["stack_unscanned_bytes"] += excluded
            r.stack_excluded_suffix = excluded
            if "bounded_stack" not in r.scope_limits:
                r.scope_limits.append("bounded_stack")
            self.stats["stack_capped_bytes"] += excluded
            _note(
                r,
                f"Stack scan limited to {length} bytes above the scan start; remaining committed stack not inspected",
            )
        stack_vad = c.find_vad(sp)
        scan_stats: collections.Counter = collections.Counter()
        kinds: dict[int, str] = {}

        def retain(slot, ptr, kind):
            # A slot is visited only once because the runs do not overlap.
            r.stack_hits[kind] = r.stack_hits.get(kind, 0) + 1
            if len(r.stack_evidence) < 3 * MAX_RET_ADDRS:
                r.stack_evidence.append(StackEvidence(slot, ptr, kind))
            else:
                r.stack_records_omitted[kind] = r.stack_records_omitted.get(kind, 0) + 1

        for run_va, data in iter_mapped_runs(
            lay,
            sp,
            length,
            max_run=MAX_STACK_SCAN + PAGE,
            overlap=0,
            max_pages=MAX_STACK_SCAN // PAGE + 1,
            stats=scan_stats,
        ):
            if not r.stack_entropy:
                r.stack_entropy = calculate_entropy(data[: self.s_size])
            align = (-run_va) % size
            for index, ptr in enumerate(to_uint_array(data[align:], size)):
                slot = run_va + align + index * size
                if not _user_ptr(ptr, r.is_32bit, r.user_address_max):
                    continue
                if ptr in kinds:
                    if kinds[ptr]:
                        retain(slot, ptr, kinds[ptr])
                    continue
                kinds[ptr] = ""
                v = c.find_vad(ptr)
                if v is None or (stack_vad and v.start == stack_vad.start):
                    continue
                kind = ""
                is_priv_exec, pte_state = self._vad_exec_pte_state(c, ptr)
                if self._unbacked_exec(c, ptr):
                    call = is_call_return(pre_bytes(lay, ptr, 7))
                    addresses = r.unbacked_ret_addrs if call else r.unbacked_stack_ptrs
                    kind = "call_suffix_candidate" if call else "pointer"
                elif is_priv_exec and pte_state == "nx":
                    # Keep ordinary pointers separate from possible return addresses.
                    if c.find_module(ptr) is not None:
                        continue
                    call = is_call_return(pre_bytes(lay, ptr, 7))
                    if call:
                        r.perm_flip_sleep_detected = True
                        addresses = r.perm_flip_sleep_addrs
                        kind = "vad_exec_pte_nx_call_return"
                    else:
                        addresses = r.perm_flip_stack_ptrs
                        kind = "vad_exec_pte_nx_stack_pointer"
                elif is_priv_exec and pte_state == "noaccess":
                    # Reserved for a provider that can establish this state independently.
                    if c.find_module(ptr) is not None:
                        continue
                    call = is_call_return(pre_bytes(lay, ptr, 7))
                    if call:
                        r.noaccess_sleep_detected = True
                        addresses = r.noaccess_sleep_addrs
                        kind = "vad_exec_pte_noaccess_call_return"
                    else:
                        addresses = r.noaccess_stack_ptrs
                        kind = "vad_exec_pte_noaccess_stack_pointer"
                elif v.private and v.prot and "READWRITE" in v.prot and "EXECUTE" not in v.prot:
                    if c.find_module(ptr) is not None:
                        continue
                    if not is_call_return(pre_bytes(lay, ptr, 7)):
                        continue
                    sample_va, sample_len = _sample_window(v, ptr, PAGE)
                    page_data = read_unpadded(lay, sample_va, sample_len)
                    if len(page_data) < MIN_ENTROPY_SAMPLE:
                        _note(r, "Writable stack candidate entropy sample insufficient")
                        continue
                    if not _complete_entropy_sample(len(page_data), sample_len):
                        _note(r, "Writable stack candidate entropy read incomplete")
                        continue
                    if calculate_entropy(page_data) >= SLEEP_MASK_ENTROPY_THRESHOLD:
                        r.sleep_mask_detected = True
                        addresses = r.unbacked_rw_ret_addrs
                        kind = "writable_high_entropy_call_suffix_candidate"
                    else:
                        # Preserve the writable target even when the sample falls below the entropy threshold.
                        addresses = r.unbacked_rw_low_ent_ret_addrs
                        kind = "writable_low_entropy_call_suffix_candidate"
                else:
                    continue
                kinds[ptr] = kind
                if len(addresses) < MAX_RET_ADDRS:
                    addresses.append(ptr)
                else:
                    r.stack_addresses_omitted[kind] = r.stack_addresses_omitted.get(kind, 0) + 1
                retain(slot, ptr, kind)
        omitted = sum(r.stack_records_omitted.values())
        skipped = sum(r.stack_addresses_omitted.values())
        self.stats["stack_qualifying_slots"] += sum(r.stack_hits.values())
        self.stats["stack_records_retained"] += len(r.stack_evidence)
        self.stats["stack_records_omitted"] += omitted
        self.stats["stack_unique_addresses_omitted"] += skipped
        if omitted or skipped:
            r.scope_limits.append("stack_evidence_truncated")
            _note(
                r,
                f"Stack retention limits omitted {omitted} slot records and {skipped} distinct list entries",
            )
        missing = scan_stats["bytes_missing"]
        self.stats["stack_missing_bytes"] += missing
        self.stats["stack_pages_examined"] += scan_stats["pages_examined"]
        self.stats["stack_pages_probed"] += scan_stats["pages_probed"]
        self.stats["stack_unscanned_bytes"] += scan_stats["bytes_unscanned"]
        if scan_stats["bytes_unscanned"]:
            _note(r, f"Stack scan budget excluded {scan_stats['bytes_unscanned']} bytes")
        if missing:
            r.stack_paged_out = True
            _note(
                r,
                f"Stack scan missing {missing} of {length} bytes; mapped runs scanned independently",
            )

    def _vad(self, r: FiberResult, c: ProcessCache) -> None:
        target = Protection(None, "unknown", "unavailable")
        if _user_ptr(r.target_addr, r.is_32bit, r.user_address_max):
            direct = r.target_source in ("trap_ip", "live_ip", "saved_ip", "fls_callback")
            target = Protection.observe(c, r.target_addr)
            r.exec_vad_suspicious, r.exec_vad_desc = target.describe(direct)
            if target.mapped_data_exec:
                r.scope_limits.append("mapped_nonimage_exec_target")
            r.target_rw_leaf_clear = direct and target.changed
            if r.target_rw_leaf_clear:
                _note(
                    r,
                    "Private initially writable target has a present NX-clear leaf. Effective permissions are unverified",
                    "complete",
                )
        else:
            r.exec_vad_suspicious, r.exec_vad_desc = False, "TARGET_UNAVAILABLE"
            _note(r, "Execution target unavailable for VAD analysis")
        r.target_mapping = target.mapping
        r.target_leaf = target.leaf
        r.target_initial = (target.vad.prot or "") if target.vad else ""
        stack = Protection.observe(c, r.effective_stack_limit)
        r.stack_vad_suspicious, r.stack_vad_desc = stack.describe()
        observed = (target, stack)
        r.protection_missing = any(item.vad is not None and not item.vad.prot for item in observed)
        if r.protection_missing:
            _note(r, "VAD protection unavailable. Current execution permissions are unverified")
        if any(item.vad is not None and item.leaf == "unknown" for item in observed):
            _note(r, "Leaf PTE evidence unavailable")
        if target.initial_exec and target.leaf == "nx":
            _note(
                r,
                "Target leaf NX differs from initial executable VAD protection. Cause unknown",
                "complete",
            )
        if target.initial_exec and target.leaf == "noaccess":
            _note(
                r,
                "Target PTE indicates NOACCESS/GUARD inside an initial executable VAD",
                "complete",
            )

    def _module(self, r: FiberResult, c: ProcessCache, lay: Any) -> None:
        r.image_loader_absent = False
        if r.target_addr < 0x10000:
            return
        m = c.find_module(r.target_addr)
        if m:
            r.start_in_module, r.module_base, r.module_name = True, m[0], m[2]
            r.module_size = m[1] - m[0]
        else:
            v = c.find_vad(r.target_addr)
            if v and v.is_image is True:
                r.start_in_module = True
                r.module_base, r.module_name = v.start, v.fname or "<image mapping>"
                r.module_size = v.end + 1 - v.start
                if c.modules_complete:
                    r.image_loader_absent = True
                    _note(
                        r,
                        "Image mapping absent from observed loader list; historical unlinking not established",
                        "complete",
                    )
                else:
                    _note(r, "Image mapping loader membership unknown (incomplete enumeration)")
        if r.start_in_module:
            self._check_section_execute(r, lay)

    @staticmethod
    def _check_section_execute(r: FiberResult, lay: Any) -> None:
        if r.module_size and r.module_size < 0x40:
            _note(r, "Image mapping too small for a DOS header", "complete")
            return
        requested = (
            min(MAX_PE_HEADER_BYTES, r.module_size) if r.module_size else MAX_PE_HEADER_BYTES
        )
        data = read_unpadded(lay, r.module_base, requested)
        if len(data) < 0x40:
            r.pe_header_paged_out = True
            _note(r, "Partial DOS header read; section validation unavailable")
            return
        if data[:2] != b"MZ":
            _note(r, "Image DOS signature not observed; cause not established", "complete")
            return
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if not 0x40 <= e_lfanew <= MAX_PE_HEADER_BYTES - 24:
            _note(r, "Image PE header offset outside bounded validation range", "complete")
            return
        if len(data) < e_lfanew + 0x18:
            if len(data) < requested:
                r.pe_header_paged_out = True
                _note(r, "Partial NT header read; section validation unavailable")
            else:
                _note(r, "Image NT header outside module bounds", "complete")
            return
        if data[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
            _note(r, "Image NT signature not observed; cause not established", "complete")
            return
        nsec = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
        section_offset = e_lfanew + 0x18 + opt_size
        section_end = section_offset + nsec * 40
        if (
            1 <= nsec <= MAX_SECTIONS
            and section_end <= MAX_PE_HEADER_BYTES
            and len(data) < section_end
        ):
            if len(data) < requested:
                r.pe_header_paged_out = True
                _note(r, "Partial section-header read; section validation unavailable")
            else:
                _note(r, "Image section-header table outside module bounds", "complete")
            return
        info = parse_pe_headers(data)
        if info is None:
            _note(r, "Image PE headers failed bounded structural validation", "complete")
            return
        for i in range(nsec):
            o = section_offset + i * 40
            vsize, vaddr, rsize = struct.unpack_from("<III", data, o + 8)
            chars = struct.unpack_from("<I", data, o + 36)[0]
            span = max(vsize, rsize)
            if r.module_size and (vaddr >= r.module_size or span > r.module_size - vaddr):
                _note(r, "Image section extent outside module bounds", "complete")
                continue
            if span and r.module_base + vaddr <= r.target_addr < r.module_base + vaddr + span:
                if not chars & 0x20000000:
                    r.nonexec_section_target = True
                    r.nonexec_section_name = data[o : o + 8].decode("utf-8", "ignore").strip("\x00")
                break

    def _entropy(self, r: FiberResult, c: ProcessCache, lay: Any) -> None:
        if r.start_in_module and not r.image_loader_absent:
            return
        if not _user_ptr(r.target_addr, r.is_32bit, r.user_address_max):
            _note(r, "Target entropy unavailable: no valid user-space target")
            return
        v = c.find_vad(r.target_addr)
        if v is None:
            _note(r, "Target entropy unavailable: no containing VAD")
            return
        start, requested = _sample_window(v, r.target_addr, self.s_size)
        data = read_unpadded(lay, start, requested)
        r.entropy_sample_va, r.entropy_sample_size = start, len(data)
        r.entropy_contains_target = start <= r.target_addr < start + len(data)
        r.entropy_known = r.entropy_contains_target and len(data) >= MIN_ENTROPY_SAMPLE
        r.entropy_complete = _complete_entropy_sample(len(data), requested)
        if not r.entropy_complete:
            _note(
                r, "Target entropy sample insufficient or incomplete; not evidence of low entropy"
            )
        if not r.entropy_known:
            return
        r.entropy = calculate_entropy(data)
        r.high_entropy = r.entropy_complete and r.entropy >= self.e_thresh
        r.start_outside_module_high_entropy = (
            not r.start_in_module or r.image_loader_absent
        ) and r.high_entropy

    def _region(self, r: FiberResult, c: ProcessCache, lay: Any) -> None:
        if not _user_ptr(r.target_addr, r.is_32bit, r.user_address_max):
            _note(r, "Target region unavailable: no valid user-space target")
            return
        v = c.find_vad(r.target_addr)
        if v is None:
            _note(r, "Target region unavailable: no containing VAD")
            return
        target_page = r.target_addr & ~(PAGE - 1)
        if target_page + PAGE <= v.start + MAX_REGION_BYTES:
            win_start = v.start
        else:
            win_start = max(v.start, target_page - MAX_REGION_BYTES // 2)
        win_end = min(v.end + 1, win_start + MAX_REGION_BYTES)
        r.region_start, r.region_end = win_start, win_end
        if win_start > v.start or win_end < v.end + 1:
            r.scope_limits.append("bounded_region")
            _note(
                r,
                f"Target-region scan limited to {win_end - win_start} of {v.end + 1 - v.start} VAD bytes",
            )
        if r.start_in_module:
            self.stats["yara_image_windows_skipped"] += 1
            r.scope_limits.append("image_content_skipped")
            r.wiped_header_skipped_reason = (
                "image mapping content checks skipped; stomping/integrity not validated"
            )
            _note(
                r,
                "Image content scanning skipped; PE metadata checks do not validate stomping or code integrity",
            )
            return
        self.stats["yara_eligible_fiber_windows"] += 1
        at_alloc_base = win_start == v.start
        if not at_alloc_base:
            r.wiped_header_skipped_reason = "scan window does not start at the VAD base"
        scanner = self.yara_scanner
        failures_before = scanner.failure_count
        truncations_before = scanner.metadata.get("truncation_count", 0)
        first_pages: list[bytes] = []
        pe_seen = {hit.va for hit in r.pe_hits}
        yara_seen = {(hit.rule_name, hit.va, tuple(hit.instance_offsets)) for hit in r.yara_hits}
        scan_stats: collections.Counter = collections.Counter()
        reread_seen: set = set()
        reread_budget = MAX_PE_REREAD_BYTES
        previous_end, previous_byte = win_start, b""
        for run_va, run in iter_mapped_runs(lay, win_start, win_end - win_start, stats=scan_stats):
            for _, va, _ in scan_for_pe_headers(run, run_va):
                if va in pe_seen:
                    continue
                if len(r.pe_hits) >= MAX_REGION_HITS:
                    _note(r, "PE hit reporting capped")
                    break
                pe_seen.add(va)
                r.pe_hits.append(PEHit("vad", va - win_start, va, True))
                r.embedded_pe = True
            for va in _split_pe_candidates(run, run_va, previous_end, previous_byte):
                if va in pe_seen or va in reread_seen:
                    continue
                if (
                    len(reread_seen) >= MAX_PE_REREADS
                    or reread_budget <= 0
                    or len(r.pe_hits) >= MAX_REGION_HITS
                ):
                    _note(r, "PE boundary-header validation limited by reread/hit budget")
                    break
                reread_seen.add(va)
                available = min(MAX_PE_HEADER_BYTES, v.end + 1 - va)
                requested = min(available, reread_budget)
                if requested <= 0:
                    continue
                reread_budget -= requested
                self.stats["pe_header_reread_bytes_requested"] += requested
                header = read_unpadded(lay, va, requested)
                self.stats["pe_header_reread_bytes"] += len(header)
                if parse_pe_headers(header) is not None:
                    pe_seen.add(va)
                    r.pe_hits.append(PEHit("vad", va - win_start, va, True))
                    r.embedded_pe = True
                    _note(
                        r,
                        "PE header validated with bounded contiguous reread across run boundary",
                        "complete",
                    )
                elif len(header) < requested or requested < available:
                    _note(
                        r,
                        "PE header candidate crosses a mapped-run/scan boundary; bounded contiguous validation incomplete",
                    )
            previous_end, previous_byte = run_va + len(run), run[-1:]
            if r.yara_available:
                for m in scanner.scan(run):
                    offset = m.offset
                    if offset is not None and not 0 <= offset < len(run):
                        _note(r, "YARA returned out-of-bounds match offset; ignored")
                        continue
                    match_va = run_va + offset if offset is not None else None
                    key = (
                        m.rule_name,
                        match_va,
                        tuple(run_va - win_start + o for o in m.instance_offsets),
                    )
                    if key in yara_seen:
                        continue
                    if len(r.yara_hits) >= MAX_REGION_HITS:
                        _note(r, "YARA hit reporting capped")
                        break
                    yara_seen.add(key)
                    r.yara_hits.append(
                        YaraHit(
                            region="vad",
                            rule_name=m.rule_name,
                            confidence=m.confidence,
                            tags=list(m.tags)[:MAX_REGION_HITS],
                            offset=match_va - win_start if match_va is not None else None,
                            va=match_va,
                            strings=list(m.strings)[:MAX_REGION_HITS],
                            instance_offsets=[
                                run_va - win_start + o
                                for o in m.instance_offsets
                                if 0 <= o < len(run)
                            ],
                            truncated=bool(getattr(m, "truncated", False))
                            or len(m.strings) > MAX_REGION_HITS
                            or len(m.tags) > MAX_REGION_HITS
                            or any(not 0 <= o < len(run) for o in m.instance_offsets),
                        )
                    )
                    r.yara_matched = True
                    if r.yara_hits[-1].truncated:
                        _note(r, "YARA match details truncated")
            if at_alloc_base and run_va == win_start and not first_pages:
                first_pages = [run[i : i + PAGE] for i in range(0, min(len(run), 3 * PAGE), PAGE)]
        missing = scan_stats["bytes_missing"]
        self.stats["region_missing_bytes"] += missing
        self.stats["region_read_bytes"] += scan_stats["bytes_read"]
        self.stats["region_unscanned_bytes"] += scan_stats["bytes_unscanned"]
        self.stats["region_pages_examined"] += scan_stats["pages_examined"]
        self.stats["region_pages_probed"] += scan_stats["pages_probed"]
        if missing:
            _note(r, f"Target region scan missing {missing} bytes")
        if scan_stats["bytes_unscanned"]:
            _note(r, f"Target region scan left {scan_stats['bytes_unscanned']} bytes unscanned")
        r.yara_metadata = dict(scanner.metadata)
        if scanner.metadata.get("truncation_count", 0) > truncations_before:
            _note(r, "YARA match/string reporting truncated by scanner")
        if scanner.failure_count > failures_before:
            r.yara_note = (
                f"YARA scan failed {scanner.failure_count - failures_before} time(s) in this region"
            )
            _note(r, r.yara_note)
        if at_alloc_base:
            if len(first_pages) >= 2 and all(len(page) == PAGE for page in first_pages[:2]):
                page2 = (
                    first_pages[2] if len(first_pages) >= 3 and len(first_pages[2]) == PAGE else b""
                )
                hit, ent0, ent_code, idx, prologue = is_wiped_header(
                    first_pages[0], first_pages[1], page2
                )
                if hit:
                    r.wiped_header = True
                    r.wiped_header_hits = [
                        WipedHeaderHit(
                            "vad",
                            win_start,
                            win_start + idx * PAGE,
                            ent0,
                            ent_code,
                            prologue,
                        )
                    ]
            else:
                r.wiped_header_skipped_reason = (
                    "fewer than two complete contiguous mapped pages at the VAD base"
                )
                _note(
                    r,
                    "Zero-header/code pattern check unavailable: " + r.wiped_header_skipped_reason,
                )

    def _score(self, r: FiberResult) -> None:
        flags: list[str] = []
        components: dict[str, int] = {}

        def add(flag: str, weight: int) -> None:
            if flag not in flags:
                flags.append(flag)
            _record_score(components, flag, weight)

        confidence = r.discovery_confidence or (
            "low"
            if r.discovery_source == "deep_scan"
            else ("low" if not r.is_active else "medium")
            if r.discovery_source == "pointer_graph"
            else "high"
        )
        direct = (r.is_active and r.target_source in ("trap_ip", "live_ip")) or (
            not r.is_active and r.target_source == "saved_ip"
        )
        if direct and r.target_rw_leaf_clear:
            flags.append("PRIVATE_RW_VAD_LEAF_NX_CLEAR")
        if r.exec_vad_suspicious and direct:
            add(
                "ANON_EXEC_CONTEXT_TARGET",
                SCORING["ANON_EXEC_TARGET"],
            )
        if r.stack_vad_suspicious:
            add("EXECUTABLE_STACK_VAD", SCORING["EXEC_STACK"])
        sleep_masked = False
        if r.perm_flip_sleep_addrs or r.perm_flip_sleep_detected:
            sleep_masked = True
            flip_weight = SCORING["SLEEP_MASK_PERM_FLIP"]
            add("VAD_EXEC_LEAF_NX_DISCREPANCY", flip_weight)
        elif r.noaccess_sleep_addrs or r.noaccess_sleep_detected:
            sleep_masked = True
            noaccess_weight = SCORING["SLEEP_MASK_NOACCESS"]
            add("TARGET_NOACCESS_PTE_INDICATION", noaccess_weight)

        if r.unbacked_ret_addrs:
            add("ANON_EXEC_CALL_SUFFIX_CANDIDATE", SCORING["UNBACKED_RET_ADDR"])
        elif not sleep_masked:
            if r.unbacked_rw_ret_addrs or r.sleep_mask_detected:
                add("WRITABLE_HIGH_ENTROPY_CALL_SUFFIX_CANDIDATE", SCORING["SLEEP_MASK_SUSPECTED"])
            elif r.unbacked_rw_low_ent_ret_addrs:
                add("WRITABLE_CALL_SUFFIX_CANDIDATE", SCORING["SLEEP_MASK_RW_LOW_ENTROPY"])
            elif r.perm_flip_stack_ptrs:
                add("VAD_EXEC_LEAF_NX_STACK_POINTER", SCORING["SLEEP_MASK_PERM_FLIP_STACK_PTR"])
            elif r.noaccess_stack_ptrs:
                add(
                    "STACK_POINTER_NOACCESS_PTE_INDICATION",
                    SCORING["SLEEP_MASK_NOACCESS_STACK_PTR"],
                )
            elif r.unbacked_stack_ptrs or r.target_source == "stack_ptr":
                add("ANON_EXEC_STACK_POINTER", SCORING["UNBACKED_STACK_PTR"])

        if r.image_loader_absent:
            add("IMAGE_ABSENT_FROM_OBSERVED_LOADER_LIST", SCORING["UNLINKED_MODULE"])
        if r.nonexec_section_target:
            add("TARGET_IN_NONEXEC_PE_SECTION", SCORING["EXEC_FROM_NONEXEC_SECTION"])
        if r.start_outside_module_high_entropy:
            flags.append("HIGH_ENTROPY_TARGET_SAMPLE")
        if r.embedded_pe:
            add(
                "PE_SIGNATURE_OBSERVED",
                SCORING["EMBEDDED_PE"]
                if (
                    r.exec_vad_suspicious or r.perm_flip_sleep_detected or r.noaccess_sleep_detected
                )
                else SCORING["EMBEDDED_PE_NONEXEC"],
            )
        if r.wiped_header:
            add("ZERO_HEADER_ADJACENT_CODE_PATTERN", SCORING["WIPED_HEADER"])
        if r.teb_stack_mismatch:
            add("FIBER_TEB_STACK_MISMATCH", SCORING["FIBER_TEB_STACK_MISMATCH"])
        if r.fls_exec_callbacks:
            callback_weight = (
                SCORING["ANON_EXEC_FLS_CALLBACK"]
                if r.fls_callback_confidence == "high"
                else SCORING["ANON_EXEC_FLS_CALLBACK"] // 2
            )
            add("ANON_EXEC_FLS_CALLBACK", callback_weight)
        if r.fls_exec_slot_pointers:
            add("ANON_EXEC_FLS_SLOT_POINTER", SCORING["ANON_EXEC_FLS_SLOT_POINTER"])
        if r.fls_nonexec_pe_callbacks:
            add(
                "FLS_CALLBACK_IN_NONEXEC_PE_SECTION",
                SCORING["FLS_CALLBACK_IN_NONEXEC_PE_SECTION"],
            )
        if r.fiber_teb_fls_mismatch:
            add("FIBER_TEB_FLS_MISMATCH", SCORING["FIBER_TEB_FLS_MISMATCH"])
        if r.invalid_stack_ptr:
            add("INVALID_FIBER_STACK_BOUNDS", SCORING["INVALID_FIBER_STACK_PTR"])
        seen_rules = set()
        yara_weight = 0
        for hit in r.yara_hits:
            if not _yara_near_target(hit, r.target_addr, PAGE):
                continue
            if hit.rule_name not in seen_rules:
                seen_rules.add(hit.rule_name)
                flags.append(f"YARA_MATCH({hit.rule_name})")
            yara_weight = max(
                yara_weight, _yara_evidence_weight(hit, r.target_addr, r.region_start, r.region_end)
            )
        if yara_weight:
            _record_score(components, "yara", yara_weight)
        total = sum(components.values())
        for flag, active in (
            ("MAPPED_NONIMAGE_EXEC_TARGET", "mapped_nonimage_exec_target" in r.scope_limits),
            ("AMBIGUOUS_TEB_REFERENCE", r.association_status == "ambiguous"),
            ("SHARED_FLS_CONTEXT", r.fls_ownership == "shared"),
            ("REFERENCES_TRUNCATED", bool(r.references_omitted)),
            ("REFERENCED_FIBER_CANDIDATE", r.discovery_source == "pointer_graph"),
            (
                "TEB_ASSOCIATED",
                r.is_active
                and r.discovery_source == "teb"
                and not r.coverage_gap
                and bool(r.fiber_addr and r.teb_addr),
            ),
            (
                "STRUCTURAL_CANDIDATE",
                not r.is_active and r.discovery_source == "deep_scan" and not r.coverage_gap,
            ),
            ("ALLOCATION_LIVENESS_UNKNOWN", not r.coverage_gap),
            ("EXECUTION_HISTORY_UNKNOWN", not r.coverage_gap),
            ("POSSIBLY_FREED", r.possibly_freed),
            ("LOW_DISCOVERY_CONFIDENCE", confidence not in ("high", "medium")),
            ("FLS_ASSOCIATION_UNVERIFIED", r.fls_slots_attempted and r.fls_association != "member"),
            (
                "STACK_EVIDENCE_TRUNCATED",
                bool(r.stack_records_omitted or r.stack_addresses_omitted),
            ),
            ("SP_UNKNOWN", r.sp_unknown),
            ("STACK_PAGED_OUT", r.stack_paged_out),
            ("PE_HEADER_PAGED_OUT", r.pe_header_paged_out),
            ("LIVE_CTX_UNAVAILABLE", r.live_ctx_unavailable),
            (
                "VAD_PROTECTION_UNREADABLE",
                r.protection_missing,
            ),
            ("TARGET_UNMAPPED", r.target_mapping == "unmapped" and r.target_addr >= 0x10000),
            ("TARGET_UNKNOWN", r.target_addr < 0x10000),
            ("YARA_INCOMPLETE", bool(r.yara_note)),
            ("COVERAGE_GAP", r.coverage_gap),
        ):
            if active:
                flags.append(flag)
        if r.stack_paged_out or r.pe_header_paged_out:
            _note(r, "Memory needed for one or more analysis stages is missing")
        if r.heuristic_errors and r.analysis_status == "complete":
            _note(r, "One or more heuristic stages failed")
        if r.coverage_gap:
            _note(r, "Discovery coverage gap", "unavailable")
        flags.extend(f"HEURISTIC_ERROR({name})" for name in r.heuristic_errors)
        if r.analysis_status != "complete":
            flags.append("ANALYSIS_" + r.analysis_status.upper())
        if r.association_status == "ambiguous":
            flags.append(
                "TEB_CLAIMS(" + ",".join(str(x["tid"]) for x in r.thread_references[:8]) + ")"
            )
        r.flags = flags
        r.score_components = components
        r.score = total
        r.severity = (
            "HIGH"
            if total >= HIGH_MIN
            else "MEDIUM"
            if total >= SUSPICIOUS_MIN
            else "LOW"
            if total
            else "NONE"
        )
        r.suspicious = total >= SUSPICIOUS_MIN
        r.review = not r.suspicious and total >= REVIEW_MIN
        if r.suspicious:
            r.verdict = "SUSPICIOUS"
        elif r.review:
            r.verdict = "REVIEW"
        elif r.coverage_gap or r.verdict == "COVERAGE_GAP":
            r.verdict = "COVERAGE_GAP"
        elif r.analysis_status != "complete":
            r.verdict = "UNAVAILABLE" if r.analysis_status == "unavailable" else "PARTIAL"
        else:
            context_only = {
                "TEB_ASSOCIATED",
                "ALLOCATION_LIVENESS_UNKNOWN",
                "EXECUTION_HISTORY_UNKNOWN",
            }
            r.verdict = "INFO" if set(flags) - context_only else "NO_INDICATORS_DETECTED"


_MAX_VADS = MAX_VADS

_HAS_FIBER_DATA = 4
_MAX_PROCESSES = 65536
_MAX_THREADS = 16384
_MAX_LINKED_STACK_SCAN = 0x8000
_MAX_POINTER_PROBES = 512
_MAX_LINKED_FIBERS_PER_THREAD = 16
_MAX_LINKED_DEPTH = 4
_MAX_CANDIDATES = 256
_MAX_DEEP_PROBES = 65536
_MAX_VAD_SCAN = 64 * 1024 * 1024
_DEFAULT_DEEP_BYTES = 64 * 1024 * 1024
_SAMETEB_FLAGS_OFF = {False: 0x17EE, True: 0xFCA}
_FIBERDATA_OFF = {False: 0x20, True: 0x10}
_STACKBASE_OFF = {False: 0x08, True: 0x04}
_STACKLIMIT_OFF = {False: 0x10, True: 0x08}
_DEALLOC_OFF = {False: 0x1478, True: 0xE0C}
_WOW_TEB_OFFSET = 0x180C


class TebInfo(NamedTuple):
    fiber_ptr: int
    status: ReadStatus
    stack_base: int = 0
    stack_limit: int = 0
    dealloc: int = 0
    via_raw: bool = False
    has_fiber: bool | None = None
    current_reference: bool = False
    stack_known: bool = False
    dealloc_known: bool = False
    notes: tuple[str, ...] = ()
    fls_data: int = 0
    fls_known: bool = False


def _validated_pids(values):
    """Validate before deduplication: bool and int compare equal in sets."""
    if values is None:
        return set()
    if not values:
        raise ValueError("--pid requires at least one process ID. Omit it to scan all processes.")
    wanted = set()
    for pid in values:
        if not isinstance(pid, int) or isinstance(pid, bool) or pid < 0:
            raise ValueError("pid must contain nonnegative integers")
        wanted.add(pid)
    if not wanted:
        raise ValueError("Empty PID filter")
    return wanted


def _safe_int(fn, default=0):
    try:
        return int(fn())
    except (AttributeError, TypeError, ValueError, exceptions.InvalidAddressException):
        return default


def _signed_wow_teb_offset(delta: int) -> int:
    """Normalize a signed LONG or its unsigned 32-bit representation."""
    if not -(1 << 31) <= delta < (1 << 32):
        raise ValueError("WowTebOffset outside 32-bit range")
    return delta - (1 << 32) if delta >= (1 << 31) else delta


def _thread_terminated(thread) -> bool:
    """Skip only threads with an explicitly set termination flag.

    ExitTime can contain non-timestamp data in nonterminated ETHREAD
    objects. Missing termination flags must not exclude recoverable
    user-mode evidence.
    """
    flags = _safe_int(lambda: thread.CrossThreadFlags, default=None)
    return flags is not None and flags >= 0 and bool(flags & 1)


def _process_name(proc):
    try:
        return utility.array_to_string(proc.ImageFileName, errors="replace")
    except (AttributeError, TypeError, ValueError, RuntimeError, exceptions.VolatilityException):
        try:
            return str(proc.ImageFileName)[:64]
        except (
            AttributeError,
            TypeError,
            ValueError,
            RuntimeError,
            exceptions.VolatilityException,
        ):
            return "<unreadable>"


def _proc_key(proc):
    pid = int(proc.UniqueProcessId)
    try:
        created = int(proc.CreateTime.QuadPart)
    except AttributeError:
        created = int(proc.CreateTime)
    if created <= 0:
        raise ValueError("Process creation time unavailable")
    return pid, created


def _corroborated_offset(observations, nominal):
    offsets = set(observations.values())
    if len(observations) < 2 or len(offsets) != 1:
        return None
    offset = offsets.pop()
    return offset if offset is not None and offset != nominal else None


class _ProcessTracker:
    """Deduplicate usable processes separately from failed pool records."""

    def __init__(self):
        self.completed = set()
        self.failed_offsets = set()

    def resolve(self, scanner, kernel, proc, pid):
        # A failed pool record must not suppress a later, usable record for the same PID.
        if scanner.cfg.get("psscan") and proc.vol.layer_name != kernel.layer_name:
            location = (proc.vol.layer_name, int(proc.vol.offset))
            if location in self.failed_offsets:
                return None
            virtual = psscan.PsScan.virtual_process_from_physical(scanner.ctx, scanner.kern, proc)
            if virtual is None:
                self.failed_offsets.add(location)
                scanner.stats["physical_conversion_failures"] += 1
                return proc, None
            proc = virtual

        try:
            identity = _proc_key(proc)
        except (
            AttributeError,
            TypeError,
            ValueError,
            OverflowError,
            exceptions.InvalidAddressException,
        ):
            identity = (pid, int(proc.vol.offset), proc.vol.layer_name)
            scanner._problem("process_identity_fallback")
        if identity in self.completed:
            return None
        return proc, identity


# --- Fiber enumeration ---


def _summarize_yara(engine, metrics, reasons):
    """Report requested rule status even when no eligible window was scanned."""
    scanner = getattr(engine, "yara_scanner", None)
    metadata = getattr(scanner, "metadata", None)
    if not isinstance(metadata, dict):
        return
    metrics["yara_backend"] = metadata.get("backend", "unavailable")
    metrics["yara_source_bytes_scanned"] = metadata.get("bytes_scanned", 0)
    if scanner.note:
        reasons.add("yara_configuration_incomplete")
    if metadata.get("custom_rules_loaded"):
        metrics["yara_custom"] = "loaded"
        metrics["yara_custom_backend"] = metadata.get("custom_backend", "unknown")
    elif metadata.get("custom_requested"):
        metrics["yara_custom"] = "rejected"
        reasons.add("custom_yara_rejected")
    else:
        metrics["yara_custom"] = "not_requested"


class _DiscoveryIndex(set):
    """Hold only unannotated headers until all references in one process are known."""

    def __init__(self):
        super().__init__()
        self.rows = {}

    def register(self, row):
        key = (row.is_32bit, row.fiber_addr)
        self.add(key)
        self.rows[key] = row

    def reference(self, key, parent, source, location):
        row = self.rows.get(key)
        if row is None or parent.fiber_addr == row.fiber_addr:
            return
        if len(row.reference_sources) >= 32:
            row.references_omitted += 1
            return
        ref = {"parent_addr": parent.fiber_addr, "source": source}
        if source == "stack":
            ref["source_va"] = location
        elif source == "fls":
            ref["index"] = location
            ref["context_addr"] = _slot_address(parent)
        row.reference_sources.append(ref)


def _slot_address(row):
    if row.association_status == "ambiguous":
        return 0
    if row.is_active and row.teb_fls_data_known:
        return row.teb_fls_data
    return row.fiber_fls_data if row.fiber_fls_data_known else 0


def _thread_claim(tid, teb, info, ip, sp):
    return dict(
        tid=tid,
        teb_addr=teb,
        fls_addr=info.fls_data,
        fls_known=info.fls_known,
        stack_base=info.stack_base,
        stack_limit=info.stack_limit,
        stack_known=info.stack_known,
        dealloc_addr=info.dealloc,
        live_ip=ip,
        live_sp=sp,
        raw_layout=info.via_raw,
    )


def _resolve_claims(index):
    """Count shared contexts before scoring so a later discovery can qualify an earlier one."""
    groups = collections.Counter()
    for row in index.rows.values():
        claims = row.thread_references
        if len(claims) > 1 and row.association_status != "ambiguous":
            claims.sort(key=lambda x: (x["tid"], x["teb_addr"], tuple(x.values())))
            claims[:] = [claim for claim, _ in itertools.groupby(claims)]
        if len(claims) > 1 and row.association_status != "ambiguous":
            row.association_status = "ambiguous"
            row.discovery_confidence = "low"
            row.is_active = False
            row.tid = row.teb_addr = row.teb_fls_data = row.live_ip = row.live_sp = 0
            row.teb_stack_base = row.teb_stack_limit = row.teb_dealloc_stack = 0
            row.teb_stack_known = None
            row.current_teb_observed = row.teb_fls_data_known = row.teb_stack_mismatch = False
            row.live_ctx_unavailable = True
            row.fls_offset_basis = "ambiguous"
            row.analysis_notes.clear()
            row.analysis_notes_omitted = 0
            row.scope_limits.extend(("thread_association_unknown", "allocation_liveness_unknown"))
            _note(row, "Competing TEB references. No thread or live context selected")
        for address in _claimed_contexts(row):
            groups[row.is_32bit, address] += 1
    for row in index.rows.values():
        addr = _slot_address(row)
        if addr:
            row.fls_reference_count = groups[row.is_32bit, addr]
            row.fls_group_id = _evidence_id(
                "fls_context", row.process_identity, row.pid, row.is_32bit, addr
            )
            row.fls_ownership = "shared" if row.fls_reference_count > 1 else "single_reference"


def _claimed_contexts(row):
    if row.association_status == "ambiguous":
        return {c["fls_addr"] for c in row.thread_references if c["fls_known"] and c["fls_addr"]}
    addr = _slot_address(row)
    return {addr} if addr else set()


class FiberScanner:
    """Find current fibers first, then search for additional contexts within each process."""

    def __init__(self, ctx: Any, config: Any, kern: str, eng: HeuristicEngine, dumper: Any = None):
        self.ctx, self.cfg, self.kern, self.eng, self.dumper = ctx, config, kern, eng, dumper
        val = config.get("deep-max-bytes")
        self.deep_max = int(_DEFAULT_DEEP_BYTES if val is None else val)
        if self.deep_max < 0:
            raise ValueError("deep-max-bytes must be nonnegative")
        self.deep_small_first = bool(config.get("deep-small-first", False))
        self.deep_spread = bool(config.get("deep-spread", False))
        self.deep_read_max = int(config.get("deep-max-read-bytes") or 0)
        self.deep_attempt_max = int(config.get("deep-max-read-attempts") or 0)
        if self.deep_attempt_max < 0:
            raise ValueError("deep-max-read-attempts must be nonnegative")
        self.deep_vad_max = int(config.get("deep-max-vad-bytes") or _MAX_VAD_SCAN)
        if self.deep_read_max < 0 or self.deep_vad_max < 0:
            raise ValueError("deep read and VAD budgets must be nonnegative")
        self.stats: collections.Counter[str] = collections.Counter()
        self.coverage_reasons: set[str] = set()
        self._warned: set[str] = set()
        self._os32 = False
        self._raw_allowed = False
        self._native_user_max = 0
        self._build = 0

    def _problem(self, reason):
        self.coverage_reasons.add(reason)
        self.stats[reason] += 1

    def _note_error(self, key, exc):
        self._problem(key)
        if key not in self._warned:
            self._warned.add(key)
            log.warning("%s: %s: %s (further occurrences at DEBUG)", key, type(exc).__name__, exc)
        else:
            log.debug("%s: %s", key, exc, exc_info=exc)

    def _error_row(self, reason):
        res = FiberResult(
            proc_name="(scan)",
            is_active=False,
            is_32bit=None,
            discovery_source="",
            coverage_gap=True,
            verdict="ERROR",
            severity="NONE",
            analysis_status="unavailable",
            flags=[reason],
        )
        if (self.dumper is not None) and (not self.dumper.record(res, gap=True)):
            self._problem("manifest_record_failed")
        return res

    def _gap(self, pid, name, tid, status, addr=0, is32=None, reason=""):
        self._problem(status.value)
        flags = [status.value.upper()]
        if reason:
            flags.append(reason)
        is_teb_addr = status in (ReadStatus.TEB_UNREADABLE, ReadStatus.TEB_FLAGS_UNAVAILABLE) or (
            status == ReadStatus.INVALID_FIBER and "FiberData is null" in reason
        )
        res = FiberResult(
            pid=pid,
            proc_name=name,
            tid=tid,
            is_32bit=is32,
            discovery_source="",
            is_active=False,
            fiber_addr=0 if is_teb_addr else addr,
            teb_addr=addr if is_teb_addr else 0,
            read_status=status,
            coverage_gap=True,
            analysis_status="unavailable",
            verdict="COVERAGE_GAP",
            severity="NONE",
            flags=flags,
        )
        if (self.dumper is not None) and (not self.dumper.record(res, gap=True)):
            self._problem("manifest_record_failed")
        return res

    def _summary_row(self):
        merged = self.stats.copy()
        merged.update(self.eng.stats)
        _summarize_yara(self.eng, merged, self.coverage_reasons)
        lead = (
            "processes_total",
            "threads_total",
            "fibers_found",
            "linked_fibers_found",
            "deep_fibers_found",
        )
        flags = [f"{key}={merged.get(key, 0)}" for key in lead]
        flags.extend(f"{key}={value}" for key, value in sorted(merged.items()) if key not in lead)
        if self.coverage_reasons:
            flags.insert(0, "INCOMPLETE_COVERAGE(" + ",".join(sorted(self.coverage_reasons)) + ")")
        flags.append(
            "SCOPE=TEB-current+bounded-pointer-candidates+bounded-FLS-callbacks+bounded-FLS-slots"
            + ("+bounded-private-scan" if self.cfg.get("deep") else "")
        )
        flags.append("NOT_COVERED=image_code_integrity,allocation_liveness")
        return FiberResult(
            proc_name="(scan summary)",
            is_32bit=None,
            is_active=False,
            summary_metrics={
                **dict(merged),
                **{key: merged.get(key, 0) for key in lead},
                "incomplete_coverage": sorted(self.coverage_reasons),
            },
            discovery_source="",
            verdict="SUMMARY",
            severity="NONE",
            flags=flags,
            analysis_status="partial" if self.coverage_reasons else "complete",
        )

    def _kernel_is_32bit(self, kernel):
        bits = getattr(self.ctx.layers[kernel.layer_name], "bits_per_register", None)
        if bits in (32, 64):
            return bits == 32
        size = int(kernel.get_type("pointer").size)
        if size not in (4, 8):
            raise ValueError("Kernel pointer width is neither 32 nor 64 bits")
        return size == 4

    def _user_boundary(self, kernel):
        try:
            maximum = int(kernel.object_from_symbol(symbol_name="MmHighestUserAddress"))
            cap = 0xFFFFFFFF if self._os32 else OFFSETS_X64.user_max
            if 0x10000 <= maximum <= cap:
                return maximum
        except Exception as exc:
            log.debug("MmHighestUserAddress unavailable: %s", exc)
        if self._os32:
            try:
                split = int(kernel.object_from_symbol(symbol_name="MmSystemRangeStart"))
                if 0x80000000 <= split <= 0xFFFFFFFF:
                    return split - 1
            except Exception as exc:
                log.debug("MmSystemRangeStart unavailable: %s", exc)
            self._problem("native_x86_user_boundary_conservative")
            return 0x7FFEFFFF
        self._problem("native_user_boundary_fallback")
        return OFFSETS_X64.user_max

    def _processes(self):
        enumerator = (
            psscan.PsScan.scan_processes if self.cfg.get("psscan") else pslist.PsList.list_processes
        )
        return enumerator(context=self.ctx, kernel_module_name=self.kern)

    def scan(self) -> Generator[FiberResult, None, None]:
        """Emit a summary on normal exhaustion, never during generator close."""
        yield from self._scan()
        yield self._summary_row()

    def _scan(self):
        try:
            kernel = self.ctx.modules[self.kern]
            self._os32 = self._kernel_is_32bit(kernel)
            level, self._build, message = check_build(kernel, self.ctx)
            self.stats["build_number"] = self._build
            if level in (SupportLevel.UNSUPPORTED, SupportLevel.UNDETECTED):
                self._problem("unsupported_or_unknown_layout")
                yield self._error_row(message)
                return
            self._raw_allowed = level == SupportLevel.TARGETED
            self.eng.raw_layout_allowed = self._raw_allowed
            self.eng.build_number = self._build
            self.eng.kernel_symbol_table = kernel.symbol_table_name
            self.eng.os_32bit = self._os32
            if not self._raw_allowed:
                self._problem("untargeted_build_layout")
                log.warning(message)
            self._native_user_max = self._user_boundary(kernel)
            wanted = _validated_pids(self.cfg.get("pid"))
            matched = set()
            tracker = _ProcessTracker()
            for index, proc in enumerate(self._processes()):
                if index >= _MAX_PROCESSES:
                    self._problem("process_enumeration_budget")
                    break
                pid = _safe_int(lambda proc=proc: proc.UniqueProcessId, -1)
                if wanted and pid not in wanted:
                    continue
                matched.add(pid)
                name = "<unreadable>"
                try:
                    name = _process_name(proc)
                    resolved = tracker.resolve(self, kernel, proc, pid)
                    if resolved is None:
                        continue
                    proc, identity = resolved
                    if identity is None:
                        yield self._gap(
                            pid,
                            name,
                            0,
                            ReadStatus.PROCESS_UNREADABLE,
                            reason="Physical process could not be converted to a virtual process",
                        )
                        continue
                    self.stats["processes_total"] += 1
                    yield from self._scan_process(proc, pid, name, repr(identity))
                    tracker.completed.add(identity)
                except Exception as exc:
                    self._note_error("process_errors", exc)
                    yield self._gap(
                        pid, name, 0, ReadStatus.PROCESS_UNREADABLE, reason=type(exc).__name__
                    )
                finally:
                    self.eng.drop_cache(proc)
            for pid in sorted(wanted - matched):
                yield self._gap(
                    pid,
                    "<not found>",
                    0,
                    ReadStatus.PROCESS_UNREADABLE,
                    reason="Requested PID not observed by selected enumerator",
                )
        except Exception as exc:
            self._note_error("scan_errors", exc)
            yield self._error_row(f"{type(exc).__name__}: {exc}")

    def _teb_object(self, layer, address, is32):
        kernel = self.ctx.modules[self.kern]
        type_name = "_TEB32" if is32 and not self._os32 else "_TEB"
        try:
            return self.ctx.object(
                kernel.symbol_table_name + "!" + type_name, layer_name=layer.name, offset=address
            )
        except exceptions.SymbolError:
            return None

    @staticmethod
    def _unpack(layer, address, fmt):
        size = struct.calcsize(fmt)
        data = read_unpadded(layer, address, size)
        if len(data) != size:
            raise ValueError(f"Unreadable {size}-byte field at 0x{address:x}")
        return struct.unpack(fmt, data)[0]

    def _read_teb(self, layer, address, is32):
        """Keep confirmed references even when independent ancillary reads fail."""
        teb = self._teb_object(layer, address, is32)
        raw = False

        def field(name, offset, fmt):
            nonlocal raw
            try:
                value: Any = teb
                for member in name.split("."):
                    value = getattr(value, member)
                return int(value)
            except (AttributeError, exceptions.SymbolError):
                if not self._raw_allowed:
                    raise AttributeError(
                        f"{name} symbol unavailable; raw fallback disabled"
                    ) from None
                raw = True
                return self._unpack(layer, address + offset, fmt)

        try:
            flags = field("SameTebFlags", _SAMETEB_FLAGS_OFF[is32], "<H")
            if not 0 <= flags <= 0xFFFF:
                raise ValueError("Malformed SameTebFlags")
        except (AttributeError, exceptions.SymbolError) as exc:
            return TebInfo(0, ReadStatus.TEB_FLAGS_UNAVAILABLE, via_raw=raw, notes=(str(exc),))
        except Exception as exc:
            return TebInfo(
                0,
                ReadStatus.TEB_UNREADABLE,
                via_raw=raw,
                notes=(f"SameTebFlags unavailable: {type(exc).__name__}: {exc}",),
            )
        if not flags & _HAS_FIBER_DATA:
            return TebInfo(0, ReadStatus.READABLE, via_raw=raw, has_fiber=False)
        fmt = "<I" if is32 else "<Q"
        try:
            pointer = field("NtTib.FiberData", _FIBERDATA_OFF[is32], fmt)
        except Exception as exc:
            return TebInfo(
                0,
                ReadStatus.TEB_UNREADABLE,
                via_raw=raw,
                has_fiber=True,
                notes=(f"FiberData unavailable: {type(exc).__name__}: {exc}",),
            )
        values = []
        notes = []
        for name, offset in (
            ("NtTib.StackBase", _STACKBASE_OFF[is32]),
            ("NtTib.StackLimit", _STACKLIMIT_OFF[is32]),
            ("DeallocationStack", _DEALLOC_OFF[is32]),
        ):
            try:
                values.append(field(name, offset, fmt))
            except Exception as exc:
                values.append(None)
                notes.append(f"{name} unavailable: {type(exc).__name__}: {exc}")
        base, limit, dealloc = values
        fls_data = None
        try:
            fls_data = field("FlsData", _TEB_FLS_DATA_OFF[is32], fmt)
        except Exception as exc:
            notes.append(f"FlsData unavailable: {type(exc).__name__}: {exc}")
        return TebInfo(
            pointer,
            ReadStatus.READABLE,
            base if base is not None else 0,
            limit if limit is not None else 0,
            dealloc if dealloc is not None else 0,
            raw,
            has_fiber=True,
            current_reference=bool(pointer),
            stack_known=base is not None and limit is not None,
            dealloc_known=dealloc is not None,
            notes=tuple(notes),
            fls_data=fls_data if fls_data is not None else 0,
            fls_known=fls_data is not None,
        )

    def _wow_teb(self, layer, teb64):
        teb = self._teb_object(layer, teb64, False)
        try:
            delta = int(teb.WowTebOffset) if teb is not None else None
        except (AttributeError, exceptions.SymbolError):
            delta = None
        if delta is None:
            if not self._raw_allowed:
                raise ValueError("WowTebOffset unavailable for this build")
            delta = self._unpack(layer, teb64 + _WOW_TEB_OFFSET, "<i")
            self._problem("wow_teb_raw_layout")
        delta = _signed_wow_teb_offset(delta)
        # WowTebOffset is signed. A 32-bit TEB can precede its native counterpart.
        address = teb64 + delta
        if not delta or not 0x10000 <= address <= 0xFFFFEFFF:
            raise ValueError("No plausible 32-bit TEB displacement")
        if self._unpack(layer, address + 0x18, "<I") != address:
            raise ValueError("TEB32 self pointer did not validate")
        return address

    def _live_context(self, thread, is32, is_wow64, maximum):
        trap = int(thread.Tcb.TrapFrame)
        if not trap:
            return 0, 0
        kernel = self.ctx.modules[self.kern]
        frame = self.ctx.object(
            kernel.symbol_table_name + "!_KTRAP_FRAME", layer_name=kernel.layer_name, offset=trap
        )
        selector = int(frame.SegCs)
        if selector & 3 != 3:
            return 0, 0
        if is_wow64:
            # On x64 WoW64, _KTRAP_FRAME is always 64-bit: SegCs==0x23 indicates 32-bit
            # compatibility mode (zero-extended EIP/ESP in Rip/Rsp); SegCs==0x33 is 64-bit.
            if is32 and selector != 0x23:
                return 0, 0
            if not is32 and selector != 0x33:
                return 0, 0
        if is32 and not is_wow64:
            ip = int(frame.Eip)
            try:
                sp = int(frame.HardwareEsp)
            except AttributeError:
                sp = int(frame.Esp)
        else:
            ip, sp = int(frame.Rip), int(frame.Rsp)
        if not (0x10000 <= ip <= maximum and 0x10000 <= sp <= maximum):
            return 0, 0
        return ip, sp

    def _scan_process(self, proc, pid, name, identity):
        if not self._raw_allowed:
            yield self._gap(
                pid,
                name,
                0,
                ReadStatus.ENUMERATION_INCOMPLETE,
                reason="Fiber offsets not validated for this build",
            )
            return
        layer_name = proc.add_process_layer()
        layer = self.ctx.layers[layer_name]
        wow64 = bool(proc.get_is_wow64()) if not self._os32 else False
        cache = self.eng.get_cache(proc, layer, wow64)
        active = []
        seen = _DiscoveryIndex()
        offset_votes = {False: {}, True: {}}
        read_tebs = 0
        symbol = self.ctx.modules[self.kern].symbol_table_name + "!_ETHREAD"
        try:
            for index, thread in enumerate(proc.ThreadListHead.to_list(symbol, "ThreadListEntry")):
                if index >= _MAX_THREADS:
                    self._problem("thread_enumeration_budget")
                    break
                self.stats["threads_total"] += 1
                tid = _safe_int(lambda thread=thread: thread.Cid.UniqueThread)
                try:
                    if _thread_terminated(thread):
                        self.stats["exited_threads_skipped"] += 1
                        continue
                    teb = int(thread.Tcb.Teb)
                    if not teb:
                        self.stats["threads_without_user_teb"] += 1
                        continue
                    views = [(teb, self._os32)]
                    if wow64:
                        try:
                            views.append((self._wow_teb(layer, teb), True))
                        except Exception as exc:
                            self._note_error("wow_teb_unavailable", exc)
                            yield self._gap(
                                pid,
                                name,
                                tid,
                                ReadStatus.TEB_UNREADABLE,
                                teb,
                                True,
                                "WoW64 TEB could not be established",
                            )
                    for teb_address, is32 in views:
                        maximum = 0xFFFFFFFF if wow64 and is32 else self._native_user_max
                        if not 0x10000 <= teb_address <= maximum:
                            yield self._gap(
                                pid, name, tid, ReadStatus.TEB_UNREADABLE, teb_address, is32
                            )
                            continue
                        info = self._read_teb(layer, teb_address, is32)
                        if info.via_raw:
                            self._problem("raw_teb_layout_used")
                        if info.status != ReadStatus.READABLE:
                            yield self._gap(pid, name, tid, info.status, teb_address, is32)
                            continue
                        read_tebs += 1
                        arch = "x86" if is32 else "x64"
                        self.stats[f"teb_read_{arch}"] += 1
                        if not info.fiber_ptr:
                            if info.has_fiber is False:
                                self.stats[f"teb_negative_{arch}"] += 1
                                # Bound PID/TID-specific proof to targeted scans.
                                if self.cfg.get("pid") and tid:
                                    if self.stats["negative_tebs_reported"] < 128:
                                        self.stats[f"negative_teb_{pid}_{tid}_{arch}"] += 1
                                        self.stats["negative_tebs_reported"] += 1
                                    else:
                                        self._problem("negative_tebs_omitted")
                            if info.has_fiber:
                                yield self._gap(
                                    pid,
                                    name,
                                    tid,
                                    ReadStatus.INVALID_FIBER,
                                    teb_address,
                                    is32,
                                    "HasFiberData set but FiberData is null",
                                )
                            continue
                        if (
                            info.fiber_ptr < 0x10000
                            or info.fiber_ptr > maximum
                            or info.fiber_ptr % (4 if is32 else 8)
                        ):
                            yield self._gap(
                                pid, name, tid, ReadStatus.INVALID_FIBER, info.fiber_ptr, is32
                            )
                            continue
                        key = (is32, info.fiber_ptr)
                        if key in seen:
                            self._problem("duplicate_active_fiber_reference")
                            try:
                                ip, sp = self._live_context(thread, is32, wow64, maximum)
                            except Exception:
                                ip, sp = 0, 0
                            claims = seen.rows[key].thread_references
                            other = _thread_claim(tid, teb_address, info, ip, sp)
                            claims.append(other)
                            continue
                        off = OFFSETS_X86 if is32 else OFFSETS_X64
                        if info.fiber_ptr + off.min_read_size - 1 > maximum:
                            yield self._gap(
                                pid,
                                name,
                                tid,
                                ReadStatus.INVALID_FIBER,
                                info.fiber_ptr,
                                is32,
                                "Fiber header crosses user boundary",
                            )
                            continue
                        parsed = parse_fiber(
                            read_unpadded(layer, info.fiber_ptr, off.min_read_size), off
                        )
                        if parsed is None:
                            yield self._gap(
                                pid, name, tid, ReadStatus.FIBER_PAGED_OUT, info.fiber_ptr, is32
                            )
                            continue
                        offset_matches = []
                        if not parsed.fls_data_known:
                            fiber_vad = cache.find_vad(info.fiber_ptr)
                            vad_end = fiber_vad.end + 1 if fiber_vad is not None else None
                            fls_override = cache.fiber_fls_offset_override.get(is32)
                            parsed.fls_data, parsed.fls_data_known = _read_fiber_fls_data(
                                layer,
                                info.fiber_ptr,
                                off,
                                maximum,
                                vad_end,
                                offset_override=fls_override,
                            )
                            # If the nominal _FIBER.FlsData offset disagrees with live _TEB.FlsData
                            # on an active fiber, probe +/-0x40 bytes once to detect Windows build drift.
                            if (
                                info.fls_known
                                and info.fls_data
                                and fls_override is None
                                and parsed.fls_data != info.fls_data
                            ):
                                step = off.ptr_size
                                for delta in range(-0x40, 0x41, step):
                                    cand_off = off.fls_data + delta
                                    if delta == 0 or cand_off < off.min_read_size:
                                        continue
                                    cand_val, cand_ok = _read_fiber_fls_data(
                                        layer,
                                        info.fiber_ptr,
                                        off,
                                        maximum,
                                        vad_end,
                                        offset_override=cand_off,
                                    )
                                    if cand_ok and cand_val == info.fls_data:
                                        offset_matches.append(cand_off)
                        r = self._result(parsed, pid, name, identity, info.fiber_ptr, is32, maximum)
                        if info.fls_known and info.fls_data:
                            observed = (
                                off.fls_data
                                if parsed.fls_data == info.fls_data
                                else offset_matches[0]
                                if len(offset_matches) == 1
                                else None
                            )
                            votes = offset_votes[is32]
                            if votes.get(info.fls_data, observed) != observed:
                                observed = None
                            votes[info.fls_data] = observed
                            if offset_matches:
                                r.fls_offset_basis = (
                                    "ambiguous" if len(offset_matches) > 1 else "single_teb"
                                )
                                _note(
                                    r,
                                    f"Alternate FLS offsets {offset_matches!r}. Nominal field retained",
                                )
                        r.tid, r.teb_stack_base, r.teb_stack_limit = (
                            tid,
                            info.stack_base,
                            info.stack_limit,
                        )
                        r.teb_addr = teb_address
                        r.discovery_confidence = (
                            "high"
                            if info.stack_known
                            and (parsed.stack_base, parsed.stack_limit)
                            == (info.stack_base, info.stack_limit)
                            and bounds_plausible(
                                parsed.stack_base,
                                parsed.stack_limit,
                                parsed.dealloc_stack,
                                off,
                                maximum,
                            )
                            else "medium"
                        )
                        r.teb_dealloc_stack = info.dealloc
                        r.teb_stack_known = info.stack_known
                        r.teb_fls_data = info.fls_data
                        r.teb_fls_data_known = info.fls_known
                        r.current_teb_observed = True
                        for note in info.notes:
                            _note(r, note, "complete")
                        try:
                            r.live_ip, r.live_sp = self._live_context(thread, is32, wow64, maximum)
                        except Exception as exc:
                            log.debug("Captured user trap frame unavailable: %s", exc)
                        r.thread_references.append(
                            _thread_claim(tid, teb_address, info, r.live_ip, r.live_sp)
                        )
                        if r.live_sp and not r.stack_low <= r.live_sp < r.effective_stack_base:
                            r.live_ip, r.live_sp = 0, 0
                            _note(
                                r,
                                "Captured trap-frame SP does not belong to the current fiber stack",
                                "partial",
                            )
                        r.live_ctx_unavailable = not (r.live_ip and r.live_sp)
                        if info.via_raw:
                            _note(
                                r,
                                "TEB fields use build-targeted raw offsets; layout is not independently validated",
                                "partial",
                            )
                        if info.stack_known and (parsed.stack_base, parsed.stack_limit) != (
                            info.stack_base,
                            info.stack_limit,
                        ):
                            r.teb_stack_mismatch = True
                            _note(
                                r,
                                "Saved and current TEB stack bounds differ; growth or stale context is possible",
                                "complete",
                            )
                        r.association_status = "unique_reference"
                        seen.register(r)
                        active.append(r)
                except Exception as exc:
                    self._note_error("thread_errors", exc)
                    yield self._gap(
                        pid, name, tid, ReadStatus.THREAD_UNREADABLE, reason=type(exc).__name__
                    )
        except Exception as exc:
            self._note_error("thread_enumeration_errors", exc)
            yield self._gap(
                pid, name, 0, ReadStatus.THREAD_UNREADABLE, reason="Thread enumeration incomplete"
            )
        if not read_tebs:
            self.stats["processes_without_readable_teb"] += 1
            self._problem("no_readable_user_teb")
        else:
            self.stats["processes_with_readable_teb"] += 1
        _resolve_claims(seen)
        # A competing TEB can change which observation appeared first. Withhold
        # layout adaptation for that view instead of using a first-wins vote.
        for row in active:
            if row.association_status == "ambiguous":
                offset_votes[row.is_32bit].clear()
        # Only propagate a nonstandard offset when two distinct current FLS
        # contexts agree and no other sampled context contradicts them.
        for is32, observations in offset_votes.items():
            nominal = (OFFSETS_X86 if is32 else OFFSETS_X64).fls_data
            selected = _corroborated_offset(observations, nominal)
            if selected is not None:
                cache.fiber_fls_offset_override[is32] = selected
                self.stats["fiber_fls_offset_adapted"] += 1
        active.sort(key=lambda row: (row.is_32bit, row.fiber_addr, row.tid))
        worklist: collections.deque[tuple[FiberResult, int]] = collections.deque(
            (parent, 0) for parent in active
        )
        linked_count = 0
        while worklist and linked_count < _MAX_CANDIDATES:
            parent, depth = worklist.popleft()
            if parent.association_status == "ambiguous":
                self._problem("ambiguous_reference_expansion_skipped")
                continue
            if depth >= _MAX_LINKED_DEPTH:
                continue
            hop_candidates: list[FiberResult] = []
            try:
                for candidate in self._linked(parent, layer, cache, seen):
                    hop_candidates.append(candidate)
                    linked_count += 1
                    if linked_count >= _MAX_CANDIDATES:
                        self._problem("linked_candidate_budget")
                        break
            except Exception as exc:
                self._note_error("linked_scan_errors", exc)
                yield self._gap(
                    pid,
                    name,
                    parent.tid,
                    ReadStatus.ENUMERATION_INCOMPLETE,
                    parent.fiber_addr,
                    parent.is_32bit,
                    "Referenced-candidate scan incomplete",
                )
            for result in hop_candidates:
                seen.register(result)
                if depth + 1 < _MAX_LINKED_DEPTH and linked_count < _MAX_CANDIDATES:
                    worklist.append((result, depth + 1))
                elif depth + 1 >= _MAX_LINKED_DEPTH:
                    self._problem("linked_depth_budget")
        if self.cfg.get("deep"):
            arches = [(OFFSETS_X86 if self._os32 else OFFSETS_X64, self._native_user_max)]
            if wow64:
                arches.append((OFFSETS_X86, 0xFFFFFFFF))
            yield from self._deep(proc, layer, cache, pid, name, identity, arches, seen, wow64)

        _resolve_claims(seen)
        active.clear()
        worklist.clear()
        for key in tuple(seen.rows):
            result = seen.rows.pop(key)
            result.reference_sources.sort(
                key=lambda ref: (
                    ref["parent_addr"],
                    ref["source"],
                    ref.get("index") or 0,
                    ref.get("source_va", 0),
                )
            )
            if result.fls_ownership == "shared":
                self._problem("shared_fls_reference")
            if result.references_omitted:
                self.stats["linked_references_omitted"] += result.references_omitted
            yield from self._finish(result, proc, layer, wow64)

    @staticmethod
    def _result(parsed, pid, name, identity, address, is32, maximum):
        offsets = OFFSETS_X86 if is32 else OFFSETS_X64
        return FiberResult(
            pid=pid,
            proc_name=name,
            process_identity=identity,
            fiber_addr=address,
            is_32bit=is32,
            user_address_max=maximum,
            fiber_data=parsed.fiber_data,
            fls_data_offset=offsets.fls_data,
            fiber_fls_data=parsed.fls_data,
            fiber_fls_data_known=parsed.fls_data_known,
            stack_base=parsed.stack_base,
            stack_limit=parsed.stack_limit,
            dealloc_stack=parsed.dealloc_stack,
            initialized_stack_target=parsed.initialized_stack_target,
            saved_ip=parsed.saved_ip,
            saved_sp=parsed.saved_sp,
            saved_registers=dict(zip(offsets.context_reg_names, parsed.saved_regs, strict=True)),
            saved_context_source="fiber_saved_context",
        )

    def _candidate(self, layer, cache, address, off, maximum, raw=None):
        if not (0x10000 <= address <= maximum - off.min_read_size + 1) or address % off.ptr_size:
            return None
        v = cache.find_vad(address)
        if v is None or not v.private or address + off.min_read_size > v.end + 1:
            return None
        if raw is None:
            raw = read_unpadded(layer, address, off.min_read_size)
        allow_initialized = (
            off.ptr_size == 8
            and getattr(cache, "build_number", 0) == 26300
            and not getattr(cache, "is_wow64", False)
        )
        if not is_plausible_fiber_blob(
            raw, off, user_max=maximum, allow_initialized=allow_initialized
        ):
            return None
        parsed = parse_fiber(raw, off)
        if parsed is None or not parsed.stack_limit <= parsed.saved_sp < parsed.stack_base:
            return None
        low, high = cache.find_vad(parsed.stack_limit), cache.find_vad(parsed.stack_base - 1)
        if low is None or high is None or low.start != high.start or not low.private:
            return None
        if not low.start <= parsed.dealloc_stack <= parsed.stack_limit:
            return None
        if parsed.saved_ip == 0 and allow_initialized:
            # Empirical 26300 signature. These values corroborate a runtime
            # startup stub only. The application's start routine is unverified.
            regs = dict(zip(parsed.saved_reg_names, parsed.saved_regs, strict=True))
            if (
                parsed.context_flags != 0x10000B
                or parsed.saved_sp % 16
                or regs.get("Rbp") != 0
                or regs.get("Rdx") != parsed.fiber_data
                or parsed.saved_sp + 8 > parsed.stack_base
            ):
                return None
            stack_word = read_unpadded(layer, parsed.saved_sp, 8)
            if len(stack_word) != 8:
                return None
            target = struct.unpack("<Q", stack_word)[0]
            if not cache._is_ntdll_module(target, False):
                return None
            for code in (target, regs["Rax"], regs["Rcx"]):
                if not 0x10000 <= code <= maximum:
                    return None
                code_vad = cache.find_vad(code)
                if code_vad is None or not code_vad.prot or "EXECUTE" not in code_vad.prot:
                    return None
                section = (
                    cache.pe_section(code, reader=layer)
                    if isinstance(layer, _CandidateReader)
                    else cache.pe_section(code)
                )
                if section is None or not section[1] or not read_unpadded(layer, code, 1):
                    return None
            parsed.initialized_stack_target = target
        elif cache.find_vad(parsed.saved_ip) is None:
            return None
        # A candidate header must not overlap its own claimed stack.
        if address < parsed.stack_base and address + off.min_read_size > parsed.dealloc_stack:
            return None
        if not parsed.fls_data_known:
            try:
                parsed.fls_data, parsed.fls_data_known = _read_fiber_fls_data(
                    layer,
                    address,
                    off,
                    maximum,
                    v.end + 1,
                    offset_override=cache.fiber_fls_offset_override.get(off.ptr_size == 4),
                )
            except _DeepReadLimit:
                # This field is optional. Retain the structurally valid header.
                layer.stats["optional_fields_skipped"] += 1
        return parsed

    def _linked(self, parent, layer, cache, seen):
        off = OFFSETS_X86 if parent.is_32bit else OFFSETS_X64
        start, size = parent.stack_scan_window(_MAX_LINKED_STACK_SCAN)
        pointers = [(parent.fiber_data, "fiber_data", None)]
        if isinstance(seen, _DiscoveryIndex) and _slot_address(parent):
            # The cache keeps raw slot values. Discard the temporary annotation
            # so no score or dump can precede the process-wide association check.
            tmp = copy.copy(parent)
            tmp.analysis_notes = []
            tmp.scope_limits = []
            try:
                HeuristicEngine._fls(self.eng, tmp, cache, discovery_only=True)
                pointers.extend(
                    (int(obs["raw_value"], 16), "fls", obs["index"])
                    for obs in tmp.fls_slot_observations
                    if obs["pointer_like"]
                )
            except Exception as exc:
                self._note_error("linked_slot_read_errors", exc)
        else:
            pointers.extend((ptr, "fls", None) for ptr in parent.fls_slot_pointers)
        report: collections.Counter[str] = collections.Counter()
        for run_va, data in iter_mapped_runs(layer, start, size, overlap=0, stats=report):
            alignment = (-run_va) % off.ptr_size
            pointers.extend(
                (value, "stack", run_va + alignment + i * off.ptr_size)
                for i, value in enumerate(to_uint_array(data[alignment:], off.ptr_size))
            )
        self.stats["linked_stack_bytes_read"] += report["bytes_read"]
        self.stats["linked_stack_bytes_missing"] += report["bytes_missing"]
        if report["bytes_missing"]:
            self._problem("linked_stack_missing")
        unique = set()
        found = 0
        probes = 0
        for pointer, source, location in pointers:
            key = (parent.is_32bit, pointer)
            if isinstance(seen, _DiscoveryIndex) and key in seen:
                seen.reference(key, parent, source, location)
                continue
            if (
                not 0x10000 <= pointer <= parent.user_address_max
                or pointer in unique
                or (parent.is_32bit, pointer) in seen
            ):
                continue
            unique.add(pointer)
            v = cache.find_vad(pointer)
            if v is None or not v.private or pointer % off.ptr_size:
                continue
            if probes >= _MAX_POINTER_PROBES or found >= _MAX_LINKED_FIBERS_PER_THREAD:
                self._problem("linked_probe_budget")
                break
            probes += 1
            parsed = self._candidate(layer, cache, pointer, off, parent.user_address_max)
            if parsed is None:
                continue
            seen.add((parent.is_32bit, pointer))
            found += 1
            self.stats["linked_fibers_found"] += 1
            r = self._result(
                parsed,
                parent.pid,
                parent.proc_name,
                parent.process_identity,
                pointer,
                parent.is_32bit,
                parent.user_address_max,
            )
            r.is_active, r.tid = False, 0
            r.discovery_source, r.discovery_confidence = "pointer_graph", "low"
            r.discovery_only_partial = True
            r.parent_fiber_addr = parent.fiber_addr
            if isinstance(seen, _DiscoveryIndex):
                seen.register(r)
                seen.reference(key, parent, source, location)
            _note(
                r,
                "Pointer reference and VAD checks passed; allocation liveness unverified",
                "partial",
            )
            yield r

    @staticmethod
    def _deep_vad_order(vads, small_first=False):
        """Bound collection before optional ordering; preserve original order by default."""
        bounded = list(itertools.islice(vads, _MAX_VADS + 1))
        truncated = len(bounded) > _MAX_VADS
        bounded = bounded[:_MAX_VADS]
        if small_first:
            bounded.sort(
                key=lambda v: (
                    not v.private,
                    max(0, v.end - v.start + 1)
                    if type(v.start) is int and type(v.end) is int
                    else 0,
                    v.start if type(v.start) is int else 0,
                )
            )
        return bounded, truncated

    def _deep(self, proc, layer, cache, pid, name, identity, arches, seen, wow64):
        examined = 0
        found = 0
        probes = 0
        stop_candidates = False
        read_max = getattr(self, "deep_read_max", 0)
        read_total = 0
        attempt_max = getattr(self, "deep_attempt_max", 0)
        attempt_total = 0
        try:
            vads, truncated = FiberScanner._deep_vad_order(
                cache.vads, getattr(self, "deep_small_first", False)
            )
            if truncated:
                self._problem("deep_vad_budget")
            # Reject ambiguous overlapping ranges rather than counting them twice.
            valid = sorted(
                (v.start, v.end, i)
                for i, v in enumerate(vads)
                if type(v.start) is int
                and type(v.end) is int
                and 0 <= v.start <= v.end <= USER_MAX_64
            )
            conflicts = set()
            high, owner = -1, -1
            for start, end, i in valid:
                if start <= high:
                    conflicts.update((owner, i))
                if end > high:
                    high, owner = end, i
            if conflicts:
                self._problem("deep_overlapping_vad_ranges")
            # The first sparse reservation can otherwise consume the entire
            # process allowance. Freeze the seeds before deep discovery so a
            # speculative hit cannot reprioritize the rest of the search.
            order = list(range(len(vads)))
            protected_until = {}
            if seen and not getattr(self, "deep_small_first", False):
                seeds = sorted({address for _, address in seen})
                cap = getattr(self, "deep_vad_max", _MAX_VAD_SCAN)
                if self.deep_max:
                    cap = min(cap, self.deep_max)
                priority = set()
                for start, end, i in valid:
                    if i in conflicts or not vads[i].private:
                        continue
                    pos = bisect.bisect_left(seeds, start)
                    # Only promote a range if its capped prefix can reach a seed.
                    if pos < len(seeds) and seeds[pos] <= min(end, start + cap - 1):
                        priority.add(i)
                        last = bisect.bisect_right(seeds, min(end, start + cap - 1)) - 1
                        protected_until[i] = seeds[last] + PAGE
                self.stats["deep_seed_vads_prioritized"] += len(priority)
                # Preserve enumeration order inside each group. Conflict
                # indices still refer to the original, bounded VAD list.
                order.sort(key=lambda i: i not in priority)
            # A sparse VAD may use up the whole process budget on holes.
            # Give other VADs a turn, then return to each deferred suffix
            # once, with the original VAD cap and all shared budgets intact.
            pending = collections.deque((i, None, None) for i in order)
            while pending:
                i, resume, deferred_size = pending.popleft()
                v = vads[i]
                if not v.private:
                    continue
                if (
                    type(v.start) is not int
                    or type(v.end) is not int
                    or not 0 <= v.start <= v.end <= USER_MAX_64
                ):
                    self._problem("deep_invalid_vad_range")
                    continue
                start = v.start if resume is None else resume
                valid_arches = [(off, maximum) for off, maximum in arches if start <= maximum]
                if not valid_arches:
                    continue
                available = max(maximum for _, maximum in valid_arches) - start + 1
                original = (
                    deferred_size
                    if deferred_size is not None
                    else min(v.end + 1 - start, available)
                )
                if i in conflicts:
                    continue  # Ambiguous ranges excluded from byte totals.
                if stop_candidates:
                    self.stats["deep_bytes_unscanned"] += original
                    continue
                if attempt_max and attempt_total >= attempt_max:
                    self._problem("deep_read_attempt_budget")
                    self.stats["deep_bytes_unscanned"] += original
                    continue
                if read_max and read_total >= read_max:
                    self._problem("deep_read_byte_budget")
                    self.stats["deep_bytes_unscanned"] += original
                    continue
                length = min(original, getattr(self, "deep_vad_max", _MAX_VAD_SCAN))
                if self.deep_max:
                    length = min(length, max(0, self.deep_max - examined))
                if not length:
                    self._problem("deep_process_byte_budget")
                    self.stats["deep_bytes_unscanned"] += original
                    continue
                if length < original:
                    self._problem("deep_range_capped")
                    self.stats["deep_bytes_unscanned"] += original - length
                examined += length
                self.stats["deep_bytes_requested"] += length
                report: collections.Counter[str] = collections.Counter()
                candidate_reader = _CandidateReader(
                    layer,
                    report,
                    read_max - read_total if read_max else 0,
                    attempt_max - attempt_total if attempt_max else 0,
                )
                # Overlap adjacent windows by one byte less than the largest header.
                # This lets the next window recover a header split across the boundary.
                try:
                    for run_va, data in iter_mapped_runs(
                        layer,
                        start,
                        length,
                        coalesce_pages=True,
                        defer_hole_after=(
                            protected_until.get(i, start)
                            if getattr(self, "deep_spread", False)
                            and resume is None
                            and pending
                            and self.deep_max
                            and not getattr(self, "deep_small_first", False)
                            else None
                        ),
                        overlap=max(off.min_read_size - 1 for off, _ in valid_arches),
                        stats=report,
                        **(
                            {"max_read_attempts": attempt_max - attempt_total}
                            if attempt_max
                            else {}
                        ),
                        **({"max_read_bytes": read_max - read_total} if read_max else {}),
                    ):
                        candidate_reader.base, candidate_reader.window = run_va, data
                        for off, maximum in valid_arches:
                            for pos in candidate_positions(
                                data, off, run_va=run_va, user_max=maximum
                            ):
                                address = run_va + pos
                                # The same virtual address may be interpreted in two WOW64 views.
                                key = (off.ptr_size == 4, address)
                                if key in seen:
                                    continue
                                raw = data[pos : pos + off.min_read_size]
                                if len(raw) < off.min_read_size:
                                    self._problem("deep_candidate_header_incomplete")
                                    continue
                                probes += 1
                                if probes > _MAX_DEEP_PROBES:
                                    self._problem("deep_probe_budget")
                                    stop_candidates = True
                                    break
                                self.stats["deep_headers_probed"] += 1
                                try:
                                    parsed = self._candidate(
                                        candidate_reader, cache, address, off, maximum, raw=raw
                                    )
                                except _DeepReadLimit:
                                    self._problem("deep_candidate_validation_limited")
                                    continue
                                if parsed is None:
                                    continue
                                seen.add(key)
                                found += 1
                                self.stats["deep_fibers_found"] += 1
                                r = self._result(
                                    parsed, pid, name, identity, address, off.ptr_size == 4, maximum
                                )
                                r.is_active, r.tid = False, 0
                                r.discovery_only_partial = True
                                r.discovery_source, r.discovery_confidence = "deep_scan", "low"
                                _note(
                                    r,
                                    "Structure and VAD checks passed; allocation liveness unverified",
                                    "partial",
                                )
                                if isinstance(seen, _DiscoveryIndex):
                                    seen.register(r)
                                else:
                                    yield from self._finish(r, proc, layer, wow64)
                                if found >= _MAX_CANDIDATES:
                                    self._problem("deep_candidate_budget")
                                    stop_candidates = True
                                    break
                            if stop_candidates:
                                break
                        if stop_candidates:
                            break
                finally:
                    transferred = report.get("io_bytes", report["bytes_read"])
                    read_total += transferred
                    self.stats["deep_io_bytes"] += transferred
                    self.stats["deep_candidate_bytes"] += report["candidate_bytes"]
                    self.stats["deep_candidate_reused_bytes"] += report["candidate_reused_bytes"]
                    self.stats["deep_candidate_attempts"] += report["candidate_attempts"]
                    self.stats["deep_optional_fields_skipped"] += report["optional_fields_skipped"]
                    attempt_total += report["read_attempts"]
                    self.stats["deep_read_attempts"] += report["read_attempts"]
                    if report["read_attempt_budget_exhausted"]:
                        self._problem("deep_read_attempt_budget")
                    if read_max and report["budget_exhausted"]:
                        self._problem("deep_read_byte_budget")
                    if "defer_address" in report:
                        resume_at = report["defer_address"]
                        suffix = start + length - resume_at
                        pending.append((i, resume_at, suffix))
                        # Account for the suffix only when it is rescheduled.
                        length -= suffix
                        examined -= suffix
                        self.stats["deep_bytes_requested"] -= suffix
                        self.stats["deep_sparse_deferrals"] += 1
                    observed = report["bytes_read"] + report["bytes_missing"]
                    self.stats["deep_bytes_examined"] += observed
                    self.stats["deep_bytes_unscanned"] += max(0, length - observed)
                    self.stats["deep_bytes_read"] += report["bytes_read"]
                    self.stats["deep_bytes_missing"] += report["bytes_missing"]
                    if report["bytes_missing"]:
                        self._problem("deep_memory_missing")
        except Exception as exc:
            self._note_error("deep_scan_errors", exc)
            yield self._gap(
                pid,
                name,
                0,
                ReadStatus.ENUMERATION_INCOMPLETE,
                reason="Private-memory candidate scan incomplete",
            )

    def _finish(self, result, proc, layer, wow64):
        self.stats["fibers_found"] += 1
        try:
            result = self.eng.annotate(result, proc, layer, wow64)
        except Exception as exc:
            self._note_error("annotation_errors", exc)
            _note(result, f"Annotation failed: {type(exc).__name__}: {exc}", "unavailable")
            result.flags.append("ANNOTATION_UNAVAILABLE")
            if not result.suspicious:
                result.verdict = "UNAVAILABLE"
        if result.analysis_status != "complete":
            self._problem("partial_fiber_analysis")

        if (
            result.suspicious
            and self.dumper is not None
            and self.cfg.get("dump")
            and not self.cfg.get("manifest-only")
        ):
            try:
                result.dump_paths = self.dumper.dump(result, layer)
                if result.dump_notes or result.dump_errors:
                    self._problem("dump_incomplete")
                    result.flags.append("DUMP_LIMITED_OR_FAILED")
                    if result.analysis_status == "complete":
                        result.analysis_status = "partial"
            except Exception as exc:
                self._note_error("dump_errors", exc)
                result.flags.append("DUMP_FAILED")
                if result.analysis_status == "complete":
                    result.analysis_status = "partial"
                result.dump_errors.append(f"{type(exc).__name__}: {exc}")
        # Record all evaluated fibers before filtering the rows shown to the analyst.
        if self.dumper is not None and not self.dumper.record(result):
            self._problem("manifest_record_failed")

        if (
            self.cfg.get("all")
            or result.suspicious
            or result.score > 0
            or result.review
            or result.analysis_status != "complete"
            or result.coverage_gap
            or not result.is_active
            or "mapped_nonimage_exec_target" in result.scope_limits
        ):
            self.stats["fibers_displayed"] = self.stats.get("fibers_displayed", 0) + 1
            yield result
        else:
            self.stats["fibers_suppressed"] = self.stats.get("fibers_suppressed", 0) + 1


_STACK_DUMP_MAX = 0x80000
_STACK_BACKTRACK = 0x2000
_FIBER_BUDGET = 8 * 1024 * 1024
_PROCESS_BUDGET = 64 * 1024 * 1024
_MAX_PE_IMAGES = 8
_MAX_MANIFEST_BYTES = 256 * 1024
_MAX_ARTIFACTS = 128
_MAX_DIAGNOSTICS = 128
_MAX_DIAGNOSTIC_CHARS = 2048
_DIAGNOSTICS_TRUNCATED = "Additional dump diagnostics omitted (reporting limit)"


def _diagnostic_text(message: Any) -> str:
    text = str(message)
    suffix = "<truncated>"
    return (
        text
        if len(text) <= _MAX_DIAGNOSTIC_CHARS
        else text[: _MAX_DIAGNOSTIC_CHARS - len(suffix)] + suffix
    )


def _append_diagnostic(messages: list[str], message: Any) -> None:
    text = _diagnostic_text(message)
    if text in messages:
        return
    if len(messages) < _MAX_DIAGNOSTICS:
        messages.append(text)
    else:
        messages[_MAX_DIAGNOSTICS - 1 :] = [_DIAGNOSTICS_TRUNCATED]


def _bounded_json(value: Any, depth: int = 0) -> Any:
    """Bound diagnostic/result metadata independently of the memory budget."""
    if depth > 10:
        return "<depth limit>"
    if isinstance(value, dict):
        mapping = {str(k)[:128]: _bounded_json(v, depth + 1) for k, v in list(value.items())[:128]}
        if len(value) > 128:
            mapping["_truncated"] = True
        return mapping
    if isinstance(value, (list, tuple)):
        out = [_bounded_json(v, depth + 1) for v in value[:128]]
        if len(value) > 128:
            out.append({"_omitted_items": len(value) - 128})
        return out
    if isinstance(value, str):
        return value if len(value) <= 2048 else value[:2048] + "<truncated>"
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:2048]


# --- Artifact export and manifest generation ---


class FiberDumper:
    """Stream evidence records to temporary storage until the scan summary is available."""

    def __init__(
        self,
        open_method: Any,
        dump_pe: bool = True,
        config=None,
        framework_version=None,
        yara_metadata=None,
        plugin_version=None,
        *,
        dump_binaries: bool = True,
    ):
        self._open = open_method
        self._dump_pe = dump_pe
        self._dump_binaries = bool(dump_binaries)
        self._config = _bounded_json(dict(config)) if config is not None else {}
        self._yara_metadata = yara_metadata
        if framework_version is None:
            try:
                framework_version = metadata.version("volatility3")
            except metadata.PackageNotFoundError:
                framework_version = "unknown"
        self._framework_version = str(framework_version)
        self._plugin_version = (
            ".".join(map(str, FIBER_PLUGIN_VERSION))
            if plugin_version is None
            else str(plugin_version)
        )
        self._processes: dict[Any, dict[str, Any]] = {}
        self._records: dict[str, BinaryIO] = {}
        self._counts: collections.Counter[str] = collections.Counter()
        self.master_json_path = ""
        self._closed = False
        self._spool_corrupt = False

    def close(self) -> None:
        """Release spooled records when no further retry is intended."""
        self._closed = True
        for category, stream in list(self._records.items()):
            try:
                stream.close()
            except Exception as exc:
                log.warning("Manifest spool close failed (%s): %s", category, exc)
            else:
                del self._records[category]

    def record(self, result: FiberResult, *, gap: bool = False) -> bool:
        """Spool one completed result; avoid retaining all results in RAM."""
        if self._closed:
            return False
        category = "coverage_gaps" if gap else "fibers"
        if self._spool_corrupt:
            self._counts[category + "_omitted"] += 1
            return False
        try:
            encoded = json.dumps(result.to_dict(), ensure_ascii=True, allow_nan=False).encode(
                "utf-8"
            )
            suspicious = bool(result.suspicious) if not gap else False
            review = bool(result.review) if not gap else False
            if category not in self._records:
                # Spools span generator yields and are closed in the plugin's finally block.
                self._records[category] = cast(BinaryIO, tempfile.TemporaryFile(mode="w+b"))
            stream = self._records[category]
            stream.seek(0, 2)
            pos = stream.tell()
            try:
                if stream.write(encoded + b"\n") != len(encoded) + 1:
                    raise OSError("short manifest spool write")
                stream.flush()
            except BaseException:
                try:
                    stream.seek(pos)
                    stream.truncate()
                    stream.flush()
                except BaseException as rollback_error:
                    self._spool_corrupt = True
                    log.exception("Manifest spool rollback failed; publication disabled")
                    if not isinstance(rollback_error, Exception):
                        raise
                raise
            self._counts[category] += 1
            if not gap:
                self._counts["suspicious"] += suspicious
                self._counts["review"] += review
            return True
        except Exception as exc:
            self._counts[category + "_omitted"] += 1
            log.warning("Manifest record failed: %s", exc)
            return False

    @staticmethod
    def _parse_summary_metrics(summary_row: FiberResult | None) -> dict[str, Any]:
        metrics: dict[str, Any] = {}
        if summary_row is None:
            return metrics
        if getattr(summary_row, "summary_metrics", None):
            metrics.update(summary_row.summary_metrics)
            for item in summary_row.flags:
                if item.startswith(("SCOPE=", "NOT_COVERED=")):
                    k, v = item.split("=", 1)
                    metrics[k] = v
            return metrics
        for item in getattr(summary_row, "flags", []):
            if "=" in item:
                k, v = item.split("=", 1)
                try:
                    metrics[k] = int(v)
                except ValueError:
                    metrics[k] = v
            elif item.startswith("INCOMPLETE_COVERAGE(") and item.endswith(")"):
                reasons = item[len("INCOMPLETE_COVERAGE(") : -1]
                metrics["incomplete_coverage"] = [r for r in reasons.split(",") if r]
        return metrics

    def _validate_spools(self) -> None:
        """Check record framing and counts before opening the output artifact."""
        for category in ("fibers", "coverage_gaps"):
            stream = self._records.get(category)
            count = 0
            if stream is not None:
                stream.seek(0)
                for line in stream:
                    if not line.endswith(b"\n"):
                        raise ValueError("unterminated manifest spool record")
                    record = json.loads(line)
                    if not isinstance(record, dict):
                        raise TypeError("manifest spool record is not an object")
                    # Python's decoder accepts NaN and Infinity by default.
                    json.dumps(record, allow_nan=False)
                    count += 1
            if count != self._counts[category]:
                raise ValueError(f"manifest spool count mismatch: {category}")

    def finalize(self, summary_row: FiberResult | None = None) -> str:
        """Publish the master manifest after validating the saved records and counts."""
        if self._closed:
            return self.master_json_path
        if self._spool_corrupt:
            log.error("Cannot publish manifest: spool integrity lost")
            return ""
        try:
            metrics = self._parse_summary_metrics(summary_row)
            counts = self._counts
            analysis_status = getattr(summary_row, "analysis_status", "partial")
            if analysis_status == "complete" and (
                counts["fibers_omitted"] or counts["coverage_gaps_omitted"]
            ):
                analysis_status = "partial"
            manifest = {
                "manifest_schema_version": 2,
                "acquisition_hash_verified": False,
                "python_version": sys.version.split()[0],
                "plugin_version": self._plugin_version,
                "framework_version": self._framework_version,
                "dump_config": dict(
                    self._config, dump_pe=self._dump_pe, dump_binaries=self._dump_binaries
                ),
                "yara_metadata": _bounded_json(self._yara_metadata),
                "scan_overview": {
                    "total_fibers_evaluated": counts["fibers"] + counts["fibers_omitted"],
                    "omitted_fiber_records": counts["fibers_omitted"],
                    "retained_suspicious_fibers_count": counts["suspicious"],
                    "retained_review_fibers_count": counts["review"],
                    "coverage_gaps_count": counts["coverage_gaps"]
                    + counts["coverage_gaps_omitted"],
                    "analysis_status": analysis_status,
                    "metrics": _bounded_json(metrics),
                },
                "summary": summary_row.to_dict() if summary_row is not None else None,
                "omitted_coverage_gaps": counts["coverage_gaps_omitted"],
            }
            header = json.dumps(manifest, ensure_ascii=True, allow_nan=False).encode("utf-8")
            self._validate_spools()
            name = "fiberscan_all_fibers.json"
            with self._open(name) as handle:

                def write(data):
                    count = handle.write(data)
                    if count is not None and count != len(data):
                        raise OSError("short master manifest write")

                write(header[:-1])
                for key, category in (
                    ("fibers", "fibers"),
                    ("suspicious_fibers", "fibers"),
                    ("coverage_gaps", "coverage_gaps"),
                ):
                    write(b',"' + key.encode("ascii") + b'":[')
                    stream = self._records.get(category)
                    first = True
                    if stream is not None:
                        stream.seek(0)
                        for line in stream:
                            if key == "suspicious_fibers" and not json.loads(line).get(
                                "suspicious"
                            ):
                                continue
                            if not first:
                                write(b",")
                            write(line.rstrip(b"\n"))
                            first = False
                    write(b"]")
                write(b"}")
            self.master_json_path = str(getattr(handle, "preferred_filename", None) or name)
        except Exception as exc:
            log.warning("Failed to write global JSON manifest: %s", exc)
        else:
            self.close()
        return self.master_json_path

    def dump(self, r: FiberResult, layer: Any) -> list[str]:
        base = (
            f"fiberscan.pid_{r.pid}.{sanitize_filename(r.proc_name)}"
            f".tid_{r.tid}.fiber_{r.fiber_addr:x}"
        )
        identity = getattr(r, "process_identity", "")
        key = ("identity", identity) if identity else ("layer", r.pid, id(layer))
        state = self._processes.setdefault(
            key,
            {
                "read_bytes": 0,
                "budget_bytes": 0,
                "exports": [],
                "pe_headers": {},
            },
        )
        written: list[str] = []
        if getattr(r, "dump_errors", None) is None:
            r.dump_errors = []
        if getattr(r, "dump_notes", None) is None:
            r.dump_notes = []
        errors, notes = r.dump_errors, r.dump_notes
        for messages in (errors, notes):
            if len(messages) > _MAX_DIAGNOSTICS:
                messages[_MAX_DIAGNOSTICS - 1 :] = [_DIAGNOSTICS_TRUNCATED]
            messages[:] = [_diagnostic_text(message) for message in messages]

        def add_note(message: str) -> None:
            _append_diagnostic(notes, message)

        def add_error(message: str) -> None:
            _append_diagnostic(errors, message)

        artifacts: list[dict[str, Any]] = []
        fiber_read = 0
        manifest_reserve = min(
            _MAX_MANIFEST_BYTES, _FIBER_BUDGET, max(0, _PROCESS_BUDGET - state["budget_bytes"])
        )

        def remaining_budget() -> int:
            return max(0, min(_FIBER_BUDGET - fiber_read, _PROCESS_BUDGET - state["budget_bytes"]))

        def available() -> int:
            return max(0, remaining_budget() - manifest_reserve)

        def read(va: int, size: int):
            nonlocal fiber_read
            size = min(max(0, size), available())
            fiber_read += size
            state["read_bytes"] += size
            state["budget_bytes"] += size
            data, gaps = read_with_gaps(layer, va, size)
            if gaps:
                add_note(
                    f"Read at 0x{va:x}: {sum(n for _, n in gaps)} unreadable bytes in {len(gaps)} gap(s)"
                )
            return data, gaps

        def add_path(path: str):
            if path not in written:
                written.append(path)

        # Reusing a file changes the requested slice. Clip its gaps to that slice,
        # but keep the digest scoped to the entire exported file.
        def reused(entry, start, end, requested_kind):
            if len(artifacts) >= _MAX_ARTIFACTS:
                add_note(f"{requested_kind}: artifact count limit; remaining range omitted")
                return
            artifact = entry["artifact"]
            gaps = []
            for gap in artifact["gaps"]:
                lo = max(start, int(gap["va"], 16))
                hi = min(end, int(gap["va"], 16) + gap["size"])
                if hi > lo:
                    gaps.append({"va": f"0x{lo:x}", "size": hi - lo})
            if gaps:
                add_note(f"Reused export {artifact['path']}: range contains unreadable bytes")
            if artifact["truncated"]:
                add_note(f"Reused export {artifact['path']}: original export was truncated")
            artifacts.append(
                {
                    "path": artifact["path"],
                    "kind": artifact["kind"],
                    "requested_kind": requested_kind,
                    "va": f"0x{start:x}",
                    "size": end - start,
                    "file_offset": start - entry["start"],
                    "file_size": artifact["size"],
                    "sha256": artifact["sha256"],
                    "hash_scope": "whole_exported_file",
                    "hash_kind": "exported_memory_bytes",
                    "persisted_hash_verified": False,
                    "gaps": gaps,
                    "truncated": artifact["truncated"],
                    "reused": True,
                    "layout": "raw_memory",
                }
            )
            add_path(artifact["path"])

        def export(kind: str, start: int, size: int, label: str = ""):
            if size <= 0:
                return
            end = start + size
            cursor = start
            for entry in sorted(state["exports"], key=lambda item: item["start"]):
                if entry["end"] <= cursor or entry["start"] >= end:
                    continue
                if len(artifacts) >= _MAX_ARTIFACTS:
                    add_note(f"{kind}: artifact count limit; remaining range omitted")
                    return
                if (cursor < entry["start"]) and (
                    not emit_range(kind, cursor, entry["start"] - cursor, label)
                ):
                    return
                lo, hi = max(cursor, entry["start"]), min(end, entry["end"])
                if hi > lo:
                    reused(entry, lo, hi, kind)
                    cursor = hi
                if cursor >= end:
                    return
            if cursor < end:
                emit_range(kind, cursor, end - cursor, label)

        def emit_range(kind: str, va: int, requested: int, label: str) -> bool:
            if len(artifacts) >= _MAX_ARTIFACTS:
                add_note(f"{kind}: artifact count limit; remaining range omitted")
                return False
            size = min(requested, available())
            if size <= 0:
                add_note(f"{kind} at 0x{va:x}: read budget exhausted; {requested} bytes omitted")
                return False
            data, gaps = read(va, size)
            truncated = size < requested
            if truncated:
                add_note(f"{kind} at 0x{va:x}: budget truncated {requested} to {size} bytes")
            if not data or sum(length for _, length in gaps) >= len(data):
                add_note(f"{kind} at 0x{va:x}: no readable bytes; export omitted")
                return not truncated
            tag = (".partial" if gaps else "") + (".truncated" if truncated else "")
            suffix = f".{sanitize_filename(label)}" if label else ""
            name = f"{base}.{kind}_0x{va:x}{suffix}{tag}.bin"
            actual = self._write(name, data)
            artifact = {
                "path": actual,
                "kind": kind,
                "va": f"0x{va:x}",
                "size": len(data),
                "requested_size": requested,
                "sha256": hashlib.sha256(data).hexdigest(),
                "hash_scope": "whole_exported_file",
                "hash_kind": "exported_memory_bytes",
                "persisted_hash_verified": False,
                "padding": "zero",
                "readable_bytes": len(data) - sum(n for _, n in gaps),
                "padded_bytes": sum(n for _, n in gaps),
                "process_identity": identity,
                "pid": r.pid,
                "gaps": [{"va": f"0x{a:x}", "size": n} for a, n in gaps],
                "truncated": truncated,
                "reused": False,
                "layout": "raw_memory",
            }
            artifacts.append(artifact)
            state["exports"].append({"start": va, "end": va + len(data), "artifact": artifact})
            add_path(actual)
            return not truncated

        if self._dump_binaries:
            try:
                start, size = r.stack_scan_window(_STACK_DUMP_MAX, backtrack=_STACK_BACKTRACK)
                export("stack", start, size)
            except Exception as exc:
                add_error(f"stack: {exc}")

            region_start, region_end = r.region_start, r.region_end
            valid_region = 0 < region_start <= r.target_addr < region_end
            if not valid_region and (region_start or region_end or r.pe_hits):
                add_note(
                    "Target region is not validated to contain target_addr; region/PE exports omitted"
                )

            if self._dump_pe and valid_region:
                seen = set()
                count = 0
                for hit in r.pe_hits:
                    if not hit.has_pe_sig or hit.va in seen:
                        continue
                    seen.add(hit.va)
                    if not region_start <= hit.va < region_end:
                        add_note(f"PE at 0x{hit.va:x}: outside target region; omitted")
                        continue
                    if count >= _MAX_PE_IMAGES:
                        add_note("PE image limit reached; additional candidates omitted")
                        break
                    count += 1
                    try:
                        header_key = (hit.va, region_end)
                        if header_key in state["pe_headers"]:
                            info = state["pe_headers"][header_key]
                        else:
                            full_header_limit = min(MAX_PE_HEADER_BYTES, region_end - hit.va)
                            header_limit = min(full_header_limit, available())
                            if header_limit < 0x40:
                                add_note(f"PE at 0x{hit.va:x}: insufficient header budget/range")
                                continue
                            # Header probes are separate read attempts from the export.
                            head, gaps = read(hit.va, header_limit)
                            info = parse_pe_headers(head)
                            if info is not None and (
                                info.header_size > len(head)
                                or any(
                                    a < hit.va + info.header_size and a + n > hit.va
                                    for a, n in gaps
                                )
                            ):
                                info = None
                            if info is not None or header_limit >= full_header_limit:
                                state["pe_headers"][header_key] = info
                        if info is None:
                            add_note(
                                f"PE at 0x{hit.va:x}: invalid or unreadable required headers; omitted"
                            )
                            continue
                        size = min(info.size_of_image, region_end - hit.va)
                        if size < info.size_of_image:
                            add_note(
                                f"PE at 0x{hit.va:x}: image clipped to containing target region"
                            )
                        before = len(artifacts)
                        export("pe", hit.va, size, hit.region)
                        if size < info.size_of_image:
                            for artifact in artifacts[before:]:
                                artifact["truncated"] = True
                        for artifact in artifacts[before:]:
                            artifact["pe_base_va"] = f"0x{hit.va:x}"
                            artifact["pe_size_of_image"] = info.size_of_image
                            artifact["pe_machine"] = info.machine
                    except Exception as exc:
                        add_error(f"pe_0x{hit.va:x}: {exc}")

            if valid_region:
                try:
                    start = region_start
                    if region_end - start > available() and r.target_addr >= start + available():
                        start = max(region_start, r.target_addr & ~0xFFF)
                        add_note(
                            "Target region prefix omitted to retain the execution target within budget"
                        )
                    before = len(artifacts)
                    export("region", start, region_end - start)
                    if start != region_start:
                        for artifact in artifacts[before:]:
                            artifact["truncated"] = True
                            artifact["source_region_start"] = f"0x{region_start:x}"
                            artifact["source_region_end"] = f"0x{region_end:x}"
                except Exception as exc:
                    add_error(f"region: {exc}")

        for error in errors:
            log.warning("Dump failed for %s: %s", base, error)
        try:
            summary = _bounded_json(r.to_dict())
            summary["dump_paths"] = list(written)
            summary["dump_files"] = list(written)
            summary["dump_errors"] = errors
            summary["dump_notes"] = notes
            summary["dump_gaps"] = {
                a["path"]: a["gaps"] for a in artifacts if a["gaps"] and not a.get("reused")
            }
            summary["dump_manifest"] = {
                "version": 1,
                "artifacts": artifacts,
                "layout": "raw_memory_not_rebuilt_pe",
                "limits": {
                    "fiber_bytes": _FIBER_BUDGET,
                    "process_bytes": _PROCESS_BUDGET,
                    "pe_images": _MAX_PE_IMAGES,
                    "json_bytes": _MAX_MANIFEST_BYTES,
                },
                "fiber_read_bytes": fiber_read,
                "process_read_bytes": state["read_bytes"],
                "process_budget_bytes_before_manifest": state["budget_bytes"],
                "budget_accounting": "memory read attempts plus JSON write attempts; binary writes charged by reads",
            }
            summary["dump_config"] = dict(
                self._config,
                dump_pe=self._dump_pe,
                dump_binaries=self._dump_binaries,
            )
            summary["framework_version"] = self._framework_version
            summary["plugin_version"] = self._plugin_version
            yara_meta = self._yara_metadata
            if yara_meta is None:
                yara_meta = getattr(r, "yara_metadata", None)
            if yara_meta is not None:
                summary["yara_metadata"] = _bounded_json(yara_meta)
            encoded = json.dumps(summary, indent=2, ensure_ascii=True).encode("utf-8")
            json_limit = min(_MAX_MANIFEST_BYTES, remaining_budget())
            if len(encoded) > json_limit:
                summary = {
                    k: v
                    for k, v in summary.items()
                    if k.startswith("dump_")
                    or k
                    in (
                        "pid",
                        "process_identity",
                        "fiber_addr",
                        "framework_version",
                        "plugin_version",
                        "yara_metadata",
                    )
                }
                add_note("Result metadata omitted to bound JSON size")
                encoded = json.dumps(summary, separators=(",", ":"), ensure_ascii=True).encode(
                    "utf-8"
                )
            if len(encoded) > json_limit:
                raise ValueError(
                    "manifest exceeds remaining aggregate/JSON byte limit; JSON not written"
                )
            state["budget_bytes"] += len(encoded)
            written.append(self._write(f"{base}.json", encoded))
        except Exception as exc:
            add_error(f"json: {type(exc).__name__}: {exc}")
            log.warning("JSON summary failed for %s: %s", base, exc)
        return written

    def _write(self, name: str, data: bytes) -> str:
        with self._open(name) as handle:
            count = handle.write(data)
            if count is not None and count != len(data):
                raise OSError(f"short write: {count} of {len(data)} bytes")
        return str(getattr(handle, "preferred_filename", None) or name)


FLS_WINDOW_CACHE_LIMIT = 8
FLS_ENTROPY_CACHE_LIMIT = 128
FLS_YARA_ATTEMPT_BUDGET = 128 * 1024 * 1024
FLS_DUMP_ATTEMPT_BUDGET = 64 * 1024 * 1024


def _reserve_fls_budget(stats, counter, size, limit):
    """Charge requested bytes before I/O, including unsuccessful attempts."""
    if size <= 0 or stats[counter] < 0 or stats[counter] + size > limit:
        return False
    stats[counter] += size
    return True


def _cached_fls_window(cache, key, scan, stats):
    """Reuse exact windows within one process, including incomplete results."""
    if key in cache:
        stats["fls_yara_cache_hits"] += 1
        cache.move_to_end(key)
    else:
        cache[key] = scan()
        if len(cache) > FLS_WINDOW_CACHE_LIMIT:
            cache.popitem(last=False)
    hits, incomplete = cache[key]
    return copy.deepcopy(hits), incomplete


def _cached_fls_entropy(cache, layer, address, size, stats):
    """Cache exact samples, including their recovered length, per process."""
    key = (address, size)
    if key in cache:
        stats["fls_entropy_cache_hits"] += 1
        cache.move_to_end(key)
    else:
        data = read_unpadded(layer, address, size)
        cache[key] = (calculate_entropy(data), len(data))
        if len(cache) > FLS_ENTROPY_CACHE_LIMIT:
            cache.popitem(last=False)
    return cache[key]


# --- FLS callback analysis ---


class FlsScanner:
    """Inspect registered cleanup routines independently of fiber discovery."""

    def __init__(
        self,
        ctx: Any,
        config: Any,
        kern: str,
        eng: HeuristicEngine,
        open_method: Any = None,
    ):
        self.ctx = ctx
        self.cfg = config
        self.kern = kern
        self.eng = eng
        self._open = open_method
        self.stats: collections.Counter[str] = collections.Counter()
        self.coverage_reasons: set[str] = set()
        self._os32 = False
        self._build = 0

    def _problem(self, reason):
        self.coverage_reasons.add(reason)
        self.stats[reason] += 1

    def _scan_yara_window(self, layer, scanner, win_start, win_end):
        yara_hits: list[YaraHit] = []
        yara_incomplete = False
        failures_before = scanner.failure_count
        truncations_before = scanner.metadata.get("truncation_count", 0)
        yara_seen: set[tuple[str, int | None, tuple[int, ...]]] = set()
        scan_stats: collections.Counter = collections.Counter()
        if not _reserve_fls_budget(
            self.stats, "yara_window_bytes", win_end - win_start, FLS_YARA_ATTEMPT_BUDGET
        ):
            yara_incomplete = True
            self.stats["yara_budget_excluded_bytes"] += max(0, win_end - win_start)
            self.coverage_reasons.add("yara_budget")
            return [], True
        for run_va, run in iter_mapped_runs(
            layer, win_start, win_end - win_start, stats=scan_stats
        ):
            for m in scanner.scan(run):
                offset = m.offset
                if offset is not None and not 0 <= offset < len(run):
                    yara_incomplete = True
                    continue
                va = run_va + offset if offset is not None else None
                hit_key = (
                    m.rule_name,
                    va,
                    tuple(run_va - win_start + o for o in m.instance_offsets),
                )
                if hit_key in yara_seen:
                    continue
                if len(yara_hits) >= MAX_REGION_HITS:
                    yara_incomplete = True
                    break
                yara_seen.add(hit_key)
                hit_trunc = (
                    bool(getattr(m, "truncated", False))
                    or len(m.strings) > MAX_REGION_HITS
                    or len(m.tags) > MAX_REGION_HITS
                    or any(not 0 <= o < len(run) for o in m.instance_offsets)
                )
                if hit_trunc:
                    yara_incomplete = True
                yara_hits.append(
                    YaraHit(
                        region="fls_cb",
                        rule_name=m.rule_name,
                        confidence=m.confidence,
                        tags=list(m.tags)[:MAX_REGION_HITS],
                        offset=va - win_start if va is not None else None,
                        va=va,
                        strings=list(m.strings)[:MAX_REGION_HITS],
                        instance_offsets=[
                            run_va - win_start + o for o in m.instance_offsets if 0 <= o < len(run)
                        ],
                        truncated=hit_trunc,
                    )
                )
        for key in ("bytes_read", "bytes_missing", "bytes_unscanned"):
            self.stats["yara_" + key] += scan_stats[key]
        if (
            scanner.failure_count > failures_before
            or scanner.metadata.get("truncation_count", 0) > truncations_before
            or scan_stats["bytes_missing"] > 0
            or scan_stats["bytes_unscanned"] > 0
        ):
            yara_incomplete = True
        return yara_hits, yara_incomplete

    def _summary(self) -> FlsCallbackResult:
        merged = self.stats.copy()
        merged.update(self.eng.stats)
        _summarize_yara(self.eng, merged, self.coverage_reasons)
        flags = [f"{k}={v}" for k, v in sorted(merged.items())]
        if self.coverage_reasons:
            flags.insert(0, "INCOMPLETE_COVERAGE(" + ",".join(sorted(self.coverage_reasons)) + ")")
        return FlsCallbackResult(
            proc_name="(fls scan summary)",
            verdict="SUMMARY",
            severity="NONE",
            flags=flags,
            analysis_status="partial" if self.coverage_reasons else "complete",
        )

    def _dump_callback_region(
        self,
        r: FlsCallbackResult,
        cache: ProcessCache,
        layer: Any,
        dumped_vads: dict[tuple[int, int, int], tuple[str, str | None, bool]] | None = None,
    ) -> list[str]:
        if not self.cfg.get("dump") or self._open is None or not r.suspicious:
            return []
        v = cache.find_vad(r.callback_addr)
        if v is None:
            self.coverage_reasons.add("dump_incomplete")
            self.stats["dump_incomplete"] += 1
            if "DUMP_LIMITED_OR_FAILED" not in r.flags:
                r.flags.append("DUMP_LIMITED_OR_FAILED")
            if r.analysis_status == "complete":
                r.analysis_status = "partial"
            return []
        target_page = r.callback_addr & ~(PAGE - 1)
        if target_page + PAGE <= v.start + MAX_REGION_BYTES:
            start = v.start
        else:
            start = max(v.start, target_page - MAX_REGION_BYTES // 2)
        length = min(MAX_REGION_BYTES, v.end + 1 - start)
        truncated = start != v.start or start + length != v.end + 1
        if truncated:
            r.flags.append("DUMP_VAD_TRUNCATED")
        dedup_key = (v.start, start, length)
        if dumped_vads is not None and dedup_key in dumped_vads:
            cached_file, metadata, incomplete = dumped_vads[dedup_key]
            if incomplete:
                r.flags.append("DUMP_LIMITED_OR_FAILED")
                if r.analysis_status == "complete":
                    r.analysis_status = "partial"
            if metadata is None:
                r.flags.append("DUMP_METADATA_MISSING")
                if r.analysis_status == "complete":
                    r.analysis_status = "partial"
            return [cached_file, metadata] if metadata else [cached_file]
        if not _reserve_fls_budget(
            self.stats, "dump_attempt_bytes", length, FLS_DUMP_ATTEMPT_BUDGET
        ):
            self.stats["dump_budget_excluded_bytes"] += length
            self.coverage_reasons.add("dump_budget")
            r.flags.append("DUMP_LIMITED_OR_FAILED")
            if r.analysis_status == "complete":
                r.analysis_status = "partial"
            return []
        data, gaps = read_with_gaps(layer, start, length)
        if not data or sum(n for _, n in gaps) >= len(data):
            self.coverage_reasons.add("dump_incomplete")
            self.stats["dump_incomplete"] += 1
            if "DUMP_LIMITED_OR_FAILED" not in r.flags:
                r.flags.append("DUMP_LIMITED_OR_FAILED")
            if r.analysis_status == "complete":
                r.analysis_status = "partial"
            return []
        name = (
            f"flsscan.pid_{r.pid}.{sanitize_filename(r.proc_name)}"
            f".slot_{r.slot_index}.cb_0x{r.callback_addr:x}.bin"
        )
        actual: str | None = None
        try:
            with self._open(name) as handle:
                count = handle.write(data)
                if count is not None and count != len(data):
                    raise OSError(f"short write: {count} of {len(data)} bytes")
            if gaps or truncated:
                self.coverage_reasons.add("dump_incomplete")
                self.stats["dump_incomplete"] += 1
                if "DUMP_LIMITED_OR_FAILED" not in r.flags:
                    r.flags.append("DUMP_LIMITED_OR_FAILED")
            actual = str(getattr(handle, "preferred_filename", None) or name)
            self.stats["dump_bytes"] += len(data)
            sidecar = json.dumps(
                {
                    "file": actual,
                    "virtual_base": start,
                    "vad_start": v.start,
                    "vad_end_exclusive": v.end + 1,
                    "export_end_exclusive": start + len(data),
                    "vad_truncated": truncated,
                    "complete_vad": not truncated and not gaps and len(data) == length,
                    "pid": r.pid,
                    "process_name": r.proc_name,
                    "origin_slot_index": r.slot_index,
                    "origin_callback_address": r.callback_addr,
                    "origin_evidence_id": r.evidence_id,
                    "process_identity": r.process_identity,
                    "artifact_id": _evidence_id(
                        "fls_region", r.process_identity, r.pid, start, length
                    ),
                    "readable_bytes": len(data) - sum(n for _, n in gaps),
                    "padded_bytes": sum(n for _, n in gaps),
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "hash_scope": "whole_exported_file",
                    "hash_kind": "exported_memory_bytes",
                    "persisted_hash_verified": False,
                    "unreadable_virtual_ranges": gaps,
                    "unreadable_file_ranges": [(va - start, n) for va, n in gaps],
                    "padding": "zero",
                }
            ).encode("utf-8")
            with self._open(actual + ".json") as manifest:
                count = manifest.write(sidecar)
                if count is not None and count != len(sidecar):
                    raise OSError(f"short metadata write: {count} of {len(sidecar)} bytes")
            metadata = str(getattr(manifest, "preferred_filename", None) or actual + ".json")
            if (gaps or truncated) and (r.analysis_status == "complete"):
                r.analysis_status = "partial"
            if dumped_vads is not None:
                dumped_vads[dedup_key] = (actual, metadata, bool(gaps or truncated))
            return [actual, metadata]
        except Exception as exc:
            log.warning("Failed to dump FLS callback region %s: %s", name, exc)
            self.coverage_reasons.add("dump_errors")
            self.stats["dump_errors"] += 1
            if "DUMP_FAILED" not in r.flags:
                r.flags.append("DUMP_FAILED")
            if r.analysis_status == "complete":
                r.analysis_status = "partial"
            if actual:
                r.flags.append("DUMP_METADATA_MISSING")
                if dumped_vads is not None:
                    dumped_vads[dedup_key] = (actual, None, True)
            return [actual] if actual else []

    def scan(self) -> Generator[FlsCallbackResult, None, None]:
        yield from self._scan()
        yield self._summary()

    def _scan(self) -> Generator[FlsCallbackResult, None, None]:
        try:
            kernel = self.ctx.modules[self.kern]
            bits = getattr(self.ctx.layers[kernel.layer_name], "bits_per_register", None)
            self._os32 = (
                bits == 32 if bits in (32, 64) else (int(kernel.get_type("pointer").size) == 4)
            )
            level, self._build, message = check_build(kernel, self.ctx)
            self.stats["build_number"] = self._build
            if level in (SupportLevel.UNSUPPORTED, SupportLevel.UNDETECTED):
                self.coverage_reasons.add("unsupported_or_unknown_layout")
                yield FlsCallbackResult(
                    proc_name="(scan)",
                    verdict="ERROR",
                    flags=[message],
                    coverage_gap=True,
                    analysis_status="unavailable",
                )
                return

            self.eng.raw_layout_allowed = level == SupportLevel.TARGETED
            if not self.eng.raw_layout_allowed:
                self.coverage_reasons.add("untargeted_build_layout")
                yield FlsCallbackResult(
                    proc_name="(scan)",
                    is_32bit=None,
                    verdict="COVERAGE_GAP",
                    flags=["FLS layout not validated for this build"],
                    coverage_gap=True,
                    analysis_status="unavailable",
                )
                return
            self.eng.build_number = self._build
            self.eng.kernel_symbol_table = kernel.symbol_table_name
            self.eng.os_32bit = self._os32

            wanted = _validated_pids(self.cfg.get("pid"))
            show_all = bool(self.cfg.get("all", False))
            enumerator = (
                psscan.PsScan.scan_processes
                if self.cfg.get("psscan")
                else pslist.PsList.list_processes
            )
            matched: set[int] = set()
            tracker = _ProcessTracker()

            for index, proc in enumerate(
                enumerator(context=self.ctx, kernel_module_name=self.kern)
            ):
                if index >= _MAX_PROCESSES:
                    self.coverage_reasons.add("process_enumeration_budget")
                    break
                pid = _safe_int(lambda p=proc: p.UniqueProcessId, -1)
                if wanted and pid not in wanted:
                    continue
                matched.add(pid)
                name = "<unreadable>"
                try:
                    name = _process_name(proc)
                    resolved = tracker.resolve(self, kernel, proc, pid)
                    if resolved is None:
                        continue
                    proc, identity = resolved
                    if identity is None:
                        self.coverage_reasons.add("process_unreadable")
                        yield FlsCallbackResult(
                            pid=pid,
                            proc_name=name,
                            is_32bit=None,
                            verdict="COVERAGE_GAP",
                            flags=["PROCESS_UNREADABLE"],
                            coverage_gap=True,
                            analysis_status="unavailable",
                        )
                        continue
                    self.stats["processes_total"] += 1
                    if len(wanted) == 1:
                        self.stats["selected_pid"] = pid
                    layer = self.ctx.layers[proc.add_process_layer()]
                    wow64 = bool(proc.get_is_wow64()) if not self._os32 else False
                    cache = self.eng.get_cache(proc, layer, wow64)

                    window_cache: collections.OrderedDict[
                        tuple[int, int], tuple[list[YaraHit], bool]
                    ] = collections.OrderedDict()
                    entropy_cache: collections.OrderedDict[tuple[int, int], tuple[float, int]] = (
                        collections.OrderedDict()
                    )
                    dumped_vads: dict[tuple[int, int, int], tuple[str, str | None, bool]] = {}
                    arches = [False, True] if wow64 else [self._os32]
                    for is32 in arches:
                        callbacks = cache.fls_callbacks.get(is32, {})
                        fls_complete = cache.fls_callbacks_complete.get(is32, False)
                        mech = cache.fls_mechanism.get(is32, "")
                        ctx_va = cache.fls_context_addrs.get(is32, 0)
                        if not callbacks:
                            if mech and not fls_complete:
                                self.coverage_reasons.add("fls_callbacks_incomplete")
                                self.stats["fls_callbacks_incomplete"] += 1
                                yield FlsCallbackResult(
                                    pid=pid,
                                    proc_name=name,
                                    is_32bit=is32,
                                    fls_mechanism=mech,
                                    fls_context_addr=ctx_va,
                                    verdict="COVERAGE_GAP",
                                    flags=["FLS_CALLBACKS_INCOMPLETE"],
                                    registration_status="partial",
                                    coverage_gap=True,
                                    analysis_status="partial",
                                )
                            elif not mech:
                                self.coverage_reasons.add("fls_context_unresolved")
                                self.stats["fls_context_unresolved"] += 1
                                yield FlsCallbackResult(
                                    pid=pid,
                                    proc_name=name,
                                    is_32bit=is32,
                                    verdict="COVERAGE_GAP",
                                    flags=[
                                        getattr(cache, "fls_resolution", {}).get(
                                            is32, "FLS_CONTEXT_UNRESOLVED"
                                        )
                                    ],
                                    coverage_gap=True,
                                    analysis_status="unavailable",
                                )
                            elif show_all:
                                yield FlsCallbackResult(
                                    pid=pid,
                                    proc_name=name,
                                    is_32bit=is32,
                                    fls_mechanism=mech,
                                    fls_context_addr=ctx_va,
                                    verdict="INFO",
                                    flags=["NO_CALLBACKS_OBSERVED"],
                                    registration_status="complete",
                                    slot_count_status="not_applicable",
                                    analysis_status="complete",
                                )
                            continue
                        if not fls_complete:
                            self.coverage_reasons.add("fls_callbacks_incomplete")
                            self.stats["fls_callbacks_incomplete"] += 1
                        if not cache.vads_complete:
                            self.coverage_reasons.add("vad_enumeration_incomplete")
                        armed_counts: collections.Counter = collections.Counter()
                        maximum = 0xFFFFFFFF if is32 else USER_MAX_64
                        ring_complete = cache.fls_ring_complete.get(is32, False)
                        incomplete_nodes = []
                        nodes = list(dict.fromkeys(cache.fls_ring_nodes.get(is32, [])))
                        ring = getattr(cache, "fls_ring_observations", {}).get(is32)
                        if not isinstance(ring, _RingObservation):
                            ring = _RingObservation()
                        split_at = ring.split_at(nodes, ring_complete)
                        after_blink: collections.Counter = collections.Counter()
                        observations = {}
                        for node_va in nodes:
                            idxs, _, slots_ok = cache.read_fls_slots(node_va, is32, maximum)
                            if not slots_ok:
                                incomplete_nodes.append(node_va)
                            observations[node_va] = idxs
                        conflicts = cache.fls_conflicting_contexts(is32, nodes)
                        if conflicts:
                            self.stats["fls_conflicting_contexts"] += len(conflicts)
                            self.coverage_reasons.add("fls_context_range_overlap")
                        # Preserve every eligible observation in the aggregate.
                        # A distinct suffix count helps explain a mismatch without
                        # deciding which side was current at acquisition.
                        for position, node_va in enumerate(nodes, 1):
                            if node_va in conflicts:
                                continue
                            indices = set(observations[node_va])
                            armed_counts.update(indices)
                            if split_at is not None and position > split_at:
                                after_blink.update(indices)

                        # Count uncertainty belongs to the affected indices only.
                        # Collapse the unreadable spans once, outside the callback loop.
                        missing_indices = set()
                        missing_all = bool(conflicts)
                        for node in incomplete_nodes:
                            ranges = getattr(cache, "_fls_slots_unreadable", {}).get((is32, node))
                            if not isinstance(ranges, list) or not ranges:
                                missing_all = True
                                break
                            for start, end in ranges:
                                missing_indices.update(range(start, end))
                        for slot_idx, cb_va in sorted(callbacks.items()):
                            slots_complete = not missing_all and slot_idx not in missing_indices
                            armed_complete = ring_complete and slots_complete
                            # An unreadable slot is not an observed zero. Omit
                            # both subtotals for that index if storage is ambiguous.
                            show_split = split_at is not None and slots_complete
                            self.stats["fls_callbacks_evaluated"] += 1
                            protection = Protection.observe(cache, cb_va)
                            unbacked, vad_desc = protection.describe(direct=True)
                            callback_vad = protection.vad
                            is_priv_exec = (
                                bool(
                                    callback_vad
                                    and (callback_vad.private and callback_vad.is_image is not True)
                                    and protection.initial_exec
                                )
                                or protection.changed
                            )
                            pte_state = protection.leaf
                            mod = cache.find_module(cb_va)
                            mod_name = mod[2] if mod else "-"
                            sec_info = cache.pe_section(cb_va)
                            sec_name = sec_info[0] if sec_info else ""
                            nonexec_sec = bool(sec_info is not None and not sec_info[1])

                            flags: list[str] = []
                            analysis_status = "complete"
                            components: dict[str, int] = {}
                            if mod is not None or (
                                callback_vad is not None and callback_vad.is_image is True
                            ):
                                flags.append("IMAGE_CODE_INTEGRITY_UNVERIFIED")
                            if sec_info is None and (
                                mod is not None
                                or (callback_vad is not None and callback_vad.is_image is True)
                            ):
                                flags.append("PE_SECTION_UNVERIFIED")
                                reason = cache.fls_pe_section_status
                                flags.append("PE_SECTION_" + reason.upper())
                                self.coverage_reasons.add("fls_pe_" + reason)
                                analysis_status = "partial"
                                self.coverage_reasons.add("fls_pe_section_unverified")
                            if protection.mapping == "unmapped":
                                flags.append("FLS_CALLBACK_UNMAPPED")
                                analysis_status = "partial"
                                self.coverage_reasons.add("callback_unmapped")
                            if getattr(cache, "modules_complete", True) is False and mod is None:
                                flags.append("MODULE_LOOKUP_UNKNOWN")
                                analysis_status = "partial"
                                self.coverage_reasons.add("callback_module_unverified")
                            if callback_vad is not None and not callback_vad.prot:
                                flags.append("VAD_PROTECTION_UNREADABLE")
                                analysis_status = "partial"
                                self.coverage_reasons.add("callback_protection_unavailable")
                            if callback_vad is not None and protection.leaf == "unknown":
                                flags.append("CALLBACK_LEAF_UNAVAILABLE")
                                analysis_status = "partial"
                                self.coverage_reasons.add("callback_pte_unavailable")
                            if is_priv_exec and pte_state == "unknown":
                                flags.append("PRIVATE_EXEC_VAD_UNVERIFIED")
                                analysis_status = "partial"
                                self.coverage_reasons.add("callback_pte_unavailable")
                            if protection.private_nx:
                                flags.append("FLS_CALLBACK_PRIVATE_NONEXEC_NX")
                                self.stats["fls_private_nonexec_nx"] += 1
                            if protection.changed:
                                flags.append("PRIVATE_RW_VAD_LEAF_NX_CLEAR")
                            if protection.mapped_data_exec:
                                flags.append("MAPPED_NONIMAGE_EXEC_FLS_CALLBACK")
                            if unbacked:
                                flags.append("ANON_EXEC_FLS_CALLBACK")
                                _record_score(
                                    components,
                                    "ANON_EXEC_FLS_CALLBACK",
                                    SCORING["ANON_EXEC_FLS_CALLBACK"]
                                    if cache.vads_complete
                                    else SCORING["ANON_EXEC_FLS_CALLBACK"] // 2,
                                )
                            elif is_priv_exec and pte_state == "nx":
                                flags.append("VAD_EXEC_LEAF_NX_DISCREPANCY")
                                _record_score(
                                    components,
                                    "VAD_EXEC_LEAF_NX_DISCREPANCY",
                                    SCORING["SLEEP_MASK_PERM_FLIP"],
                                )
                            elif is_priv_exec and pte_state == "noaccess":
                                flags.append("TARGET_NOACCESS_PTE_INDICATION")
                                _record_score(
                                    components,
                                    "TARGET_NOACCESS_PTE_INDICATION",
                                    SCORING["SLEEP_MASK_NOACCESS"],
                                )

                            if nonexec_sec:
                                flags.append("FLS_CALLBACK_IN_NONEXEC_PE_SECTION")
                                _record_score(
                                    components,
                                    "FLS_CALLBACK_IN_NONEXEC_PE_SECTION",
                                    SCORING["FLS_CALLBACK_IN_NONEXEC_PE_SECTION"],
                                )
                            if not ring_complete:
                                flags.append("FLS_RING_INCOMPLETE")
                            if not slots_complete:
                                flags.append("FLS_SLOT_DATA_INCOMPLETE")
                            if conflicts:
                                flags.append("FLS_CONTEXT_RANGE_OVERLAP")
                            flags.append("FLS_SLOT_INTEGRITY_UNVERIFIED")
                            if not armed_complete:
                                flags.append("FLS_SLOT_COUNT_INCOMPLETE")
                                analysis_status = "partial"
                                self.coverage_reasons.add("fls_slot_count_incomplete")
                            if armed_counts[slot_idx] > 0:
                                flags.append("NONZERO_FLS_SLOT_OBSERVED")

                            if not fls_complete:
                                flags.append("FLS_CALLBACKS_INCOMPLETE")
                                analysis_status = "partial"
                            if not cache.vads_complete:
                                if protection.mapping == "unknown":
                                    flags.append("VAD_LOOKUP_UNKNOWN")
                                    analysis_status = "partial"
                                else:
                                    flags.append("VAD_INCOMPLETE")
                                    analysis_status = "partial"

                            sample_va = recovered = 0
                            ent = 0.0
                            ent_known = False
                            yara_hits: list[YaraHit] = []
                            eligible = unbacked or (
                                is_priv_exec and pte_state in ("nx", "noaccess")
                            )
                            self.stats[
                                "yara_eligible_callbacks"
                                if eligible
                                else "yara_callbacks_out_of_scope"
                            ] += 1
                            if eligible:
                                v = cache.find_vad(cb_va)
                                if v is not None:
                                    sample_va, sample_size = _sample_window(
                                        v, cb_va, self.eng.s_size
                                    )
                                    ent, recovered = _cached_fls_entropy(
                                        entropy_cache, layer, sample_va, sample_size, self.stats
                                    )
                                    ent_known = (
                                        recovered >= MIN_ENTROPY_SAMPLE
                                        and sample_va <= cb_va < sample_va + recovered
                                    )
                                    if not ent_known or recovered != sample_size:
                                        flags.append("ENTROPY_SAMPLE_INCOMPLETE")
                                        analysis_status = "partial"
                                        self.coverage_reasons.add("fls_entropy_incomplete")
                                    if (
                                        _complete_entropy_sample(recovered, sample_size)
                                        and ent >= self.eng.e_thresh
                                    ):
                                        flags.append("HIGH_ENTROPY_CALLBACK_PAGE")

                                    scanner = self.eng.yara_scanner
                                    yara_incomplete = False
                                    if not scanner.available or scanner.note:
                                        yara_incomplete = True
                                    if scanner.available:
                                        target_page = cb_va & ~(PAGE - 1)
                                        if target_page + PAGE <= v.start + MAX_REGION_BYTES:
                                            win_start = v.start
                                        else:
                                            win_start = max(
                                                v.start, target_page - MAX_REGION_BYTES // 2
                                            )
                                        win_end = min(v.end + 1, win_start + MAX_REGION_BYTES)
                                        key = (win_start, win_end)
                                        yara_hits, incomplete = _cached_fls_window(
                                            window_cache,
                                            key,
                                            lambda layer=layer, scanner=scanner, start=win_start, end=win_end: (
                                                self._scan_yara_window(layer, scanner, start, end)
                                            ),
                                            self.stats,
                                        )
                                        yara_incomplete |= (
                                            incomplete or win_start > v.start or win_end < v.end + 1
                                        )
                                        yara_weight = 0
                                        seen_rules = set()
                                        # Several callbacks can share one scan window. Recheck proximity for each
                                        # target before assigning any weight to a cached match.
                                        for hit in yara_hits:
                                            if _yara_near_target(hit, cb_va, PAGE):
                                                if hit.rule_name not in seen_rules:
                                                    flags.append(f"YARA_MATCH({hit.rule_name})")
                                                    seen_rules.add(hit.rule_name)
                                                yara_weight = max(
                                                    yara_weight,
                                                    _yara_evidence_weight(
                                                        hit, cb_va, win_start, win_end
                                                    ),
                                                )
                                        if yara_weight:
                                            _record_score(components, "yara", yara_weight)
                                    if yara_incomplete:
                                        if "YARA_INCOMPLETE" not in flags:
                                            flags.append("YARA_INCOMPLETE")
                                        analysis_status = "partial"
                                        self.coverage_reasons.add("yara_incomplete")

                            score = sum(components.values())
                            suspicious = score >= SUSPICIOUS_MIN
                            review = not suspicious and score >= REVIEW_MIN
                            severity = _fls_severity(score)
                            if suspicious:
                                verdict = "SUSPICIOUS"
                            elif review:
                                verdict = "REVIEW"
                            elif analysis_status != "complete":
                                verdict = (
                                    "UNAVAILABLE" if analysis_status == "unavailable" else "PARTIAL"
                                )
                            else:
                                indicators = set(flags) - {
                                    "FLS_SLOT_INTEGRITY_UNVERIFIED",
                                    "IMAGE_CODE_INTEGRITY_UNVERIFIED",
                                }
                                verdict = "INFO" if indicators else "NO_INDICATORS_DETECTED"

                            res = FlsCallbackResult(
                                process_identity=str(identity),
                                pid=pid,
                                proc_name=name,
                                is_32bit=is32,
                                fls_mechanism=mech,
                                fls_context_addr=ctx_va,
                                slot_index=slot_idx,
                                callback_addr=cb_va,
                                entropy_sample_va=sample_va,
                                entropy_sample_size=recovered,
                                entropy_contains_target=sample_va <= cb_va < sample_va + recovered,
                                armed_slots_count=armed_counts[slot_idx],
                                ring_status=ring.status,
                                ring_nodes_walked=ring.walked,
                                head_blink_position=ring.blink_position,
                                nonzero_through_blink=armed_counts[slot_idx] - after_blink[slot_idx]
                                if show_split
                                else None,
                                nonzero_after_blink=after_blink[slot_idx] if show_split else None,
                                registration_status="complete" if fls_complete else "partial",
                                slot_count_status="complete" if armed_complete else "partial",
                                protection_status=protection.status,
                                module_name=mod_name,
                                section_name=sec_name,
                                vad_desc=vad_desc,
                                unbacked_exec=unbacked,
                                nonexec_pe_section=nonexec_sec,
                                entropy=ent,
                                entropy_known=ent_known,
                                yara_hits=yara_hits,
                                score=score,
                                score_components=components,
                                severity=severity,
                                flags=flags,
                                verdict=verdict,
                                suspicious=suspicious,
                                review=review,
                                analysis_status=analysis_status,
                            )
                            if suspicious:
                                self.stats["suspicious_fls_callbacks"] += 1
                                res.dump_paths = self._dump_callback_region(
                                    res, cache, layer, dumped_vads
                                )
                            # Retain structural findings even below the review score.
                            if (
                                show_all
                                or score > 0
                                or protection.private_nx
                                or protection.mapped_data_exec
                                or res.analysis_status != "complete"
                            ):
                                self.stats["fls_callbacks_displayed"] += 1
                                yield res
                            else:
                                self.stats["fls_callbacks_suppressed"] += 1
                    tracker.completed.add(identity)
                except Exception as exc:
                    self.stats["process_errors"] += 1
                    self.coverage_reasons.add("process_errors")
                    yield FlsCallbackResult(
                        pid=pid,
                        proc_name=name,
                        is_32bit=None,
                        verdict="COVERAGE_GAP",
                        flags=[type(exc).__name__],
                        coverage_gap=True,
                        analysis_status="unavailable",
                    )
                finally:
                    self.eng.drop_cache(proc)

            for pid in sorted(wanted - matched):
                self.coverage_reasons.add("requested_pid_not_observed")
                self.stats["requested_pid_not_observed"] += 1
                yield FlsCallbackResult(
                    pid=pid,
                    proc_name="<not found>",
                    is_32bit=None,
                    verdict="COVERAGE_GAP",
                    flags=["PROCESS_UNREADABLE", "Requested PID not observed"],
                    coverage_gap=True,
                    analysis_status="unavailable",
                )
        except Exception as exc:
            self.coverage_reasons.add("scan_errors")
            yield FlsCallbackResult(
                proc_name="(scan)",
                verdict="ERROR",
                flags=[f"{type(exc).__name__}: {exc}"],
                coverage_gap=True,
                analysis_status="unavailable",
            )
