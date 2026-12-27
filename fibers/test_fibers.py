"""Regression tests and ground-truth comparisons for the Windows fiber plugins.

Run the suite with python -m unittest fibers.test_fibers. The separate
--compare command checks a captured process against the Windows demo's
ground truth. Synthetic fixtures exercise parser decisions without a RAM image.
"""

import collections
import re
import struct
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from . import core


class FiberTests(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(core.calculate_entropy(bytes(256)), 0)
        self.assertAlmostEqual(core.calculate_entropy(bytes(range(256))), 8)

    def test_unknown_pte(self):
        vad = core.VadRec(0x10000, 0x1FFFF, "PAGE_EXECUTE_READ", True, None, False)
        for state in ("unknown", "nx", "noaccess", "exec"):
            cache = SimpleNamespace(
                find_vad=lambda _: vad,
                page_pte_state=lambda _, state=state: state,
                dep_enforced=lambda: True,
            )
            self.assertEqual(core.HeuristicEngine._describe(cache, 0x10000)[0], state == "exec")

    def test_single_indicator_weights(self):
        for key in ("ANON_EXEC_TARGET", "ANON_EXEC_FLS_CALLBACK", "YARA_HIGH", "EXEC_STACK"):
            self.assertLess(core.SCORING[key], core.SUSPICIOUS_MIN)

    def test_confidence_weight_order(self):
        self.assertLess(
            core.SCORING["SLEEP_MASK_PERM_FLIP_LOW"], core.SCORING["SLEEP_MASK_PERM_FLIP"]
        )
        self.assertLess(
            core.SCORING["SLEEP_MASK_PERM_FLIP_LOW"], core.SCORING["SLEEP_MASK_NOACCESS"]
        )

    def test_leaf_nx(self):
        self.assertEqual(core.ProcessCache._classify_64bit_pte(1), "exec")
        self.assertEqual(core.ProcessCache._classify_64bit_pte(1 | (1 << 63)), "nx")
        self.assertEqual(core.ProcessCache._classify_64bit_pte(0), "unknown")

    def test_software_pte_is_unknown(self):
        for protection in range(32):
            self.assertEqual(core.ProcessCache._classify_64bit_pte(protection << 5), "unknown")

    def test_dep_policy_unknown(self):
        self.assertIsNone(core.ProcessCache.dep_enforced(SimpleNamespace()))

    def test_unverified_private_vad_description(self):
        vad = core.VadRec(0x10000, 0x1FFFF, "PAGE_EXECUTE_READ", True, None, False)
        cache = SimpleNamespace(find_vad=lambda _: vad, page_pte_state=lambda _: "unknown")
        suspicious, description = core.HeuristicEngine._describe(cache, 0x10000)
        self.assertFalse(suspicious)
        self.assertIn("PRIVATE_EXEC_VAD_UNVERIFIED", description)

    def test_correlated_execution_scores(self):
        r = core.FiberResult(
            target_source="live_ip",
            exec_vad_suspicious=True,
            stack_vad_suspicious=True,
            unbacked_ret_addrs=[0x10000],
        )
        core.HeuristicEngine._score(None, r)
        self.assertEqual(r.score, core.SCORING["ANON_EXEC_TARGET"])
        self.assertEqual(r.score_components, {"execution": r.score})
        self.assertFalse(r.suspicious)

    def test_discovery_confidence_does_not_change_evidence_weight(self):
        results = []
        for confidence in ("low", "medium", "high"):
            r = core.FiberResult(
                discovery_confidence=confidence,
                target_source="saved_ip",
                is_active=False,
                exec_vad_suspicious=True,
            )
            core.HeuristicEngine._score(None, r)
            results.append(r.score)
        self.assertEqual(results, [20, 20, 20])

    def test_score_family_order_and_duplicates(self):
        scores = {}
        for flag, weight in (
            ("ANON_EXEC_FLS_CALLBACK", 20),
            ("FLS_CALLBACK_IN_NONEXEC_PE_SECTION", 15),
            ("ANON_EXEC_FLS_CALLBACK", 20),
            ("yara", 15),
        ):
            core._record_score(scores, flag, weight)
        self.assertEqual(scores, {"execution": 20, "yara": 15})

    def test_stack_bounds(self):
        for offsets in (core.OFFSETS_X86, core.OFFSETS_X64):
            self.assertTrue(core.bounds_plausible(0x24000, 0x22000, 0x20000, offsets))
            self.assertFalse(core.bounds_plausible(0x22000, 0x24000, 0x20000, offsets))
            self.assertFalse(core.bounds_plausible(0x24001, 0x22000, 0x20000, offsets))

    def test_candidate_rejects_unaligned_address(self):
        for offsets in (core.OFFSETS_X86, core.OFFSETS_X64):
            self.assertIsNone(
                core.FiberScanner._candidate(None, None, None, 0x10001, offsets, 0xFFFFFFFF)
            )

    def test_candidate_header_crosses_user_boundary(self):
        off = core.OFFSETS_X64
        self.assertIsNone(core.FiberScanner._candidate(None, None, None, 0x20000, off, 0x20000))

    def test_candidate_rejects_unmapped_header(self):
        cache = SimpleNamespace(find_vad=lambda _: None)
        self.assertIsNone(
            core.FiberScanner._candidate(None, None, cache, 0x20000, core.OFFSETS_X64, 0xFFFFFFFF)
        )

    def test_partial_read(self):
        layer = SimpleNamespace(read=lambda va, n, pad=False: b"A" * (n if va == 0x1000 else 0))
        data, gaps = core.read_with_gaps(layer, 0x1000, 8192)
        self.assertEqual(data, b"A" * 4096 + bytes(4096))
        self.assertEqual(gaps, [(0x2000, 4096)])

    def test_fls_dump_reuses_gap_metadata(self):
        scanner = core.FlsScanner(None, {"dump": True}, "", None, lambda _: None)
        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(start=0x10000, end=0x10FFF))
        result = core.FlsCallbackResult(callback_addr=0x10000, suspicious=True)
        artifacts = {(0x10000, 0x10000, 4096): ("sample.bin", "sample.bin.json", True)}
        self.assertEqual(
            scanner._dump_callback_region(result, cache, None, artifacts),
            ["sample.bin", "sample.bin.json"],
        )
        self.assertIn("DUMP_LIMITED_OR_FAILED", result.flags)
        self.assertEqual(result.analysis_status, "partial")

    def test_fls_dump_budget_reports_partial(self):
        scanner = core.FlsScanner(None, {"dump": True}, "", None, lambda _: None)
        scanner.stats["dump_attempt_bytes"] = core.FLS_DUMP_ATTEMPT_BUDGET
        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(start=0x10000, end=0x10FFF))
        result = core.FlsCallbackResult(callback_addr=0x10000, suspicious=True)
        self.assertEqual(scanner._dump_callback_region(result, cache, None), [])
        self.assertEqual(result.analysis_status, "partial")
        self.assertIn("dump_budget", scanner.coverage_reasons)


class FlsRingTests(unittest.TestCase):
    def test_ring_cases(self):
        import struct

        h, a, b = 0x10000, 0x11000, 0x12000
        for is32 in (False, True):
            fmt = "<II" if is32 else "<QQ"
            cases = [
                ({h: (h, h)}, 4, ([], True)),
                ({h: (a, b), a: (b, h), b: (h, a)}, 4, ([a, b], True)),
                ({h: (a, a), a: (a, h)}, 4, ([a], False)),
                ({h: (a, a)}, 4, ([], False)),
                ({h: (a, a), a: (h, b)}, 4, ([], False)),
                ({h: (a, b), a: (h, h)}, 4, ([a], False)),
                ({h: (a, b), a: (b, h), b: (h, a)}, 1, ([a], False)),
            ]
            for entries, limit, expected in cases:
                with self.subTest(is32=is32, entries=entries, limit=limit):
                    memory = {va: struct.pack(fmt, *pair) for va, pair in entries.items()}
                    layer = SimpleNamespace(
                        read=lambda va, n, pad=False, memory=memory: memory.get(va, b"")[:n]
                    )
                    self.assertEqual(core._walk_fls_ring(layer, h, is32, limit), expected)


class FlsCacheTests(unittest.TestCase):
    def test_window_cache_preserves_gaps_and_isolates_results(self):
        from collections import Counter, OrderedDict

        cache, stats = OrderedDict(), Counter()
        calls = []

        def scan():
            calls.append(1)
            return [{"tags": ["test"]}], True

        first, incomplete = core._cached_fls_window(cache, (1, 2), scan, stats)
        first[0]["tags"].clear()
        second, incomplete_again = core._cached_fls_window(cache, (1, 2), scan, stats)
        self.assertEqual(second, [{"tags": ["test"]}])
        self.assertTrue(incomplete and incomplete_again)
        self.assertEqual(len(calls), 1)
        self.assertEqual(stats["fls_yara_cache_hits"], 1)

    def test_window_cache_is_bounded(self):
        from collections import Counter, OrderedDict

        cache, stats = OrderedDict(), Counter()
        for i in range(10):
            core._cached_fls_window(cache, (i, i + 1), lambda: ([], False), stats)
        self.assertEqual(len(cache), 8)
        self.assertNotIn((0, 1), cache)


class YaraAssociationTests(unittest.TestCase):
    def test_later_instance_near_target(self):
        hit = core.YaraHit(va=0x10000, offset=0, instance_offsets=[0, 0x8000])
        self.assertTrue(core._yara_near_target(hit, 0x18000))
        self.assertFalse(core._yara_near_target(hit, 0x14000))

    def test_addressless_match(self):
        self.assertFalse(core._yara_near_target(core.YaraHit(), 0x10000))

    def test_window_relative_offsets(self):
        hit = core.YaraHit(va=0x12000, offset=0x2000, instance_offsets=[0x2000, 0x9000])
        self.assertTrue(core._yara_near_target(hit, 0x19000))


class YaraCoverageTests(unittest.TestCase):
    def scanner(self):
        from unittest.mock import patch

        with patch.object(core, "yara_backend", None), patch.object(core, "yara_x_backend", None):
            return core.YaraScanner()

    def test_unavailable_bytes(self):
        scanner = self.scanner()
        self.assertEqual(scanner.scan(b"abc"), [])
        self.assertEqual(scanner.metadata["bytes_unavailable"], 3)
        self.assertEqual(scanner.metadata["bytes_attempted"], 0)

    def test_success_and_failure_bytes(self):
        scanner = self.scanner()
        scanner.available = True
        scanner._backend = "yara"
        scanner._compiled = SimpleNamespace(match=lambda **kw: [])
        self.assertEqual(scanner.scan(b"abc"), [])

        def fail(**kw):
            raise RuntimeError("simulated failure")

        scanner._compiled.match = fail
        self.assertEqual(scanner.scan(b"abcd"), [])
        self.assertEqual(scanner.metadata["bytes_attempted"], 7)
        self.assertEqual(scanner.metadata["bytes_scanned"], 3)
        self.assertEqual(scanner.metadata["bytes_failed"], 4)

    def test_backend_string_formats(self):
        data = b"abcdef"
        old = (2, "$a", b"cd")
        new = SimpleNamespace(
            identifier="$a", instances=[SimpleNamespace(offset=2, matched_data=b"cd")]
        )
        other = SimpleNamespace(identifier="$a", matches=[SimpleNamespace(offset=2, length=2)])
        for pattern in (old, new, other):
            self.assertEqual(list(core._string_instances(pattern, data)), [("$a", 2, b"cd")])

    def test_mapped_overlap_and_gap(self):
        data = b"abcdefghijkl"
        layer = SimpleNamespace(
            read=lambda va, n, pad=False: data[va : va + n],
            mapping=lambda *a, **kw: [(0, 6, 0, 6, "x"), (8, 4, 8, 4, "x")],
        )
        stats = {}
        self.assertEqual(
            list(core.iter_mapped_runs(layer, 0, 12, max_run=4, overlap=2, stats=stats)),
            [(0, b"abcd"), (2, b"cdef"), (8, b"ijkl")],
        )
        self.assertEqual(stats["bytes_read"], 10)
        self.assertEqual(stats["bytes_missing"], 2)


class YaraWeightTests(unittest.TestCase):
    def test_truncated_evidence_is_context_only(self):
        hit = core.YaraHit(va=0x11000, offset=0, confidence="high", truncated=True)
        self.assertEqual(core._yara_evidence_weight(hit, 0x11000, 0x10000, 0x12000), 0)
        hit.truncated = False
        self.assertEqual(
            core._yara_evidence_weight(hit, 0x11000, 0x10000, 0x12000), core.SCORING["YARA_HIGH"]
        )

    def test_window_bounds(self):
        hit = core.YaraHit(va=0x12000, offset=0, confidence="high")
        self.assertEqual(core._yara_evidence_weight(hit, 0x11FFF, 0x10000, 0x12000), 0)
        self.assertEqual(core._yara_evidence_weight(hit, 0x12000, 0x10000, 0x12000), 0)


class ManifestTests(unittest.TestCase):
    def test_more_than_256_records(self):
        import io
        import json

        class Output(io.BytesIO):
            def __exit__(self, *args):
                pass

        output = Output()
        dumper = core.FiberDumper(lambda name: output, framework_version="test")
        for i in range(300):
            result = core.FiberResult(pid=i, suspicious=(i % 2 == 0))
            result.dump_paths = [f"artifact-{i}"]
            self.assertTrue(dumper.record(result))
        for i in range(270):
            self.assertTrue(dumper.record(core.FiberResult(pid=i), gap=True))
        self.assertTrue(dumper.finalize())
        manifest = json.loads(output.getvalue())
        self.assertEqual(len(manifest["fibers"]), 300)
        self.assertEqual(len(manifest["suspicious_fibers"]), 150)
        self.assertEqual(len(manifest["coverage_gaps"]), 270)
        self.assertEqual(manifest["fibers"][-1]["dump_paths"], ["artifact-299"])
        self.assertEqual(manifest["scan_overview"]["omitted_fiber_records"], 0)
        self.assertFalse(dumper._records)

    def test_short_manifest_write(self):
        import io

        class ShortOutput(io.BytesIO):
            def write(self, data):
                return 0

        dumper = core.FiberDumper(lambda name: ShortOutput(), framework_version="test")
        self.assertTrue(dumper.record(core.FiberResult()))
        self.assertEqual(dumper.finalize(), "")
        self.assertTrue(dumper._records)
        dumper.close()
        self.assertFalse(dumper._records)

    def test_retry_and_idempotence(self):
        import io
        import json

        class Output(io.BytesIO):
            def __exit__(self, *args):
                pass

        class ShortOutput(Output):
            def write(self, data):
                return 0

        outputs = [ShortOutput(), Output()]
        calls = []

        def opener(name):
            calls.append(name)
            return outputs[len(calls) - 1]

        dumper = core.FiberDumper(opener, framework_version="test")
        self.addCleanup(dumper.close)
        self.assertTrue(dumper.record(core.FiberResult(pid=1)))
        self.assertEqual(dumper.finalize(), "")
        self.assertTrue(dumper.record(core.FiberResult(pid=2)))
        path = dumper.finalize()
        self.assertTrue(path)
        self.assertEqual(dumper.finalize(), path)
        self.assertEqual(len(calls), 2)
        self.assertFalse(dumper.record(core.FiberResult(pid=3)))
        manifest = json.loads(outputs[1].getvalue())
        self.assertEqual(len(manifest["fibers"]), 2)
        self.assertEqual(manifest["scan_overview"]["total_fibers_evaluated"], 2)


class EvidenceIdentityTests(unittest.TestCase):
    def test_stable_fiber_identity(self):
        a = core.FiberResult(pid=10, fiber_addr=0x1000, process_identity="proc-a")
        b = core.FiberResult(pid=10, fiber_addr=0x1000, process_identity="proc-a", tid=99)
        self.assertEqual(a.to_dict()["evidence_id"], b.to_dict()["evidence_id"])
        b.process_identity = "proc-b"
        self.assertNotEqual(a.to_dict()["evidence_id"], b.to_dict()["evidence_id"])
        self.assertNotIn("evidence_id", core.FiberResult().to_dict())


class FlsArtifactTests(unittest.TestCase):
    def test_metadata_failure_reuses_binary(self):
        import io
        from unittest.mock import patch

        names = []

        def opener(name):
            names.append(name)
            if name.endswith(".json"):
                raise OSError("metadata failure")
            return io.BytesIO()

        scanner = core.FlsScanner(None, {"dump": True}, "", None, opener)
        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(start=0x10000, end=0x10FFF))
        artifacts = {}
        a = core.FlsCallbackResult(callback_addr=0x10000, suspicious=True, slot_index=1)
        b = core.FlsCallbackResult(callback_addr=0x10001, suspicious=True, slot_index=2)
        with patch.object(core, "read_with_gaps", return_value=(b"x" * 4096, [])):
            first = scanner._dump_callback_region(a, cache, None, artifacts)
            second = scanner._dump_callback_region(b, cache, None, artifacts)
        self.assertEqual(first, second)
        self.assertEqual(len(first), 1)
        self.assertEqual(len(names), 2)
        self.assertIn("DUMP_METADATA_MISSING", b.flags)
        self.assertEqual(b.analysis_status, "partial")
        self.assertEqual(scanner.stats["dump_bytes"], 4096)

    def test_truncated_vad_and_cached_export(self):
        import io
        import json
        from unittest.mock import patch

        files = {}

        class Output(io.BytesIO):
            def close(self):
                files[self.name] = self.getvalue()
                super().close()

        def opener(name):
            output = Output()
            output.name = name
            return output

        for size in (4096, 12288):
            with self.subTest(size=size):
                scanner = core.FlsScanner(None, {"dump": True}, "", None, opener)
                cache = SimpleNamespace(
                    find_vad=lambda _, size=size: SimpleNamespace(
                        start=0x10000, end=0x10000 + size - 1
                    )
                )
                artifacts = {}
                a, b = [
                    core.FlsCallbackResult(
                        callback_addr=0x10000, suspicious=True, analysis_status="complete"
                    )
                    for _ in range(2)
                ]
                with (
                    patch.object(core, "MAX_REGION_BYTES", 4096),
                    patch.object(core, "read_with_gaps", return_value=(b"x" * 4096, [])) as read,
                ):
                    first = scanner._dump_callback_region(a, cache, None, artifacts)
                    self.assertEqual(
                        first, scanner._dump_callback_region(b, cache, None, artifacts)
                    )
                    self.assertEqual(read.call_count, 1)
                meta = json.loads(files[first[1]])
                self.assertEqual(meta["vad_end_exclusive"], 0x10000 + size)
                self.assertEqual(meta["export_end_exclusive"], 0x11000)
                self.assertEqual(meta["vad_truncated"], size > 4096)
                self.assertEqual(meta["complete_vad"], size == 4096)
                for result in (a, b):
                    self.assertEqual("DUMP_VAD_TRUNCATED" in result.flags, size > 4096)
                    self.assertEqual(
                        result.analysis_status, "partial" if size > 4096 else "complete"
                    )

    def test_fls_identity(self):
        a = core.FlsCallbackResult(pid=1, callback_addr=0x10000, slot_index=1)
        b = core.FlsCallbackResult(pid=1, callback_addr=0x10000, slot_index=1)
        self.assertEqual(a.evidence_id, b.evidence_id)
        b.slot_index = 2
        self.assertNotEqual(a.evidence_id, b.evidence_id)
        self.assertEqual(core.FlsCallbackResult().evidence_id, "")


class FlsBudgetTests(unittest.TestCase):
    def test_attempt_budget_charged_before_io(self):
        from collections import Counter

        stats = Counter()
        self.assertTrue(core._reserve_fls_budget(stats, "attempt", 6, 10))
        self.assertFalse(core._reserve_fls_budget(stats, "attempt", 5, 10))
        self.assertTrue(core._reserve_fls_budget(stats, "attempt", 4, 10))
        self.assertFalse(core._reserve_fls_budget(stats, "attempt", 1, 10))
        self.assertEqual(stats["attempt"], 10)

    def test_invalid_budget_request(self):
        from collections import Counter

        stats = Counter()
        for size in (0, -1):
            self.assertFalse(core._reserve_fls_budget(stats, "attempt", size, 10))
        self.assertEqual(stats["attempt"], 0)

    def test_negative_existing_budget_rejected(self):
        from collections import Counter

        stats = Counter(attempt=-1)
        self.assertFalse(core._reserve_fls_budget(stats, "attempt", 1, 10))
        self.assertEqual(stats["attempt"], -1)


class FlsEntropyCacheTests(unittest.TestCase):
    def test_exact_sample_reuses_incomplete_read(self):
        from collections import Counter, OrderedDict
        from unittest.mock import patch

        cache, stats = OrderedDict(), Counter()
        with patch.object(core, "read_unpadded", return_value=bytes(256)) as read:
            first = core._cached_fls_entropy(cache, None, 4096, 512, stats)
            second = core._cached_fls_entropy(cache, None, 4096, 512, stats)
            self.assertEqual(first, (0.0, 256))
            self.assertEqual(first, second)
            self.assertEqual(read.call_count, 1)
            self.assertEqual(stats["fls_entropy_cache_hits"], 1)
            core._cached_fls_entropy(cache, None, 4096, 256, stats)
            self.assertEqual(read.call_count, 2)

    def test_entropy_cache_bounded(self):
        from collections import Counter, OrderedDict
        from unittest.mock import patch

        cache, stats = OrderedDict(), Counter()
        with patch.object(core, "read_unpadded", return_value=b""):
            for address in range(core.FLS_ENTROPY_CACHE_LIMIT + 1):
                core._cached_fls_entropy(cache, None, address, 256, stats)
        self.assertEqual(len(cache), core.FLS_ENTROPY_CACHE_LIMIT)
        self.assertNotIn((0, 256), cache)


class PEValidationTests(unittest.TestCase):
    @staticmethod
    def header(is64=False):
        import struct

        data = bytearray(512)
        data[:2] = b"MZ"
        struct.pack_into("<I", data, 0x3C, 0x80)
        data[0x80:0x84] = b"PE\x00\x00"
        size = 112 if is64 else 96
        struct.pack_into("<HHIIIHH", data, 0x84, 0x8664 if is64 else 0x14C, 1, 0, 0, 0, size, 2)
        opt = 0x98
        struct.pack_into("<H", data, opt, 0x20B if is64 else 0x10B)
        struct.pack_into("<II", data, opt + 32, 4096, 512)
        struct.pack_into("<II", data, opt + 56, 8192, 512)
        struct.pack_into("<IIII", data, opt + size + 8, 512, 4096, 512, 512)
        return data

    def test_valid_pe_architectures(self):
        for is64 in (False, True):
            with self.subTest(is64=is64):
                self.assertIsNotNone(core.parse_pe_headers(self.header(is64)))

    def test_truncated_section_table(self):
        for is64 in (False, True):
            end = 0x98 + (112 if is64 else 96) + 40
            self.assertIsNone(core.parse_pe_headers(self.header(is64)[: end - 1]))

    def test_invalid_header_fields(self):
        import struct

        for offset, value in (
            (0x3C, 0xFFFFFFFF),
            (0x98 + 32, 3),
            (0x98 + 56, 4096),
            (0x98 + 96 + 12, 0),
        ):
            with self.subTest(offset=offset):
                data = self.header()
                struct.pack_into("<I", data, offset, value)
                self.assertIsNone(core.parse_pe_headers(data))

    def test_overlapping_sections(self):
        import struct

        data = self.header()
        struct.pack_into("<H", data, 0x86, 2)
        start = 0x98 + 96
        data[start + 40 : start + 80] = data[start : start + 40]
        self.assertIsNone(core.parse_pe_headers(data))


class CompatibilityTests(unittest.TestCase):
    def test_build_selection(self):
        for raw, expected, build in (
            (0, core.SupportLevel.UNDETECTED, 0),
            (9600, core.SupportLevel.UNSUPPORTED, 9600),
            (0xF0000000 | 19045, core.SupportLevel.TARGETED, 19045),
            (26100, core.SupportLevel.TARGETED, 26100),
            (29999, core.SupportLevel.UNTARGETED, 29999),
        ):
            with self.subTest(raw=raw):
                kernel = SimpleNamespace(object_from_symbol=lambda raw=raw, **kw: raw)
                self.assertEqual(core.check_build(kernel)[:2], (expected, build))

    def test_cli_bounds(self):
        from . import plugin

        for raw in (None, "invalid", -1, 9, float("nan"), float("inf"), 10**400):
            self.assertEqual(plugin._parse_entropy_threshold(raw), core.ENTROPY_THRESHOLD)
        for raw in (None, "invalid", -1, 0, float("inf"), 2**30):
            self.assertEqual(plugin._parse_sample_size(raw), core.ENTROPY_SAMPLE_BYTES)
        for raw in (0, 8, "7.5"):
            self.assertEqual(plugin._parse_entropy_threshold(raw), float(raw))
        for raw in (core.MIN_ENTROPY_SAMPLE, 1 << 20):
            self.assertEqual(plugin._parse_sample_size(raw), raw)

    def test_fls_renderer_analysis_status(self):
        from . import plugin

        columns = plugin.FlsScan._columns()
        for verdict in ("SUSPICIOUS", "SUMMARY", "ERROR", "COVERAGE_GAP"):
            for status in ("complete", "partial", "unavailable"):
                with self.subTest(verdict=verdict, status=status):
                    result = core.FlsCallbackResult(
                        pid=42,
                        slot_index=1,
                        callback_addr=8192,
                        verdict=verdict,
                        analysis_status=status,
                    )
                    row = plugin.FlsScan._format_row(result)
                    self.assertEqual(len(columns), len(row))
                    values = dict(zip((name for name, _ in columns), row, strict=True))
                    self.assertEqual(values["AnalysisStatus"], status)
                    self.assertEqual(values["Verdict"], verdict)
                    self.assertEqual(values["EvidenceID"], result.evidence_id)

    def test_renderer_types(self):
        from . import plugin

        for verdict in ("NO_INDICATORS_DETECTED", "SUMMARY", "ERROR", "COVERAGE_GAP"):
            fiber = core.FiberResult(
                pid=42,
                tid=7,
                fiber_addr=4096,
                target_addr=8192,
                entropy_known=True,
                verdict=verdict,
            )
            fls = core.FlsCallbackResult(pid=42, slot_index=1, callback_addr=8192, verdict=verdict)
            for columns, row in (
                (plugin.FiberScan._compact_columns(), plugin.FiberScan._format_compact_row(fiber)),
                (plugin.FiberScan._verbose_columns(), plugin.FiberScan._format_verbose_row(fiber)),
                (plugin.FlsScan._columns(), plugin.FlsScan._format_row(fls)),
            ):
                self.assertEqual(len(columns), len(row))
                for (name, expected), value in zip(columns, row, strict=True):
                    self.assertIsInstance(
                        value,
                        (
                            expected,
                            plugin.renderers.NotApplicableValue,
                            plugin.renderers.NotAvailableValue,
                        ),
                        name,
                    )


class FiberLayoutTests(unittest.TestCase):
    def test_pointer_width_and_field_decoding(self):
        import struct

        for offsets, fmt, positions in (
            (core.OFFSETS_X86, "<I", (8, 12, 16, 0xD8, 0xCC, 0x2E8)),
            (core.OFFSETS_X64, "<Q", (16, 24, 32, 0xC8, 0x128, 0x510)),
        ):
            with self.subTest(fmt=fmt):
                raw = bytearray(positions[-1] + struct.calcsize(fmt))
                values = tuple(0x10000 + i * 0x1000 for i in range(6))
                self.assertEqual(len(positions), len(values))
                for pos, value in zip(positions, values, strict=True):
                    struct.pack_into(fmt, raw, pos, value)
                parsed = core.parse_fiber(raw, offsets)
                self.assertIsNotNone(parsed)
                self.assertEqual(
                    (
                        parsed.stack_base,
                        parsed.stack_limit,
                        parsed.dealloc_stack,
                        parsed.saved_sp,
                        parsed.saved_ip,
                        parsed.fls_data,
                    ),
                    values,
                )
                self.assertTrue(parsed.fls_data_known)

    def test_truncated_fiber_and_unknown_fls(self):
        for offsets in (core.OFFSETS_X86, core.OFFSETS_X64):
            with self.subTest(width=offsets.ptr_size):
                self.assertIsNone(core.parse_fiber(bytes(offsets.min_read_size - 1), offsets))
                parsed = core.parse_fiber(bytes(offsets.min_read_size), offsets)
                self.assertIsNotNone(parsed)
                self.assertFalse(parsed.fls_data_known)
                parsed = core.parse_fiber(bytes(offsets.fls_data + offsets.ptr_size), offsets)
                self.assertTrue(parsed.fls_data_known)
                self.assertEqual(parsed.fls_data, 0)


# The scan window is an implementation detail. A valid header may cross its edge.
class DeepBoundaryTests(unittest.TestCase):
    def test_header_crosses_window_boundary(self):
        import struct

        for off in (core.OFFSETS_X86, core.OFFSETS_X64):
            with self.subTest(pointer_size=off.ptr_size):
                data = bytearray(8192)
                start = 4096 - off.ptr_size * 4
                for field, value in (
                    (off.stack_base, 0x22000),
                    (off.stack_limit, 0x21000),
                    (off.dealloc_stack, 0x20000),
                ):
                    struct.pack_into(off.ptr_fmt, data, start + field, value)
                layer = SimpleNamespace(
                    read=lambda va, n, pad=False, data=data: bytes(data[va : va + n])
                )
                stats = {}
                runs = core.iter_mapped_runs(
                    layer, 0, len(data), max_run=4096, overlap=off.min_read_size - 1, stats=stats
                )
                found = [
                    va + pos
                    for va, raw in runs
                    for pos in core.candidate_positions(raw, off, run_va=va)
                    if pos + off.min_read_size <= len(raw)
                ]
                self.assertIn(start, found)
                self.assertEqual(stats["bytes_read"], len(data))


class ExportCompletenessTests(unittest.TestCase):
    def test_fiber_export_failure_preserves_worst_status(self):
        for status in ("complete", "partial", "unavailable"):
            for raises in (False, True):
                with self.subTest(status=status, raises=raises):
                    result = core.FiberResult(
                        suspicious=True, verdict="SUSPICIOUS", analysis_status=status
                    )

                    def dump(r, layer, raises=raises):
                        if raises:
                            raise OSError("export failure")
                        r.dump_notes.append("limited")
                        return []

                    scanner = SimpleNamespace(
                        stats={"fibers_found": 0},
                        eng=SimpleNamespace(annotate=lambda *args, result=result: result),
                        cfg={"dump": True},
                        dumper=SimpleNamespace(dump=dump, record=lambda r: True),
                        _problem=lambda reason: None,
                        _note_error=lambda *args: None,
                    )
                    self.assertEqual(
                        list(core.FiberScanner._finish(scanner, result, None, None, False)),
                        [result],
                    )
                    self.assertEqual(
                        result.analysis_status,
                        "unavailable" if status == "unavailable" else "partial",
                    )
                    self.assertEqual(result.verdict, "SUSPICIOUS")

    def test_fls_export_failure_preserves_unavailable(self):
        scanner = core.FlsScanner(None, {"dump": True}, "", None, lambda _: None)
        result = core.FlsCallbackResult(
            suspicious=True, verdict="SUSPICIOUS", analysis_status="unavailable"
        )
        cache = SimpleNamespace(find_vad=lambda _: None)
        self.assertEqual(scanner._dump_callback_region(result, cache, None), [])
        self.assertEqual(result.analysis_status, "unavailable")
        self.assertEqual(result.verdict, "SUSPICIOUS")


class EntropyCompletenessTests(unittest.TestCase):
    def test_shared_sample_policy(self):
        for recovered, requested, expected in [
            (0, 4096, False),
            (255, 255, False),
            (256, 256, True),
            (256, 512, False),
            (512, 512, True),
            (513, 512, False),
        ]:
            with self.subTest(recovered=recovered, requested=requested):
                self.assertEqual(core._complete_entropy_sample(recovered, requested), expected)

    def test_target_entropy_classification(self):
        from unittest.mock import patch

        engine = SimpleNamespace(s_size=512, e_thresh=7.0)
        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(start=0x10000, end=0x10FFF))
        for data, expected in [
            (bytes(range(256)), False),
            (bytes(range(256)) * 2, True),
            (bytes(512), False),
        ]:
            with self.subTest(size=len(data), expected=expected):
                result = core.FiberResult(target_addr=0x10000)
                with patch.object(core, "read_unpadded", return_value=data):
                    core.HeuristicEngine._entropy(engine, result, cache, None)
                self.assertEqual(result.high_entropy, expected)
                self.assertEqual(result.start_outside_module_high_entropy, expected)

    def test_manifest_failure_preserves_unavailable(self):
        from . import plugin

        result = core.FiberResult(verdict="SUMMARY", analysis_status="unavailable")
        scanner = SimpleNamespace(scan=lambda: iter([result]))
        dumper = SimpleNamespace(finalize=lambda **kwargs: "", close=lambda: None)
        instance = SimpleNamespace(_format_verbose_row=lambda r: r, _format_compact_row=lambda r: r)
        list(plugin.FiberScan._generator(instance, scanner, dumper, False))
        self.assertEqual(result.analysis_status, "unavailable")
        self.assertIn("MASTER_MANIFEST_WRITE_FAILED", result.flags)


class BoundedJsonTests(unittest.TestCase):
    def test_mapping_and_sequence(self):
        self.assertEqual(core._bounded_json({"a": (1, None)}), {"a": [1, None]})

    def test_truncation(self):
        self.assertEqual(core._bounded_json(list(range(130)))[-1], {"_omitted_items": 2})
        self.assertTrue(core._bounded_json({str(i): i for i in range(130)})["_truncated"])


class AuditFailurePathTests(unittest.TestCase):
    """Exercise fallback and cleanup paths without a memory image."""

    def test_yara_backend_selection(self):
        from unittest.mock import patch

        x = SimpleNamespace(
            compile=lambda source: object(),
            Scanner=lambda compiled: SimpleNamespace(set_timeout=lambda timeout: None),
            __version__="test",
        )
        y = SimpleNamespace(compile=lambda **kwargs: object(), __version__="test")
        for xb, yb, expected in (
            (x, y, "yara_x"),
            (x, None, "yara_x"),
            (None, y, "yara"),
            (None, None, None),
        ):
            with (
                self.subTest(expected=expected),
                patch.multiple(
                    core,
                    yara_x_backend=xb,
                    yara_backend=yb,
                    _YARA_X_IMPORT_ERROR=None if xb else "missing x",
                    _YARA_IMPORT_ERROR=None if yb else "missing y",
                ),
            ):
                scanner = core.YaraScanner()
                self.assertEqual(scanner.available, expected is not None)
                self.assertEqual(scanner.metadata["backend"], expected)

    def test_invalid_pe_header_cached(self):
        from collections import Counter
        from unittest.mock import patch

        cache = SimpleNamespace(
            find_module=lambda address: (0x1000, 0x2000, "test"),
            _fls_pe_sections={},
            _fls_pe_failures={},
            _fls_pe_header_reads=0,
            _stats=Counter(),
            layer=None,
        )
        with patch.object(core, "read_unpadded", return_value=b"bad") as read:
            for _ in range(2):
                self.assertIsNone(core.ProcessCache.pe_section(cache, 0x1100))
                self.assertEqual(cache.fls_pe_section_status, "header_unreadable_or_invalid")
            self.assertEqual(read.call_count, 1)

    def test_cache_drop_failure_clears_stale_entries(self):
        from collections import Counter

        engine = SimpleNamespace(caches={1: object()}, stats=Counter())
        with self.assertLogs(core.log, level="WARNING"):
            core.HeuristicEngine.drop_cache(engine, SimpleNamespace())
        self.assertFalse(engine.caches)
        self.assertEqual(engine.stats["cache_drop_errors"], 1)

    def test_spool_close_failure_does_not_block_other_streams(self):
        from unittest.mock import Mock

        dumper = core.FiberDumper(None, framework_version="test")
        failed, healthy = Mock(), Mock()
        failed.close.side_effect = OSError("test")
        dumper._records.update(fibers=failed, coverage_gaps=healthy)
        with self.assertLogs(core.log, level="WARNING"):
            dumper.close()
        healthy.close.assert_called_once()
        self.assertEqual(set(dumper._records), {"fibers"})
        failed.close.side_effect = None
        dumper.close()
        self.assertFalse(dumper._records)


class PluginEntryPointTests(unittest.TestCase):
    """Exercise plugin wiring separately from memory-image scanning."""

    def test_requirements(self):
        from . import plugin

        for cls in (plugin.FiberScan, plugin.FlsScan):
            with self.subTest(plugin=cls.__name__):
                items = cls.get_requirements()
                req = {r.name: r for r in items}
                self.assertEqual(len(items), len(req))
                self.assertTrue(
                    {
                        "kernel",
                        "pslist",
                        "psscan_plugin",
                        "vadinfo",
                        "pid",
                        "psscan",
                        "all",
                        "dump",
                        "yara-file",
                        "entropy-threshold",
                    }
                    <= req.keys()
                )
                for name in ("pslist", "psscan_plugin", "vadinfo"):
                    self.assertIsInstance(req[name], plugin.requirements.VersionRequirement)
                for name in ("psscan", "all", "dump"):
                    self.assertFalse(req[name].default)
                    self.assertTrue(req[name].optional)
                self.assertEqual(req["entropy-threshold"].default, str(core.ENTROPY_THRESHOLD))
        req = {r.name: r for r in plugin.FiberScan.get_requirements()}
        self.assertEqual(req["deep-max-bytes"].default, 64 * 1024 * 1024)
        self.assertEqual(req["sample-size"].default, core.ENTROPY_SAMPLE_BYTES)
        self.assertTrue(issubclass(plugin.AKBFiberScan, plugin.FiberScan))

    def test_fiber_run_wiring(self):
        from unittest.mock import Mock, patch

        from . import plugin

        for dump, verbose in ((False, False), (True, True)):
            with self.subTest(dump=dump, verbose=verbose):
                config = {
                    "kernel": "kernel",
                    "dump": dump,
                    "verbose": verbose,
                    "no-dump-pe": True,
                    "entropy-threshold": "7.5",
                    "sample-size": 4096,
                    "yara-file": "rules.yar",
                }
                obj = SimpleNamespace(
                    config=config,
                    context=object(),
                    open=Mock(),
                    get_requirements=plugin.FiberScan.get_requirements,
                    _version=plugin.FiberScan._version,
                    _compact_columns=plugin.FiberScan._compact_columns,
                    _verbose_columns=plugin.FiberScan._verbose_columns,
                    _generator=Mock(),
                )
                with (
                    patch.object(plugin, "YaraScanner") as yara,
                    patch.object(plugin, "HeuristicEngine") as engine,
                    patch.object(plugin, "FiberDumper") as dumper,
                    patch.object(plugin, "FiberScanner") as scanner,
                    patch.object(plugin.renderers, "TreeGrid") as grid,
                ):
                    self.assertIs(plugin.FiberScan.run(obj), grid.return_value)
                    yara.assert_called_once_with("rules.yar")
                    engine.assert_called_once_with(
                        obj.context, "kernel", 7.5, 4096, yara_scanner=yara.return_value
                    )
                    expected = dumper.return_value if dump else None
                    scanner.assert_called_once_with(
                        obj.context, config, "kernel", engine.return_value, expected
                    )
                    obj._generator.assert_called_once_with(scanner.return_value, expected, verbose)
                    if dump:
                        self.assertEqual(dumper.call_args.args, (obj.open, False))
                        self.assertTrue(dumper.call_args.kwargs["dump_binaries"])
                        self.assertEqual(dumper.call_args.kwargs["config"]["sample-size"], 4096)
                    else:
                        dumper.assert_not_called()
                    grid.assert_called_once_with(
                        columns=obj._verbose_columns() if verbose else obj._compact_columns(),
                        generator=obj._generator.return_value,
                    )

    def test_fls_run_wiring(self):
        from unittest.mock import Mock, patch

        from . import plugin

        for dump in (False, True):
            with self.subTest(dump=dump):
                config = {"kernel": "kernel", "dump": dump}
                obj = SimpleNamespace(
                    config=config,
                    context=object(),
                    open=Mock(),
                    _columns=plugin.FlsScan._columns,
                    _generator=Mock(),
                )
                with (
                    patch.object(plugin, "YaraScanner") as yara,
                    patch.object(plugin, "HeuristicEngine") as engine,
                    patch.object(plugin, "FlsScanner") as scanner,
                    patch.object(plugin.renderers, "TreeGrid") as grid,
                ):
                    self.assertIs(plugin.FlsScan.run(obj), grid.return_value)
                    yara.assert_called_once_with(None)
                    engine.assert_called_once_with(
                        obj.context,
                        "kernel",
                        core.ENTROPY_THRESHOLD,
                        core.ENTROPY_SAMPLE_BYTES,
                        yara_scanner=yara.return_value,
                    )
                    scanner.assert_called_once_with(
                        obj.context,
                        config,
                        "kernel",
                        engine.return_value,
                        obj.open if dump else None,
                    )
                    obj._generator.assert_called_once_with(scanner.return_value)
                    grid.assert_called_once_with(
                        columns=obj._columns(), generator=obj._generator.return_value
                    )

    def _assert_renderer_rows(self, actual, expected):
        from volatility3.framework import renderers

        self.assertEqual(len(actual), len(expected))
        for (depth, row), (expected_depth, expected_row) in zip(actual, expected, strict=True):
            self.assertEqual(depth, expected_depth)
            self.assertEqual(len(row), len(expected_row))
            for value, expected_value in zip(row, expected_row, strict=True):
                if isinstance(
                    expected_value, (renderers.NotApplicableValue, renderers.NotAvailableValue)
                ):
                    self.assertIs(type(value), type(expected_value))
                else:
                    self.assertEqual(value, expected_value)

    def test_fiber_generator_manifest(self):
        from unittest.mock import Mock

        from . import plugin

        for path, status, expected in (
            ("manifest.json", "complete", "complete"),
            (None, "complete", "partial"),
            (None, "unavailable", "unavailable"),
        ):
            with self.subTest(path=path, status=status):
                row = core.FiberResult(verdict="SUMMARY", analysis_status=status)
                scanner = Mock()
                scanner.scan.return_value = iter([row])
                dumper = Mock()
                dumper.finalize.return_value = path
                obj = SimpleNamespace(
                    _format_compact_row=plugin.FiberScan._format_compact_row,
                    _format_verbose_row=plugin.FiberScan._format_verbose_row,
                )
                rows = list(plugin.FiberScan._generator(obj, scanner, dumper, True))
                self._assert_renderer_rows(rows, [(0, obj._format_verbose_row(row))])
                self.assertEqual(rows[0][1][16], expected)
                self.assertEqual(rows[0][1][20], path or "")
                self.assertEqual(row.analysis_status, expected)
                self.assertEqual(row.dump_paths, [path] if path else [])
                self.assertEqual("MASTER_MANIFEST_WRITE_FAILED" in row.flags, not bool(path))
                dumper.finalize.assert_called_once_with(summary_row=row)
                dumper.close.assert_called_once()

    def test_fiber_generator_cleanup(self):
        from unittest.mock import Mock

        from . import plugin

        obj = SimpleNamespace(
            _format_compact_row=plugin.FiberScan._format_compact_row,
            _format_verbose_row=plugin.FiberScan._format_verbose_row,
        )
        scanner, dumper = Mock(), Mock()
        scanner.scan.side_effect = RuntimeError("scan failed")
        with self.assertRaisesRegex(RuntimeError, "scan failed"):
            list(plugin.FiberScan._generator(obj, scanner, dumper, False))
        dumper.close.assert_called_once()
        scanner.scan.side_effect = None
        scanner.scan.return_value = iter([core.FiberResult(pid=42)])
        dumper.reset_mock()
        gen = plugin.FiberScan._generator(obj, scanner, dumper, False)
        self.assertEqual(next(gen)[1][0], 42)
        gen.close()
        dumper.close.assert_called_once()

    def test_fls_generator_rows(self):
        from unittest.mock import Mock

        from . import plugin

        scanner = Mock()
        records = [
            core.FlsCallbackResult(pid=42, callback_addr=0x10000, slot_index=2),
            core.FlsCallbackResult(verdict="SUMMARY"),
        ]
        scanner.scan.return_value = iter(records)
        obj = SimpleNamespace(_format_row=plugin.FlsScan._format_row)
        rows = list(plugin.FlsScan._generator(obj, scanner))
        self._assert_renderer_rows(rows, [(0, obj._format_row(r)) for r in records])
        self.assertEqual(rows[0][1][6], 0x10000)
        self.assertEqual(rows[0][1][0], 42)
        self.assertEqual(rows[0][1][5], 2)
        self.assertEqual(rows[1][1][14], "SUMMARY")


class ProcessCacheTests(unittest.TestCase):
    def make_cache(self, modules=(), vads=()):
        from collections import Counter
        from unittest.mock import patch

        def load_modules(cache, proc, stats):
            cache.modules.extend(modules)

        def load_vads(cache, proc, protect, winnt, stats):
            cache.vads.extend(vads)

        with (
            patch.object(core.ProcessCache, "_load_modules", load_modules),
            patch.object(core.ProcessCache, "_load_vads", load_vads),
            patch.object(core.ProcessCache, "_load_fls_callbacks"),
        ):
            return core.ProcessCache(SimpleNamespace(), SimpleNamespace(), False, {}, {}, Counter())

    def test_sorted_lookup_boundaries(self):
        a = core.VadRec(0x10000, 0x10FFF, None, True, None, False)
        b = core.VadRec(0x12000, 0x12FFF, None, True, None, False)
        m = (0x20000, 0x21000, "a.dll")
        n = (0x22000, 0x23000, "b.dll")
        cache = self.make_cache([n, m], [b, a])
        self.assertEqual(cache.modules, [m, n])
        self.assertEqual(cache.vads, [a, b])
        for address, expected in [
            (0xFFFF, None),
            (0x10000, a),
            (0x10FFF, a),
            (0x11000, None),
            (0x12000, b),
        ]:
            self.assertEqual(cache.find_vad(address), expected)
        for address, expected in [
            (0x1FFFF, None),
            (0x20000, m),
            (0x20FFF, m),
            (0x21000, None),
            (0x22000, n),
        ]:
            self.assertEqual(cache.find_module(address), expected)

    def test_overlapping_vads_mark_incomplete(self):
        a = core.VadRec(0x10000, 0x12000, None, True, None, False)
        b = core.VadRec(0x12000, 0x13000, None, True, None, False)
        cache = self.make_cache(vads=[a, b])
        self.assertFalse(cache.vads_complete)
        self.assertTrue(cache.modules_complete)
        self.assertTrue(any("overlap" in message for message in cache.vad_errors))
        self.assertEqual(len(cache.vads), 2)

    def test_cache_state_isolation(self):
        a, b = self.make_cache(), self.make_cache()
        a.fls_callbacks[False] = {1: 0x10000}
        a._cache_error("modules", "missing module")
        self.assertFalse(a.modules_complete)
        self.assertTrue(a.vads_complete)
        self.assertTrue(b.modules_complete)
        self.assertEqual(b.fls_callbacks, {})
        self.assertEqual(b.errors, [])

    def test_module_descriptor_validation(self):
        from unittest.mock import patch

        cache = self.make_cache()
        raw = "TEST.DLL".encode("utf-16-le")

        with patch.object(core, "read_unpadded", return_value=raw) as read:
            self.assertEqual(
                cache._read_module_name(16, 18, 0x30000, 0xFFFFFFFF),
                "test.dll",
            )
            read.assert_called_once_with(cache.layer, 0x30000, 16)

        for args in (
            (0, 16, 0x30000, 0xFFFFFFFF),
            (15, 16, 0x30000, 0xFFFFFFFF),
            (16, 14, 0x30000, 0xFFFFFFFF),
            (16, 17, 0x30000, 0xFFFFFFFF),
            (16, 65536, 0x30000, 0xFFFFFFFF),
            (16, 16, 0, 0xFFFFFFFF),
            (16, 16, 0xFFFFFFF8, 0xFFFFFFFF),
        ):
            with (
                self.subTest(args=args),
                patch.object(core, "read_unpadded") as read,
                self.assertRaises(ValueError),
            ):
                cache._read_module_name(*args)
                read.assert_not_called()

        for raw in (
            b"",
            bytes([0, 216]),
            chr(0xFFFD).encode("utf-16-le"),
            chr(0).encode("utf-16-le"),
        ):
            with (
                self.subTest(raw=raw),
                patch.object(core, "read_unpadded", return_value=raw),
                self.assertRaises(ValueError),
            ):
                cache._read_module_name(2, 2, 0x30000, 0xFFFFFFFF)

    def test_module_name_validation(self):
        cache = self.make_cache()
        validate = cache._validated_module_name

        for name in ("TEST.DLL", "caf\u00e9.dll", "\u6a21\u5757.dll"):
            with self.subTest(name=name):
                self.assertEqual(validate(name), name.lower())

        for name in (
            "",
            " ",
            None,
            ("bad" + chr(0) + ".dll"),
            ("bad" + chr(10) + ".dll"),
            ("bad" + chr(65533) + ".dll"),
            ("bad" + chr(55296) + ".dll"),
            ("bad" + chr(127) + ".dll"),
        ):
            with self.subTest(name=repr(name)), self.assertRaises(ValueError):
                validate(name)

    def test_module_name_reconciliation(self):
        from unittest.mock import Mock

        cache = self.make_cache()
        cache._module_ranges = set()
        identity = (0x8000, 0x10000, 0x11000)
        reader = Mock(side_effect=ValueError("unreadable"))
        cache._merge_module_name(identity, reader)
        cache._merge_module_name(identity, reader)
        self.assertEqual(cache._stats["module_name_errors"], 1)
        cache._merge_module_name(identity, lambda: "a.dll")
        self.assertEqual(cache.modules[0][2], "a.dll")
        cache._merge_module_name((0x9000, *identity[1:]), lambda: "b.dll")
        self.assertEqual(cache.modules[0][2], "<conflicting_0x10000>")
        cache._merge_module_name(identity, lambda: "a.dll")
        self.assertEqual(cache.modules[0][2], "<conflicting_0x10000>")
        self.assertEqual(cache._stats["module_name_conflicts"], 1)
        self.assertFalse(cache.modules_complete)
        long_name = "a" * 600 + ".dll"
        self.assertEqual(cache._validated_module_name(long_name), long_name)

    def test_module_records(self):
        from unittest.mock import Mock

        cache = self.make_cache()
        cache._module_ranges = set()
        module = SimpleNamespace(
            DllBase=0x10000,
            SizeOfImage=0x1000,
            FullDllName=SimpleNamespace(Length=16, MaximumLength=16, Buffer=0x30000),
            vol=SimpleNamespace(offset=0x8000),
        )
        reader = Mock(return_value="TEST.DLL")
        cache._read_module_name = reader
        reader.return_value = "test.dll"
        self.assertEqual(cache._module_record(module), (0x8000, 0x10000, 0x11000))
        cache._module_record(module)
        self.assertEqual(cache.modules, [(0x10000, 0x11000, "test.dll")])
        module.DllBase = 0x20000
        reader.side_effect = ValueError("unreadable")
        cache._module_record(module)
        self.assertFalse(cache.modules_complete)
        self.assertEqual(cache._stats["module_name_errors"], 1)
        self.assertEqual(cache.modules[-1][2], "<unreadable_0x20000>")
        cache._module_record(module)
        self.assertEqual(cache._stats["module_name_errors"], 1)
        self.assertEqual(reader.call_count, 4)
        module.SizeOfImage = 0
        with self.assertRaises(ValueError):
            cache._module_record(module)
        self.assertEqual(len(cache.modules), 2)

    def test_missing_and_empty_vad_root(self):
        cache = self.make_cache()
        cache._load_vads(SimpleNamespace(get_vad_root=lambda: None), {}, {}, cache._stats)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(cache._stats["vad_parse_errors"], 1)
        self.assertFalse(hasattr(cache, "_vad_ranges"))
        cache = self.make_cache()
        root = SimpleNamespace(vol=SimpleNamespace(type_name="nt!_MMVAD_SHORT", offset=0))
        cache._load_vads(SimpleNamespace(get_vad_root=lambda: root), {}, {}, cache._stats)
        self.assertTrue(cache.vads_complete)
        self.assertEqual(cache.vads, [])

    def test_pte_cache_reuse_and_eviction(self):
        from unittest.mock import patch

        cache = self.make_cache()
        with (
            patch.object(core, "MAX_PTE_CACHE_PAGES", 2),
            patch.object(
                cache, "_raw_leaf_pte_state", side_effect=["exec", "nx", "unknown", "nx"]
            ) as read,
        ):
            self.assertTrue(cache.page_exec(0x10000))
            self.assertTrue(cache.page_exec(0x10001))
            self.assertFalse(cache.page_exec(0x11000))
            self.assertTrue(cache.page_exec(0x10000))
            self.assertIsNone(cache.page_exec(0x12000))
            self.assertEqual(list(cache._pte_state), [0x10000, 0x12000])
            self.assertFalse(cache.page_exec(0x11000))
            self.assertEqual(read.call_count, 4)
            self.assertEqual(cache._stats["pte_cache_evictions"], 2)

    def test_engine_cache_lifecycle(self):
        from unittest.mock import Mock, patch

        engine = core.HeuristicEngine(None, "kernel", protect_tables=({}, {}), yara_scanner=Mock())
        a = SimpleNamespace(vol=SimpleNamespace(offset=0x1000))
        b = SimpleNamespace(vol=SimpleNamespace(offset=0x2000))
        layer = object()
        first, second, replacement = object(), object(), object()
        with patch.object(
            core, "ProcessCache", side_effect=[first, second, replacement]
        ) as factory:
            self.assertIs(engine.get_cache(a, layer, False), first)
            self.assertIs(engine.get_cache(a, layer, False), first)
            self.assertIs(engine.get_cache(b, layer, True), second)
            engine.drop_cache(a)
            self.assertIs(engine.get_cache(b, layer, True), second)
            self.assertIs(engine.get_cache(a, layer, False), replacement)
            self.assertEqual(factory.call_count, 3)
            self.assertEqual(factory.call_args_list[1].args[:3], (b, layer, True))


class ModuleTraversalTests(unittest.TestCase):
    def make_cache(self):
        cache = ProcessCacheTests().make_cache()
        cache._module_ranges = set()
        return cache

    def native_cache(self):
        from unittest.mock import Mock

        cache = self.make_cache()
        cache._read_module_name = Mock(return_value="test.dll")
        return cache

    def wow_memory(
        self,
        first=0x20000,
        tail=0x20000,
        following=0x1000C,
        blink=0x1000C,
        base=0x400000,
        size=0x1000,
        initialized=1,
    ):
        import struct

        header = bytearray(0x14)
        header[4] = initialized
        struct.pack_into("<II", header, 0xC, first, tail)
        entry = bytearray(0x2C)
        struct.pack_into("<II", entry, 0, following, blink)
        struct.pack_into("<III", entry, 0x18, base, 0, size)
        name = "TEST.DLL".encode("utf-16-le")
        struct.pack_into("<HHI", entry, 0x24, len(name), len(name), 0x30000)
        return {0x10000: bytes(header), 0x20000: bytes(entry), 0x30000: name}

    def test_wow64_valid_and_duplicate_range(self):
        from unittest.mock import patch

        cache = self.make_cache()
        memory = self.wow_memory()
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
        ):
            for _ in range(2):
                self.assertEqual(
                    cache._strict_loader_walk_32(0x10000, "get_peb32"),
                    {(0x20000, 0x400000, 0x401000): 1},
                )
        self.assertEqual(cache.modules, [(0x400000, 0x401000, "test.dll")])
        self.assertTrue(cache.modules_complete)

    def test_wow64_empty_and_uninitialized(self):
        from unittest.mock import patch

        cache = self.make_cache()
        memory = self.wow_memory(first=0x1000C, tail=0x1000C, initialized=0)
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
        ):
            self.assertEqual(cache._strict_loader_walk_32(0x10000, "get_peb32"), {})
        self.assertFalse(cache.modules_complete)
        self.assertIn("initialization incomplete", cache.module_errors[0])

    def test_wow64_corrupt_links(self):
        from unittest.mock import patch

        for kwargs, message in [
            ({"first": 0}, "invalid 32-bit loader link"),
            ({"blink": 0}, "backlink mismatch"),
            ({"following": 0x20000}, "loader cycle"),
            ({"tail": 0}, "head/tail linkage mismatch"),
        ]:
            with self.subTest(message=message):
                cache = self.make_cache()
                memory = self.wow_memory(**kwargs)
                with (
                    patch.object(
                        core,
                        "read_unpadded",
                        side_effect=lambda layer, addr, size, memory=memory: memory.get(addr, b"")[
                            :size
                        ],
                    ),
                    self.assertRaisesRegex(ValueError, message),
                ):
                    cache._strict_loader_walk_32(0x10000, "get_peb32")

    def test_wow64_unreadable_and_limit(self):
        from unittest.mock import patch

        for address, message in [
            (0x10000, "unreadable 32-bit _PEB"),
            (0x20000, "unreadable 32-bit _LDR"),
        ]:
            cache = self.make_cache()
            memory = self.wow_memory()
            del memory[address]
            with (
                patch.object(
                    core,
                    "read_unpadded",
                    side_effect=lambda layer, addr, size, memory=memory: memory.get(addr, b"")[
                        :size
                    ],
                ),
                self.assertRaisesRegex(ValueError, message),
            ):
                cache._strict_loader_walk_32(0x10000, "get_peb32")
        cache = self.make_cache()
        with self.assertRaisesRegex(ValueError, "invalid 32-bit PEB"):
            cache._strict_loader_walk_32(0, "get_peb32")
        memory = self.wow_memory()
        with (
            patch.object(core, "MAX_LOADER_ENTRIES", 0),
            patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
            ),
            self.assertRaisesRegex(ValueError, "entry limit"),
        ):
            cache._strict_loader_walk_32(0x10000, "get_peb32")

    def test_wow64_bad_record_and_name(self):
        from unittest.mock import patch

        cache = self.make_cache()
        memory = self.wow_memory(size=0)
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
        ):
            self.assertEqual(cache._strict_loader_walk_32(0x10000, "get_peb32"), {})
        self.assertFalse(cache.modules_complete)
        self.assertEqual(cache._stats["module_walk_errors"], 1)
        cache = self.make_cache()
        memory = self.wow_memory()
        del memory[0x30000]
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
        ):
            cache._strict_loader_walk_32(0x10000, "get_peb32")
        self.assertEqual(cache.modules[0][2], "<unreadable_0x400000>")
        self.assertEqual(cache._stats["module_name_errors"], 1)
        self.assertFalse(cache.modules_complete)

    def native_fixture(self):
        from unittest.mock import Mock

        head = SimpleNamespace(
            vol=SimpleNamespace(offset=0x10000, layer_name="proc", native_layer_name=None),
            Flink=0x20000,
            Blink=0x20000,
        )
        link = SimpleNamespace(vol=SimpleNamespace(offset=0x20000), Flink=0x10000, Blink=0x10000)
        module = SimpleNamespace(
            DllBase=0x400000,
            SizeOfImage=0x1000,
            FullDllName=SimpleNamespace(Length=16, MaximumLength=16, Buffer=0x30000),
            vol=SimpleNamespace(offset=0x1FFF0),
            member=lambda name: link,
        )
        ldr = SimpleNamespace(
            Initialized=True,
            vol=SimpleNamespace(type_name="nt!_PEB_LDR_DATA"),
            member=lambda name: head,
        )
        # MagicMock supplies the integer conversion used by Volatility pointers.
        from unittest.mock import MagicMock

        pointer = MagicMock()
        pointer.__int__.return_value = 0x90000
        pointer.vol.type_name = "nt!pointer"
        pointer.dereference.return_value = ldr
        context = Mock()
        context.symbol_space.get_type.return_value.relative_child_offset.return_value = 0x10
        context.object.return_value = module
        proc = SimpleNamespace(
            get_peb=lambda: SimpleNamespace(Ldr=pointer),
            get_symbol_table_name=lambda: "nt",
            _context=context,
            load_order_modules=lambda: iter([module]),
        )
        return proc, head, link, module, context

    def test_native_valid_and_reconciliation(self):
        cache = self.native_cache()
        proc, _head, _link, _module, context = self.native_fixture()
        cache._load_modules(proc, cache._stats)
        self.assertTrue(cache.modules_complete)
        self.assertEqual(cache.modules, [(0x400000, 0x401000, "test.dll")])
        context.object.assert_called_once_with(
            "nt!_LDR_DATA_TABLE_ENTRY", layer_name="proc", offset=0x1FFF0, native_layer_name="proc"
        )
        self.assertFalse(hasattr(cache, "_module_ranges"))

    def test_native_corruption_and_missing_peb(self):
        for field, value, message in [
            ("Blink", 0, "backlink mismatch"),
            ("Flink", 0x20000, "loader cycle"),
            ("Flink", 0, "invalid loader link"),
        ]:
            with self.subTest(message=message):
                cache = self.native_cache()
                proc, _head, link, _module, _context = self.native_fixture()
                setattr(link, field, value)
                cache._strict_loader_walk(proc, "get_peb")
                self.assertFalse(cache.modules_complete)
                self.assertTrue(any(message in error for error in cache.module_errors))
        cache = self.native_cache()
        self.assertEqual(
            cache._strict_loader_walk(SimpleNamespace(get_peb=lambda: None), "get_peb"), {}
        )
        self.assertFalse(cache.modules_complete)

    def test_upstream_mismatch_and_failure(self):
        for failure in (False, True):
            cache = self.native_cache()
            proc, _head, _link, _module, _context = self.native_fixture()

            def upstream(failure=failure):
                if failure:
                    raise RuntimeError("upstream unavailable")
                return iter([])

            proc.load_order_modules = upstream
            cache._load_modules(proc, cache._stats)
            self.assertFalse(cache.modules_complete)
            self.assertEqual(cache._stats["module_walk_mismatches"], 1)
            self.assertEqual(cache._stats["module_walk_errors"], int(failure))
            self.assertEqual(len(cache.modules), 1)
            self.assertFalse(hasattr(cache, "_module_ranges"))

    def test_wow64_dispatch_and_native_only_upstream(self):
        from unittest.mock import patch

        cache = self.native_cache()
        cache.is_wow64 = True
        proc, _head, _link, _module, _context = self.native_fixture()
        proc.get_peb32 = proc.get_peb
        memory = self.wow_memory(base=0x500000)
        memory[0x90000] = self.wow_memory(first=0x9000C, tail=0x9000C)[0x10000]
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: memory.get(addr, b"")[:size],
        ) as read:
            cache._load_modules(proc, cache._stats)
        read.assert_called_once_with(cache.layer, 0x90000, 0x14)
        self.assertTrue(cache.modules_complete)
        self.assertEqual(cache._stats["module_walk_mismatches"], 0)


class VadTraversalTests(unittest.TestCase):
    @staticmethod
    def node(address=0x8000, start=0x20000, end=0x20FFF, tag="VadS"):
        from unittest.mock import Mock

        node = SimpleNamespace(
            vol=SimpleNamespace(offset=address, type_name="nt!_MMVAD_SHORT"),
            get_start=lambda: start,
            get_end=lambda: end,
            get_tag=lambda: tag,
            get_private_memory=lambda: True,
            get_protection=Mock(return_value="PAGE_READWRITE"),
            get_left_child=lambda: 0,
            get_right_child=lambda: 0,
        )
        node.cast = Mock(return_value=node)
        node.traverse = lambda: iter([node])
        return node

    @staticmethod
    def pointer(node, address=None):
        from unittest.mock import MagicMock

        pointer = MagicMock()
        pointer.__int__.return_value = node.vol.offset if address is None else address
        pointer.dereference.return_value = node
        pointer.vol.type_name = "nt!pointer"
        return pointer

    def load(self, root):
        cache = ProcessCacheTests().make_cache()
        cache._load_vads(
            SimpleNamespace(get_vad_root=lambda: root), {}, {1: "PAGE_READWRITE"}, cache._stats
        )
        self.assertFalse(hasattr(cache, "_vad_ranges"))
        return cache

    def test_valid_tree_and_pointer_root(self):
        root = self.node()
        left = self.node(0x9000, 0x10000, 0x10FFF)
        right = self.node(0xA000, 0x30000, 0x30FFF, "Vad ")
        root.get_left_child = lambda: self.pointer(left)
        root.get_right_child = lambda: self.pointer(right)
        root.traverse = lambda: iter([left, root, right])
        cache = self.load(self.pointer(root))
        self.assertTrue(cache.vads_complete)
        self.assertEqual({v.start for v in cache.vads}, {0x10000, 0x20000, 0x30000})
        self.assertEqual(cache._stats["vad_nodes_examined"], 3)
        right.cast.assert_called_once_with("_MMVAD")
        self.assertTrue(all(v.private and v.is_image is False for v in cache.vads))

    def test_vad_boundary_read_count(self):
        from unittest.mock import Mock

        root = self.node()
        root.get_start = Mock(return_value=0x20000)
        root.get_end = Mock(return_value=0x20FFF)

        cache = self.load(root)

        self.assertTrue(cache.vads_complete)
        self.assertEqual(len(cache.vads), 1)
        self.assertEqual(
            (cache.vads[0].start, cache.vads[0].end),
            (0x20000, 0x20FFF),
        )
        self.assertEqual(root.get_start.call_count, 2)
        self.assertEqual(root.get_end.call_count, 2)
        self.assertEqual(cache._stats["vad_walk_mismatches"], 0)

    def test_vad_boundary_reconciliation_preserved(self):
        from unittest.mock import Mock

        root = self.node()
        root.get_start = Mock(side_effect=[0x20000, 0x21000])
        root.get_end = Mock(side_effect=[0x20FFF, 0x21FFF])

        cache = self.load(root)

        self.assertFalse(cache.vads_complete)
        self.assertEqual(cache._stats["vad_walk_mismatches"], 1)
        self.assertEqual(len(cache.vads), 1)
        self.assertEqual(
            (cache.vads[0].start, cache.vads[0].end),
            (0x20000, 0x20FFF),
        )
        self.assertEqual(root.get_start.call_count, 2)
        self.assertEqual(root.get_end.call_count, 2)

    def test_vad_precomputed_boundary_validation(self):
        from unittest.mock import Mock

        cache = ProcessCacheTests().make_cache()
        cache._vad_ranges = set()
        root = self.node()
        root.get_start = Mock()
        root.get_end = Mock()

        for bounds in (
            (-1, 0x20FFF),
            (0x21000, 0x20FFF),
            (0x20000, core.USER_MAX_64 + 1),
        ):
            with (
                self.subTest(bounds=bounds),
                self.assertRaisesRegex(ValueError, "invalid VAD range"),
            ):
                cache._vad_record(root, {}, {}, bounds=bounds)

        self.assertEqual(cache.vads, [])
        self.assertEqual(cache._vad_ranges, set())
        root.get_start.assert_not_called()
        root.get_end.assert_not_called()

    def test_cycle_and_invalid_child(self):
        root = self.node()
        root.get_left_child = lambda: self.pointer(root)
        root.get_right_child = lambda: 3
        cache = self.load(root)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(len(cache.vads), 1)
        self.assertEqual(cache._stats["vad_parse_errors"], 2)
        self.assertTrue(any("cyclic" in e for e in cache.vad_errors))
        self.assertTrue(any("invalid VAD child" in e for e in cache.vad_errors))

    def test_child_dereference_failure_and_mismatch(self):
        root = self.node()
        child = self.node(0x9000, 0x10000, 0x10FFF)
        bad = self.pointer(child)
        bad.dereference.side_effect = RuntimeError("unreadable")
        root.get_left_child = lambda: bad
        root.get_right_child = lambda: self.pointer(child, 0xA000)
        cache = self.load(root)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(len(cache.vads), 1)
        self.assertEqual(cache._stats["vad_parse_errors"], 2)

    def test_vad_invalid_node_blocks_descendants(self):
        from unittest.mock import Mock

        for invalid_type in (False, True, "range"):
            with self.subTest(invalid_type=invalid_type):
                root = self.node()
                child = self.node(0x9000, 0x30000, 0x30FFF)
                descendant = self.node(0xA000, 0x40000, 0x40FFF)

                if invalid_type == "range":
                    child.get_start = lambda: 0x10000
                elif invalid_type:
                    child.vol.type_name = "nt!_INVALID_NODE"
                else:
                    child.get_tag = lambda: None

                child.get_left_child = Mock(return_value=self.pointer(descendant))
                child.get_right_child = Mock(return_value=self.pointer(descendant))
                root.get_right_child = lambda child=child: self.pointer(child)

                cache = self.load(root)

                self.assertFalse(cache.vads_complete)
                self.assertEqual(len(cache.vads), 1)
                self.assertGreaterEqual(cache._stats["vad_parse_errors"], 1)
                child.get_left_child.assert_not_called()
                child.get_right_child.assert_not_called()

    def test_range_order_and_bad_tag(self):
        root = self.node()
        left = self.node(0x9000, 0x20000, 0x21000)
        right = self.node(0xA000, 0x30000, 0x30FFF, None)
        root.get_left_child = lambda: self.pointer(left)
        root.get_right_child = lambda: self.pointer(right)
        cache = self.load(root)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(len(cache.vads), 1)
        self.assertTrue(any("overlap violation" in e for e in cache.vad_errors))
        self.assertTrue(any("VAD tag" in e for e in cache.vad_errors))

    def test_limits_and_upstream_mismatch(self):
        from unittest.mock import patch

        root = self.node()
        child = self.node(0x9000, 0x10000, 0x10FFF)
        root.get_left_child = lambda: self.pointer(child)
        root.traverse = lambda: iter([root, child])
        with patch.object(core, "MAX_VADS", 1):
            cache = self.load(root)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(len(cache.vads), 1)
        self.assertEqual(cache._stats["vad_walk_limits"], 2)
        root.traverse = lambda: iter([])
        cache = self.load(root)
        self.assertEqual(cache._stats["vad_walk_mismatches"], 1)
        self.assertEqual(len(cache.vads), 2)

    def test_upstream_bad_entry_and_failure(self):
        root = self.node()

        def traverse():
            yield SimpleNamespace()
            raise RuntimeError("upstream unavailable")

        root.traverse = traverse
        cache = self.load(root)
        self.assertFalse(cache.vads_complete)
        self.assertEqual(cache._stats["vad_parse_errors"], 2)
        self.assertEqual(cache._stats["vad_walk_mismatches"], 1)
        self.assertEqual(len(cache.vads), 1)

    def test_record_deduplication_and_invalid_range(self):
        from unittest.mock import patch

        cache = ProcessCacheTests().make_cache()
        cache._vad_ranges = set()
        root = self.node()
        for _ in range(2):
            self.assertEqual(cache._vad_record(root, {}, {}), (0x8000, 0x20000, 0x20FFF))
        self.assertEqual(len(cache.vads), 1)
        self.assertIsNone(cache.vads[0].prot)
        with self.assertRaisesRegex(ValueError, "invalid VAD range"):
            cache._vad_record(self.node(start=-1), {}, {})
        with patch.object(core, "MAX_VADS", 1), self.assertRaisesRegex(ValueError, "cache limit"):
            cache._vad_record(self.node(start=0x10000, end=0x10FFF), {}, {})

    def test_mapped_record_and_unknown_protection(self):
        root = self.node()
        root.get_private_memory = lambda: False
        root.get_file_name = lambda: "TEST.DLL"
        root.get_protection.side_effect = RuntimeError("unreadable")
        cache = self.load(root)
        self.assertEqual(cache.vads, [core.VadRec(0x20000, 0x20FFF, None, False, "test.dll", None)])
        self.assertEqual(cache._stats["vad_protection_errors"], 1)
        self.assertEqual(cache._stats["image_type_unavailable"], 1)
        self.assertTrue(any("image mapping type unknown" in e for e in cache.errors))

    def test_filename_and_image_classification(self):
        from collections import Counter
        from unittest.mock import Mock

        for value in (None, "", "N/A", "TEST.DLL"):
            with self.subTest(value=value):
                node = SimpleNamespace(get_file_name=lambda value=value: value)
                self.assertEqual(
                    core.ProcessCache._file_name(node), "test.dll" if value == "TEST.DLL" else None
                )
        self.assertIsNone(
            core.ProcessCache._file_name(
                SimpleNamespace(get_file_name=Mock(side_effect=RuntimeError))
            )
        )
        stats = Counter()
        for value in (0, 2):
            node = SimpleNamespace(u=SimpleNamespace(VadFlags=SimpleNamespace(VadType=value)))
            self.assertIs(core.ProcessCache._is_image(node, None, stats), value == 2)
        for value in (False, True):
            node = SimpleNamespace(
                Subsection=SimpleNamespace(
                    ControlArea=SimpleNamespace(
                        u=SimpleNamespace(Flags=SimpleNamespace(Image=value))
                    )
                )
            )
            self.assertIs(core.ProcessCache._is_image(node, None, stats), value)
        self.assertIsNone(core.ProcessCache._is_image(SimpleNamespace(), "test.dll", stats))
        self.assertEqual(stats["image_type_unavailable"], 1)


class ProtectionTests(unittest.TestCase):
    def test_architecture_fallbacks(self):
        from unittest.mock import Mock

        kernel = SimpleNamespace(
            get_type=Mock(return_value=SimpleNamespace(size=4)), symbol_table_name="nt"
        )
        ctx = SimpleNamespace(
            symbol_space=SimpleNamespace(get_type=Mock(return_value=SimpleNamespace(size=8)))
        )
        for bits, expected in ((32, "Intel32"), (64, "Intel64")):
            self.assertEqual(
                core._kernel_architecture(kernel, SimpleNamespace(bits_per_register=bits), ctx),
                expected,
            )
        self.assertEqual(core._kernel_architecture(kernel, SimpleNamespace(), ctx), "Intel32")
        kernel.get_type.side_effect = RuntimeError("missing")
        self.assertEqual(core._kernel_architecture(kernel, SimpleNamespace(), ctx), "Intel64")
        ctx.symbol_space.get_type.side_effect = RuntimeError("missing")
        self.assertIsNone(core._kernel_architecture(kernel, SimpleNamespace(), ctx))

    def test_protection_table_signatures(self):
        from collections import Counter
        from unittest.mock import patch

        ctx = SimpleNamespace(
            modules={"nt": SimpleNamespace(layer_name="layer", symbol_table_name="symbols")}
        )
        for fallback in (False, True):
            stats = Counter()
            with (
                patch.object(core.vadinfo, "winnt_protections", {1: "READ"}, create=True),
                patch.object(core.vadinfo.VadInfo, "protect_values") as fn,
            ):
                fn.side_effect = [TypeError("signature"), {0: 1}] if fallback else None
                fn.return_value = {0: 1}
                self.assertEqual(core._load_protect_tables(ctx, "nt", stats), ({0: 1}, {1: "READ"}))
                self.assertEqual(fn.call_count, 2 if fallback else 1)
                self.assertEqual(stats["protect_tables_failed"], 0)

    def test_protection_table_failure(self):
        from collections import Counter
        from unittest.mock import patch

        ctx = SimpleNamespace(
            modules={"nt": SimpleNamespace(layer_name="layer", symbol_table_name="symbols")}
        )
        for error in (TypeError("signature"), RuntimeError("unreadable")):
            stats = Counter()
            with (
                patch.object(core.vadinfo, "winnt_protections", {1: "READ"}, create=True),
                patch.object(core.vadinfo.VadInfo, "protect_values", side_effect=error),
            ):
                self.assertEqual(core._load_protect_tables(ctx, "nt", stats), ({}, {}))
                self.assertEqual(stats["protect_tables_failed"], 1)

    def test_raw_pte_values(self):
        cache = ProcessCacheTests().make_cache()
        for entry, expected in ((1, "exec"), (1 | (1 << 63), "nx"), (0x20, "unknown")):
            for value in (entry, (entry, 12)):
                cache.layer = SimpleNamespace(
                    _entry_format="<Q", _translate_entry=lambda page, value=value: value
                )
                self.assertEqual(cache._raw_leaf_pte_state(0x1000), expected)
                self.assertTrue(cache._pte_ok)

    def test_raw_pte_unavailable(self):
        from unittest.mock import Mock

        for layer in (
            SimpleNamespace(),
            SimpleNamespace(_entry_format="<I", _translate_entry=Mock()),
            SimpleNamespace(
                _entry_format="<Q", _translate_entry=Mock(side_effect=RuntimeError("bad"))
            ),
        ):
            cache = ProcessCacheTests().make_cache()
            cache.layer = layer
            self.assertEqual(cache._raw_leaf_pte_state(0x1000), "unknown")
            self.assertFalse(cache._pte_ok)
            self.assertEqual(cache._raw_leaf_pte_state(0x2000), "unknown")
            self.assertEqual(cache._stats["pte_check_unavailable"], 1)

    def test_leaf_execution_tristate(self):
        from unittest.mock import patch

        cache = ProcessCacheTests().make_cache()
        for state, expected in (
            ("exec", True),
            ("nx", False),
            ("unknown", None),
            ("noaccess", None),
        ):
            with patch.object(cache, "_raw_leaf_pte_state", return_value=state):
                self.assertIs(cache._leaf_executable(0x1000), expected)
            self.assertIsNone(cache.dep_enforced())

    def test_pe_section_boundaries(self):
        import struct
        from unittest.mock import patch

        cache = ProcessCacheTests().make_cache(modules=[(0x10000, 0x12000, "test.dll")])
        data = PEValidationTests.header()
        offset = 0x98 + 96
        data[offset : offset + 8] = b".text\x00\x00\x00"
        struct.pack_into("<I", data, offset + 36, 0x20000000)
        with patch.object(core, "read_unpadded", return_value=bytes(data)) as read:
            self.assertEqual(cache.pe_section(0x11000), (".text", True))
            self.assertEqual(cache.pe_section(0x111FF), (".text", True))
            self.assertIsNone(cache.pe_section(0x11200))
            self.assertEqual(cache.fls_pe_section_status, "outside_sections")
            self.assertEqual(read.call_count, 1)

    def test_pe_header_budget(self):
        from unittest.mock import patch

        cache = ProcessCacheTests().make_cache(modules=[(0x10000, 0x12000, "test.dll")])
        with (
            patch.object(core, "MAX_FLS_PE_HEADER_READS", 0),
            patch.object(core, "read_unpadded") as read,
        ):
            self.assertIsNone(cache.pe_section(0x11000))
            self.assertEqual(cache.fls_pe_section_status, "header_budget")
            self.assertIsNone(cache.pe_section(0x11000))
            self.assertEqual(cache._stats["fls_pe_header_budget"], 1)
            read.assert_not_called()


# Test active-thread discovery separately from the search for additional contexts.
class FiberDiscoveryTests(unittest.TestCase):
    def test_teb_without_fiber(self):
        from unittest.mock import Mock

        scanner = SimpleNamespace(
            _teb_object=Mock(return_value=SimpleNamespace(SameTebFlags=0)), _raw_allowed=False
        )
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, False)
        self.assertEqual(result.status, core.ReadStatus.READABLE)
        self.assertFalse(result.has_fiber)

    def test_teb_missing_flags(self):
        scanner = SimpleNamespace(_teb_object=lambda *a: SimpleNamespace(), _raw_allowed=False)
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, True)
        self.assertEqual(result.status, core.ReadStatus.TEB_FLAGS_UNAVAILABLE)

    def test_teb_malformed_flags(self):
        scanner = SimpleNamespace(
            _teb_object=lambda *a: SimpleNamespace(SameTebFlags=65536), _raw_allowed=False
        )
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, False)
        self.assertEqual(result.status, core.ReadStatus.TEB_UNREADABLE)

    def test_teb_missing_pointer(self):
        teb = SimpleNamespace(SameTebFlags=core._HAS_FIBER_DATA)
        scanner = SimpleNamespace(_teb_object=lambda *a: teb, _raw_allowed=False)
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, False)
        self.assertEqual(result.status, core.ReadStatus.TEB_UNREADABLE)
        self.assertTrue(result.has_fiber)

    def test_teb_partial_ancillary_fields(self):
        teb = SimpleNamespace(
            SameTebFlags=core._HAS_FIBER_DATA, NtTib=SimpleNamespace(FiberData=0x20000)
        )
        scanner = SimpleNamespace(_teb_object=lambda *a: teb, _raw_allowed=False)
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, False)
        self.assertEqual(result.status, core.ReadStatus.READABLE)
        self.assertTrue(result.current_reference)
        self.assertFalse(result.stack_known)
        self.assertFalse(result.dealloc_known)
        self.assertFalse(result.fls_known)
        self.assertEqual(len(result.notes), 4)

    def test_teb_raw_fallback(self):
        from unittest.mock import Mock

        scanner = SimpleNamespace(
            _teb_object=lambda *a: SimpleNamespace(),
            _raw_allowed=True,
            _unpack=Mock(return_value=0),
        )
        result = core.FiberScanner._read_teb(scanner, None, 0x10000, True)
        self.assertTrue(result.via_raw)
        self.assertFalse(result.has_fiber)
        scanner._unpack.assert_called_once_with(None, 0x10000 + core._SAMETEB_FLAGS_OFF[True], "<H")

    def test_candidate_header_vad_constraints(self):
        from unittest.mock import patch

        off = core.OFFSETS_X64
        for vad in (
            SimpleNamespace(private=False, end=0x2FFFF),
            SimpleNamespace(private=True, end=0x20000),
        ):
            cache = SimpleNamespace(find_vad=lambda _, vad=vad: vad)
            with patch.object(core, "read_unpadded") as read:
                self.assertIsNone(
                    core.FiberScanner._candidate(None, None, cache, 0x20000, off, 0xFFFFFFFF)
                )
                read.assert_not_called()

    def test_candidate_validation_sequence(self):
        from unittest.mock import patch

        off = core.OFFSETS_X64
        header = SimpleNamespace(private=True, start=0x20000, end=0x2FFFF)
        stack = SimpleNamespace(private=True, start=0x30000, end=0x3FFFF)
        ip = SimpleNamespace(private=False, start=0x40000, end=0x4FFFF)
        cache = SimpleNamespace(
            find_vad=lambda a: next((v for v in (header, stack, ip) if v.start <= a <= v.end), None)
        )
        parsed = SimpleNamespace(
            stack_limit=0x31000,
            stack_base=0x38000,
            saved_sp=0x32000,
            dealloc_stack=0x30000,
            saved_ip=0x41000,
            fls_data_known=True,
        )
        with (
            patch.object(core, "is_plausible_fiber_blob", return_value=True),
            patch.object(core, "parse_fiber", return_value=parsed),
        ):
            self.assertIs(
                core.FiberScanner._candidate(None, None, cache, 0x20000, off, 0xFFFFFFFF, b"x"),
                parsed,
            )
            parsed.saved_sp = 0x38000
            self.assertIsNone(
                core.FiberScanner._candidate(None, None, cache, 0x20000, off, 0xFFFFFFFF, b"x")
            )
            parsed.saved_sp = 0x32000
            parsed.saved_ip = 0x50000
            self.assertIsNone(
                core.FiberScanner._candidate(None, None, cache, 0x20000, off, 0xFFFFFFFF, b"x")
            )


class FiberTraversalTests(unittest.TestCase):
    def scanner(self):
        from collections import Counter
        from unittest.mock import Mock

        return SimpleNamespace(
            stats=Counter(),
            deep_max=0,
            _problem=Mock(),
            _candidate=Mock(return_value=object()),
            _result=Mock(
                side_effect=lambda *a: SimpleNamespace(
                    analysis_notes=[], analysis_notes_omitted=0, analysis_status="complete"
                )
            ),
            _finish=lambda r, *a: iter([r]),
            _note_error=Mock(),
            _gap=Mock(),
        )

    def parent(self, is32=False):
        return SimpleNamespace(
            is_32bit=is32,
            stack_scan_window=lambda _: (0x30000, 32),
            fiber_data=0x20000,
            fls_slot_pointers=[0x20000, 1, 0x21001, 0x22000],
            user_address_max=0xFFFFFFFF,
            pid=1,
            proc_name="test",
            process_identity="test",
            fiber_addr=0x20000,
        )

    def test_linked_deduplication_and_missing(self):
        import struct
        from unittest.mock import patch

        s = self.scanner()
        seen = {(False, 0x22000)}

        def runs(*a, **kw):
            kw["stats"].update(bytes_read=16, bytes_missing=16)
            yield 0x30000, struct.pack("<QQ", 0x23000, 0x20000)

        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(private=True))
        with patch.object(core, "iter_mapped_runs", side_effect=runs):
            rows = list(core.FiberScanner._linked(s, self.parent(), None, cache, seen))
        self.assertEqual(len(rows), 2)
        self.assertEqual(seen, {(False, 0x22000), (False, 0x20000), (False, 0x23000)})
        self.assertEqual(s.stats["linked_stack_bytes_missing"], 16)
        s._problem.assert_called_once_with("linked_stack_missing")
        self.assertTrue(
            all(
                r.discovery_source == "pointer_graph"
                and r.analysis_status == "partial"
                and not r.is_active
                for r in rows
            )
        )

    def test_linked_probe_budget_x86(self):
        from unittest.mock import patch

        s = self.scanner()
        s._candidate.return_value = None
        cache = SimpleNamespace(find_vad=lambda _: SimpleNamespace(private=True))
        with (
            patch.object(core, "iter_mapped_runs", return_value=iter([])),
            patch.object(core, "_MAX_POINTER_PROBES", 1),
        ):
            self.assertEqual(
                list(core.FiberScanner._linked(s, self.parent(True), None, cache, set())), []
            )
        self.assertEqual(s._candidate.call_count, 1)
        self.assertIs(s._candidate.call_args.args[3], core.OFFSETS_X86)
        s._problem.assert_called_once_with("linked_probe_budget")

    def deep(self, s, vads, seen):
        return list(
            core.FiberScanner._deep(
                s,
                None,
                None,
                SimpleNamespace(vads=vads),
                1,
                "test",
                "id",
                [(core.OFFSETS_X64, 0xFFFFFFFF)],
                seen,
                False,
            )
        )

    def vad(self, start=0x20000, size=4096, private=True):
        return SimpleNamespace(start=start, end=start + size - 1, private=private)

    def test_deep_overlap_and_deduplication(self):
        from unittest.mock import patch

        s = self.scanner()
        seen = {(False, 0x20000)}

        def runs(layer, start, length, **kw):
            self.assertEqual(kw["overlap"], core.OFFSETS_X64.min_read_size - 1)
            kw["stats"]["bytes_read"] += length
            yield start, bytes(length)

        with (
            patch.object(core, "iter_mapped_runs", side_effect=runs),
            patch.object(core, "candidate_positions", return_value=[0, 512, 512]),
        ):
            rows = self.deep(s, [self.vad()], seen)
        self.assertEqual(len(rows), 1)
        self.assertEqual(s._candidate.call_count, 1)
        self.assertIn((False, 0x20200), seen)
        self.assertEqual(s.stats["deep_bytes_read"], 4096)
        self.assertEqual(rows[0].discovery_source, "deep_scan")
        self.assertEqual(rows[0].analysis_status, "partial")

    def test_deep_process_budget(self):
        from unittest.mock import patch

        s = self.scanner()
        s.deep_max = 1024

        def runs(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            return iter([])

        with patch.object(core, "iter_mapped_runs", side_effect=runs):
            self.assertEqual(
                self.deep(
                    s, [self.vad(), self.vad(0x30000), self.vad(0x40000, private=False)], set()
                ),
                [],
            )
        self.assertEqual(s.stats["deep_bytes_requested"], 1024)
        self.assertEqual(s.stats["deep_bytes_unscanned"], 8192 - 1024)
        self.assertEqual(
            [c.args[0] for c in s._problem.call_args_list],
            ["deep_range_capped", "deep_process_byte_budget"],
        )

    def test_deep_small_first_preserves_budget(self):
        from unittest.mock import patch

        s = self.scanner()
        s.deep_max = 4096
        s.deep_small_first = True

        def runs(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            return iter([])

        with patch.object(core, "iter_mapped_runs", side_effect=runs) as read:
            self.deep(s, [self.vad(size=65536), self.vad(0x40000)], set())
        self.assertEqual(read.call_count, 1)
        self.assertEqual(read.call_args.args[1:3], (0x40000, 4096))
        self.assertEqual(s.stats["deep_bytes_requested"], 4096)
        self.assertEqual(s.stats["deep_bytes_unscanned"], 65536)

    def test_deep_invalid_range_does_not_credit_budget(self):
        from unittest.mock import patch

        s = self.scanner()
        s.deep_max = 4096

        def runs(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            return iter([])

        with patch.object(core, "iter_mapped_runs", side_effect=runs) as read:
            self.deep(s, [self.vad(size=-4096), self.vad(0x40000)], set())
        self.assertEqual(read.call_args.args[1:3], (0x40000, 4096))
        self.assertEqual(s.stats["deep_bytes_requested"], 4096)
        s._problem.assert_called_once_with("deep_invalid_vad_range")

    def test_deep_order_is_bounded_and_opt_in(self):
        from unittest.mock import patch

        vads = [self.vad(size=65536), self.vad(0x40000), self.vad(0x50000, 1)]
        with patch.object(core, "_MAX_VADS", 2):
            ordered, truncated = core.FiberScanner._deep_vad_order(iter(vads))
            self.assertEqual(ordered, vads[:2])
            self.assertTrue(truncated)
            ordered, truncated = core.FiberScanner._deep_vad_order(iter(vads), True)
            self.assertEqual(ordered, [vads[1], vads[0]])
            self.assertTrue(truncated)

    def test_deep_candidate_budget(self):
        from unittest.mock import patch

        s = self.scanner()

        def runs(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            yield start, bytes(length)

        with (
            patch.object(core, "iter_mapped_runs", side_effect=runs),
            patch.object(core, "candidate_positions", return_value=[0, 512]),
            patch.object(core, "_MAX_CANDIDATES", 1),
        ):
            rows = self.deep(s, [self.vad(), self.vad(0x30000)], set())
        self.assertEqual(len(rows), 1)
        self.assertEqual(s.stats["deep_bytes_unscanned"], 4096)
        s._problem.assert_called_once_with("deep_candidate_budget")

    def test_deep_missing_and_short_header(self):
        from unittest.mock import patch

        s = self.scanner()

        def runs(layer, start, length, **kw):
            kw["stats"].update(bytes_read=8, bytes_missing=length - 8)
            yield start, bytes(8)

        with (
            patch.object(core, "iter_mapped_runs", side_effect=runs),
            patch.object(core, "candidate_positions", return_value=[0]),
        ):
            self.assertEqual(self.deep(s, [self.vad()], set()), [])
        s._candidate.assert_not_called()
        self.assertEqual(s.stats["deep_bytes_missing"], 4088)
        self.assertEqual(
            [c.args[0] for c in s._problem.call_args_list],
            ["deep_candidate_header_incomplete", "deep_memory_missing"],
        )

    def test_deep_read_failure(self):
        from unittest.mock import patch

        s = self.scanner()
        with patch.object(core, "iter_mapped_runs", side_effect=RuntimeError("read failed")):
            rows = self.deep(s, [self.vad()], set())
        self.assertEqual(rows, [s._gap.return_value])
        self.assertEqual(s.stats["deep_bytes_unscanned"], 4096)
        self.assertEqual(s._note_error.call_args.args[0], "deep_scan_errors")
        self.assertEqual(s._gap.call_args.args[3], core.ReadStatus.ENUMERATION_INCOMPLETE)


class ScannerOrchestrationTests(unittest.TestCase):
    def scanner(self):
        from collections import Counter
        from unittest.mock import Mock

        kernel = SimpleNamespace(symbol_table_name="nt", layer_name="kernel")
        return SimpleNamespace(
            ctx=SimpleNamespace(modules={"k": kernel}, layers={"p": object()}),
            kern="k",
            cfg={},
            stats=Counter(),
            eng=Mock(),
            _kernel_is_32bit=Mock(return_value=False),
            _user_boundary=Mock(return_value=0xFFFFFFFF),
            _problem=Mock(),
            _note_error=Mock(),
            _gap=Mock(),
            _error_row=Mock(),
            _processes=Mock(return_value=[]),
            _scan_process=Mock(return_value=[]),
            _os32=False,
            _raw_allowed=True,
            _native_user_max=0xFFFFFFFF,
            _read_teb=Mock(),
            _deep=Mock(return_value=[]),
        )

    def process(self, pid=7):
        from unittest.mock import Mock

        return SimpleNamespace(
            UniqueProcessId=pid,
            ImageFileName="sample",
            vol=SimpleNamespace(offset=pid * 4096, layer_name="kernel"),
            add_process_layer=Mock(return_value="p"),
            get_is_wow64=Mock(return_value=False),
            ThreadListHead=SimpleNamespace(to_list=Mock(return_value=[])),
        )

    def test_unsupported_build(self):
        from unittest.mock import patch

        s = self.scanner()
        with patch.object(
            core, "check_build", return_value=(core.SupportLevel.UNSUPPORTED, 1, "unsupported")
        ):
            self.assertEqual(list(core.FiberScanner._scan(s)), [s._error_row.return_value])
        s._processes.assert_not_called()
        s._problem.assert_called_once_with("unsupported_or_unknown_layout")

    def test_pid_filter_and_deduplication(self):
        from unittest.mock import patch

        s = self.scanner()
        a = self.process()
        b = self.process(8)
        s.cfg = {"pid": [7, 9]}
        s._processes.return_value = [a, a, b]
        with (
            patch.object(
                core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
            ),
            patch.object(core, "_proc_key", side_effect=lambda p: p.UniqueProcessId),
        ):
            self.assertEqual(list(core.FiberScanner._scan(s)), [s._gap.return_value])
        self.assertEqual(s.stats["processes_total"], 1)
        s._scan_process.assert_called_once()
        self.assertEqual(s._scan_process.call_args.args[0:2], (a, 7))
        self.assertEqual(s._scan_process.call_args.args[3], "7")
        self.assertEqual(s._gap.call_args.args[0], 9)
        self.assertEqual(s.eng.drop_cache.call_count, 2)

    def test_process_failure_cleanup(self):
        from unittest.mock import patch

        s = self.scanner()
        a = self.process()
        s._processes.return_value = [a]
        s._scan_process.side_effect = RuntimeError("unreadable")
        with (
            patch.object(
                core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
            ),
            patch.object(core, "_proc_key", return_value=7),
        ):
            self.assertEqual(list(core.FiberScanner._scan(s)), [s._gap.return_value])
        s.eng.drop_cache.assert_called_once_with(a)
        self.assertEqual(s._gap.call_args.args[3], core.ReadStatus.PROCESS_UNREADABLE)

    def test_raw_layout_disabled(self):
        s = self.scanner()
        p = self.process()
        s._raw_allowed = False
        self.assertEqual(
            list(core.FiberScanner._scan_process(s, p, 7, "sample", "id")), [s._gap.return_value]
        )
        self.assertEqual(s._gap.call_args.args[3], core.ReadStatus.ENUMERATION_INCOMPLETE)
        p.ThreadListHead.to_list.assert_not_called()

    def test_empty_wow64_deep_dispatch(self):
        s = self.scanner()
        p = self.process()
        p.get_is_wow64.return_value = True
        s.cfg = {"deep": True}
        self.assertEqual(list(core.FiberScanner._scan_process(s, p, 7, "sample", "id")), [])
        self.assertEqual(
            s._deep.call_args.args[6],
            [(core.OFFSETS_X64, 0xFFFFFFFF), (core.OFFSETS_X86, 0xFFFFFFFF)],
        )
        self.assertTrue(s._deep.call_args.args[8])

    def test_thread_enumeration_failure(self):
        s = self.scanner()
        p = self.process()
        p.ThreadListHead.to_list.side_effect = RuntimeError("bad list")
        self.assertEqual(
            list(core.FiberScanner._scan_process(s, p, 7, "sample", "id")), [s._gap.return_value]
        )
        self.assertEqual(s._note_error.call_args.args[0], "thread_enumeration_errors")
        self.assertEqual(s._gap.call_args.args[3], core.ReadStatus.THREAD_UNREADABLE)

    def test_thread_skip_and_invalid_teb(self):
        s = self.scanner()
        p = self.process()

        def thread(tid, exit_time, teb):
            return SimpleNamespace(
                Cid=SimpleNamespace(UniqueThread=tid),
                CrossThreadFlags=int(bool(exit_time)),
                ExitTime=SimpleNamespace(QuadPart=exit_time),
                Tcb=SimpleNamespace(Teb=teb),
            )

        p.ThreadListHead.to_list.return_value = [thread(1, 1, 0), thread(2, 0, 0), thread(3, 0, 1)]
        self.assertEqual(
            list(core.FiberScanner._scan_process(s, p, 7, "sample", "id")), [s._gap.return_value]
        )
        self.assertEqual(s.stats["threads_total"], 3)
        self.assertEqual(s.stats["exited_threads_skipped"], 1)
        self.assertEqual(s.stats["threads_without_user_teb"], 1)
        self.assertEqual(s._gap.call_args.args[3], core.ReadStatus.TEB_UNREADABLE)


class FiberIntegrationTests(unittest.TestCase):
    def test_candidate_rejections_and_optional_fls(self):
        from unittest.mock import patch

        off = core.OFFSETS_X64
        header = SimpleNamespace(start=0x20000, end=0x2FFFF, private=True)
        stack = SimpleNamespace(start=0x30000, end=0x3FFFF, private=True)
        ip = SimpleNamespace(start=0x40000, end=0x4FFFF, private=False)
        cache = SimpleNamespace(
            fiber_fls_offset_override={},
            find_vad=lambda a: next(
                (v for v in (header, stack, ip) if v.start <= a <= v.end), None
            ),
        )
        parsed = SimpleNamespace(
            stack_limit=0x31000,
            stack_base=0x38000,
            saved_sp=0x32000,
            dealloc_stack=0x30000,
            saved_ip=0x41000,
            fls_data_known=False,
        )

        def candidate(address=0x20000, raw=b"x"):
            return core.FiberScanner._candidate(None, None, cache, address, off, 0xFFFFFFFF, raw)

        with (
            patch.object(core, "read_unpadded", return_value=b"x") as read,
            patch.object(core, "is_plausible_fiber_blob", return_value=False) as plausible,
            patch.object(core, "parse_fiber", return_value=parsed),
            patch.object(core, "_read_fiber_fls_data", return_value=(0x50000, True)),
        ):
            self.assertIsNone(candidate(raw=None))
            read.assert_called_once_with(None, 0x20000, off.min_read_size)
            plausible.return_value = True
            stack.private = False
            self.assertIsNone(candidate())
            stack.private = True
            parsed.dealloc_stack = 0x2FFFF
            self.assertIsNone(candidate())
            parsed.dealloc_stack = 0x30000
            self.assertIsNone(candidate(0x32000))
            self.assertIs(candidate(), parsed)
            self.assertEqual((parsed.fls_data, parsed.fls_data_known), (0x50000, True))

    def test_deep_real_cross_chunk_candidate(self):
        import struct
        from unittest.mock import patch

        off = core.OFFSETS_X64
        base = 0x20000
        data = bytearray(8192)
        pos = 4096 - 32
        for field, value in (
            (off.stack_base, 0x42000),
            (off.stack_limit, 0x41000),
            (off.dealloc_stack, 0x40000),
            (off.context_sp, 0x41800),
            (off.context_ip, 0x51000),
        ):
            struct.pack_into(off.ptr_fmt, data, pos + field, value)
        header = SimpleNamespace(start=base, end=base + len(data) - 1, private=True)
        stack = SimpleNamespace(start=0x40000, end=0x42FFF, private=True)
        ip = SimpleNamespace(start=0x50000, end=0x52FFF, private=False)
        cache = SimpleNamespace(
            vads=[header],
            fiber_fls_offset_override={},
            find_vad=lambda a: next(
                (v for v in (header, stack, ip) if v.start <= a <= v.end), None
            ),
        )
        layer = SimpleNamespace(
            read=lambda va, n, pad=False: (
                bytes(data[va - base : va - base + n]) if base <= va < base + len(data) else b""
            )
        )
        s = FiberTraversalTests().scanner()
        s._candidate = lambda *a, **kw: core.FiberScanner._candidate(s, *a, **kw)
        s._result = core.FiberScanner._result
        original = core.iter_mapped_runs
        with patch.object(
            core, "iter_mapped_runs", side_effect=lambda *a, **kw: original(*a, max_run=4096, **kw)
        ):
            rows = list(
                core.FiberScanner._deep(
                    s, None, layer, cache, 7, "sample", "id", [(off, 0xFFFFFFFF)], set(), False
                )
            )
        self.assertEqual([row.fiber_addr for row in rows], [base + pos])
        self.assertFalse(rows[0].is_active)
        self.assertEqual(rows[0].discovery_source, "deep_scan")
        self.assertEqual(s.stats["deep_bytes_read"], len(data))

    def test_deep_probe_and_vad_limits(self):
        from unittest.mock import patch

        helper = FiberTraversalTests()
        s = helper.scanner()
        s._candidate.return_value = None

        def runs(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            yield start, bytes(length)

        with (
            patch.object(core, "iter_mapped_runs", side_effect=runs),
            patch.object(core, "candidate_positions", return_value=[0, 512]),
            patch.object(core, "_MAX_DEEP_PROBES", 1),
        ):
            self.assertEqual(helper.deep(s, [helper.vad()], set()), [])
        s._problem.assert_called_once_with("deep_probe_budget")
        s = helper.scanner()
        with patch.object(core, "_MAX_VADS", 1):
            self.assertEqual(helper.deep(s, [helper.vad(0x100000000), helper.vad()], set()), [])
        s._problem.assert_called_once_with("deep_vad_budget")


class ProcessIntegrationTests(unittest.TestCase):
    def test_active_and_linked_process(self):
        import struct
        from unittest.mock import Mock, patch

        helper = ScannerOrchestrationTests()
        s = helper.scanner()
        proc = helper.process()
        off = core.OFFSETS_X64
        raw = bytearray(off.min_read_size)
        for field, value in (
            (off.stack_base, 0x42000),
            (off.stack_limit, 0x41000),
            (off.dealloc_stack, 0x40000),
            (off.context_sp, 0x41800),
            (off.context_ip, 0x51000),
        ):
            struct.pack_into(off.ptr_fmt, raw, field, value)
        thread = SimpleNamespace(
            Cid=SimpleNamespace(UniqueThread=9),
            ExitTime=SimpleNamespace(QuadPart=0),
            Tcb=SimpleNamespace(Teb=0x10000),
        )
        proc.ThreadListHead.to_list.return_value = [thread, thread]
        s._read_teb.return_value = core.TebInfo(
            0x20000,
            core.ReadStatus.READABLE,
            stack_base=0x42000,
            stack_limit=0x41000,
            stack_known=True,
        )
        s._result = core.FiberScanner._result
        s._live_context = Mock(return_value=(0x51000, 0x41800))
        s._finish = lambda result, *args: iter([result])
        s._linked = Mock(return_value=[])
        cache = s.eng.get_cache.return_value
        cache.find_vad.return_value = None
        cache.fiber_fls_offset_override = {}
        with (
            patch.object(core, "read_unpadded", return_value=bytes(raw)),
            patch.object(core, "_read_fiber_fls_data", return_value=(0, True)),
        ):
            rows = list(core.FiberScanner._scan_process(s, proc, 7, "sample", "id"))
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0].is_active)
        self.assertEqual((rows[0].tid, rows[0].fiber_addr, rows[0].live_sp), (9, 0x20000, 0x41800))
        self.assertTrue(rows[0].current_teb_observed)
        s._problem.assert_any_call("duplicate_active_fiber_reference")
        s._linked.assert_called_once()
        self.assertEqual(s._linked.call_args.args[3], {(False, 0x20000)})

    def test_live_context_modes(self):
        from unittest.mock import Mock

        s = ScannerOrchestrationTests().scanner()
        thread = SimpleNamespace(Tcb=SimpleNamespace(TrapFrame=1))
        frame = SimpleNamespace(
            SegCs=0x33, Rip=0x20000, Rsp=0x30000, Eip=0x40000, HardwareEsp=0x50000
        )
        s.ctx.object = Mock(return_value=frame)

        def live(is32, wow):
            return core.FiberScanner._live_context(s, thread, is32, wow, 0xFFFFFFFF)

        self.assertEqual(live(False, False), (0x20000, 0x30000))
        self.assertEqual(live(True, False), (0x40000, 0x50000))
        self.assertEqual(live(True, True), (0, 0))
        frame.SegCs = 0x23
        self.assertEqual(live(True, True), (0x20000, 0x30000))
        self.assertEqual(live(False, True), (0, 0))
        del frame.HardwareEsp
        frame.Esp = 0x60000
        self.assertEqual(live(True, False), (0x40000, 0x60000))
        frame.Rsp = 1
        self.assertEqual(live(True, True), (0, 0))
        frame.SegCs = 0x10
        self.assertEqual(live(False, False), (0, 0))
        thread.Tcb.TrapFrame = 0
        self.assertEqual(live(False, False), (0, 0))

    def test_wow_teb_validation(self):
        from unittest.mock import Mock

        s = ScannerOrchestrationTests().scanner()
        teb = SimpleNamespace(WowTebOffset=0x2000)
        s._teb_object = Mock(return_value=teb)
        s._unpack = Mock(return_value=0x22000)

        def wow():
            return core.FiberScanner._wow_teb(s, None, 0x20000)

        self.assertEqual(wow(), 0x22000)
        teb.WowTebOffset = 0xFFFFE000
        s._unpack.return_value = 0x1E000
        self.assertEqual(wow(), 0x1E000)
        s._unpack.return_value = 0
        with self.assertRaises(ValueError):
            wow()
        teb.WowTebOffset = 0
        with self.assertRaises(ValueError):
            wow()
        s._teb_object.return_value = None
        s._raw_allowed = False
        with self.assertRaises(ValueError):
            wow()
        s._raw_allowed = True
        s._unpack.side_effect = [0x2000, 0x22000]
        self.assertEqual(wow(), 0x22000)
        s._problem.assert_called_with("wow_teb_raw_layout")


class ScannerCompletionTests(unittest.TestCase):
    def test_finish_filter_and_annotation_failure(self):
        s = ScannerOrchestrationTests().scanner()
        s.dumper = None
        result = core.FiberResult()
        s.eng.annotate.return_value = result
        self.assertEqual(list(core.FiberScanner._finish(s, result, None, None, False)), [])
        s.cfg["all"] = True
        self.assertEqual(list(core.FiberScanner._finish(s, result, None, None, False)), [result])
        s.cfg.clear()
        s.eng.annotate.side_effect = RuntimeError("annotation unavailable")
        self.assertEqual(list(core.FiberScanner._finish(s, result, None, None, False)), [result])
        self.assertEqual(result.analysis_status, "unavailable")
        self.assertEqual(result.verdict, "UNAVAILABLE")
        self.assertIn("ANNOTATION_UNAVAILABLE", result.flags)
        s._problem.assert_called_with("partial_fiber_analysis")
        self.assertEqual(s.stats["fibers_found"], 3)

    def test_finish_dump_and_manifest_failures(self):
        from unittest.mock import Mock

        for mode in ("limited", "exception"):
            s = ScannerOrchestrationTests().scanner()
            s.cfg = {"dump": True}
            s.dumper = Mock()
            s.dumper.record.return_value = False
            result = core.FiberResult()
            result.suspicious = True
            s.eng.annotate.return_value = result
            if mode == "limited":
                result.dump_notes.append("missing page")
                s.dumper.dump.return_value = ["sample.bin"]
            else:
                s.dumper.dump.side_effect = OSError("write failed")
            self.assertEqual(
                list(core.FiberScanner._finish(s, result, None, None, False)), [result]
            )
            self.assertEqual(result.analysis_status, "partial")
            self.assertIn(
                "DUMP_LIMITED_OR_FAILED" if mode == "limited" else "DUMP_FAILED", result.flags
            )
            s.dumper.record.assert_called_once_with(result)
            s._problem.assert_any_call("manifest_record_failed")

    def test_thread_gap_paths(self):
        from unittest.mock import patch

        s = ScannerOrchestrationTests().scanner()
        p = ScannerOrchestrationTests().process()
        p.ThreadListHead.to_list.return_value = [
            SimpleNamespace(
                Cid=SimpleNamespace(UniqueThread=i),
                ExitTime=SimpleNamespace(QuadPart=0),
                Tcb=SimpleNamespace(Teb=0x10000),
            )
            for i in range(5)
        ]
        s._read_teb.side_effect = [
            core.TebInfo(0, core.ReadStatus.TEB_UNREADABLE),
            core.TebInfo(0, core.ReadStatus.READABLE, has_fiber=True),
            core.TebInfo(0x20001, core.ReadStatus.READABLE),
            core.TebInfo(0xFFFFFFF8, core.ReadStatus.READABLE),
            core.TebInfo(0x20000, core.ReadStatus.READABLE),
        ]
        with patch.object(core, "read_unpadded", return_value=b""):
            rows = list(core.FiberScanner._scan_process(s, p, 7, "sample", "id"))
        self.assertEqual(len(rows), 5)
        self.assertEqual(
            [call.args[3] for call in s._gap.call_args_list],
            [
                core.ReadStatus.TEB_UNREADABLE,
                core.ReadStatus.INVALID_FIBER,
                core.ReadStatus.INVALID_FIBER,
                core.ReadStatus.INVALID_FIBER,
                core.ReadStatus.FIBER_PAGED_OUT,
            ],
        )


class DormantIntegrationTests(unittest.TestCase):
    def test_real_linked_process(self):
        import struct
        from unittest.mock import Mock, patch

        helper = ScannerOrchestrationTests()
        s = helper.scanner()
        proc = helper.process()
        off = core.OFFSETS_X64

        def blob(pointer):
            raw = bytearray(off.min_read_size)
            for field, value in (
                (0, pointer),
                (off.stack_base, 0x42000),
                (off.stack_limit, 0x41000),
                (off.dealloc_stack, 0x40000),
                (off.context_sp, 0x41800),
                (off.context_ip, 0x51000),
            ):
                struct.pack_into(off.ptr_fmt, raw, field, value)
            return bytes(raw)

        memory = {0x20000: blob(0x21000), 0x21000: blob(0x20000)}
        proc.ThreadListHead.to_list.return_value = [
            SimpleNamespace(
                Cid=SimpleNamespace(UniqueThread=9),
                ExitTime=SimpleNamespace(QuadPart=0),
                Tcb=SimpleNamespace(Teb=0x10000),
            )
        ]
        s._read_teb.return_value = core.TebInfo(
            0x20000,
            core.ReadStatus.READABLE,
            stack_base=0x42000,
            stack_limit=0x41000,
            stack_known=True,
        )
        s._result = core.FiberScanner._result
        s._live_context = Mock(return_value=(0x51000, 0x41800))
        s._finish = lambda result, *args: iter([result])
        s._linked = lambda *args: core.FiberScanner._linked(s, *args)
        s._candidate = lambda *args: core.FiberScanner._candidate(s, *args)
        cache = s.eng.get_cache.return_value
        vads = [
            SimpleNamespace(start=0x20000, end=0x2FFFF, private=True),
            SimpleNamespace(start=0x40000, end=0x42FFF, private=True),
            SimpleNamespace(start=0x50000, end=0x52FFF, private=False),
        ]
        cache.find_vad.side_effect = lambda a: next(
            (v for v in vads if v.start <= a <= v.end), None
        )
        cache.fiber_fls_offset_override = {}
        with (
            patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, address, size: memory.get(address, b"")[:size],
            ),
            patch.object(core, "_read_fiber_fls_data", return_value=(0, True)),
            patch.object(core, "iter_mapped_runs", return_value=iter(())),
        ):
            rows = list(core.FiberScanner._scan_process(s, proc, 7, "sample", "id"))
        self.assertEqual([row.fiber_addr for row in rows], [0x20000, 0x21000])
        self.assertTrue(rows[0].is_active)
        self.assertFalse(rows[1].is_active)
        self.assertEqual(rows[1].tid, 0)
        self.assertEqual(rows[1].parent_fiber_addr, 0x20000)
        self.assertEqual(rows[1].discovery_source, "pointer_graph")
        self.assertEqual(rows[1].analysis_status, "partial")
        self.assertEqual(s.stats["linked_fibers_found"], 1)


# The slot index joins a value to its registration. Missing entries must never
# shift a later value onto a different callback.
class FlsSlotTests(unittest.TestCase):
    def cache(self, build=0):
        cache = ProcessCacheTests().make_cache()
        cache.build_number = build
        return cache

    def test_legacy_slots_and_cache(self):
        import struct
        from unittest.mock import patch

        for is32 in (False, True):
            cache = self.cache()
            fmt = "I" if is32 else "Q"
            size = 4 if is32 else 8
            values = [0, 0x20000, 7] + [0] * (core.MAX_FLS_SLOTS - 3)
            blob = struct.pack("<" + fmt * len(values), *values)
            with patch.object(core, "read_unpadded", return_value=blob) as read:
                expected = ([1, 2], [0x20000], True)
                self.assertEqual(cache.read_fls_slots(0x10000, is32, 0xFFFFFFFF), expected)
                self.assertEqual(cache.read_fls_slots(0x10000, is32, 0xFFFFFFFF), expected)
                read.assert_called_once_with(cache.layer, 0x10000 + 2 * size, len(blob))
            self.assertFalse(cache.fls_slot_index_unreadable(0x10000, is32, 2))

    def test_legacy_partial_and_invalid(self):
        from unittest.mock import patch

        cache = self.cache()
        self.assertEqual(cache.read_fls_slots(0, True, 0xFFFFFFFF), ([], [], True))
        self.assertFalse(cache.fls_slot_index_unreadable(0, True, 0))
        self.assertEqual(cache.read_fls_slots(0x10001, True, 0xFFFFFFFF), ([], [], False))
        self.assertTrue(cache.fls_slot_index_unreadable(0x10001, True, 0))
        self.assertEqual(cache.read_fls_slots(0xFFFFFFFC, True, 0xFFFFFFFF), ([], [], False))
        with patch.object(core, "read_unpadded", return_value=b"\x00" * 8):
            self.assertEqual(cache.read_fls_slots(0x10000, True, 0xFFFFFFFF), ([], [], False))
        self.assertFalse(cache.fls_slot_index_unreadable(0x10000, True, 1))
        self.assertTrue(cache.fls_slot_index_unreadable(0x10000, True, 2))
        self.assertFalse(cache.fls_slot_index_unreadable(0x10000, True, core.MAX_FLS_SLOTS))

    def test_chunked_slots_and_partial_ranges(self):
        import struct
        from unittest.mock import patch

        cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
        table = struct.pack("<8Q", 0x20000, 0x30001, 0, 0, 0, 0, 0, 0)
        chunk = struct.pack("<3Q", 0x99999, 0x40000, 7)
        with patch.object(core, "read_unpadded", side_effect=[table, chunk]) as read:
            self.assertEqual(
                cache.read_fls_slots(0x10000, False, core.USER_MAX_64), ([0, 1], [0x40000], False)
            )
            self.assertEqual(read.call_count, 2)
        self.assertFalse(cache.fls_slot_index_unreadable(0x10000, False, 1))
        self.assertTrue(cache.fls_slot_index_unreadable(0x10000, False, 2))
        self.assertTrue(cache.fls_slot_index_unreadable(0x10000, False, 47))
        self.assertFalse(cache.fls_slot_index_unreadable(0x10000, False, 48))

    def test_chunked_complete_and_missing_table(self):
        import struct
        from unittest.mock import patch

        cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
        table = struct.pack("<8I", 0x20000, 0, 0, 0, 0, 0, 0, 0)
        chunk = struct.pack("<17I", 0, 0x30000, *([0] * 15))
        with patch.object(core, "read_unpadded", side_effect=[table, chunk, b""]):
            self.assertEqual(
                cache.read_fls_slots(0x10000, True, 0xFFFFFFFF), ([0], [0x30000], True)
            )
            self.assertEqual(cache.read_fls_slots(0x11000, True, 0xFFFFFFFF), ([], [], False))
        self.assertTrue(cache.fls_slot_index_unreadable(0x11000, True, 0))

    def test_fls_chunk_table_boundary(self):
        from unittest.mock import patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            table_size = core._FLS_MAX_CHUNKS * width
            boundary = maximum + 1 - table_size - 2 * width

            for overflow in (False, True):
                with self.subTest(is32=is32, overflow=overflow):
                    cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
                    address = boundary + (width if overflow else 0)

                    with patch.object(
                        core,
                        "read_unpadded",
                        return_value=bytes(table_size),
                    ) as read:
                        result = cache.read_fls_slots(address, is32, maximum)

                    self.assertEqual(result, ([], [], not overflow))

                    if overflow:
                        read.assert_not_called()
                        self.assertEqual(cache._stats["fls_slot_pointer_invalid"], 1)
                        self.assertEqual(
                            cache._fls_slots_unreadable[(is32, address)],
                            [(0, core._FLS_MAX_SLOTS_CHUNKED)],
                        )
                    else:
                        read.assert_called_once_with(cache.layer, address + 2 * width, table_size)
                        self.assertEqual(cache._fls_slots_unreadable[(is32, address)], [])

    def test_fls_chunk_data_boundary(self):
        import struct
        from unittest.mock import call, patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            slots = core._FLS_BASE_CHUNK_SLOTS
            need = (slots + 1) * width
            boundary = maximum + 1 - need

            for overflow in (False, True):
                with self.subTest(is32=is32, overflow=overflow):
                    cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
                    address = 0x10000
                    chunk = boundary + (width if overflow else 0)

                    values = [chunk] + [0] * (core._FLS_MAX_CHUNKS - 1)
                    table = struct.pack("<" + fmt * len(values), *values)

                    with patch.object(
                        core,
                        "read_unpadded",
                        side_effect=[table, bytes(need)],
                    ) as read:
                        result = cache.read_fls_slots(address, is32, maximum)

                    self.assertEqual(result, ([], [], not overflow))

                    expected = [call(cache.layer, address + 2 * width, len(table))]
                    if not overflow:
                        expected.append(call(cache.layer, chunk, need))

                    self.assertEqual(read.call_args_list, expected)
                    self.assertEqual(
                        cache._stats["fls_slot_reads_incomplete"],
                        int(overflow),
                    )
                    self.assertEqual(
                        cache._fls_slots_unreadable[(is32, address)],
                        [(0, slots)] if overflow else [],
                    )
                    self.assertEqual(
                        cache.fls_slot_index_unreadable(address, is32, slots - 1),
                        overflow,
                    )
                    self.assertFalse(cache.fls_slot_index_unreadable(address, is32, slots))

    def test_fls_slot_chunk_overlap(self):
        import struct
        from unittest.mock import call, patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            address = 0x10000
            first = 0x20000
            first_size = 17 * width
            second_size = 33 * width

            scenarios = (
                ("duplicate", first, True),
                ("overlap", first + first_size - width, True),
                ("adjacent", first + first_size, False),
                ("separate", 0x30000, False),
                ("reverse_overlap", first - width, True),
            )

            for name, second, conflict in scenarios:
                with self.subTest(is32=is32, scenario=name):
                    cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)

                    table = struct.pack(
                        "<" + fmt * 8,
                        first,
                        second,
                        *([0] * 6),
                    )
                    first_blob = struct.pack(
                        "<" + fmt * 17,
                        0,
                        0x40000,
                        *([0] * 15),
                    )
                    second_blob = struct.pack(
                        "<" + fmt * 33,
                        0,
                        0x50000,
                        *([0] * 31),
                    )

                    with patch.object(
                        core,
                        "read_unpadded",
                        side_effect=[table, first_blob, second_blob],
                    ) as read:
                        result = cache.read_fls_slots(address, is32, maximum)

                        expected_calls = [call(cache.layer, address + 2 * width, len(table))]

                        if conflict:
                            self.assertEqual(result, ([], [], False))
                            self.assertEqual(
                                cache._fls_slots_unreadable[(is32, address)],
                                [(0, 16), (16, 48)],
                            )
                        else:
                            self.assertEqual(
                                result,
                                ([0, 16], [0x40000, 0x50000], True),
                            )
                            expected_calls.extend(
                                [
                                    call(cache.layer, first, first_size),
                                    call(cache.layer, second, second_size),
                                ]
                            )

                        self.assertEqual(read.call_args_list, expected_calls)

                        self.assertEqual(
                            cache.read_fls_slots(address, is32, maximum),
                            result,
                        )
                        self.assertEqual(read.call_args_list, expected_calls)

                    self.assertEqual(
                        cache._stats["fls_slot_chunk_conflicts"],
                        2 if conflict else 0,
                    )
                    self.assertEqual(
                        cache._stats["fls_slot_reads_incomplete"],
                        int(conflict),
                    )
                    self.assertEqual(
                        cache._stats["fls_slot_bytes"],
                        len(table) if conflict else len(table) + first_size + second_size,
                    )

    def test_fls_slot_chunk_structure_overlap(self):
        import struct
        from unittest.mock import call, patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            address = 0x10000
            table_end = address + 10 * width

            scenarios = (
                ("header", address, True),
                ("table", address + 2 * width, True),
                ("last_table_word", table_end - width, True),
                ("adjacent", table_end, False),
            )

            for name, chunk, conflict in scenarios:
                with self.subTest(is32=is32, scenario=name):
                    cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)

                    table = struct.pack("<" + fmt * 8, chunk, *([0] * 7))
                    blob = struct.pack(
                        "<" + fmt * 17,
                        0,
                        0x40000,
                        *([0] * 15),
                    )

                    with patch.object(
                        core,
                        "read_unpadded",
                        side_effect=[table, blob],
                    ) as read:
                        result = cache.read_fls_slots(address, is32, maximum)

                    expected_calls = [call(cache.layer, address + 2 * width, len(table))]

                    if conflict:
                        self.assertEqual(result, ([], [], False))
                        self.assertEqual(
                            cache._fls_slots_unreadable[(is32, address)],
                            [(0, 16)],
                        )
                    else:
                        self.assertEqual(result, ([0], [0x40000], True))
                        expected_calls.append(call(cache.layer, chunk, len(blob)))

                    self.assertEqual(read.call_args_list, expected_calls)
                    self.assertEqual(
                        cache._stats["fls_slot_chunk_conflicts"],
                        int(conflict),
                    )
                    self.assertEqual(
                        cache.fls_slot_index_unreadable(address, is32, 15),
                        conflict,
                    )
                    self.assertFalse(cache.fls_slot_index_unreadable(address, is32, 16))

    def test_fls_cache_address_ceiling(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        address = 0x10000
        blob = struct.pack("<128Q", 0x40000, *([0] * 127))
        with patch.object(core, "read_unpadded", return_value=blob) as read:
            self.assertEqual(cache.read_fls_slots(address, False, 0x50000), ([0], [0x40000], True))
            self.assertEqual(cache.read_fls_slots(address, False, 0x30000), ([0], [], True))
            self.assertEqual(cache.read_fls_slots(address, False, 0x10000), ([], [], False))
            self.assertTrue(cache.fls_slot_index_unreadable(address, False, 0))
            self.assertEqual(cache.read_fls_slots(address, False, 0x50000), ([0], [0x40000], True))
            self.assertFalse(cache.fls_slot_index_unreadable(address, False, 0))
            self.assertEqual(read.call_count, 3)

    def test_fls_cache_context_discovery(self):
        import struct
        from unittest.mock import patch

        cache = self.cache(22000)
        address = 0x10000
        table = struct.pack("<8Q", 0x20000, *([0] * 7))
        blob = struct.pack("<17Q", 0, 7, 8, *([0] * 14))
        with patch.object(
            core, "read_unpadded", side_effect=[table, blob, table, blob[:24], table, blob[:16]]
        ) as read:
            self.assertEqual(
                cache.read_fls_slots(address, False, core.USER_MAX_64), ([0, 1], [], True)
            )
            cache.fls_mechanism[False] = "rtlp_fls_context"
            cache.fls_high_index[False] = 1
            self.assertEqual(
                cache.read_fls_slots(address, False, core.USER_MAX_64), ([1], [], True)
            )
            cache.fls_high_index[False] = 0
            self.assertEqual(cache.read_fls_slots(address, False, core.USER_MAX_64), ([], [], True))
            self.assertEqual(read.call_count, 6)

    def test_fls_cross_context_ranges(self):
        import struct
        from unittest.mock import patch

        for second, expected in (
            (0x40000, {0x10000, 0x20000}),
            (0x40080, {0x10000, 0x20000}),
            (0x40088, set()),
        ):
            with self.subTest(second=second):
                cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
                tables = [struct.pack("<8Q", ptr, *([0] * 7)) for ptr in (0x40000, second)]
                with patch.object(
                    core,
                    "read_unpadded",
                    side_effect=[tables[0], bytes(136), tables[1], bytes(136)],
                ):
                    for node in (0x10000, 0x20000):
                        self.assertTrue(cache.read_fls_slots(node, False, core.USER_MAX_64)[2])
                self.assertEqual(
                    cache.fls_conflicting_contexts(False, [0x10000, 0x20000]), expected
                )
                self.assertEqual(cache.fls_conflicting_contexts(True, [0x10000, 0x20000]), set())
                self.assertEqual(cache.fls_conflicting_contexts(False, [0x10000, 0x10000]), set())

    def test_fls_partial_table_context_overlap(self):
        import struct
        from unittest.mock import patch

        cache = self.cache(core._FLS_CHUNKED_MIN_BUILD)
        table = struct.pack("<8Q", 0x20000, *([0] * 7))
        with patch.object(core, "read_unpadded", side_effect=[table, bytes(136), bytes(8)]):
            self.assertTrue(cache.read_fls_slots(0x10000, False, core.USER_MAX_64)[2])
            self.assertFalse(cache.read_fls_slots(0x20000, False, core.USER_MAX_64)[2])
        self.assertEqual(
            cache.fls_conflicting_contexts(False, [0x10000, 0x20000]), {0x10000, 0x20000}
        )

    def test_slot_cache_budget(self):
        from unittest.mock import patch

        cache = self.cache()
        with (
            patch.object(core, "MAX_FLS_SLOT_CACHES", 0),
            patch.object(core, "read_unpadded") as read,
        ):
            self.assertEqual(cache.read_fls_slots(0x10000, True, 0xFFFFFFFF), ([], [], False))
            read.assert_not_called()
        self.assertEqual(cache._stats["fls_slot_cache_limit"], 1)
        self.assertTrue(cache.fls_slot_index_unreadable(0x10000, True, 0))


class FlsCallbackTests(unittest.TestCase):
    def cache(self):
        cache = ProcessCacheTests().make_cache()
        cache.build_number = 0
        return cache

    def test_legacy_wow64_views(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        cache.is_wow64 = True
        proc = SimpleNamespace(
            get_peb=lambda: SimpleNamespace(
                vol=SimpleNamespace(offset=0x10000), FlsCallback=0x20000
            ),
            get_peb32=lambda: SimpleNamespace(
                vol=SimpleNamespace(offset=0x11000), FlsCallback=0x30000
            ),
        )
        native = struct.pack(
            "<" + "Q" * core.MAX_FLS_SLOTS, 0, 0x40000, 7, *([0] * (core.MAX_FLS_SLOTS - 3))
        )
        with patch.object(
            core, "read_unpadded", side_effect=[native, struct.pack("<II", 0x50000, 0)]
        ) as read:
            cache._load_fls_callbacks(proc)
        self.assertEqual(cache.fls_callbacks, {False: {1: 0x40000}, True: {0: 0x50000}})
        self.assertEqual(cache.fls_callbacks_complete, {False: False, True: False})
        self.assertEqual(cache._stats["fls_callback_table_incomplete"], 2)
        self.assertEqual(cache._stats["fls_legacy_callback_invalid"], 1)
        self.assertEqual(read.call_count, 2)

    def test_legacy_callback_invalid_entry_completeness(self):
        import struct
        from unittest.mock import patch

        for is32 in (False, True):
            for invalid in (False, True):
                with self.subTest(is32=is32, invalid=invalid):
                    cache = self.cache()
                    cache.layer = SimpleNamespace(bits_per_register=32 if is32 else 64)
                    proc = SimpleNamespace(
                        get_peb=lambda: SimpleNamespace(
                            vol=SimpleNamespace(offset=0x10000), FlsCallback=0x20000
                        )
                    )
                    fmt = "I" if is32 else "Q"
                    blob = struct.pack(
                        "<" + fmt * core.MAX_FLS_SLOTS,
                        0,
                        0x40000,
                        7 if invalid else 0,
                        *([0] * (core.MAX_FLS_SLOTS - 3)),
                    )
                    with patch.object(core, "read_unpadded", return_value=blob):
                        cache._load_fls_callbacks(proc)
                    self.assertEqual(cache.fls_callbacks[is32], {1: 0x40000})
                    self.assertEqual(cache.fls_callbacks_complete[is32], not invalid)
                    self.assertEqual(cache._stats["fls_legacy_callback_invalid"], int(invalid))
                    self.assertEqual(cache._stats["fls_callback_table_incomplete"], int(invalid))

    def test_legacy_null_and_invalid_table(self):
        from unittest.mock import patch

        cache = self.cache()
        cache.layer = SimpleNamespace(bits_per_register=32)
        for address in (0, 7, 0xFFFFFFFC):
            proc = SimpleNamespace(
                get_peb=lambda address=address: SimpleNamespace(
                    vol=SimpleNamespace(offset=0x10000), FlsCallback=address
                )
            )
            with patch.object(core, "read_unpadded") as read:
                cache._load_fls_callbacks(proc)
                read.assert_not_called()
            self.assertEqual(cache.fls_callbacks[True], {})
            self.assertEqual(cache.fls_callbacks_complete[True], address == 0)
        self.assertEqual(cache._stats["fls_callback_read_errors"], 2)

    def test_raw_fallback_and_missing_peb(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        cache._raw_allowed = True
        proc = SimpleNamespace(get_peb=lambda: SimpleNamespace(vol=SimpleNamespace(offset=0x10000)))
        with patch.object(core, "read_unpadded", return_value=struct.pack("<Q", 0)) as read:
            cache._load_fls_callbacks(proc)
            read.assert_called_once_with(
                cache.layer, 0x10000 + core._PEB_FLS_CALLBACK_OFF[False], 8
            )
        self.assertTrue(cache.fls_callbacks_complete[False])
        with patch.object(core, "read_unpadded", return_value=b""):
            cache._load_fls_callbacks(proc)
        self.assertFalse(cache.fls_callbacks_complete[False])
        cache._raw_allowed = False
        cache._load_fls_callbacks(proc)
        cache._load_fls_callbacks(SimpleNamespace(get_peb=lambda: None))
        self.assertEqual(cache._stats["fls_callback_read_errors"], 3)

    def test_chunked_seed_dispatch(self):
        from unittest.mock import Mock, patch

        cache = self.cache()
        cache.build_number = core._FLS_CHUNKED_MIN_BUILD
        proc = Mock()
        with (
            patch.object(
                cache, "_seed_fls_data_ptrs", return_value=[0x20000, 0x30000, 0x40000]
            ) as seeds,
            patch.object(cache, "ensure_rtlp_fls_from_seed", side_effect=[False, True]) as ensure,
        ):
            cache._load_fls_callbacks(proc)
            seeds.assert_called_once_with(proc, False)
            self.assertEqual(
                [c.args for c in ensure.call_args_list], [(0x20000, False), (0x30000, False)]
            )
        proc.get_peb.assert_not_called()

    def test_spare_pointer_seed_dispatch(self):
        from unittest.mock import patch

        cache = self.cache()
        proc = SimpleNamespace(
            get_peb=lambda: SimpleNamespace(vol=SimpleNamespace(offset=0x10000), SparePointers=[])
        )
        with (
            patch.object(cache, "_seed_fls_data_ptrs", return_value=[0x20000]),
            patch.object(cache, "ensure_rtlp_fls_from_seed", return_value=False) as ensure,
            patch.object(core, "read_unpadded") as read,
        ):
            cache._load_fls_callbacks(proc)
            ensure.assert_called_once_with(0x20000, False)
            read.assert_not_called()
        self.assertFalse(cache.fls_callbacks_complete[False])


class FlsContextTests(unittest.TestCase):
    def cache(self):
        return ProcessCacheTests().make_cache()

    def test_layout_valid_and_empty(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        cache.vads_complete = False
        for is32, fmt, width in ((False, "Q", 8), (True, "I", 4)):
            chunks = [0x30000] + [0] * (core._FLS_MAX_CHUNKS - 1)
            memory = {
                0x11000: struct.pack("<I", 1),
                0x12000: struct.pack("<" + fmt * len(chunks), *chunks),
                0x30000: bytes(width + 16 * 2 * width),
            }
            with patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, addr, size, memory=memory: memory.get(addr, b"")[:size],
            ):
                self.assertEqual(
                    cache._validate_fls_layout(
                        0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), is32
                    ),
                    (1, chunks),
                )
                memory[0x11000] = bytes(4)
                memory[0x12000] = bytes(width * len(chunks))
                self.assertEqual(
                    cache._validate_fls_layout(
                        0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), is32
                    ),
                    (0, [0] * len(chunks)),
                )

    def test_layout_rejections(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        cache.vads_complete = False
        module = (0x10000, 0x20000, "ntdll.dll")

        def validate():
            return cache._validate_fls_layout(0x13000, 0x12000, 0x11000, module, False)

        with patch.object(core, "read_unpadded", return_value=b""):
            self.assertIsNone(validate())
            self.assertIsNone(cache._validate_fls_layout(0x13000, 0x20000, 0x11000, module, False))
        for high, ptr, count in (
            (core._FLS_MAX_SLOTS_CHUNKED, 0x30000, 0),
            (1, 0x30001, 0),
            (1, 0, 0),
            (1, 0x30000, 17),
        ):
            memory = {
                0x11000: struct.pack("<I", high),
                0x12000: struct.pack("<Q", ptr) + bytes(8 * (core._FLS_MAX_CHUNKS - 1)),
                0x30000: struct.pack("<I", count),
            }
            with patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, addr, size, memory=memory: memory.get(addr, b"")[:size],
            ):
                self.assertIsNone(validate())

    def test_context_callbacks_and_partial_ring(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        cache.build_number = 22000
        chunks = [0x30000] + [0] * 7
        blob = bytearray(56)
        struct.pack_into("<I", blob, 0, 2)
        struct.pack_into("<Q", blob, 16, 0xFFFFFFFFFFFFFFFF)
        struct.pack_into("<Q", blob, 40, 0x40000)
        with (
            patch.object(cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")),
            patch.object(cache, "pe_section", return_value=None),
            patch.object(cache, "_validate_fls_layout", return_value=(1, chunks)) as validate,
            patch.object(core, "_walk_fls_ring", return_value=([0x50000], False)),
            patch.object(core, "read_unpadded", return_value=bytes(blob)),
        ):
            self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))
            validate.assert_called_once_with(
                0x13000, 0x12FC0, 0x13010, (0x10000, 0x20000, "ntdll.dll"), False
            )
        self.assertEqual(cache.fls_callbacks[False], {1: 0x40000})
        self.assertTrue(cache.fls_callbacks_complete[False])
        self.assertFalse(cache.fls_ring_complete[False])
        self.assertEqual(cache.fls_context_addrs[False], 0x12FB8)

    def test_unsupported_callback_layout(self):
        from unittest.mock import patch

        for build, is32 in ((18362, False), (22621, False), (22000, True)):
            with self.subTest(build=build, is32=is32):
                cache = self.cache()
                cache.build_number = build
                with (
                    patch.object(
                        cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")
                    ),
                    patch.object(cache, "pe_section", return_value=None),
                    patch.object(cache, "_validate_fls_layout") as validate,
                    patch.object(core, "read_unpadded") as read,
                ):
                    self.assertFalse(cache._parse_rtlp_fls_context(0x13000, is32))
                    validate.assert_not_called()
                    read.assert_not_called()
                self.assertFalse(cache.fls_callbacks.get(is32))
                self.assertEqual(cache._stats["fls_layout_unsupported"], 1)

    def test_context_rejections_and_short_chunk(self):
        from unittest.mock import patch

        cache = self.cache()
        cache.build_number = 22000
        with patch.object(cache, "_is_ntdll_module", return_value=None):
            self.assertFalse(cache._parse_rtlp_fls_context(0x13000, False))
        with (
            patch.object(cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")),
            patch.object(cache, "pe_section", return_value=("text", True)),
        ):
            self.assertFalse(cache._parse_rtlp_fls_context(0x13000, False))
        with (
            patch.object(cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")),
            patch.object(cache, "pe_section", return_value=None),
            patch.object(cache, "_validate_fls_layout", return_value=None),
        ):
            self.assertFalse(cache._parse_rtlp_fls_context(0x13000, False))
        with (
            patch.object(cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")),
            patch.object(cache, "pe_section", return_value=None),
            patch.object(cache, "_validate_fls_layout", return_value=(1, [0x30000])),
            patch.object(core, "_walk_fls_ring", return_value=([], True)),
            patch.object(core, "read_unpadded", return_value=b""),
        ):
            self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))
        self.assertFalse(cache.fls_callbacks_complete[False])

    def test_seed_walk(self):
        import struct
        from unittest.mock import patch

        cache = self.cache()
        with (
            patch.object(
                cache,
                "_is_ntdll_module",
                side_effect=lambda addr, is32: (
                    (0x10000, 0x20000, "ntdll.dll") if addr == 0x13000 else None
                ),
            ),
            patch.object(cache, "_parse_rtlp_fls_context", return_value=True) as parse,
            patch.object(core, "read_unpadded", return_value=struct.pack("<Q", 0x13000)),
        ):
            self.assertTrue(cache.ensure_rtlp_fls_from_seed(0x30000, False))
            parse.assert_called_once_with(0x13000, False)
        with (
            patch.object(cache, "_is_ntdll_module", return_value=None),
            patch.object(core, "read_unpadded", return_value=struct.pack("<Q", 0x30000)),
        ):
            self.assertFalse(cache.ensure_rtlp_fls_from_seed(0x30000, False))
            self.assertFalse(cache.ensure_rtlp_fls_from_seed(0x30001, False))


class FlsScannerIntegrationTests(unittest.TestCase):
    def scanner(self, config=None):
        from unittest.mock import Mock

        kernel = SimpleNamespace(layer_name="kernel", symbol_table_name="nt")
        ctx = SimpleNamespace(
            modules={"k": kernel},
            layers={"kernel": SimpleNamespace(bits_per_register=64), "p": object()},
        )
        return core.FlsScanner(ctx, config or {}, "k", Mock())

    def process(self, pid=7):
        p = ScannerOrchestrationTests().process(pid)
        p.CreateTime = 123
        return p

    def scan(self, scanner, processes):
        from unittest.mock import patch

        with (
            patch.object(
                core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
            ),
            patch.object(core.pslist.PsList, "list_processes", return_value=processes),
        ):
            return list(scanner._scan())

    def test_build_gates(self):
        from unittest.mock import patch

        for level, verdict in (
            (core.SupportLevel.UNSUPPORTED, "ERROR"),
            (core.SupportLevel.UNDETECTED, "ERROR"),
            (core.SupportLevel.UNTARGETED, "COVERAGE_GAP"),
        ):
            s = self.scanner()
            with (
                patch.object(core, "check_build", return_value=(level, 1, "unsupported")),
                patch.object(core.pslist.PsList, "list_processes") as enum,
            ):
                rows = list(s._scan())
                enum.assert_not_called()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].verdict, verdict)
            self.assertEqual(rows[0].analysis_status, "unavailable")

    def test_empty_context_views(self):
        s = self.scanner({"all": True})
        p = self.process()
        p.get_is_wow64.return_value = True
        cache = SimpleNamespace(
            fls_callbacks={},
            fls_callbacks_complete={True: True},
            fls_mechanism={True: "legacy"},
            fls_context_addrs={},
        )
        s.eng.get_cache.return_value = cache
        rows = self.scan(s, [p])
        self.assertEqual([r.verdict for r in rows], ["COVERAGE_GAP", "INFO"])
        self.assertEqual(rows[0].flags, ["FLS_CONTEXT_UNRESOLVED"])
        self.assertEqual(rows[1].flags, ["NO_CALLBACKS_OBSERVED"])
        self.assertEqual(s.stats["fls_context_unresolved"], 1)
        s.eng.drop_cache.assert_called_once_with(p)

    def test_incomplete_empty_and_pid_filter(self):
        s = self.scanner({"pid": [7, 9]})
        p = self.process()
        s.eng.get_cache.return_value = SimpleNamespace(
            fls_callbacks={},
            fls_callbacks_complete={},
            fls_mechanism={False: "legacy"},
            fls_context_addrs={},
        )
        rows = self.scan(s, [p, p, self.process(8)])
        self.assertEqual([r.pid for r in rows], [7, 9])
        self.assertEqual(rows[0].flags, ["FLS_CALLBACKS_INCOMPLETE"])
        self.assertEqual(rows[0].analysis_status, "partial")
        self.assertEqual(s.stats["processes_total"], 1)
        s.eng.get_cache.assert_called_once()

    def test_fls_missing_requested_pid_summary(self):
        s = self.scanner({"pid": [9]})
        s.eng.stats = {}
        rows = self.scan(s, [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].verdict, "COVERAGE_GAP")
        self.assertEqual(s._summary().analysis_status, "partial")
        self.assertEqual(s.stats["requested_pid_not_observed"], 1)

    def test_process_error_and_invalid_pid(self):
        s = self.scanner()
        p = self.process()
        p.add_process_layer.side_effect = RuntimeError("missing layer")
        rows = self.scan(s, [p])
        self.assertEqual(rows[0].flags, ["RuntimeError"])
        self.assertEqual(s.stats["process_errors"], 1)
        s.eng.drop_cache.assert_called_once_with(p)
        s = self.scanner({"pid": [-1]})
        rows = self.scan(s, [])
        self.assertEqual(rows[0].verdict, "ERROR")
        self.assertIn("scan_errors", s.coverage_reasons)

    def test_fls_overlap_scanner_integration(self):
        import struct
        from unittest.mock import Mock, patch

        for conflict in (False, True):
            with self.subTest(conflict=conflict):
                s = self.scanner({"all": True})
                p = self.process()
                cache = FlsSlotTests().cache(22000)
                cache.fls_mechanism = {False: "rtlp_fls_context"}
                cache.fls_high_index = {False: 3}
                cache.fls_callbacks = {False: {3: 0x50000}}
                cache.fls_callbacks_complete = {False: True}
                cache.fls_ring_complete = {False: True}
                cache.fls_ring_nodes = {False: [0x10000, 0x20000, 0x10000]}
                cache.vads_complete = True
                cache.find_module = Mock(return_value=None)
                cache.pe_section = Mock(return_value=None)
                cache.find_vad = Mock(return_value=None)
                s.eng.get_cache.return_value = cache
                second = 0x40000 if conflict else 0x40028
                tables = [struct.pack("<8Q", ptr, *([0] * 7)) for ptr in (0x40000, second)]
                blob = struct.pack("<5Q", 0, 0, 0, 0, 7)
                with (
                    patch.object(
                        core, "read_unpadded", side_effect=[tables[0], blob, tables[1], blob]
                    ) as read,
                    patch.object(
                        core.Protection,
                        "observe",
                        return_value=core.Protection(
                            core.VadRec(0x40000, 0x5FFFF, "PAGE_READONLY", False, None, False),
                            "nx",
                            "mapped",
                        ),
                    ),
                    patch.object(
                        core.HeuristicEngine, "_vad_exec_pte_state", return_value=(False, "unknown")
                    ),
                ):
                    rows = self.scan(s, [p])
                self.assertEqual(read.call_count, 4)
                self.assertEqual(len(rows), 1)
                row = rows[0]
                self.assertEqual(row.armed_slots_count, 0 if conflict else 2)
                self.assertEqual(row.score, 0)
                self.assertEqual(row.analysis_status, "partial" if conflict else "complete")
                self.assertEqual("FLS_CONTEXT_RANGE_OVERLAP" in row.flags, conflict)
                self.assertEqual("NONZERO_FLS_SLOT_OBSERVED" in row.flags, not conflict)

    def test_fls_integrity_qualification_verdict(self):
        from unittest.mock import Mock, patch

        for indices, expected in (([], "NO_INDICATORS_DETECTED"), ([3], "INFO")):
            with self.subTest(indices=indices):
                s = self.scanner({"all": True})
                cache = Mock()
                cache.fls_callbacks = {False: {3: 0x40000}}
                cache.fls_callbacks_complete = {False: True}
                cache.fls_mechanism = {False: "legacy"}
                cache.fls_context_addrs = {}
                cache.vads_complete = True
                cache.fls_ring_complete = {False: True}
                cache.fls_ring_nodes = {False: [0x30000]}
                cache.read_fls_slots.return_value = (indices, [], True)
                cache.fls_conflicting_contexts.return_value = set()
                cache.find_module.return_value = None
                cache.pe_section.return_value = None
                cache.find_vad.return_value = None
                s.eng.get_cache.return_value = cache
                with (
                    patch.object(
                        core.Protection,
                        "observe",
                        return_value=core.Protection(
                            core.VadRec(0x40000, 0x5FFFF, "PAGE_READONLY", False, None, False),
                            "nx",
                            "mapped",
                        ),
                    ),
                    patch.object(
                        core.HeuristicEngine, "_vad_exec_pte_state", return_value=(False, "unknown")
                    ),
                ):
                    rows = self.scan(s, [self.process()])
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0].verdict, expected)
                self.assertEqual(rows[0].analysis_status, "complete")
                self.assertEqual(rows[0].score, 0)
                self.assertIn("FLS_SLOT_INTEGRITY_UNVERIFIED", rows[0].flags)

    def test_callback_partial_armed_count(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        p = self.process()
        cache = Mock()
        cache.fls_callbacks = {False: {3: 0x40000}}
        cache.fls_callbacks_complete = {False: False}
        cache.fls_mechanism = {False: "legacy"}
        cache.fls_context_addrs = {}
        cache.vads_complete = True
        cache.fls_ring_complete = {False: False}
        cache.fls_ring_nodes = {False: [0x30000]}
        cache.read_fls_slots.return_value = ([3], [], False)
        cache.fls_conflicting_contexts.return_value = set()
        cache.find_module.return_value = None
        cache.pe_section.return_value = None
        cache.find_vad.return_value = None
        s.eng.get_cache.return_value = cache
        with (
            patch.object(
                core.Protection,
                "observe",
                return_value=core.Protection(
                    core.VadRec(0x40000, 0x5FFFF, "PAGE_READONLY", False, None, False),
                    "nx",
                    "mapped",
                ),
            ),
            patch.object(
                core.HeuristicEngine, "_vad_exec_pte_state", return_value=(False, "unknown")
            ),
        ):
            rows = self.scan(s, [p])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.verdict, "PARTIAL")
        self.assertEqual(row.armed_slots_count, 1)
        self.assertIn("FLS_SLOT_INTEGRITY_UNVERIFIED", row.flags)
        self.assertNotIn("ARMED_COUNT_LOWER_BOUND", row.flags)
        self.assertNotIn("ARMED_IN_LIVE_FLS_RING", row.flags)
        self.assertEqual(row.score, 0)
        self.assertTrue(
            {
                "FLS_RING_INCOMPLETE",
                "FLS_SLOT_DATA_INCOMPLETE",
                "FLS_SLOT_COUNT_INCOMPLETE",
                "NONZERO_FLS_SLOT_OBSERVED",
                "FLS_CALLBACKS_INCOMPLETE",
            }
            <= set(row.flags)
        )
        self.assertEqual(s.stats["fls_callbacks_evaluated"], 1)


class FlsWindowTests(unittest.TestCase):
    def scanner(self):
        return FlsScannerIntegrationTests().scanner()

    def hit(self, offset=2, **kw):
        fields = {
            "offset": offset,
            "rule_name": "sample",
            "confidence": "low",
            "tags": ["tag"],
            "strings": ["sample"],
            "instance_offsets": [2],
            "truncated": False,
        }
        fields.update(kw)
        return SimpleNamespace(**fields)

    def test_window_offsets_and_deduplication(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        scanner.scan.return_value = [self.hit(), self.hit(), self.hit(None, rule_name="condition")]
        with patch.object(core, "iter_mapped_runs", return_value=[(0x10010, bytes(16))]):
            hits, incomplete = s._scan_yara_window(None, scanner, 0x10000, 0x10020)
        self.assertFalse(incomplete)
        self.assertEqual(len(hits), 2)
        self.assertEqual(
            (hits[0].va, hits[0].offset, hits[0].instance_offsets), (0x10012, 18, [18])
        )
        self.assertIsNone(hits[1].va)
        self.assertEqual(s.stats["yara_window_bytes"], 32)

    def test_window_invalid_and_truncated_hits(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        scanner.scan.return_value = [
            self.hit(-1),
            self.hit(16),
            self.hit(truncated=True, instance_offsets=[-1, 2, 16]),
        ]
        with patch.object(core, "iter_mapped_runs", return_value=[(0x10000, bytes(16))]):
            hits, incomplete = s._scan_yara_window(None, scanner, 0x10000, 0x10010)
        self.assertTrue(incomplete)
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0].truncated)
        self.assertEqual(hits[0].instance_offsets, [2])

    def test_fls_invalid_instance_offsets_cannot_score(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        scanner.scan.return_value = [self.hit(instance_offsets=[-1, 16])]
        with patch.object(core, "iter_mapped_runs", return_value=[(0x10000, bytes(16))]):
            hits, incomplete = s._scan_yara_window(None, scanner, 0x10000, 0x10010)
        self.assertTrue(incomplete)
        self.assertEqual(len(hits), 1)
        self.assertTrue(hits[0].truncated)
        self.assertEqual(core._yara_evidence_weight(hits[0], 0x10002, 0x10000, 0x10010), 0)

    def test_fls_invalid_window_budget_accounting(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        with patch.object(core, "iter_mapped_runs") as runs:
            self.assertEqual(s._scan_yara_window(None, scanner, 0x10010, 0x10000), ([], True))
            runs.assert_not_called()
        self.assertEqual(s.stats["yara_budget_excluded_bytes"], 0)
        self.assertIn("yara_budget", s.coverage_reasons)

    def test_window_budget_and_hit_limit(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        s.stats["yara_window_bytes"] = core.FLS_YARA_ATTEMPT_BUDGET
        with patch.object(core, "iter_mapped_runs") as runs:
            self.assertEqual(s._scan_yara_window(None, scanner, 0x10000, 0x10010), ([], True))
            runs.assert_not_called()
        self.assertEqual(s.stats["yara_budget_excluded_bytes"], 16)
        s.stats.clear()
        scanner.scan.return_value = [self.hit(rule_name="a"), self.hit(rule_name="b")]
        with (
            patch.object(core, "MAX_REGION_HITS", 1),
            patch.object(core, "iter_mapped_runs", return_value=[(0x10000, bytes(16))]),
        ):
            hits, incomplete = s._scan_yara_window(None, scanner, 0x10000, 0x10010)
        self.assertTrue(incomplete)
        self.assertEqual(len(hits), 1)

    def test_window_exact_budget_boundary(self):
        from unittest.mock import Mock, patch

        s = self.scanner()
        scanner = Mock(failure_count=0, metadata={})
        scanner.scan.return_value = []
        s.stats["yara_window_bytes"] = core.FLS_YARA_ATTEMPT_BUDGET - 16
        with patch.object(core, "iter_mapped_runs", return_value=[(0x10000, bytes(16))]) as runs:
            self.assertEqual(s._scan_yara_window(None, scanner, 0x10000, 0x10010), ([], False))
            self.assertEqual(s._scan_yara_window(None, scanner, 0x10010, 0x10011), ([], True))
            runs.assert_called_once()
        self.assertEqual(s.stats["yara_window_bytes"], core.FLS_YARA_ATTEMPT_BUDGET)
        self.assertEqual(s.stats["yara_budget_excluded_bytes"], 1)

    def test_window_missing_and_backend_failure(self):
        from unittest.mock import Mock, patch

        for reason in ("bytes_missing", "bytes_unscanned", "failure", "truncation"):
            s = self.scanner()
            scanner = Mock(failure_count=0, metadata={})

            def runs(layer, address, size, stats, reason=reason):
                stats["bytes_read"] = 8
                if reason.startswith("bytes_"):
                    stats[reason] = 8
                yield address, bytes(8)

            def scan(data, reason=reason, scanner=scanner):
                if reason == "failure":
                    scanner.failure_count += 1
                if reason == "truncation":
                    scanner.metadata["truncation_count"] = 1
                return []

            scanner.scan.side_effect = scan
            with patch.object(core, "iter_mapped_runs", side_effect=runs):
                self.assertEqual(s._scan_yara_window(None, scanner, 0x10000, 0x10010), ([], True))
            self.assertEqual(s.stats["yara_bytes_read"], 8)

    def test_summary_complete_and_partial(self):
        s = self.scanner()
        s.eng.stats = core.collections.Counter({"shared": 2, "engine": 1})
        s.stats["shared"] = 3
        row = s._summary()
        self.assertEqual(row.verdict, "SUMMARY")
        self.assertEqual(row.analysis_status, "complete")
        self.assertEqual(row.flags, ["engine=1", "shared=5"])
        s.coverage_reasons.update(["z", "a"])
        row = s._summary()
        self.assertEqual(row.analysis_status, "partial")
        self.assertEqual(row.flags[0], "INCOMPLETE_COVERAGE(a,z)")
        self.assertEqual(s.stats["shared"], 3)


class ScoringValidationTests(unittest.TestCase):
    def test_stack_evidence_priority(self):
        cases = [
            ({"unbacked_rw_ret_addrs": [0x10000]}, 20),
            ({"unbacked_rw_low_ent_ret_addrs": [0x10000]}, 15),
            ({"perm_flip_stack_ptrs": [0x10000]}, 10),
            ({"noaccess_stack_ptrs": [0x10000]}, 10),
            ({"unbacked_stack_ptrs": [0x10000]}, 5),
            (
                {
                    "perm_flip_sleep_detected": True,
                    "noaccess_sleep_detected": True,
                    "unbacked_rw_ret_addrs": [0x10000],
                },
                20,
            ),
        ]
        for fields, expected in cases:
            result = core.FiberResult(**fields)
            core.HeuristicEngine._score(None, result)
            self.assertEqual(result.score, expected, fields)
            self.assertFalse(result.suspicious)

    def test_independent_families_and_thresholds(self):
        result = core.FiberResult(
            target_source="live_ip",
            is_active=True,
            exec_vad_suspicious=True,
            embedded_pe=True,
            invalid_stack_ptr=True,
            fiber_teb_fls_mismatch=True,
        )
        core.HeuristicEngine._score(None, result)
        self.assertEqual(result.score_components, {"execution": 20, "image": 20, "structure": 15})
        self.assertEqual(
            (result.score, result.severity, result.verdict), (55, "HIGH", "SUSPICIOUS")
        )
        result.embedded_pe = False
        core.HeuristicEngine._score(None, result)
        self.assertEqual(
            (result.score, result.severity, result.verdict), (35, "MEDIUM", "SUSPICIOUS")
        )
        result.invalid_stack_ptr = result.fiber_teb_fls_mismatch = False
        core.HeuristicEngine._score(None, result)
        self.assertEqual((result.score, result.verdict), (20, "REVIEW"))

    def test_callback_confidence(self):
        for confidence, expected in [("high", 20), ("low", 10)]:
            result = core.FiberResult(
                fls_exec_callbacks=[0x10000], fls_callback_confidence=confidence
            )
            core.HeuristicEngine._score(None, result)
            self.assertEqual(result.score, expected)
            self.assertFalse(result.suspicious)

    def test_incomplete_analysis_is_not_clean(self):
        result = core.FiberResult(coverage_gap=True, stack_paged_out=True)
        core.HeuristicEngine._score(None, result)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.verdict, "COVERAGE_GAP")
        self.assertEqual(result.analysis_status, "unavailable")
        self.assertIn("ANALYSIS_UNAVAILABLE", result.flags)
        result = core.FiberResult(heuristic_errors=["region"])
        core.HeuristicEngine._score(None, result)
        self.assertEqual(result.verdict, "PARTIAL")
        self.assertIn("HEURISTIC_ERROR(region)", result.flags)

    def test_contextual_flags_do_not_add_weight(self):
        result = core.FiberResult(
            discovery_source="deep_scan",
            is_active=False,
            start_outside_module_high_entropy=True,
            sp_unknown=True,
        )
        core.HeuristicEngine._score(None, result)
        self.assertEqual(result.score, 0)
        self.assertEqual(result.verdict, "INFO")
        self.assertIn("LOW_DISCOVERY_CONFIDENCE", result.flags)
        self.assertNotIn("POSSIBLY_FREED", result.flags)
        self.assertIn("ALLOCATION_LIVENESS_UNKNOWN", result.flags)
        self.assertIn("EXECUTION_HISTORY_UNKNOWN", result.flags)
        self.assertIn("HIGH_ENTROPY_TARGET_SAMPLE", result.flags)


class RegionValidationTests(unittest.TestCase):
    def test_loader_membership(self):
        from unittest.mock import Mock

        vad = core.VadRec(0x10000, 0x11FFF, "PAGE_EXECUTE_READ", False, "image.dll", True)
        engine = SimpleNamespace(_check_section_execute=Mock())
        for complete in (True, False):
            cache = SimpleNamespace(
                find_module=lambda _: None, find_vad=lambda _: vad, modules_complete=complete
            )
            r = core.FiberResult(target_addr=0x11000)
            core.HeuristicEngine._module(engine, r, cache, None)
            self.assertTrue(r.start_in_module)
            self.assertEqual(r.image_loader_absent, complete)
            self.assertEqual(r.module_size, 0x2000)
            self.assertEqual(r.analysis_status, "complete" if complete else "partial")
        cache.find_module = lambda _: (0x10000, 0x12000, "loaded.dll")
        r = core.FiberResult(target_addr=0x11000)
        core.HeuristicEngine._module(engine, r, cache, None)
        self.assertEqual(r.module_name, "loaded.dll")
        self.assertFalse(r.image_loader_absent)
        self.assertEqual(engine._check_section_execute.call_count, 3)

    def test_section_permissions(self):
        import struct
        from unittest.mock import patch

        for executable in (True, False):
            data = PEValidationTests.header()
            o = 0x98 + 96
            data[o : o + 8] = b".text\x00\x00\x00"
            struct.pack_into("<I", data, o + 36, 0x20000000 if executable else 0)
            r = core.FiberResult(target_addr=0x11000, module_base=0x10000, module_size=0x2000)
            with patch.object(core, "read_unpadded", return_value=bytes(data)):
                core.HeuristicEngine._check_section_execute(r, None)
            self.assertEqual(r.nonexec_section_target, not executable)
            if not executable:
                self.assertEqual(r.nonexec_section_name, ".text")

    def test_partial_pe_headers(self):
        from unittest.mock import patch

        data = PEValidationTests.header()
        for length in (32, 0x90, 0x98 + 96 + 39):
            r = core.FiberResult(target_addr=0x11000, module_base=0x10000, module_size=0x2000)
            with patch.object(core, "read_unpadded", return_value=bytes(data[:length])):
                core.HeuristicEngine._check_section_execute(r, None)
            self.assertTrue(r.pe_header_paged_out)
            self.assertEqual(r.analysis_status, "partial")
            self.assertFalse(r.nonexec_section_target)

    def test_region_image_and_window_bounds(self):
        from unittest.mock import Mock, patch

        v = core.VadRec(0x10000, 0x1FFFF, "PAGE_EXECUTE_READ", False, "image.dll", True)
        c = SimpleNamespace(find_vad=lambda _: v)
        r = core.FiberResult(target_addr=0x18000, start_in_module=True)
        with (
            patch.object(core, "MAX_REGION_BYTES", 0x4000),
            patch.object(core, "iter_mapped_runs") as runs,
        ):
            core.HeuristicEngine._region(Mock(stats=collections.Counter()), r, c, None)
        self.assertEqual((r.region_start, r.region_end), (0x16000, 0x1A000))
        self.assertIn("image mapping", r.wiped_header_skipped_reason)
        self.assertEqual(r.analysis_status, "partial")
        runs.assert_not_called()

    def test_region_yara_instance_integrity(self):
        from unittest.mock import Mock, patch

        v = core.VadRec(0x10000, 0x11FFF, "PAGE_READWRITE", True, None, False)
        c = SimpleNamespace(find_vad=lambda _: v)
        for offsets, expected in (([2], core.SCORING["YARA_HIGH"]), ([-1, 2, 16], 0)):
            with self.subTest(offsets=offsets):
                scanner = Mock(failure_count=0, metadata={})
                scanner.scan.return_value = [
                    SimpleNamespace(
                        offset=2,
                        instance_offsets=offsets,
                        rule_name="sample",
                        confidence="high",
                        tags=[],
                        strings=[],
                        truncated=False,
                    )
                ]
                engine = SimpleNamespace(stats=core.collections.Counter(), yara_scanner=scanner)
                r = core.FiberResult(target_addr=0x10002, yara_available=True)
                with patch.object(core, "iter_mapped_runs", return_value=[(0x10000, bytes(16))]):
                    core.HeuristicEngine._region(engine, r, c, None)
                self.assertEqual(len(r.yara_hits), 1)
                self.assertEqual(r.yara_hits[0].instance_offsets, [2])
                self.assertEqual(r.yara_hits[0].truncated, expected == 0)
                core.HeuristicEngine._score(None, r)
                self.assertEqual(r.score_components.get("yara", 0), expected)

    def test_region_unscanned_memory(self):
        from unittest.mock import patch

        v = core.VadRec(0x10000, 0x11FFF, "PAGE_READWRITE", True, None, False)
        c = SimpleNamespace(find_vad=lambda _: v)
        engine = SimpleNamespace(
            stats=core.collections.Counter(),
            yara_scanner=SimpleNamespace(failure_count=0, metadata={}),
        )
        r = core.FiberResult(target_addr=0x10000, yara_available=False)

        def runs(layer, start, length, stats):
            stats["bytes_read"] = core.PAGE * 2
            stats["bytes_unscanned"] = 16
            yield start, bytes(core.PAGE * 2)

        with patch.object(core, "iter_mapped_runs", side_effect=runs):
            core.HeuristicEngine._region(engine, r, c, None)
        self.assertEqual(engine.stats["region_unscanned_bytes"], 16)
        self.assertEqual(r.analysis_status, "partial")

    def test_region_missing_memory(self):
        from unittest.mock import patch

        v = core.VadRec(0x10000, 0x11FFF, "PAGE_READWRITE", True, None, False)
        c = SimpleNamespace(find_vad=lambda _: v)
        engine = SimpleNamespace(
            stats=core.collections.Counter(),
            yara_scanner=SimpleNamespace(failure_count=0, metadata={}),
        )
        r = core.FiberResult(target_addr=0x10000, yara_available=False)

        def runs(layer, start, length, stats):
            stats["bytes_missing"] = length
            return iter(())

        with patch.object(core, "iter_mapped_runs", side_effect=runs):
            core.HeuristicEngine._region(engine, r, c, None)
        self.assertEqual(engine.stats["region_missing_bytes"], 0x2000)
        self.assertEqual(r.analysis_status, "partial")
        self.assertIn("fewer than two", r.wiped_header_skipped_reason)
        self.assertFalse(r.embedded_pe)


class StackValidationTests(unittest.TestCase):
    def scan(
        self,
        pointers,
        *,
        is32=False,
        state="nx",
        unbacked=False,
        call=True,
        writable=False,
        sample=None,
        missing=0,
        excluded=0,
    ):
        import struct
        from unittest.mock import patch

        sp = 0x10000
        data = struct.pack("<" + ("I" if is32 else "Q") * len(pointers), *pointers)
        r = core.FiberResult(is_32bit=is32, stack_base=sp + len(data), stack_limit=sp)
        stack = core.VadRec(sp, sp + 0xFFF, "PAGE_READWRITE", True, None, False)
        target = core.VadRec(
            0x20000,
            0x2FFFF,
            "PAGE_READWRITE" if writable else "PAGE_EXECUTE_READ",
            True,
            None,
            False,
        )
        c = SimpleNamespace(
            find_vad=lambda a: (
                stack if sp <= a < sp + 0x1000 else target if 0x20000 <= a < 0x30000 else None
            ),
            find_module=lambda _: None,
        )
        e = SimpleNamespace(
            s_size=4096,
            stats=core.collections.Counter(),
            _vad_exec_pte_state=lambda *_: (not writable, state),
            _unbacked_exec=lambda *_: unbacked,
        )

        def runs(layer, start, length, **kw):
            kw["stats"].update(
                bytes_missing=missing, bytes_unscanned=excluded, pages_examined=1, pages_probed=1
            )
            return iter([(start, data)])

        suffix = b"\x00\x00\xe8\x00\x00\x00\x00" if call else bytes(7)
        with (
            patch.object(core, "iter_mapped_runs", side_effect=runs),
            patch.object(core, "pre_bytes", return_value=suffix),
            patch.object(core, "read_unpadded", return_value=sample or b""),
        ):
            core.HeuristicEngine._scan_stack(e, r, c, None, sp)
        return r, e

    def test_unbacked_duplicate_slots(self):
        r, _ = self.scan([0, 0x10008, 0x20010, 0x20010, 0x40000], unbacked=True)
        self.assertEqual(r.unbacked_ret_addrs, [0x20010])
        self.assertEqual(len(r.stack_evidence), 2)
        r, _ = self.scan([0x20010], is32=True, unbacked=True, call=False)
        self.assertEqual(r.unbacked_stack_ptrs, [0x20010])
        self.assertFalse(r.unbacked_ret_addrs)

    def test_permission_flip(self):
        r, _ = self.scan([0x20010])
        self.assertTrue(r.perm_flip_sleep_detected)
        self.assertEqual(r.perm_flip_sleep_addrs, [0x20010])
        r, _ = self.scan([0x20010], call=False)
        self.assertFalse(r.perm_flip_sleep_detected)
        self.assertEqual(r.perm_flip_stack_ptrs, [0x20010])

    def test_noaccess(self):
        r, _ = self.scan([0x20010], state="noaccess")
        self.assertTrue(r.noaccess_sleep_detected)
        self.assertEqual(r.noaccess_sleep_addrs, [0x20010])
        r, _ = self.scan([0x20010], state="noaccess", call=False)
        self.assertFalse(r.noaccess_sleep_detected)
        self.assertEqual(r.noaccess_stack_ptrs, [0x20010])

    def test_writable_entropy(self):
        r, _ = self.scan([0x20010], writable=True, sample=bytes(range(256)) * 16)
        self.assertTrue(r.sleep_mask_detected)
        self.assertEqual(r.unbacked_rw_ret_addrs, [0x20010])
        r, _ = self.scan([0x20010], writable=True, sample=bytes(4096))
        self.assertFalse(r.sleep_mask_detected)
        self.assertEqual(r.unbacked_rw_low_ent_ret_addrs, [0x20010])
        r, _ = self.scan([0x20010], writable=True, sample=b"x")
        self.assertFalse(r.sleep_mask_detected)
        self.assertEqual(r.analysis_status, "partial")

    def test_missing_and_excluded(self):
        r, e = self.scan([0, 0], missing=8, excluded=8)
        self.assertTrue(r.stack_paged_out)
        self.assertEqual(r.analysis_status, "partial")
        self.assertEqual(e.stats["stack_missing_bytes"], 8)
        self.assertEqual(e.stats["stack_unscanned_bytes"], 8)
        self.assertFalse(r.stack_evidence)
        r, e = self.scan([])
        self.assertFalse(e.stats)


class FlsHeuristicTests(unittest.TestCase):
    def fixture(self, **kw):
        from unittest.mock import Mock

        kw.setdefault("is_active", False)
        r = core.FiberResult(fiber_fls_data=0x10000, fiber_fls_data_known=True, **kw)
        c = SimpleNamespace(
            fls_association_status=lambda *args: "member",
            fls_mechanism={False: "peb_legacy"},
            fls_context_addrs={},
            fls_callback_tables={},
            fls_callbacks={False: {1: 0x20000, 2: 0x30000, 3: 0x40000, 4: 0x50000}},
            fls_callbacks_complete={False: True},
            read_fls_slots=Mock(return_value=([1, 2, 3, 4], [0x60000], True)),
            build_number=7601,
            vads_complete=True,
            find_vad=lambda a: None,
            pe_section=lambda a: (".data", False),
            fls_slot_index_unreadable=Mock(return_value=False),
            ensure_rtlp_fls_from_seed=Mock(),
        )
        e = SimpleNamespace(
            _vad_exec_pte_state=lambda c, a: (
                True,
                {0x20000: "exec", 0x30000: "nx", 0x40000: "noaccess"}.get(a, "unknown"),
            ),
            _unbacked_exec=lambda c, a: a == 0x20000,
        )
        return r, c, e

    def test_callback_classification(self):
        r, c, e = self.fixture()
        core.HeuristicEngine._fls(e, r, c)
        self.assertEqual(r.fls_exec_callbacks, [0x20000])
        self.assertEqual(r.fls_callback_confidence, "high")
        self.assertEqual(r.perm_flip_sleep_addrs, [0x30000])
        self.assertEqual(r.noaccess_sleep_addrs, [0x40000])
        self.assertEqual(r.fls_nonexec_pe_callbacks, [0x50000])

    def test_active_slot_precedence(self):
        r, c, e = self.fixture(is_active=True, teb_fls_data_known=True, teb_fls_data=0x11000)
        c.vads_complete = False
        core.HeuristicEngine._fls(e, r, c)
        self.assertEqual(c.read_fls_slots.call_args.args[0], 0x11000)
        self.assertTrue(r.fiber_teb_fls_mismatch)
        self.assertEqual(r.fls_callback_confidence, "low")

    def test_unreadable_slot_correlation(self):
        r, c, e = self.fixture(is_active=True, discovery_confidence="high")
        c.read_fls_slots.return_value = ([], [], False)
        c.fls_slot_index_unreadable.return_value = True
        core.HeuristicEngine._fls(e, r, c)
        self.assertFalse(r.fls_exec_callbacks)
        self.assertFalse(r.perm_flip_sleep_addrs)
        self.assertFalse(r.noaccess_sleep_addrs)
        self.assertFalse(r.fls_nonexec_pe_callbacks)
        self.assertFalse(r.fls_slots_complete)
        self.assertEqual(r.fls_callback_confidence, "")
        self.assertEqual(len(r.fls_callback_pointers), 4)

    def test_unsupported_slot_layout(self):
        for build, mechanism, is32 in (
            (22621, "", False),
            (22000, "", False),
            (22000, "rtlp_fls_context", True),
            (22621, "rtlp_fls_context", False),
            (0, "peb_legacy", False),
        ):
            with self.subTest(build=build, mechanism=mechanism, is32=is32):
                r, c, e = self.fixture(is_32bit=is32)
                c.build_number = build
                c.fls_mechanism[is32] = mechanism
                core.HeuristicEngine._fls(e, r, c)
                c.read_fls_slots.assert_not_called()
                self.assertFalse(r.fls_slot_indices)
                self.assertFalse(r.fls_slot_pointers)
                self.assertFalse(r.fls_slots_complete)
                self.assertEqual(r.analysis_status, "partial")
                self.assertFalse(r.fls_exec_callbacks)

    def test_supported_modern_slot_layout(self):
        r, c, e = self.fixture()
        c.build_number = 22000
        c.fls_mechanism[False] = "rtlp_fls_context"
        core.HeuristicEngine._fls(e, r, c)
        c.read_fls_slots.assert_called_once()
        self.assertEqual(r.fls_exec_callbacks, [0x20000])
        self.assertTrue(r.fls_slots_complete)

    def test_slot_pointer_classification(self):
        r, c, e = self.fixture()
        c.read_fls_slots.return_value = ([1, 2, 3], [0x10000, 0x20000, 0x50000], True)
        c.find_vad = lambda a: (
            core.VadRec(a, a + 0xFFF, "PAGE_READWRITE", True, None, False) if a else None
        )
        core.HeuristicEngine._fls(e, r, c)
        self.assertEqual(r.fls_exec_slot_pointers, [0x20000])
        self.assertEqual(r.fls_nonexec_pe_slot_pointers, [0x50000])

    def test_yara_window_association(self):
        h = core.YaraHit(confidence="high", offset=0, va=0x10000, instance_offsets=[0, 0x3000])
        self.assertTrue(core._yara_near_target(h, 0x13000))
        self.assertEqual(
            core._yara_evidence_weight(h, 0x13000, 0x10000, 0x14000), core.SCORING["YARA_HIGH"]
        )
        self.assertEqual(core._yara_evidence_weight(h, 0x13000, 0x10000, 0x12000), 0)
        h.truncated = True
        self.assertEqual(core._yara_evidence_weight(h, 0x13000, 0x10000, 0x14000), 0)


class AnnotationIntegrationTests(unittest.TestCase):
    def fixture(self):
        from unittest.mock import Mock

        e = SimpleNamespace(
            stats=core.collections.Counter(),
            _warned=set(),
            yara_scanner=SimpleNamespace(available=True, note="", metadata={}),
        )
        e._record_error = lambda r, stage, exc: core.HeuristicEngine._record_error(e, r, stage, exc)
        c = SimpleNamespace(modules_complete=True, vads_complete=True, errors=[], errors_omitted=0)
        e.get_cache = Mock(return_value=c)
        e._score = Mock()
        order = []
        for name in ("structure", "fls", "resolve", "vad", "module", "entropy", "region"):
            setattr(e, "_" + name, Mock(side_effect=lambda *args, name=name: order.append(name)))
        return e, c, order

    def test_stage_order(self):
        e, _c, order = self.fixture()
        r = core.FiberResult(discovery_source="teb", is_active=True)
        self.assertIs(core.HeuristicEngine.annotate(e, r, None, None, False), r)
        self.assertEqual(
            order, ["structure", "fls", "resolve", "vad", "module", "entropy", "region"]
        )
        self.assertEqual(r.discovery_confidence, "high")
        e._score.assert_called_once_with(r)

    def test_stage_failure_isolation(self):
        e, _c, order = self.fixture()
        e._fls.side_effect = ValueError("synthetic failure")
        r = core.FiberResult(discovery_source="teb")
        core.HeuristicEngine.annotate(e, r, None, None, False)
        self.assertEqual(r.heuristic_errors, ["fls"])
        self.assertEqual(r.analysis_status, "partial")
        self.assertIn("region", order)
        e._score.assert_called_once_with(r)

    def test_cache_failure(self):
        e, _c, order = self.fixture()
        e.get_cache.side_effect = RuntimeError("synthetic cache failure")
        r = core.FiberResult(discovery_source="teb")
        core.HeuristicEngine.annotate(e, r, None, None, False)
        self.assertEqual(r.analysis_status, "unavailable")
        self.assertEqual(r.heuristic_errors, ["cache"])
        self.assertFalse(order)
        e._score.assert_called_once_with(r)

    def test_coverage_gap(self):
        e, _c, _order = self.fixture()
        r = core.FiberResult(coverage_gap=True, is_active=False, discovery_source="deep_scan")
        core.HeuristicEngine.annotate(e, r, None, None, False)
        self.assertEqual(r.analysis_status, "unavailable")
        self.assertFalse(r.possibly_freed)
        e.get_cache.assert_not_called()
        e._score.assert_called_once_with(r)

    def test_incomplete_metadata(self):
        e, c, order = self.fixture()
        c.modules_complete = c.vads_complete = False
        c.errors = ["synthetic diagnostic"]
        c.errors_omitted = 2
        e.yara_scanner.available = False
        r = core.FiberResult(discovery_source="pointer_graph", is_32bit=True, saved_ip=0x10000)
        core.HeuristicEngine.annotate(e, r, None, None, False)
        self.assertEqual(r.discovery_confidence, "medium")
        self.assertEqual(r.user_address_max, 0xFFFFFFFF)
        self.assertEqual(r.saved_context_source, "fiber_saved_context")
        self.assertEqual(r.analysis_status, "partial")
        self.assertFalse(r.yara_available)
        self.assertIn("synthetic diagnostic", r.analysis_notes)
        self.assertIn("region", order)


class EvidenceExportTests(unittest.TestCase):
    def setUp(self):
        import io

        self.outputs = {}

        class Output(io.BytesIO):
            def __exit__(self, *args):
                pass

        def opener(name):
            output = Output()
            self.outputs[name] = output
            return output

        self.dumper = core.FiberDumper(opener, dump_pe=False, framework_version="test")
        self.addCleanup(self.dumper.close)
        self.result = core.FiberResult(
            pid=7,
            fiber_addr=0x30000,
            process_identity="test-process",
            target_addr=0x20000,
            region_start=0x20000,
            region_end=0x22000,
        )

    def export(self, layer):
        import json

        paths = self.dumper.dump(self.result, layer)
        self.assertTrue(paths[-1].endswith(".json"))
        return json.loads(self.outputs[paths[-1]].getvalue())["dump_manifest"]

    def test_exported_hash_and_padding(self):
        import hashlib

        layer = SimpleNamespace(read=lambda va, n, pad=False: b"A" * n if va == 0x20000 else b"")
        manifest = self.export(layer)
        (artifact,) = manifest["artifacts"]
        data = self.outputs[artifact["path"]].getvalue()
        self.assertEqual(data, b"A" * 4096 + bytes(4096))
        self.assertEqual(artifact["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(artifact["readable_bytes"], 4096)
        self.assertEqual(artifact["padded_bytes"], 4096)
        self.assertEqual(artifact["gaps"], [{"va": "0x21000", "size": 4096}])
        self.assertFalse(artifact["persisted_hash_verified"])

    def test_overlap_reuses_existing_export(self):
        from unittest.mock import Mock

        layer = SimpleNamespace(read=Mock(side_effect=lambda va, n, pad=False: b"B" * n))
        (first,) = self.export(layer)["artifacts"]
        self.result.region_start = self.result.target_addr = 0x21000
        self.result.fiber_addr += 0x100
        (second,) = self.export(layer)["artifacts"]
        self.assertTrue(second["reused"])
        self.assertEqual(second["file_offset"], 4096)
        self.assertEqual(second["size"], 4096)
        self.assertEqual(second["sha256"], first["sha256"])
        self.assertEqual(layer.read.call_count, 2)

    def test_unreadable_region_omitted(self):
        manifest = self.export(SimpleNamespace(read=lambda *a, **k: b""))
        self.assertEqual(manifest["artifacts"], [])
        self.assertEqual(manifest["fiber_read_bytes"], 8192)
        self.assertTrue(any("no readable bytes" in n for n in self.result.dump_notes))

    def test_budget_truncation(self):
        from unittest.mock import patch

        with patch.object(core, "_FIBER_BUDGET", core._MAX_MANIFEST_BYTES + 4096):
            manifest = self.export(SimpleNamespace(read=lambda va, n, pad=False: b"C" * n))
        (artifact,) = manifest["artifacts"]
        self.assertTrue(artifact["truncated"])
        self.assertEqual(artifact["size"], 4096)
        self.assertEqual(artifact["requested_size"], 8192)
        self.assertEqual(manifest["fiber_read_bytes"], 4096)

    def test_pe_probe_budget_boundary(self):
        from unittest.mock import Mock, patch

        self.dumper._dump_pe = True
        self.result.pe_hits = [core.PEHit(va=0x20000, has_pe_sig=True)]
        for budget in (63, 64, 8192):
            with self.subTest(budget=budget):
                self.result.process_identity = f"probe-{budget}"
                layer = SimpleNamespace(read=Mock(return_value=b""))
                with (
                    patch.object(core, "_FIBER_BUDGET", core._MAX_MANIFEST_BYTES + budget),
                    patch.object(core, "parse_pe_headers", return_value=None) as parse,
                ):
                    manifest = self.export(layer)
                self.assertEqual(manifest["fiber_read_bytes"], budget)
                self.assertEqual(manifest["process_read_bytes"], budget)
                self.assertEqual(manifest["artifacts"], [])
                self.assertEqual(sum(call.args[1] for call in layer.read.call_args_list), budget)
                self.assertEqual(parse.call_count, int(budget >= 64))

    def test_pe_probe_exception_charged(self):
        from unittest.mock import Mock, patch

        self.dumper._dump_pe = True
        self.result.pe_hits = [core.PEHit(va=0x20000, has_pe_sig=True)]
        layer = SimpleNamespace(read=Mock(side_effect=RuntimeError("synthetic read failure")))
        with patch.object(core, "_FIBER_BUDGET", core._MAX_MANIFEST_BYTES + 8192):
            manifest = self.export(layer)
        self.assertEqual(manifest["fiber_read_bytes"], 8192)
        self.assertEqual(manifest["process_read_bytes"], 8192)
        self.assertEqual(manifest["artifacts"], [])
        layer.read.assert_called_once_with(0x20000, 4096, pad=False)
        self.assertTrue(any("synthetic read failure" in error for error in self.result.dump_errors))

    def test_metadata_only(self):
        from unittest.mock import Mock

        self.dumper._dump_binaries = False
        layer = SimpleNamespace(read=Mock(side_effect=AssertionError("unexpected read")))
        manifest = self.export(layer)
        self.assertEqual(manifest["artifacts"], [])
        self.assertEqual(manifest["fiber_read_bytes"], 0)
        layer.read.assert_not_called()


# Simulate export failures so a damaged spool cannot pass for a complete manifest.
class ManifestRecoveryTests(unittest.TestCase):
    def setUp(self):
        import io

        self.outputs = {}

        class Output(io.BytesIO):
            def __exit__(self, *args):
                pass

        def opener(name):
            self.outputs[name] = Output()
            return self.outputs[name]

        self.d = core.FiberDumper(opener, framework_version="test", plugin_version="test-version")
        self.addCleanup(self.d.close)
        self.r = core.FiberResult(pid=7, fiber_addr=0x30000)

    def manifest(self):
        import json

        name = self.d.finalize()
        return json.loads(self.outputs[name].getvalue())

    def test_serialization_failure_accounting(self):
        from unittest.mock import Mock

        bad = Mock()
        bad.to_dict.side_effect = ValueError("synthetic serialization failure")
        self.assertFalse(self.d.record(bad))
        self.assertFalse(self.d.record(bad, gap=True))
        self.assertTrue(self.d.record(self.r))
        m = self.manifest()
        self.assertEqual(m["scan_overview"]["total_fibers_evaluated"], 2)
        self.assertEqual(m["scan_overview"]["omitted_fiber_records"], 1)
        self.assertEqual(m["omitted_coverage_gaps"], 1)
        self.assertEqual(m["scan_overview"]["coverage_gaps_count"], 1)
        self.assertEqual(len(m["fibers"]), 1)
        self.assertEqual(m["coverage_gaps"], [])

    def test_record_metadata_failure_precedes_spool_write(self):
        class BrokenResult:
            def to_dict(self):
                return {"pid": 7}

            @property
            def suspicious(self):
                raise ValueError("synthetic metadata failure")

        self.assertFalse(self.d.record(BrokenResult()))
        self.assertFalse(self.d._records)
        self.assertEqual(self.d._counts["fibers"], 0)
        self.assertEqual(self.d._counts["fibers_omitted"], 1)
        self.assertTrue(self.d.record(self.r))
        manifest = self.manifest()
        self.assertEqual(len(manifest["fibers"]), 1)
        self.assertEqual(manifest["scan_overview"]["analysis_status"], "partial")

    def test_interrupted_spool_write_rolls_back(self):
        import io

        class InterruptedStream(io.BytesIO):
            def write(self, data):
                super().write(data[:3])
                raise KeyboardInterrupt

        stream = InterruptedStream(b"prior\n")
        self.d._records["fibers"] = stream
        with self.assertRaises(KeyboardInterrupt):
            self.d.record(self.r)
        self.assertEqual(stream.getvalue(), b"prior\n")
        self.assertEqual(self.d._counts["fibers"], 0)
        self.assertFalse(self.d._spool_corrupt)

    def test_interrupted_spool_write_with_failed_rollback(self):
        import io

        class InterruptedStream(io.BytesIO):
            def write(self, data):
                super().write(data[:3])
                raise KeyboardInterrupt

            def truncate(self, size=None):
                raise OSError("synthetic rollback failure")

        self.d._records["fibers"] = InterruptedStream()
        with self.assertRaises(KeyboardInterrupt):
            self.d.record(self.r)
        self.assertTrue(self.d._spool_corrupt)
        self.assertEqual(self.d._counts["fibers"], 0)
        self.assertEqual(self.d.finalize(), "")
        self.assertFalse(self.outputs)

    def test_rollback_interruption_propagates(self):
        import io

        class InterruptedRollback(io.BytesIO):
            def write(self, data):
                return super().write(data[:3])

            def truncate(self, size=None):
                raise KeyboardInterrupt

        self.d._records["fibers"] = InterruptedRollback()
        with self.assertRaises(KeyboardInterrupt):
            self.d.record(self.r)
        self.assertTrue(self.d._spool_corrupt)
        self.assertEqual(self.d._counts["fibers"], 0)
        self.assertEqual(self.d.finalize(), "")
        self.assertFalse(self.outputs)

    def test_short_spool_write_rollback(self):
        import io

        class ShortStream(io.BytesIO):
            def write(self, data):
                return super().write(data[:3])

        stream = ShortStream(b"prior\n")
        self.d._records["fibers"] = stream
        self.assertFalse(self.d.record(self.r))
        self.assertEqual(stream.getvalue(), b"prior\n")
        self.assertEqual(self.d._counts["fibers"], 0)
        self.assertEqual(self.d._counts["fibers_omitted"], 1)

    def test_failed_spool_rollback_blocks_publication(self):
        import io

        class BrokenStream(io.BytesIO):
            def write(self, data):
                return super().write(data[:3])

            def truncate(self, size=None):
                raise OSError("synthetic rollback failure")

        self.d._records["fibers"] = BrokenStream()
        self.assertFalse(self.d.record(self.r))
        self.assertTrue(self.d._spool_corrupt)
        self.assertFalse(self.d.record(self.r, gap=True))
        self.assertEqual(self.d._counts["fibers_omitted"], 1)
        self.assertEqual(self.d._counts["coverage_gaps_omitted"], 1)
        self.assertEqual(self.d.finalize(), "")
        self.assertFalse(self.outputs)

    def test_open_failure_then_retry(self):
        from unittest.mock import Mock

        opener = self.d._open
        self.assertTrue(self.d.record(self.r))
        self.d._open = Mock(side_effect=OSError("synthetic open failure"))
        self.assertEqual(self.d.finalize(), "")
        self.assertFalse(self.d._closed)
        self.assertTrue(self.d.record(self.r, gap=True))
        self.d._open = opener
        m = self.manifest()
        self.assertEqual(len(m["fibers"]), 1)
        self.assertEqual(len(m["coverage_gaps"]), 1)
        self.assertTrue(self.d._closed)

    def test_summary_metrics_and_provenance(self):
        import json

        row = SimpleNamespace(
            flags=["count=12", "mode=deep", "INCOMPLETE_COVERAGE(vad,threads)"],
            analysis_status="partial",
            to_dict=lambda: {"status": "partial"},
        )
        name = self.d.finalize(row)
        m = json.loads(self.outputs[name].getvalue())
        self.assertEqual(
            m["scan_overview"]["metrics"],
            {"count": 12, "mode": "deep", "incomplete_coverage": ["vad", "threads"]},
        )
        self.assertEqual(m["scan_overview"]["analysis_status"], "partial")
        self.assertEqual(m["manifest_schema_version"], 2)
        self.assertFalse(m["acquisition_hash_verified"])
        self.assertEqual(m["plugin_version"], "test-version")
        self.assertEqual(m["framework_version"], "test")

    def test_missing_summary_does_not_claim_complete_analysis(self):
        self.assertTrue(self.d.record(self.r))
        manifest = self.manifest()
        self.assertIsNone(manifest["summary"])
        self.assertEqual(manifest["scan_overview"]["analysis_status"], "partial")

    def test_complete_summary_preserves_complete_analysis(self):
        import json

        row = SimpleNamespace(flags=[], analysis_status="complete", to_dict=dict)
        name = self.d.finalize(row)
        manifest = json.loads(self.outputs[name].getvalue())
        self.assertEqual(manifest["scan_overview"]["analysis_status"], "complete")

    def test_summary_serialization_failure_is_retryable(self):
        from unittest.mock import Mock

        self.assertTrue(self.d.record(self.r))
        row = SimpleNamespace(
            flags=[],
            analysis_status="complete",
            to_dict=Mock(side_effect=ValueError("bad summary")),
        )
        self.assertEqual(self.d.finalize(row), "")
        self.assertFalse(self.outputs)
        self.assertFalse(self.d._closed)
        self.assertEqual(len(self.manifest()["fibers"]), 1)

    def test_complete_summary_with_omissions_is_partial(self):
        import json
        from unittest.mock import Mock

        bad = Mock()
        bad.to_dict.side_effect = ValueError("bad record")
        self.assertFalse(self.d.record(bad, gap=True))
        row = SimpleNamespace(flags=[], analysis_status="complete", to_dict=dict)
        name = self.d.finalize(row)
        manifest = json.loads(self.outputs[name].getvalue())
        self.assertEqual(manifest["scan_overview"]["analysis_status"], "partial")
        self.assertEqual(manifest["omitted_coverage_gaps"], 1)

    def test_closed_manifest_is_stable(self):
        self.assertTrue(self.d.record(self.r))
        name = self.d.finalize()
        original = self.outputs[name].getvalue()
        self.assertFalse(self.d.record(self.r))
        self.assertEqual(self.d.finalize(), name)
        self.assertEqual(self.outputs[name].getvalue(), original)
        self.assertFalse(self.d._records)


class CallbackExportTests(unittest.TestCase):
    def setUp(self):
        import io

        self.outputs = {}

        class Output(io.BytesIO):
            def __exit__(self, *args):
                pass

        def opener(name):
            self.outputs[name] = Output()
            return self.outputs[name]

        self.scanner = SimpleNamespace(
            cfg={"dump": True},
            _open=opener,
            coverage_reasons=set(),
            stats=core.collections.Counter(),
        )
        self.cache = SimpleNamespace(
            find_vad=lambda addr: SimpleNamespace(start=0x20000, end=0x21FFF)
        )
        self.row = core.FlsCallbackResult(
            pid=7,
            proc_name="test",
            slot_index=2,
            callback_addr=0x20010,
            suspicious=True,
            process_identity="test-process",
        )
        self.layer = SimpleNamespace(
            read=lambda va, n, pad=False: b"A" * n if va == 0x20000 else b""
        )
        self.dedup = {}

    def export(self):
        return core.FlsScanner._dump_callback_region(
            self.scanner, self.row, self.cache, self.layer, self.dedup
        )

    def test_partial_export_and_reuse(self):
        import hashlib
        import json

        binary, metadata = self.export()
        data = self.outputs[binary].getvalue()
        m = json.loads(self.outputs[metadata].getvalue())
        self.assertEqual(data, b"A" * 4096 + bytes(4096))
        self.assertEqual(m["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(m["readable_bytes"], 4096)
        self.assertEqual(m["padded_bytes"], 4096)
        self.assertFalse(m["complete_vad"])
        self.assertEqual(self.row.analysis_status, "partial")
        self.row.slot_index = 3
        self.assertEqual(self.export(), [binary, metadata])
        self.assertEqual(self.scanner.stats["dump_attempt_bytes"], 8192)

    def test_metadata_failure_reuse(self):
        opener = self.scanner._open

        def fail_metadata(name):
            if name.endswith(".json"):
                raise OSError("synthetic metadata failure")
            return opener(name)

        self.scanner._open = fail_metadata
        (binary,) = self.export()
        self.assertIn("DUMP_METADATA_MISSING", self.row.flags)
        self.assertEqual(self.row.analysis_status, "partial")
        self.assertEqual(self.export(), [binary])
        self.assertEqual(self.scanner.stats["dump_errors"], 1)

    def test_binary_failure(self):
        from unittest.mock import Mock

        self.scanner._open = Mock(side_effect=OSError("synthetic binary failure"))
        self.assertEqual(self.export(), [])
        self.assertFalse(self.dedup)
        self.assertIn("DUMP_FAILED", self.row.flags)
        self.assertEqual(self.scanner.stats["dump_bytes"], 0)

    def test_budget_exhaustion(self):
        from unittest.mock import Mock

        self.scanner.stats["dump_attempt_bytes"] = core.FLS_DUMP_ATTEMPT_BUDGET
        self.layer.read = Mock(side_effect=AssertionError("unexpected read"))
        self.assertEqual(self.export(), [])
        self.layer.read.assert_not_called()
        self.assertEqual(self.scanner.stats["dump_budget_excluded_bytes"], 8192)
        self.assertIn("dump_budget", self.scanner.coverage_reasons)

    def test_unreadable_and_missing_vad(self):
        self.layer.read = lambda *a, **k: b""
        self.assertEqual(self.export(), [])
        self.assertFalse(self.outputs)
        self.cache.find_vad = lambda addr: None
        self.assertEqual(self.export(), [])
        self.assertEqual(self.scanner.stats["dump_incomplete"], 2)
        self.assertEqual(self.row.analysis_status, "partial")


class FinalizationTests(unittest.TestCase):
    def test_output_context_exit_failure_preserves_records(self):
        import io

        class FailedOutput(io.BytesIO):
            def __exit__(self, *args):
                super().__exit__(*args)
                raise OSError("synthetic close failure")

        d = core.FiberDumper(lambda name: FailedOutput(), framework_version="test")
        self.addCleanup(d.close)
        self.assertTrue(d.record(core.FiberResult(pid=8)))
        stream = d._records["fibers"]
        self.assertEqual(d.finalize(), "")
        self.assertFalse(d._closed)
        self.assertFalse(stream.closed)
        d._open = lambda name: io.BytesIO()
        self.assertTrue(d.finalize())
        self.assertTrue(stream.closed)

    def test_preferred_filename_and_none_write_return(self):
        import io
        import json

        class Output(io.BytesIO):
            preferred_filename = "renamed.json"

            def write(self, data):
                super().write(data)

            def __exit__(self, *args):
                pass

        output = Output()
        self.addCleanup(output.close)
        d = core.FiberDumper(lambda name: output, framework_version="test")
        self.addCleanup(d.close)
        self.assertTrue(d.record(core.FiberResult(pid=9)))
        self.assertEqual(d.finalize(), "renamed.json")
        self.assertEqual(json.loads(output.getvalue())["fibers"][0]["pid"], 9)

    def test_explicit_close_before_finalize(self):
        from unittest.mock import Mock

        opener = Mock(side_effect=AssertionError("unexpected output"))
        d = core.FiberDumper(opener, framework_version="test")
        self.addCleanup(d.close)
        self.assertTrue(d.record(core.FiberResult(), gap=True))
        stream = d._records["coverage_gaps"]
        d.close()
        d.close()
        self.assertTrue(stream.closed)
        self.assertFalse(d._records)
        self.assertFalse(d.record(core.FiberResult()))
        self.assertEqual(d.finalize(), "")
        opener.assert_not_called()

    def test_empty_summary_reason_filtering(self):
        row = SimpleNamespace(flags=["ignored", "INCOMPLETE_COVERAGE(,vad,,)", "n=-2", "mode=a=b"])
        self.assertEqual(
            core.FiberDumper._parse_summary_metrics(row),
            {"incomplete_coverage": ["vad"], "n": -2, "mode": "a=b"},
        )

    def test_spool_creation_failure_accounting(self):
        from unittest.mock import patch

        d = core.FiberDumper(lambda name: None, framework_version="test")
        self.addCleanup(d.close)
        with patch.object(
            core.tempfile, "TemporaryFile", side_effect=OSError("synthetic spool failure")
        ):
            self.assertFalse(d.record(core.FiberResult(), gap=True))
        self.assertEqual(d._counts["coverage_gaps_omitted"], 1)
        self.assertFalse(d._records)
        self.assertTrue(d.record(core.FiberResult(), gap=True))
        self.assertEqual(d._counts["coverage_gaps"], 1)


class Level2ManifestIntegrityTests(unittest.TestCase):
    def setUp(self):
        from unittest.mock import Mock

        self.opener = Mock()
        self.dumper = core.FiberDumper(self.opener, framework_version="test")
        self.addCleanup(self.dumper.close)

    def test_nonfinite_record_is_omitted(self):
        for value in (float("nan"), float("inf"), -float("inf")):
            self.assertFalse(self.dumper.record(core.FiberResult(entropy=value)))
        self.assertEqual(self.dumper._counts["fibers_omitted"], 3)
        self.assertFalse(self.dumper._records)

    def test_nonfinite_header_never_opens_output(self):
        self.dumper._config["threshold"] = float("nan")
        self.assertEqual(self.dumper.finalize(), "")
        self.opener.assert_not_called()

    def test_invalid_spool_never_opens_output(self):
        import io

        for data in (b"broken\n", b"{}", b"[]\n", b'{"x":NaN}\n', b"{}\n{}\n", b""):
            with self.subTest(data=data), io.BytesIO(data) as stream:
                self.dumper._records["coverage_gaps"] = stream
                self.dumper._counts["coverage_gaps"] = 1
                self.assertEqual(self.dumper.finalize(), "")
                self.opener.assert_not_called()
                del self.dumper._records["coverage_gaps"]

    def test_flush_failure_rolls_back_record(self):
        import io

        class FailOnce(io.BytesIO):
            failed = False

            def flush(self):
                if not self.failed:
                    self.failed = True
                    raise OSError("synthetic flush failure")
                super().flush()

        stream = FailOnce()
        self.dumper._records["fibers"] = stream
        self.assertFalse(self.dumper.record(core.FiberResult()))
        self.assertEqual(stream.getvalue(), b"")
        self.assertFalse(self.dumper._spool_corrupt)
        self.assertEqual(self.dumper._counts["fibers_omitted"], 1)
        self.assertTrue(self.dumper.record(core.FiberResult()))
        self.dumper._validate_spools()


class RobustnessTests(unittest.TestCase):
    def test_pe_corrupt_fields(self):
        import struct

        for offset, fmt, value in (
            (0x80, "<I", 0),
            (0x86, "<H", 0),
            (0x84, "<H", 0xFFFF),
            (0x98 + 92, "<I", 17),
            (0x98 + 16, "<I", 8192),
            (0x98 + 96 + 20, "<I", 1),
            (0x98 + 36, "<I", 256),
        ):
            data = PEValidationTests.header()
            struct.pack_into(fmt, data, offset, value)
            self.assertIsNone(core.parse_pe_headers(data), (offset, value))

    def test_pe_directory_bounds(self):
        import struct

        data = PEValidationTests.header()
        opt = 0x98
        data[opt + 104 : opt + 144] = data[opt + 96 : opt + 136]
        struct.pack_into("<H", data, 0x94, 104)
        struct.pack_into("<I", data, opt + 92, 1)
        struct.pack_into("<II", data, opt + 96, 4096, 16)
        self.assertIsNotNone(core.parse_pe_headers(data))
        struct.pack_into("<II", data, opt + 96, 8190, 16)
        self.assertIsNone(core.parse_pe_headers(data))

    def test_build_symbol_fallback(self):
        from unittest.mock import Mock

        kernel = Mock()
        kernel.object_from_symbol.side_effect = ValueError("typed unavailable")
        kernel.get_symbol.return_value.address = 0x1234
        kernel.object.side_effect = [ValueError("type unavailable"), 19045]
        self.assertEqual(core._read_build_number(kernel), 19045)
        self.assertEqual(kernel.object.call_count, 2)
        kernel.get_symbol.side_effect = ValueError("missing symbol")
        self.assertEqual(core.check_build(kernel)[:2], (core.SupportLevel.UNDETECTED, 0))

    def test_shared_build_validation(self):
        import struct
        from unittest.mock import Mock, patch

        kernel = Mock(layer_name="kernel")
        kernel.object_from_symbol.side_effect = ValueError("typed unavailable")
        kernel.get_symbol.side_effect = ValueError("missing symbol")
        layer = Mock()
        ctx = SimpleNamespace(layers={"kernel": layer})
        raw = bytearray(20)
        struct.pack_into("<I", raw, 0, 19045)
        struct.pack_into("<HII", raw, 10, 9, 10, 0)
        with patch.object(core, "_kernel_architecture", return_value="Intel64"):
            layer.read.return_value = bytes(raw)
            self.assertEqual(core._read_build_number(kernel, ctx), 19045)
            layer.read.return_value = bytes(raw[:19])
            self.assertEqual(core.check_build(kernel, ctx)[0], core.SupportLevel.UNDETECTED)
            raw[10] = 0
            layer.read.return_value = bytes(raw)
            self.assertEqual(core.check_build(kernel, ctx)[0], core.SupportLevel.UNDETECTED)
        with patch.object(core, "_kernel_architecture", return_value=None):
            self.assertEqual(core.check_build(kernel, ctx)[0], core.SupportLevel.UNDETECTED)

    def test_call_suffix_validation(self):
        for suffix in (
            b"\xe8\x00\x00\x00\x00",
            b"\xff\xd0",
            b"\xff\x15\x00\x00\x00\x00",
            b"\xff\x54\x24\x08",
            b"\xff\x14\x25\x00\x00\x00\x00",
            b"\xff\x90\x00\x00\x00\x00",
        ):
            self.assertTrue(core.is_call_return(suffix.rjust(7, b"\x90")), suffix)
        for suffix in (b"\xff\xe0", b"\xff\x14", b"\xff\x15\x00", b"\x90"):
            self.assertFalse(core.is_call_return(suffix.rjust(7, b"\x90")), suffix)
        self.assertFalse(core.is_call_return(b"\xff\xd0"))


class MemoryFailureTests(unittest.TestCase):
    def test_unpadded_stops_on_invalid_address(self):
        calls = []

        def read(va, n, pad=False):
            calls.append(va)
            if va == 0x2000:
                raise core.exceptions.InvalidAddressException("test", va)
            return b"A" * n

        self.assertEqual(core.read_unpadded(SimpleNamespace(read=read), 0x1FF0, 32), b"A" * 16)
        self.assertEqual(calls, [0x1FF0, 0x2000])

    def test_gaps_merge_failed_pages(self):
        def read(va, n, pad=False):
            if va < 0x3000:
                raise core.exceptions.InvalidAddressException("test", va)
            return b"B" * n

        data, gaps = core.read_with_gaps(SimpleNamespace(read=read), 0x1000, 0x3000)
        self.assertEqual(data, bytes(0x2000) + b"B" * 0x1000)
        self.assertEqual(gaps, [(0x1000, 0x2000)])

    def test_mapping_invalid_extent_fallback(self):
        for entry in ((0x1000, 0, 0, 0, "test"), ("bad", 4096, 0, 0, "test")):
            layer = SimpleNamespace(
                mapping=lambda *a, entry=entry, **k: [entry], read=lambda va, n, pad=False: b"C" * n
            )
            stats = {}
            self.assertEqual(
                list(core.iter_mapped_runs(layer, 0x1000, 4096, stats=stats)),
                [(0x1000, b"C" * 4096)],
            )
            self.assertEqual(stats["mapping_fallbacks"], 1)
            self.assertEqual(stats["bytes_missing"], 0)

    def test_mapping_unsorted_after_valid_extent(self):
        layer = SimpleNamespace(
            mapping=lambda *a, **k: [(0x1000, 4096, 0, 4096, "test"), (0, 4096, 0, 4096, "test")],
            read=lambda va, n, pad=False: b"D" * n,
        )
        stats = {}
        self.assertEqual(
            list(core.iter_mapped_runs(layer, 0x1000, 8192, stats=stats)), [(0x1000, b"D" * 8192)]
        )
        self.assertEqual(stats["mapping_fallbacks"], 1)
        self.assertEqual(stats["bytes_read"], 8192)

    def test_unexpected_read_error_propagates(self):
        def read(*a, **k):
            raise RuntimeError("unexpected backend failure")

        layer = SimpleNamespace(read=read)
        for operation in (
            core.read_unpadded,
            core.read_with_gaps,
            lambda layer, start, size: list(core.iter_mapped_runs(layer, start, size)),
        ):
            with self.assertRaisesRegex(RuntimeError, "unexpected backend failure"):
                operation(layer, 0x1000, 16)


class FlsMalformedTests(unittest.TestCase):
    def test_fls_ring_head_boundary(self):
        import struct
        from unittest.mock import patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            boundary = maximum + 1 - 2 * width
            layer = object()

            for head in (0, 0x10001, boundary + width):
                with (
                    self.subTest(is32=is32, head=head),
                    patch.object(core, "read_unpadded") as read,
                ):
                    self.assertEqual(
                        core._walk_fls_ring(layer, head, is32),
                        ([], False),
                    )
                    read.assert_not_called()

            blob = struct.pack("<" + fmt * 2, boundary, boundary)
            with patch.object(core, "read_unpadded", return_value=blob) as read:
                self.assertEqual(
                    core._walk_fls_ring(layer, boundary, is32),
                    ([], True),
                )
                read.assert_called_once_with(layer, boundary, 2 * width)

    def test_fls_ring_entry_boundary(self):
        import struct
        from unittest.mock import call, patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            head = 0x10000
            boundary = maximum + 1 - 2 * width
            layer = object()

            for overflow in (False, True):
                with self.subTest(is32=is32, overflow=overflow):
                    node = boundary + (width if overflow else 0)
                    raw_head = struct.pack("<" + fmt * 2, node, node)
                    raw_node = struct.pack("<" + fmt * 2, head, head)

                    with patch.object(
                        core,
                        "read_unpadded",
                        side_effect=[raw_head, raw_node],
                    ) as read:
                        result = core._walk_fls_ring(layer, head, is32)

                    expected = [call(layer, head, 2 * width)]

                    if overflow:
                        self.assertEqual(result, ([], False))
                    else:
                        self.assertEqual(result, ([node], True))
                        expected.append(call(layer, node, 2 * width))

                    self.assertEqual(read.call_args_list, expected)

    def test_fls_callback_parser_boundary(self):
        import struct
        from unittest.mock import patch

        for overflow in (False, True):
            with self.subTest(overflow=overflow):
                cache = FlsContextTests().cache()
                cache.build_number = 22000
                cache.vads_complete = False

                maximum = core.USER_MAX_64
                need = 8 + 2 * 24
                boundary = maximum + 1 - need
                chunk = boundary + (8 if overflow else 0)
                chunks = [chunk] + [0] * 7

                blob = bytearray(need)
                struct.pack_into("<I", blob, 0, 2)
                struct.pack_into("<Q", blob, 16, 0xFFFFFFFFFFFFFFFF)
                struct.pack_into("<Q", blob, 40, 0x50000)

                with (
                    patch.object(
                        cache,
                        "_is_ntdll_module",
                        return_value=(0x10000, 0x20000, "ntdll.dll"),
                    ),
                    patch.object(cache, "pe_section", return_value=None),
                    patch.object(
                        cache,
                        "_validate_fls_layout",
                        return_value=(1, chunks),
                    ),
                    patch.object(
                        core,
                        "_walk_fls_ring",
                        return_value=([], True),
                    ),
                    patch.object(
                        core,
                        "read_unpadded",
                        return_value=bytes(blob),
                    ) as read,
                ):
                    self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))

                self.assertEqual(
                    cache.fls_callbacks[False],
                    {} if overflow else {1: 0x50000},
                )
                self.assertEqual(
                    cache.fls_callbacks_complete[False],
                    not overflow,
                )
                self.assertEqual(
                    cache._stats["fls_callback_table_bytes"],
                    0 if overflow else need,
                )

                if overflow:
                    read.assert_not_called()
                else:
                    read.assert_called_once_with(cache.layer, chunk, need)

    def test_fls_callback_parser_overlap(self):
        import struct
        from unittest.mock import call, patch

        for second, conflict in (
            (0x30000, True),
            (0x30180, True),
            (0x30188, False),
            (0x40000, False),
        ):
            with self.subTest(second=second):
                cache = FlsContextTests().cache()
                cache.build_number = 22000
                chunks = [0x30000, second] + [0] * 6
                first = bytearray(392)
                last = bytearray(32)
                struct.pack_into("<I", first, 0, 1)
                struct.pack_into("<Q", first, 40, 0x50000)
                struct.pack_into("<I", last, 0, 1)
                struct.pack_into("<Q", last, 16, 0x60000)
                with (
                    patch.object(
                        cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")
                    ),
                    patch.object(cache, "pe_section", return_value=None),
                    patch.object(cache, "_validate_fls_layout", return_value=(16, chunks)),
                    patch.object(core, "_walk_fls_ring", return_value=([], True)),
                    patch.object(
                        core, "read_unpadded", side_effect=[bytes(first), bytes(last)]
                    ) as read,
                ):
                    self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))
                self.assertEqual(
                    cache.fls_callbacks[False], {} if conflict else {1: 0x50000, 16: 0x60000}
                )
                self.assertEqual(cache.fls_callbacks_complete[False], not conflict)
                self.assertEqual(cache._stats["fls_callback_chunk_conflicts"], 2 if conflict else 0)
                self.assertEqual(
                    read.call_args_list,
                    []
                    if conflict
                    else [call(cache.layer, 0x30000, 392), call(cache.layer, second, 32)],
                )

    def test_fls_duplicate_callback_chunks(self):
        import struct
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        cache.vads_complete = False
        chunks = [0x30000, 0x30000] + [0] * 6

        with patch.object(
            core,
            "read_unpadded",
            side_effect=[
                struct.pack("<I", 16),
                struct.pack("<8Q", *chunks),
            ],
        ) as read:
            self.assertIsNone(
                cache._validate_fls_layout(
                    0x13000,
                    0x12000,
                    0x11000,
                    (0x10000, 0x20000, "ntdll.dll"),
                    False,
                )
            )
            self.assertEqual(read.call_count, 2)

    def test_fls_callback_chunk_zero_boundary(self):
        import struct
        from unittest.mock import patch

        for is32 in (False, True):
            width = 4 if is32 else 8
            fmt = "I" if is32 else "Q"
            maximum = 0xFFFFFFFF if is32 else core.USER_MAX_64
            need = width + 4 * width
            boundary = maximum + 1 - need

            for overflow in (False, True):
                with self.subTest(is32=is32, overflow=overflow):
                    cache = FlsContextTests().cache()
                    cache.vads_complete = False
                    chunk = boundary + (width if overflow else 0)
                    chunks = [chunk] + [0] * 7

                    with patch.object(
                        core,
                        "read_unpadded",
                        side_effect=[
                            struct.pack("<I", 1),
                            struct.pack("<" + fmt * 8, *chunks),
                            bytes(4),
                            bytes(need),
                        ],
                    ) as read:
                        result = cache._validate_fls_layout(
                            0x13000,
                            0x12000,
                            0x11000,
                            (0x10000, 0x20000, "ntdll.dll"),
                            is32,
                        )

                    if overflow:
                        self.assertIsNone(result)
                        self.assertEqual(read.call_count, 3)
                    else:
                        self.assertEqual(result, (1, chunks))
                        self.assertEqual(read.call_count, 4)
                        read.assert_called_with(cache.layer, chunk, need)

    def test_truncated_ring_head(self):
        from unittest.mock import patch

        with patch.object(core, "read_unpadded", return_value=bytes(15)) as read:
            self.assertEqual(core._walk_fls_ring(object(), 0x10000, False), ([], False))
            self.assertEqual(read.call_count, 1)

    def test_misaligned_ring_link(self):
        import struct
        from unittest.mock import patch

        with patch.object(
            core, "read_unpadded", return_value=struct.pack("<QQ", 0x11001, 0x11001)
        ) as read:
            self.assertEqual(core._walk_fls_ring(object(), 0x10000, False), ([], False))
            self.assertEqual(read.call_count, 1)

    def test_seed_short_read(self):
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        with (
            patch.object(cache, "_is_ntdll_module", return_value=None),
            patch.object(core, "read_unpadded", return_value=bytes(7)) as read,
        ):
            self.assertFalse(cache.ensure_rtlp_fls_from_seed(0x30000, False))
            self.assertEqual(read.call_count, 1)

    def test_layout_truncated_chunk_table(self):
        import struct
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        with patch.object(
            core, "read_unpadded", side_effect=[struct.pack("<I", 1), bytes(63)]
        ) as read:
            self.assertIsNone(
                cache._validate_fls_layout(
                    0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), False
                )
            )
            self.assertEqual(read.call_count, 2)

    def test_layout_sparse_chunk_table(self):
        import struct
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        table = struct.pack("<8Q", 0, 0x30000, 0, 0, 0, 0, 0, 0)
        with patch.object(
            core, "read_unpadded", side_effect=[struct.pack("<I", 16), table]
        ) as read:
            self.assertIsNone(
                cache._validate_fls_layout(
                    0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), False
                )
            )
            self.assertEqual(read.call_count, 2)


class ExceptionIsolationTests(unittest.TestCase):
    def test_fiber_process_failure_continues(self):
        from unittest.mock import call, patch

        fixture = ScannerOrchestrationTests()
        s = fixture.scanner()
        a, b = fixture.process(7), fixture.process(8)
        s._processes.return_value = [a, b]
        marker = object()
        s._scan_process.side_effect = [RuntimeError("bad process"), [marker]]
        with patch.object(
            core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
        ):
            rows = list(core.FiberScanner._scan(s))
        self.assertEqual(rows, [s._gap.return_value, marker])
        self.assertEqual(s.eng.drop_cache.call_args_list, [call(a), call(b)])
        self.assertEqual(s.stats["processes_total"], 2)

    def test_fiber_enumerator_failure_after_process(self):
        from unittest.mock import patch

        fixture = ScannerOrchestrationTests()
        s, p = fixture.scanner(), fixture.process()

        def processes():
            yield p
            raise RuntimeError("enumeration interrupted")

        s._processes.return_value = processes()
        with patch.object(
            core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
        ):
            rows = list(core.FiberScanner._scan(s))
        self.assertEqual(rows, [s._error_row.return_value])
        self.assertEqual(s._note_error.call_args.args[0], "scan_errors")
        s.eng.drop_cache.assert_called_once_with(p)

    def test_fls_cache_failure_continues(self):
        from unittest.mock import call

        fixture = FlsScannerIntegrationTests()
        s = fixture.scanner({"all": True})
        a, b = fixture.process(7), fixture.process(8)
        cache = SimpleNamespace(
            fls_callbacks={},
            fls_callbacks_complete={False: True},
            fls_mechanism={False: "legacy"},
            fls_context_addrs={},
        )
        s.eng.get_cache.side_effect = [RuntimeError("bad cache"), cache]
        rows = fixture.scan(s, [a, b])
        self.assertEqual([(r.pid, r.verdict) for r in rows], [(7, "COVERAGE_GAP"), (8, "INFO")])
        self.assertEqual(rows[0].analysis_status, "unavailable")
        self.assertEqual(s.eng.drop_cache.call_args_list, [call(a), call(b)])
        self.assertEqual(s.stats["process_errors"], 1)

    def test_fls_enumerator_failure_after_process(self):
        fixture = FlsScannerIntegrationTests()
        s, p = fixture.scanner(), fixture.process()
        s.eng.get_cache.return_value = SimpleNamespace(
            fls_callbacks={}, fls_callbacks_complete={}, fls_mechanism={}, fls_context_addrs={}
        )

        def processes():
            yield p
            raise RuntimeError("enumeration interrupted")

        rows = fixture.scan(s, processes())
        self.assertEqual([r.verdict for r in rows], ["COVERAGE_GAP", "ERROR"])
        self.assertIn("scan_errors", s.coverage_reasons)
        s.eng.drop_cache.assert_called_once_with(p)

    def test_fls_generator_close_releases_cache(self):
        from unittest.mock import patch

        fixture = FlsScannerIntegrationTests()
        s, p = fixture.scanner(), fixture.process()
        s.eng.get_cache.return_value = SimpleNamespace(
            fls_callbacks={}, fls_callbacks_complete={}, fls_mechanism={}, fls_context_addrs={}
        )
        with (
            patch.object(
                core, "check_build", return_value=(core.SupportLevel.TARGETED, 19041, "ok")
            ),
            patch.object(core.pslist.PsList, "list_processes", return_value=[p]),
        ):
            gen = s.scan()
            self.assertEqual(next(gen).verdict, "COVERAGE_GAP")
            gen.close()
        s.eng.drop_cache.assert_called_once_with(p)
        self.assertNotIn("scan_errors", s.coverage_reasons)


class RobustnessBoundaryTests(unittest.TestCase):
    def test_metadata_depth_limit(self):
        value = []
        value.append(value)
        result = core._bounded_json(value)
        for _ in range(11):
            self.assertEqual(len(result), 1)
            result = result[0]
        self.assertEqual(result, "<depth limit>")

    def test_metadata_string_and_key_limits(self):
        key = "k" * 129
        value = "v" * 2049
        self.assertEqual(
            core._bounded_json({key: value}), {key[:128]: value[:2048] + "<truncated>"}
        )
        self.assertEqual(core._bounded_json("v" * 2048), "v" * 2048)

    def test_metadata_unknown_object(self):
        class Label:
            def __str__(self):
                return "x" * 2050

        self.assertEqual(core._bounded_json(Label()), "x" * 2048)

    def test_diagnostic_capacity(self):
        messages = []
        for i in range(core._MAX_DIAGNOSTICS):
            core._append_diagnostic(messages, str(i))
        core._append_diagnostic(messages, "0")
        self.assertEqual(messages[-1], str(core._MAX_DIAGNOSTICS - 1))
        core._append_diagnostic(messages, "overflow")
        self.assertEqual(len(messages), core._MAX_DIAGNOSTICS)
        self.assertEqual(messages[-1], core._DIAGNOSTICS_TRUNCATED)

    def test_diagnostic_length_and_deduplication(self):
        messages = []
        long = "x" * (core._MAX_DIAGNOSTIC_CHARS + 1)
        core._append_diagnostic(messages, long)
        core._append_diagnostic(messages, long + "y")
        self.assertEqual(len(messages), 1)
        self.assertEqual(len(messages[0]), core._MAX_DIAGNOSTIC_CHARS)
        self.assertTrue(messages[0].endswith("<truncated>"))


class FinalGapTests(unittest.TestCase):
    def test_wiped_header_positive_and_negative(self):
        code = (bytes(range(64)) * 64)[:-4] + b"\x48\x83\xec\x28"
        zero = bytes(4096)
        partial = bytes(1024) + b"A" * 3072
        for header in (zero, partial):
            result = core.is_wiped_header(header, b"", code)
            self.assertTrue(result[0])
            self.assertEqual(result[3:], (2, True))
        for header in (b"", bytes(4095), b"MZ" + bytes(4094), b"A" * 4096):
            self.assertFalse(core.is_wiped_header(header, code, code)[0])
        self.assertFalse(core.is_wiped_header(zero, bytes(4096), bytes(range(256)) * 16)[0])

    def test_pre_bytes_partial_and_unmapped(self):
        from unittest.mock import patch

        for va, reads, expected in (
            (0x10003, [b"", b"abc"], bytes(4) + b"abc"),
            (0x10003, [b"", b"ab"], b""),
            (0x10000, [b""], b""),
            (0x10007, [b"abcdefg"], b"abcdefg"),
        ):
            with patch.object(core, "read_unpadded", side_effect=reads):
                self.assertEqual(core.pre_bytes(None, va), expected)

    def test_pe_scanning_and_split_candidates(self):
        header = bytes(PEValidationTests.header())
        data = b"MZbad" + header
        self.assertEqual(list(core.scan_for_pe_headers(data, 0x10000)), [(5, 0x10005, True)])
        for size in (2, 64, 152, 248):
            self.assertEqual(
                list(core._split_pe_candidates(header[:size], 0x10000, 0, b"")), [0x10000]
            )
        self.assertEqual(list(core._split_pe_candidates(b"Z", 0x10000, 0x10000, b"M")), [0xFFFF])
        self.assertEqual(list(core._split_pe_candidates(header, 0x10000, 0, b"")), [])
        bad = bytearray(header)
        bad[0x80:0x84] = b"BAD!"
        self.assertEqual(list(core._split_pe_candidates(bytes(bad), 0x10000, 0, b"")), [])
        bad[0x3C:0x40] = bytes(4)
        self.assertEqual(list(core._split_pe_candidates(bytes(bad), 0x10000, 0, b"")), [])

    def test_ntdll_architecture_filter(self):
        for wow, is32, mod, accepted in (
            (False, False, None, False),
            (False, False, (0x10000, 0x20000, "other.dll"), False),
            (False, True, (0x100000000, 0x100010000, "ntdll.dll"), False),
            (True, False, (0x10000, 0x20000, "ntdll.dll"), False),
            (True, False, (0x100000000, 0x100010000, r"c:\windows\syswow64\ntdll.dll"), False),
            (True, True, (0x10000, 0x20000, r"c:\windows\system32\ntdll.dll"), False),
            (True, True, (0x10000, 0x20000, r"c:\windows\syswow64\ntdll.dll"), True),
            (False, False, (0x10000, 0x20000, "ntdll.dll"), True),
        ):
            cache = SimpleNamespace(is_wow64=wow, find_module=lambda _, mod=mod: mod)
            self.assertEqual(
                core.ProcessCache._is_ntdll_module(cache, 0x10000, is32), mod if accepted else None
            )

    def test_user_boundary_fallbacks(self):
        from unittest.mock import Mock

        for is32, values, expected, reason in (
            (True, [0x7FFFFFFF], 0x7FFFFFFF, None),
            (True, [0, 0x80000000], 0x7FFFFFFF, None),
            (
                True,
                [RuntimeError(), RuntimeError()],
                0x7FFEFFFF,
                "native_x86_user_boundary_conservative",
            ),
            (True, [0, 1], 0x7FFEFFFF, "native_x86_user_boundary_conservative"),
            (False, [RuntimeError()], core.OFFSETS_X64.user_max, "native_user_boundary_fallback"),
        ):
            scanner = SimpleNamespace(_os32=is32, _problem=Mock())
            kernel = SimpleNamespace(object_from_symbol=Mock(side_effect=values))
            self.assertEqual(core.FiberScanner._user_boundary(scanner, kernel), expected)
            if reason:
                scanner._problem.assert_called_once_with(reason)
            else:
                scanner._problem.assert_not_called()


class VadImageLayoutTests(unittest.TestCase):
    def classify(self, vad):
        from collections import Counter

        from fibers.core import ProcessCache

        stats = Counter()
        result = ProcessCache._is_image(vad, None, stats)
        return result, stats

    def make_flags(self, value):
        from types import SimpleNamespace as NS

        return NS(VadFlags=NS(VadType=value))

    def test_direct_image(self):
        from types import SimpleNamespace as NS

        result, _ = self.classify(NS(u=self.make_flags(2)))
        self.assertIs(result, True)

    def test_direct_non_image(self):
        from types import SimpleNamespace as NS

        result, _ = self.classify(NS(u=self.make_flags(0)))
        self.assertIs(result, False)

    def test_nested_image(self):
        from types import SimpleNamespace as NS

        vad = NS(Core=NS(u=self.make_flags(2)))
        result, _ = self.classify(vad)
        self.assertIs(result, True)

    def test_nested_non_image(self):
        from types import SimpleNamespace as NS

        vad = NS(Core=NS(u=self.make_flags(1)))
        result, _ = self.classify(vad)
        self.assertIs(result, False)

    def test_invalid_type(self):
        from types import SimpleNamespace as NS

        result, stats = self.classify(NS(u=self.make_flags(8)))
        self.assertIsNone(result)
        self.assertEqual(stats["image_type_unavailable"], 1)

    def test_missing_fields(self):
        from types import SimpleNamespace as NS

        result, stats = self.classify(NS())
        self.assertIsNone(result)
        self.assertEqual(stats["image_type_unavailable"], 1)

    def test_control_area_image(self):
        from types import SimpleNamespace as NS

        vad = NS(Subsection=NS(ControlArea=NS(u=NS(Flags=NS(Image=1)))))
        result, _ = self.classify(vad)
        self.assertIs(result, True)

    def test_control_area_non_image(self):
        from types import SimpleNamespace as NS

        vad = NS(Subsection=NS(ControlArea=NS(u=NS(Flags=NS(Image=0)))))
        result, _ = self.classify(vad)
        self.assertIs(result, False)


class ThreadTerminationTests(unittest.TestCase):
    def test_observed_nonterminated_threads(self):
        for flags in (0x5402, 0x5502):
            with self.subTest(flags=flags):
                thread = SimpleNamespace(
                    CrossThreadFlags=flags,
                    ExitTime=SimpleNamespace(QuadPart=-0x217314BCEAB8),
                    Tcb=SimpleNamespace(State=5, Teb=0x38A000),
                )
                self.assertFalse(core._thread_terminated(thread))

    def test_observed_terminated_threads(self):
        for flags in (0x5403, 0x5503):
            with self.subTest(flags=flags):
                thread = SimpleNamespace(
                    CrossThreadFlags=flags,
                    ExitTime=SimpleNamespace(QuadPart=0x1D89AFD1161EF66),
                    Tcb=SimpleNamespace(State=4, Teb=0),
                )
                self.assertTrue(core._thread_terminated(thread))

    def test_second_bit_alone_is_not_termination(self):
        self.assertFalse(core._thread_terminated(SimpleNamespace(CrossThreadFlags=2)))

    def test_missing_flags_preserve_evidence(self):
        thread = SimpleNamespace(ExitTime=SimpleNamespace(QuadPart=123))
        self.assertFalse(core._thread_terminated(thread))

    def test_invalid_flags_preserve_evidence(self):
        for flags in (None, "invalid", -1):
            with self.subTest(flags=flags):
                self.assertFalse(core._thread_terminated(SimpleNamespace(CrossThreadFlags=flags)))

    def test_zero_flags(self):
        self.assertFalse(core._thread_terminated(SimpleNamespace(CrossThreadFlags=0)))

    def test_termination_without_timestamp(self):
        self.assertTrue(core._thread_terminated(SimpleNamespace(CrossThreadFlags=1)))


class Build22000FlsTests(unittest.TestCase):
    def test_callback_stride_and_boundary(self):
        import struct
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        cache.build_number = 22000
        cache.vads_complete = False
        chunks = [0x30000, 0x40000] + [0] * 6
        first = bytearray(8 + 16 * 24)
        struct.pack_into("<I", first, 0, 3)
        for j, value in ((0, 0xFFFFFFFFFFFFFFFF), (1, 0x50000), (15, 0x60000)):
            struct.pack_into("<Q", first, 16 + j * 24, value)
        second = bytearray(8 + 32 * 24)
        struct.pack_into("<I", second, 0, 1)
        struct.pack_into("<Q", second, 16, 0x70000)
        struct.pack_into("<Q", second, 40, 0x80000)
        memory = {
            0x11000: struct.pack("<I", 16),
            0x12000: struct.pack("<8Q", *chunks),
            0x30000: first,
            0x40000: second,
        }
        with patch.object(
            core,
            "read_unpadded",
            side_effect=lambda layer, addr, size: bytes(memory.get(addr, b"")[:size]),
        ) as read:
            self.assertEqual(
                cache._validate_fls_layout(
                    0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), False
                ),
                (16, chunks),
            )
            with (
                patch.object(
                    cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")
                ),
                patch.object(cache, "pe_section", return_value=None),
                patch.object(cache, "_validate_fls_layout", return_value=(16, chunks)),
                patch.object(core, "_walk_fls_ring", return_value=([], True)),
            ):
                self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))
            read.assert_any_call(cache.layer, 0x40000, 32)
        self.assertEqual(cache.fls_callbacks[False], {1: 0x50000, 15: 0x60000, 16: 0x70000})
        self.assertTrue(cache.fls_callbacks_complete[False])

    def test_slot_boundary_and_scalar_value(self):
        import struct
        from unittest.mock import patch

        cache = FlsSlotTests().cache(22000)
        cache.fls_mechanism[False] = "rtlp_fls_context"
        cache.fls_high_index[False] = 1
        table = struct.pack("<8Q", 0x20000, 0x30000, *([0] * 6))
        with patch.object(
            core, "read_unpadded", side_effect=[table, struct.pack("<3Q", 0, 0x40000, 7)]
        ) as read:
            self.assertEqual(
                cache.read_fls_slots(0x10000, False, core.USER_MAX_64), ([1], [], True)
            )
            read.assert_called_with(cache.layer, 0x20000, 24)
            self.assertEqual(read.call_count, 2)


class Level2ProductionFailureTests(unittest.TestCase):
    def seed_cache(self):
        cache = core.ProcessCache.__new__(core.ProcessCache)
        cache._kernel_symtab = "kernel"
        cache._stats = collections.Counter()
        cache._os32 = False
        cache._raw_allowed = False
        cache.layer = SimpleNamespace(name="process")
        for name in (
            "fls_seeds_found",
            "fls_live_user_threads",
            "fls_teb_unreadable",
            "fls_seed_incomplete",
        ):
            setattr(cache, name, {})
        return cache

    def seed_process(self, reader, count=5):
        threads = [
            SimpleNamespace(CrossThreadFlags=0, Tcb=SimpleNamespace(Teb=0x10000 + i * 0x1000))
            for i in range(count)
        ]
        return SimpleNamespace(
            _context=SimpleNamespace(object=reader),
            ThreadListHead=SimpleNamespace(to_list=lambda *a: threads),
        )

    def test_unreadable_tebs_consume_budget(self):
        from unittest.mock import Mock, patch

        reader = Mock(side_effect=ValueError("unreadable TEB"))
        cache = self.seed_cache()
        with patch.object(core, "_MAX_FLS_SEED_THREADS", 2):
            self.assertEqual(cache._seed_fls_data_ptrs(self.seed_process(reader), False), [])
        self.assertEqual(reader.call_count, 2)
        self.assertEqual(cache.fls_teb_unreadable[False], 2)
        self.assertTrue(cache.fls_seed_incomplete[False])

    def test_single_unreadable_teb_marks_incomplete(self):
        from unittest.mock import Mock

        cache = self.seed_cache()
        reader = Mock(side_effect=ValueError("unreadable TEB"))
        self.assertEqual(cache._seed_fls_data_ptrs(self.seed_process(reader, 1), False), [])
        self.assertTrue(cache.fls_seed_incomplete[False])

    def test_readable_seed_deduplication(self):
        cache = self.seed_cache()
        proc = self.seed_process(lambda *args, **kw: SimpleNamespace(FlsData=0x20000))
        self.assertEqual(cache._seed_fls_data_ptrs(proc, False), [0x20000])
        self.assertFalse(cache.fls_seed_incomplete[False])
        self.assertEqual(cache.fls_seeds_found[False], 1)

    def test_yara_normalization_and_truncation(self):
        scanner = YaraCoverageTests().scanner()
        scanner.available = True
        scanner._backend = "yara"
        scanner.max_instances = 1
        match = SimpleNamespace(
            rule="test",
            meta={"confidence": "high"},
            tags=[],
            strings=[(0, "$a", b"a"), (1, "$b", b"b")],
        )
        scanner._compiled = SimpleNamespace(match=lambda **kw: [match])
        hits = scanner.scan(b"ab")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].instance_offsets, [0])
        self.assertTrue(hits[0].truncated)
        self.assertEqual(scanner.metadata["bytes_reporting_truncated"], 2)
        self.assertEqual(scanner.metadata["bytes_scanned"], 2)

    def test_yara_invalid_offset_fails_closed(self):
        scanner = YaraCoverageTests().scanner()
        scanner.available = True
        scanner._backend = "yara_x"
        pattern = SimpleNamespace(identifier="$a", matches=[SimpleNamespace(offset=2, length=1)])
        match = SimpleNamespace(identifier="test", patterns=[pattern], tags=[])
        scanner._scanner = SimpleNamespace(
            scan=lambda data: SimpleNamespace(matching_rules=[match])
        )
        self.assertEqual(scanner.scan(b"ab"), [])
        self.assertEqual(scanner.metadata["bytes_failed"], 2)
        self.assertEqual(scanner.metadata["bytes_scanned"], 0)
        self.assertEqual(scanner.failure_count, 1)


class Level2TargetResolutionTests(unittest.TestCase):
    def fixture(self):
        from unittest.mock import Mock

        return SimpleNamespace(
            _unbacked_exec=Mock(return_value=False),
            _vad_exec_pte_state=Mock(return_value=(False, "unknown")),
            _scan_stack=Mock(),
            _describe=Mock(return_value=(False, "mapped")),
        )

    def test_missing_live_ip_never_uses_saved_ip(self):
        e = self.fixture()
        r = core.FiberResult(is_active=True, saved_ip=0x20000)
        core.HeuristicEngine._resolve(e, r, None, None)
        self.assertEqual((r.entry_ip, r.target_addr, r.context_source), (0, 0, "unavailable"))
        e._unbacked_exec.assert_not_called()
        self.assertEqual(r.analysis_status, "partial")

    def test_dormant_saved_ip(self):
        e = self.fixture()
        r = core.FiberResult(is_active=False, saved_ip=0x20000, live_ip=0x30000)
        core.HeuristicEngine._resolve(e, r, None, None)
        self.assertEqual((r.target_addr, r.target_source), (0x20000, "saved_ip"))

    def test_fallback_rejects_out_of_range_candidates(self):
        e = self.fixture()
        r = core.FiberResult(
            is_32bit=True,
            user_address_max=0x7FFFFFFF,
            unbacked_ret_addrs=[0, 0x80000000, 0x20000],
            fls_exec_callbacks=[0x30000],
        )
        core.HeuristicEngine._resolve(e, r, None, None)
        self.assertEqual((r.target_addr, r.target_source), (0x20000, "stack_ret"))
        self.assertEqual(r.analysis_status, "partial")

    def test_all_fallback_families(self):
        families = (
            ("unbacked_ret_addrs", "stack_ret"),
            ("perm_flip_sleep_addrs", "sleep_mask_perm_flip"),
            ("noaccess_sleep_addrs", "sleep_mask_noaccess"),
            ("unbacked_rw_ret_addrs", "stack_rw_candidate"),
            ("fls_exec_callbacks", "fls_callback"),
            ("fls_exec_slot_pointers", "fls_slot"),
            ("unbacked_rw_low_ent_ret_addrs", "stack_rw_low_entropy"),
            ("perm_flip_stack_ptrs", "sleep_mask_perm_flip_ptr"),
            ("noaccess_stack_ptrs", "sleep_mask_noaccess_ptr"),
            ("unbacked_stack_ptrs", "stack_ptr"),
        )
        for field, source in families:
            with self.subTest(source=source):
                r = core.FiberResult(**{field: [0x20000]})
                core.HeuristicEngine._resolve(self.fixture(), r, None, None)
                self.assertEqual((r.target_addr, r.target_source), (0x20000, source))

    def test_direct_permission_flip_preserves_entry(self):
        for state, field in (("nx", "perm_flip_sleep_addrs"), ("noaccess", "noaccess_sleep_addrs")):
            with self.subTest(state=state):
                e = self.fixture()
                e._vad_exec_pte_state.return_value = (True, state)
                r = core.FiberResult(live_ip=0x20000, unbacked_ret_addrs=[0x30000])
                core.HeuristicEngine._resolve(e, r, None, None)
                self.assertEqual(r.target_addr, 0x20000)
                self.assertEqual(getattr(r, field), [0x20000])

    def test_missing_target_vad_is_not_unmapped(self):
        e = self.fixture()
        r = core.FiberResult(stack_limit=0x20000)
        with patch.object(
            core.Protection, "observe", return_value=core.Protection(None, "unknown", "unknown")
        ) as observe:
            core.HeuristicEngine._vad(e, r, None)
        self.assertEqual(r.exec_vad_desc, "TARGET_UNAVAILABLE")
        self.assertFalse(r.exec_vad_suspicious)
        observe.assert_called_once_with(None, r.effective_stack_limit)


class Level2ScannerIntegrityTests(unittest.TestCase):
    def test_pid_validation_before_deduplication(self):
        for values in ([1, True], [0, False], [1, 1.0], [-1], ["7"], [[]]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                core._validated_pids(values)
        self.assertEqual(core._validated_pids([0, 7, 7]), {0, 7})
        self.assertEqual(core._validated_pids(None), set())

    def scanner(self):
        from collections import Counter

        return core.FiberScanner(None, {}, "nt", SimpleNamespace(stats=Counter()))

    def test_kernel_width_validation(self):
        scanner = self.scanner()
        kernel = SimpleNamespace(layer_name="k", get_type=lambda _: SimpleNamespace(size=4))
        scanner.ctx = SimpleNamespace(layers={"k": SimpleNamespace(bits_per_register=64)})
        self.assertFalse(scanner._kernel_is_32bit(kernel))
        scanner.ctx.layers["k"].bits_per_register = 32
        self.assertTrue(scanner._kernel_is_32bit(kernel))
        scanner.ctx.layers["k"].bits_per_register = None
        self.assertTrue(scanner._kernel_is_32bit(kernel))
        kernel.get_type = lambda _: SimpleNamespace(size=3)
        with self.assertRaises(ValueError):
            scanner._kernel_is_32bit(kernel)

    def test_boundary_fallbacks_are_reported(self):
        from unittest.mock import Mock

        scanner = self.scanner()
        kernel = SimpleNamespace(object_from_symbol=Mock(return_value=0))
        self.assertEqual(scanner._user_boundary(kernel), core.OFFSETS_X64.user_max)
        self.assertIn("native_user_boundary_fallback", scanner.coverage_reasons)
        scanner._os32 = True
        kernel.object_from_symbol.side_effect = [RuntimeError("missing"), 0x80000000]
        self.assertEqual(scanner._user_boundary(kernel), 0x7FFFFFFF)
        kernel.object_from_symbol.side_effect = RuntimeError("missing")
        self.assertEqual(scanner._user_boundary(kernel), 0x7FFEFFFF)
        self.assertIn("native_x86_user_boundary_conservative", scanner.coverage_reasons)
        kernel.object_from_symbol.side_effect = None
        kernel.object_from_symbol.return_value = 0x7FFFFFFF
        self.assertEqual(scanner._user_boundary(kernel), 0x7FFFFFFF)

    def test_summary_and_gap_manifest_failure(self):
        from unittest.mock import Mock

        scanner = self.scanner()
        self.assertEqual(scanner._summary_row().analysis_status, "complete")
        scanner.dumper = Mock()
        scanner.dumper.record.return_value = False
        row = scanner._gap(7, "sample", 8, core.ReadStatus.TEB_UNREADABLE, 0x10000)
        self.assertEqual((row.teb_addr, row.fiber_addr), (0x10000, 0))
        self.assertTrue(row.coverage_gap)
        self.assertEqual(scanner._error_row("failure").analysis_status, "unavailable")
        self.assertEqual(scanner.stats["manifest_record_failed"], 2)
        summary = scanner._summary_row()
        self.assertEqual(summary.analysis_status, "partial")
        self.assertTrue(any("manifest_record_failed" in flag for flag in summary.flags))


class Level2WowOffsetTests(unittest.TestCase):
    def test_signed_offset_bounds(self):
        for value, expected in (
            (0, 0),
            (0x7FFFFFFF, 0x7FFFFFFF),
            (0x80000000, -0x80000000),
            (0xFFFFFFFF, -1),
            (-0x80000000, -0x80000000),
        ):
            self.assertEqual(core._signed_wow_teb_offset(value), expected)
        for value in (-0x80000001, 0x100000000, 0x100002000):
            with self.assertRaises(ValueError):
                core._signed_wow_teb_offset(value)

    def test_seed_rejects_oversized_offset_and_continues(self):
        from unittest.mock import Mock, patch

        fixture = Level2ProductionFailureTests()
        cache = fixture.seed_cache()
        reader = Mock(
            side_effect=[
                SimpleNamespace(WowTebOffset=0x100002000),
                SimpleNamespace(WowTebOffset=0x2000),
                SimpleNamespace(FlsData=0x30000),
            ]
        )
        with patch.object(core, "read_unpadded", return_value=core.struct.pack("<I", 0x13000)):
            self.assertEqual(
                cache._seed_fls_data_ptrs(fixture.seed_process(reader, 2), True), [0x30000]
            )
        self.assertEqual(cache.fls_teb_unreadable[True], 1)
        self.assertTrue(cache.fls_seed_incomplete[True])

    def test_scanner_rejects_oversized_offset(self):
        from unittest.mock import Mock

        scanner = ScannerOrchestrationTests().scanner()
        scanner._teb_object = Mock(return_value=SimpleNamespace(WowTebOffset=0x100002000))
        scanner._unpack = Mock(return_value=0x22000)
        with self.assertRaises(ValueError):
            core.FiberScanner._wow_teb(scanner, None, 0x20000)
        scanner._unpack.assert_not_called()


class Level2BoundaryRecoveryTests(unittest.TestCase):
    def region(self, budget, recovered):
        from unittest.mock import patch

        header = bytes(PEValidationTests.header())
        v = core.VadRec(0x10000, 0x13FFF, "PAGE_READWRITE", True, None, False)
        cache = SimpleNamespace(find_vad=lambda _: v)
        engine = SimpleNamespace(
            stats=core.collections.Counter(),
            yara_scanner=SimpleNamespace(failure_count=0, metadata={}),
        )
        result = core.FiberResult(target_addr=0x10000, yara_available=False)
        with (
            patch.object(core, "MAX_PE_REREAD_BYTES", budget),
            patch.object(core, "iter_mapped_runs", return_value=[(0x10000, header[:32])]),
            patch.object(core, "read_unpadded", return_value=recovered) as read,
        ):
            core.HeuristicEngine._region(engine, result, cache, None)
        return result, engine.stats, read

    def test_budget_truncation_reported(self):
        header = bytes(PEValidationTests.header())
        result, stats, read = self.region(32, header[:32])
        read.assert_called_once_with(None, 0x10000, 32)
        self.assertFalse(result.embedded_pe)
        self.assertEqual(stats["pe_header_reread_bytes_requested"], 32)
        self.assertTrue(
            any("bounded contiguous validation incomplete" in n for n in result.analysis_notes)
        )

    def test_short_reread_reported(self):
        result, stats, _ = self.region(core.MAX_PE_HEADER_BYTES, b"MZ")
        self.assertFalse(result.embedded_pe)
        self.assertEqual(stats["pe_header_reread_bytes"], 2)
        self.assertTrue(
            any("bounded contiguous validation incomplete" in n for n in result.analysis_notes)
        )

    def test_valid_boundary_header(self):
        header = bytes(PEValidationTests.header())
        result, _, _ = self.region(core.MAX_PE_HEADER_BYTES, header)
        self.assertTrue(result.embedded_pe)
        self.assertEqual([hit.va for hit in result.pe_hits], [0x10000])

    def test_exhausted_budget(self):
        result, _, read = self.region(0, b"")
        read.assert_not_called()
        self.assertTrue(any("reread/hit budget" in n for n in result.analysis_notes))


class LegacyFlsRingTests(unittest.TestCase):
    def test_ring_variants(self):
        import struct
        from unittest.mock import patch

        for is32 in (False, True):
            for variant in (
                "valid",
                "empty",
                "missing",
                "backlink",
                "unreadable",
                "cycle",
                "exception",
            ):
                with self.subTest(is32=is32, variant=variant):
                    cache = FlsCallbackTests().cache()
                    cache.build_number = 17763
                    cache.layer = SimpleNamespace(bits_per_register=32 if is32 else 64)
                    head, node, table = 0x10100, 0x20000, 0x30000
                    fmt = "I" if is32 else "Q"
                    peb = SimpleNamespace(
                        vol=SimpleNamespace(offset=0x10000), FlsCallback=table, FlsHighIndex=1
                    )
                    if variant != "missing":
                        peb.FlsListHead = SimpleNamespace(vol=SimpleNamespace(offset=head))

                    def pair(a, b, fmt=fmt):
                        return struct.pack("<" + fmt * 2, a, b)

                    blobs = {
                        head: pair(head, head) if variant == "empty" else pair(node, node),
                        node: pair(
                            node if variant == "cycle" else head,
                            0 if variant == "backlink" else head,
                        ),
                        table: (
                            struct.pack("<4Q", 0, 0, 0x40000, 0)
                            if not is32
                            else struct.pack(
                                "<" + fmt * core.MAX_FLS_SLOTS,
                                0,
                                0x40000,
                                *([0] * (core.MAX_FLS_SLOTS - 2)),
                            )
                        ),
                    }

                    def read(
                        layer, address, size, head=head, variant=variant, node=node, blobs=blobs
                    ):
                        if address == head and variant == "exception":
                            raise RuntimeError("ring read failed")
                        if address == node and variant == "unreadable":
                            return b""
                        return blobs[address][:size]

                    with patch.object(core, "read_unpadded", side_effect=read):
                        cache._load_fls_callbacks(SimpleNamespace(get_peb=lambda peb=peb: peb))
                    self.assertEqual(cache.fls_callbacks[is32], {1: 0x40000})
                    self.assertEqual(cache.fls_callbacks_complete[is32], not is32)
                    self.assertEqual(cache.fls_ring_complete[is32], variant in ("valid", "empty"))
                    self.assertEqual(
                        cache.fls_ring_nodes[is32], [node] if variant in ("valid", "cycle") else []
                    )

    def test_wow64_independent_rings_and_reset(self):
        import struct
        from unittest.mock import patch

        cache = FlsCallbackTests().cache()
        cache.is_wow64 = True
        cache.build_number = 17763
        native = SimpleNamespace(
            vol=SimpleNamespace(offset=0x10000),
            FlsCallback=0,
            FlsListHead=SimpleNamespace(vol=SimpleNamespace(offset=0x10100)),
        )
        wow = SimpleNamespace(
            vol=SimpleNamespace(offset=0x20000),
            FlsCallback=0,
            FlsListHead=SimpleNamespace(vol=SimpleNamespace(offset=0x20100)),
        )
        proc = SimpleNamespace(get_peb=lambda native=native: native, get_peb32=lambda wow=wow: wow)
        with patch.object(
            core, "read_unpadded", side_effect=[struct.pack("<QQ", 0x10100, 0x10100), b""]
        ):
            cache._load_fls_callbacks(proc)
        self.assertEqual(cache.fls_ring_complete, {False: True, True: False})
        del native.FlsListHead
        with patch.object(core, "read_unpadded", return_value=struct.pack("<II", 0x20100, 0x20100)):
            cache._load_fls_callbacks(proc)
        self.assertEqual(cache.fls_ring_complete, {False: False, True: True})


class LegacyCallback17763Tests(unittest.TestCase):
    def test_observed_callback_table(self):
        import struct
        from unittest.mock import patch

        expected = {
            1: 0x7FFD59BB67D0,
            3: 0x7FFD59B77840,
            4: 0x7FFD5CECA9A0,
            5: 0x7FFD5CFC5210,
            6: 0x7FFD5D5AFA20,
            7: 0x7FFD4B821680,
            8: 0x7FFD3B9F9E40,
        }
        blob = b"".join(struct.pack("<QQ", expected.get(i, 0), 0) for i in range(9))
        for length in (144, 143, 16, 0):
            with self.subTest(length=length):
                cache = FlsCallbackTests().cache()
                cache.build_number = 17763
                cache.layer = SimpleNamespace(bits_per_register=64)
                peb = SimpleNamespace(
                    vol=SimpleNamespace(offset=0x10000), FlsCallback=0x20000, FlsHighIndex=8
                )
                with patch.object(core, "read_unpadded", return_value=blob[:length]) as read:
                    cache._load_fls_callbacks(SimpleNamespace(get_peb=lambda peb=peb: peb))
                read.assert_called_once_with(cache.layer, 0x20000, 144)
                self.assertEqual(
                    cache.fls_callbacks[False],
                    {i: v for i, v in expected.items() if i < length // 16},
                )
                self.assertEqual(cache.fls_callbacks_complete[False], length == 144)
                if length == 144:
                    counts = {1: 3, 3: 34, 4: 34, 5: 17, 6: 2}
                    self.assertEqual(sum(counts.get(i, 0) for i in cache.fls_callbacks[False]), 90)

    def test_invalid_or_missing_high_index(self):
        from unittest.mock import patch

        for high in (-1, 128, None):
            cache = FlsCallbackTests().cache()
            cache.build_number = 17763
            cache.layer = SimpleNamespace(bits_per_register=64)
            peb = SimpleNamespace(vol=SimpleNamespace(offset=0x10000), FlsCallback=0x20000)
            if high is not None:
                peb.FlsHighIndex = high
            with patch.object(core, "read_unpadded") as read:
                cache._load_fls_callbacks(SimpleNamespace(get_peb=lambda peb=peb: peb))
            read.assert_not_called()
            self.assertEqual(cache.fls_callbacks[False], {})
            self.assertFalse(cache.fls_callbacks_complete[False])

    def test_observed_wow64_callback_table(self):
        import struct
        from unittest.mock import patch

        expected = {
            1: 0x75950890,
            3: 0x7591D3A0,
            4: 0x760D77C0,
            5: 0x00B17550,
            6: 0x00B24280,
            7: 0x73A0BD60,
            9: 0x739E1400,
            10: 0x74317C80,
            11: 0x755032F0,
            12: 0x72037BA0,
            13: 0x72044780,
            14: 0x770776C0,
        }
        blob = b"".join(struct.pack("<II", expected.get(i, 0), 0) for i in range(15))
        for length in (120, 119, 8, 0):
            with self.subTest(length=length):
                cache = FlsCallbackTests().cache()
                cache.build_number = 17763
                cache.is_wow64 = True
                native = SimpleNamespace(vol=SimpleNamespace(offset=0x10000), FlsCallback=0)
                wow = SimpleNamespace(
                    vol=SimpleNamespace(offset=0x4F6F000), FlsCallback=0x514E9B0, FlsHighIndex=14
                )
                proc = SimpleNamespace(
                    get_peb=lambda native=native: native, get_peb32=lambda wow=wow: wow
                )
                with patch.object(core, "read_unpadded", return_value=blob[:length]) as read:
                    cache._load_fls_callbacks(proc)
                read.assert_called_once_with(cache.layer, 0x514E9B0, 120)
                self.assertEqual(
                    cache.fls_callbacks[True],
                    {i: v for i, v in expected.items() if i < length // 8},
                )
                self.assertEqual(cache.fls_callbacks_complete[True], length == 120)
                self.assertEqual(cache.fls_high_index[True], 14)
                self.assertEqual(cache.fls_callbacks[False], {})
                self.assertTrue(cache.fls_callbacks_complete[False])

    def test_wow64_invalid_or_missing_high_index(self):
        from unittest.mock import patch

        for high in (-1, 128, None):
            with self.subTest(high=high):
                cache = FlsCallbackTests().cache()
                cache.build_number = 17763
                cache.is_wow64 = True
                native = SimpleNamespace(vol=SimpleNamespace(offset=0x10000), FlsCallback=0)
                wow = SimpleNamespace(vol=SimpleNamespace(offset=0x20000), FlsCallback=0x30000)
                if high is not None:
                    wow.FlsHighIndex = high
                with patch.object(core, "read_unpadded") as read:
                    cache._load_fls_callbacks(
                        SimpleNamespace(
                            get_peb=lambda native=native: native, get_peb32=lambda wow=wow: wow
                        )
                    )
                read.assert_not_called()
                self.assertEqual(cache.fls_callbacks[True], {})
                self.assertFalse(cache.fls_callbacks_complete[True])


# The retained 26300 experiment covers only the first chunk and low indices.
class Build26300FlsTests(unittest.TestCase):
    def test_observed_callbacks_and_slots(self):
        import struct
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        cache.build_number = 26300
        cache.vads_complete = False
        head = 0x7FFC7AE02EF8
        chunk = 0x243148DB360
        callbacks = [
            0xFFFFFFFFFFFFFFFF,
            0x7FFC78763190,
            0xFFFFFFFFFFFFFFFF,
            0x7FFC78728980,
            0x7FF6A0731350,
            0x7FF6A0731371,
            0x7FF6A0731392,
        ]
        blob = bytearray(8 + 7 * 24)
        struct.pack_into("<I", blob, 0, 7)
        for j, value in enumerate(callbacks):
            struct.pack_into("<Q", blob, 16 + j * 24, value)
        memory = {
            head + 16: struct.pack("<I", 6),
            head - 64: struct.pack("<8Q", chunk, *([0] * 7)),
            chunk: blob,
        }
        module = (head - 0x1000, head + 0x1000, "ntdll.dll")
        with (
            patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, addr, size: bytes(memory.get(addr, b"")[:size]),
            ),
            patch.object(cache, "_is_ntdll_module", return_value=module),
            patch.object(cache, "pe_section", return_value=None),
            patch.object(core, "_walk_fls_ring", return_value=([], True)),
        ):
            self.assertTrue(cache._parse_rtlp_fls_context(head, False))
        self.assertEqual(cache.fls_callbacks[False], {j: callbacks[j] for j in (1, 3, 4, 5, 6)})
        self.assertTrue(cache.fls_callbacks_complete[False])
        slots = FlsSlotTests().cache(26300)
        slots.fls_mechanism[False] = "rtlp_fls_context"
        slots.fls_high_index[False] = 6
        counts = [0, 0, 0]
        for i in range(7):
            values = [0, 0, 0, 0, 0, 0, 0, 0]
            if i < 5:
                values[5:7] = [0x7FF6A0737034 + i * 32, 0x7FF6A0737038 + i * 32]
            if i in (0, 4):
                values[7] = 0x7FF6A073703C + i * 32
            with patch.object(
                core,
                "read_unpadded",
                side_effect=[struct.pack("<8Q", 0x30000, *([0] * 7)), struct.pack("<8Q", *values)],
            ):
                indices, _, complete = slots.read_fls_slots(
                    0x10000 + i * 0x1000, False, core.USER_MAX_64
                )
            self.assertTrue(complete)
            for j in indices:
                counts[j - 4] += 1
        self.assertEqual(counts, [5, 5, 2])

    def test_unverified_ranges_rejected(self):
        from unittest.mock import patch

        for high, chunks in ((7, [0x30000] + [0] * 7), (6, [0x30000, 0x40000] + [0] * 6)):
            cache = FlsContextTests().cache()
            cache.build_number = 26300
            with (
                patch.object(
                    cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")
                ),
                patch.object(cache, "pe_section", return_value=None),
                patch.object(cache, "_validate_fls_layout", return_value=(high, chunks)),
            ):
                self.assertFalse(cache._parse_rtlp_fls_context(0x13000, False))


class InitializedContextTests(unittest.TestCase):
    def test_initialized_candidate(self):
        import struct

        off = core.OFFSETS_X64
        raw = bytearray(off.min_read_size)
        for offset, value in (
            (0, 0x90000),
            (0x10, 0x40000),
            (0x18, 0x3F000),
            (0x20, 0x30000),
            (0xC8, 0x3FF00),
            (0xA8, 0x70000),
            (0xB0, 0x80000),
            (0xB8, 0x90000),
        ):
            struct.pack_into("<Q", raw, offset, value)
        struct.pack_into("<I", raw, 0x60, 0x10000B)
        header = core.VadRec(0x20000, 0x2FFFF, "PAGE_READWRITE", True, None, False)
        stack = core.VadRec(0x30000, 0x3FFFF, "PAGE_READWRITE", True, None, False)
        code = core.VadRec(0x60000, 0x8FFFF, "PAGE_EXECUTE_READ", False, None, True)
        cache = SimpleNamespace(
            build_number=26300,
            is_wow64=False,
            find_vad=lambda a: next(
                (v for v in (header, stack, code) if v.start <= a <= v.end), None
            ),
            _is_ntdll_module=lambda a, _: a == 0x60000,
            pe_section=lambda a: (".text", True),
            fiber_fls_offset_override={},
        )
        layer = SimpleNamespace(
            read=lambda a, n, pad=False: (
                struct.pack("<Q", 0x60000)[:n] if a == 0x3FF00 else b"X" * n
            )
        )

        def candidate():
            return core.FiberScanner._candidate(
                None, layer, cache, 0x20000, off, off.user_max, bytes(raw)
            )

        self.assertFalse(core.is_plausible_fiber_blob(raw, off))
        result = candidate()
        self.assertIsNotNone(result)
        self.assertEqual(result.saved_ip, 0)
        self.assertEqual(result.initialized_stack_target, 0x60000)
        cache.build_number = 22000
        self.assertIsNone(candidate())
        cache.build_number = 26300
        cache.is_wow64 = True
        self.assertIsNone(candidate())
        cache.is_wow64 = False
        cache.pe_section = lambda a: (".data", False)
        self.assertIsNone(candidate())
        cache.pe_section = lambda a: (".text", True)
        cache._is_ntdll_module = lambda a, _: False
        self.assertIsNone(candidate())


class A16PermissionEvidenceTests(unittest.TestCase):
    """Initially writable mappings require direct association and positive leaf evidence."""

    @staticmethod
    def cache(protection="PAGE_READWRITE", private=True, image=False, state="exec"):
        vad = core.VadRec(0x20000, 0x20FFF, protection, private, None, image)
        return SimpleNamespace(
            find_vad=lambda _: vad, vads_complete=True, page_pte_state=lambda _: state
        )

    def test_direct_rw_leaf_matrix(self):
        for state in ("exec", "nx", "unknown", "noaccess"):
            for private, image in (
                (True, False),
                (True, None),
                (False, False),
                (False, True),
                (True, True),
            ):
                with self.subTest(state=state, private=private, image=image):
                    c = self.cache(private=private, image=image, state=state)
                    expected = state == "exec" and private and image is not True
                    found, desc = core.HeuristicEngine._describe(c, 0x20000, direct_target=True)
                    self.assertEqual(found, expected)
                    self.assertEqual("PRIVATE_RW_VAD_LEAF_NX_CLEAR" in desc, expected)
                    self.assertEqual(
                        core.HeuristicEngine._vad_exec_pte_state(c, 0x20000),
                        (True, "exec") if expected else (False, "unknown"),
                    )
                    self.assertFalse(core.HeuristicEngine._unbacked_exec(c, 0x20000))

    def test_direct_rw_leaf_score(self):
        for state, expected in (("exec", 20), ("nx", 0), ("unknown", 0)):
            with self.subTest(state=state):
                c = self.cache(state=state)
                r = core.FiberResult(
                    is_active=False,
                    target_source="saved_ip",
                    target_addr=0x20000,
                    analysis_status="complete",
                    discovery_confidence="high",
                )
                e = SimpleNamespace(_describe=core.HeuristicEngine._describe)
                core.HeuristicEngine._vad(e, r, c)
                core.HeuristicEngine._score(None, r)
                self.assertEqual(r.score, expected)
                self.assertEqual("PRIVATE_RW_VAD_LEAF_NX_CLEAR" in r.flags, bool(expected))
                if expected:
                    self.assertEqual(r.verdict, "REVIEW")
                if state == "unknown":
                    self.assertEqual(r.analysis_status, "partial")

    def test_unrelated_rw_leaf_does_not_score(self):
        c = self.cache()
        r = core.FiberResult(
            target_addr=0x20000,
            target_source="stack_ptr",
            analysis_status="complete",
            discovery_confidence="high",
        )
        e = SimpleNamespace(_describe=core.HeuristicEngine._describe)
        core.HeuristicEngine._vad(e, r, c)
        self.assertFalse(r.exec_vad_suspicious)
        self.assertFalse(r.stack_vad_suspicious)
        core.HeuristicEngine._score(None, r)
        self.assertEqual(r.score, 5)  # existing weak pointer weight only

    def test_initial_exec_behavior_preserved(self):
        for state in ("exec", "nx", "unknown", "noaccess"):
            c = self.cache(protection="PAGE_EXECUTE_READ", state=state)
            self.assertEqual(core.HeuristicEngine._vad_exec_pte_state(c, 0x20000), (True, state))
            self.assertEqual(
                core.HeuristicEngine._describe(c, 0x20000, direct_target=True)[0], state == "exec"
            )

    def test_missing_protection_not_promoted(self):
        for protection in (None, "PAGE_READONLY", "PAGE_NOACCESS", "PAGE_READWRITE|PAGE_GUARD"):
            c = self.cache(protection=protection)
            self.assertFalse(core.HeuristicEngine._describe(c, 0x20000, direct_target=True)[0])
            self.assertEqual(
                core.HeuristicEngine._vad_exec_pte_state(c, 0x20000), (False, "unknown")
            )

    def test_direct_leaf_preserves_saved_target(self):
        from unittest.mock import Mock

        c = self.cache()
        e = SimpleNamespace(
            _vad_exec_pte_state=core.HeuristicEngine._vad_exec_pte_state,
            _unbacked_exec=core.HeuristicEngine._unbacked_exec,
            _scan_stack=Mock(),
        )
        r = core.FiberResult(is_active=False, saved_ip=0x20000, unbacked_ret_addrs=[0x30000])
        core.HeuristicEngine._resolve(e, r, c, None)
        self.assertEqual((r.target_addr, r.target_source), (0x20000, "saved_ip"))

    def test_fiber_callback_requires_observed_slot(self):
        for indices in ([1], []):
            r, c, _ = FlsHeuristicTests().fixture()
            c.fls_callbacks = {False: {1: 0x20000}}
            c.read_fls_slots.return_value = (indices, [], True)
            mapping = self.cache()
            c.find_vad = mapping.find_vad
            c.page_pte_state = mapping.page_pte_state
            e = SimpleNamespace(
                _vad_exec_pte_state=core.HeuristicEngine._vad_exec_pte_state,
                _unbacked_exec=core.HeuristicEngine._unbacked_exec,
            )
            core.HeuristicEngine._fls(e, r, c)
            self.assertEqual(r.fls_exec_callbacks, [0x20000] if indices else [])
            core.HeuristicEngine._score(None, r)
            self.assertEqual(r.score, 20 if indices else 0)

    def test_process_callback_scoring_integration(self):
        from unittest.mock import Mock, patch

        fixture = FlsScannerIntegrationTests()
        for state, expected in (("exec", 20), ("nx", 0), ("unknown", 0)):
            with self.subTest(state=state):
                scanner = fixture.scanner({"all": True})
                cache = Mock()
                cache.fls_callbacks = {False: {4: 0x20000}}
                cache.fls_callbacks_complete = {False: True}
                cache.fls_mechanism = {False: "legacy"}
                cache.fls_context_addrs = {}
                cache.vads_complete = True
                cache.fls_ring_complete = {False: True}
                cache.fls_ring_nodes = {False: [0x30000]}
                cache.read_fls_slots.return_value = ([], [], True)
                cache.fls_conflicting_contexts.return_value = set()
                cache.find_module.return_value = None
                cache.pe_section.return_value = None
                cache.find_vad.side_effect = self.cache(state=state).find_vad
                cache.page_pte_state.return_value = state
                scanner.eng.get_cache.return_value = cache
                scanner.eng.s_size = 4096
                scanner.eng.e_thresh = 7.0
                scanner.eng.yara_scanner.available = False
                with patch.object(core, "read_unpadded", return_value=bytes(4096)):
                    rows = fixture.scan(scanner, [fixture.process()])
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0].score, expected)
                self.assertEqual(rows[0].armed_slots_count, 0)
                self.assertEqual("PRIVATE_RW_VAD_LEAF_NX_CLEAR" in rows[0].flags, bool(expected))
                if expected:
                    self.assertEqual(rows[0].verdict, "REVIEW")


# Virtual coverage, transferred bytes and read attempts use separate budgets.
# A hole can consume address space without returning any data.
class IndependentDeepBudgetTests(unittest.TestCase):
    def test_read_budget_across_hole(self):
        layer = SimpleNamespace(read=lambda a, n, pad=False: b"x" * n if a >= 0x2000 else b"")
        stats = {}
        rows = list(core.iter_mapped_runs(layer, 0x1000, 0x4000, stats=stats, max_read_bytes=5000))
        self.assertEqual(rows, [(0x2000, b"x" * 5000)])
        self.assertEqual(stats["bytes_read"], 5000)
        self.assertEqual(stats["bytes_missing"], 4096)
        self.assertGreater(stats["budget_exhausted"], 0)

    def test_overlap_does_not_charge_twice(self):
        layer = SimpleNamespace(read=lambda a, n, pad=False: b"x" * n)
        stats = {}
        rows = list(
            core.iter_mapped_runs(
                layer, 0x1000, 0x4000, max_run=4096, overlap=32, stats=stats, max_read_bytes=6000
            )
        )
        self.assertEqual(sum(len(data) for _, data in rows), 6032)
        self.assertEqual(stats["bytes_read"], 6000)

    def test_zero_read_budget(self):
        from unittest.mock import Mock

        layer = SimpleNamespace(read=Mock())
        self.assertEqual(list(core.iter_mapped_runs(layer, 0x1000, 4096, max_read_bytes=0)), [])
        layer.read.assert_not_called()

    def test_process_read_budget_and_vad_cap(self):
        from unittest.mock import patch

        helper = FiberTraversalTests()
        scanner = helper.scanner()
        scanner.deep_read_max = 5000
        scanner.deep_vad_max = 4096
        layer = SimpleNamespace(read=lambda a, n, pad=False: b"x" * n)
        cache = SimpleNamespace(vads=[helper.vad(0x20000, 8192), helper.vad(0x30000, 8192)])
        with patch.object(core, "candidate_positions", return_value=[]):
            list(
                core.FiberScanner._deep(
                    scanner,
                    None,
                    layer,
                    cache,
                    1,
                    "test",
                    "id",
                    [(core.OFFSETS_X64, 0xFFFFFFFF)],
                    set(),
                    False,
                )
            )
        self.assertEqual(scanner.stats["deep_bytes_read"], 5000)
        self.assertEqual(scanner.stats["deep_bytes_unscanned"], 16384 - 5000)
        scanner._problem.assert_any_call("deep_read_byte_budget")


class DefensiveRangeTests(unittest.TestCase):
    def test_mapping_nonprogress_is_bounded(self):
        import itertools

        layer = SimpleNamespace(
            mapping=lambda *a, **k: itertools.repeat((0x1000, 4096, 0, 4096, "test")),
            read=lambda a, n, pad=False: b"x" * n,
        )
        stats = {}
        self.assertEqual(
            list(core.iter_mapped_runs(layer, 0x1000, 8192, stats=stats)), [(0x1000, b"x" * 8192)]
        )
        self.assertEqual(stats["mapping_fallbacks"], 1)

    def test_address_overflow_rejected(self):
        with self.assertRaises(ValueError):
            list(core.iter_mapped_runs(None, 0xFFFFFFFFFFFFFFFF, 2))

    def test_overlapping_vads_excluded(self):
        from unittest.mock import patch

        helper = FiberTraversalTests()
        scanner = helper.scanner()
        cache = SimpleNamespace(
            vads=[helper.vad(0x20000, 8192), helper.vad(0x21000, 8192), helper.vad(0x40000, 4096)]
        )
        layer = SimpleNamespace(read=lambda a, n, pad=False: b"x" * n)
        with patch.object(core, "candidate_positions", return_value=[]):
            list(
                core.FiberScanner._deep(
                    scanner,
                    None,
                    layer,
                    cache,
                    1,
                    "test",
                    "id",
                    [(core.OFFSETS_X64, 0xFFFFFFFF)],
                    set(),
                    False,
                )
            )
        self.assertEqual(scanner.stats["deep_bytes_read"], 4096)
        scanner._problem.assert_any_call("deep_overlapping_vad_ranges")


class DefensiveReadTests(unittest.TestCase):
    def test_short_read_does_not_end_budget(self):
        layer = SimpleNamespace(
            mapping=lambda *a, **k: [(0x1000, 8192, 0, 8192, "test")],
            read=lambda a, n, pad=False: b"" if a < 0x2000 else b"x" * n,
        )
        stats = {}
        rows = list(core.iter_mapped_runs(layer, 0x1000, 8192, stats=stats, max_read_bytes=1024))
        self.assertEqual(rows, [(0x2000, b"x" * 1024)])
        self.assertEqual(stats["bytes_read"], 1024)
        self.assertEqual(stats["bytes_missing"], 4096)

    def test_attempt_limit(self):
        layer = SimpleNamespace(read=lambda a, n, pad=False: b"")
        stats = {}
        self.assertEqual(
            list(core.iter_mapped_runs(layer, 0x1000, 8192, stats=stats, max_read_attempts=1)), []
        )
        self.assertEqual(stats["read_attempts"], 1)
        self.assertEqual(stats["read_attempt_budget_exhausted"], 1)
        self.assertEqual(stats["bytes_missing"], 4096)

    def test_invalid_read_ranges(self):
        for va, length in ((-1, 1), (True, 1), (2**64 - 1, 2), (0, -1)):
            for reader in (core.read_unpadded, core.read_with_gaps):
                with self.assertRaises(ValueError):
                    reader(None, va, length)

    def test_malformed_ring_head(self):
        for address in (None, "65536", 65536.0, True):
            self.assertEqual(core._walk_fls_ring(None, address, False), ([], False))


class DeepContainmentTests(unittest.TestCase):
    def test_process_attempt_limit_across_vads(self):
        from unittest.mock import Mock, patch

        helper = FiberTraversalTests()
        scanner = helper.scanner()
        scanner.deep_attempt_max = 1
        layer = SimpleNamespace(read=Mock(return_value=b""))
        cache = SimpleNamespace(vads=[helper.vad(0x20000, 8192), helper.vad(0x30000, 8192)])
        with patch.object(core, "candidate_positions", return_value=[]):
            list(
                core.FiberScanner._deep(
                    scanner,
                    None,
                    layer,
                    cache,
                    1,
                    "test",
                    "id",
                    [(core.OFFSETS_X64, 0xFFFFFFFF)],
                    set(),
                    False,
                )
            )
        self.assertEqual(layer.read.call_count, 1)
        self.assertEqual(scanner.stats["deep_read_attempts"], 1)
        self.assertEqual(scanner.stats["deep_bytes_unscanned"], 12288)
        scanner._problem.assert_any_call("deep_read_attempt_budget")

    def test_mapping_read_size_bounded(self):
        from unittest.mock import Mock

        layer = SimpleNamespace(
            mapping=lambda *a, **k: [(0x1000, 16384, 0, 16384, "test")],
            read=Mock(side_effect=lambda a, n, pad=False: b"x" * n),
        )
        stats = {}
        list(core.iter_mapped_runs(layer, 0x1000, 16384, max_run=4096, overlap=32, stats=stats))
        self.assertEqual(stats["bytes_read"], 16384)
        self.assertEqual(layer.read.call_count, 4)
        self.assertTrue(all(c.args[1] <= 4096 for c in layer.read.call_args_list))

    def test_invalid_scan_arguments(self):
        for va, length, pages in [(0, -1, None), (True, 1, None), (0, 1, True), (0, 1, 1.5)]:
            with self.assertRaises(ValueError):
                list(core.iter_mapped_runs(None, va, length, max_pages=pages))


class DeterministicAdversarialTests(unittest.TestCase):
    def test_random_sparse_scan_invariants(self):
        import random

        rng = random.Random(1706)
        for _ in range(256):
            pages = rng.randint(1, 12)
            present = {i for i in range(pages) if rng.randrange(2)}
            budget = rng.randrange(pages * 4096 + 1)
            attempts = rng.randrange(pages + 1)

            def read(a, n, pad=False, present=present):
                return bytes([a // 4096 % 256]) * n if a // 4096 in present else b""

            stats = {}
            rows = list(
                core.iter_mapped_runs(
                    SimpleNamespace(read=read),
                    0,
                    pages * 4096,
                    max_run=4096,
                    overlap=32,
                    stats=stats,
                    max_read_bytes=budget,
                    max_read_attempts=attempts,
                )
            )
            self.assertLessEqual(stats["bytes_read"], budget)
            self.assertLessEqual(stats["read_attempts"], attempts)
            self.assertEqual(
                sum(stats[k] for k in ("bytes_read", "bytes_missing", "bytes_unscanned")),
                pages * 4096,
            )
            for addr, data in rows:
                self.assertLessEqual(len(data), 4096)
                self.assertTrue(
                    all(
                        (addr + i) // 4096 in present and b == (addr + i) // 4096 % 256
                        for i, b in enumerate(data)
                    )
                )

    def test_invalid_buffer_arguments(self):
        for size, overlap in ((True, 0), (4096, False), (1.5, 0), (4096, 0.5)):
            with self.assertRaises(ValueError):
                list(core.iter_mapped_runs(None, 0, 1, max_run=size, overlap=overlap))

    def test_random_corrupted_fls_rings(self):
        import random
        import struct

        rng = random.Random(1707)
        for is32 in (False, True):
            fmt = "<II" if is32 else "<QQ"
            for _ in range(128):
                addresses = [0x10000 + 0x1000 * i for i in range(6)]
                memory = {
                    a: struct.pack(
                        fmt, rng.choice(addresses + [0, 1]), rng.choice(addresses + [0, 1])
                    )
                    for a in addresses
                }
                layer = SimpleNamespace(
                    read=lambda a, n, pad=False, memory=memory: memory.get(a, b"")[:n]
                )
                nodes, complete = core._walk_fls_ring(layer, addresses[0], is32, max_hops=3)
                self.assertLessEqual(len(nodes), 3)
                self.assertEqual(len(nodes), len(set(nodes)))
                self.assertNotIn(addresses[0], nodes)
                if complete:
                    chain = [addresses[0]] + nodes
                    for i, a in enumerate(chain):
                        self.assertEqual(
                            struct.unpack(fmt, memory[a]),
                            (chain[(i + 1) % len(chain)], chain[i - 1]),
                        )

    def test_invalid_ring_limits(self):
        for limit in (-1, True, 1.5):
            with self.assertRaises(ValueError):
                core._walk_fls_ring(None, 0x10000, False, max_hops=limit)


class A18StructuralTests(unittest.TestCase):
    def test_evidence_flags(self):
        for source, active, gap in (
            ("teb", True, False),
            ("deep_scan", False, False),
            ("pointer_graph", False, False),
            ("teb", True, True),
        ):
            r = core.FiberResult(
                discovery_source=source,
                is_active=active,
                coverage_gap=gap,
                fiber_addr=0x30000,
                teb_addr=0x40000,
            )
            core.HeuristicEngine._score(None, r)
            self.assertEqual(r.score, 0)
            self.assertNotIn("POSSIBLY_FREED", r.flags)
            self.assertEqual("TEB_ASSOCIATED" in r.flags, active and not gap)
            self.assertEqual("ALLOCATION_LIVENESS_UNKNOWN" in r.flags, not gap)

    def test_callback_context_overlap(self):
        from unittest.mock import patch

        cache = FlsContextTests().cache()
        cache.build_number = 22000
        with (
            patch.object(cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")),
            patch.object(cache, "pe_section", return_value=None),
            patch.object(cache, "_validate_fls_layout", return_value=(1, [0x12FC0] + [0] * 7)),
            patch.object(core, "_walk_fls_ring", return_value=([], True)),
            patch.object(core, "read_unpadded") as read,
        ):
            self.assertTrue(cache._parse_rtlp_fls_context(0x13000, False))
            read.assert_not_called()
        self.assertFalse(cache.fls_callbacks_complete[False])
        self.assertEqual(cache.fls_callbacks[False], {})

    def test_high_index_boundaries(self):
        import struct
        from unittest.mock import patch

        for high in (15, 16, 47, 48, 111, 112, 239, 240, 495, 496, 1007, 1008, 2031, 2032, 4079):
            cache = FlsContextTests().cache()
            cache.build_number = 22000
            cache.vads_complete = False
            last = (high + 16).bit_length() - 5
            chunks = [0x30000 + i * 0x10000 if i <= last else 0 for i in range(8)]
            memory = {
                0x11000: struct.pack("<I", high),
                0x12000: struct.pack("<8Q", *chunks),
                0x30000: bytes(392),
            }
            with patch.object(
                core,
                "read_unpadded",
                side_effect=lambda layer, addr, size, memory=memory: memory.get(addr, b"")[:size],
            ):
                self.assertEqual(
                    cache._validate_fls_layout(
                        0x13000, 0x12000, 0x11000, (0x10000, 0x20000, "ntdll.dll"), False
                    ),
                    (high, chunks),
                )


class A19DetectionTests(unittest.TestCase):
    def test_fls_severity_boundaries(self):
        for score, expected in (
            (0, "NONE"),
            (1, "LOW"),
            (20, "LOW"),
            (29, "LOW"),
            (30, "MEDIUM"),
            (34, "MEDIUM"),
            (35, "HIGH"),
        ):
            self.assertEqual(core._fls_severity(score), expected)

    def test_malformed_hardware_entries(self):
        for entry in (-1, 1 << 64, (1 << 64) + 1, True, "1", 1.0, None, ()):
            self.assertEqual(core.ProcessCache._classify_64bit_pte(entry), "unknown")
        self.assertEqual(core.ProcessCache._classify_64bit_pte(1), "exec")
        self.assertEqual(core.ProcessCache._classify_64bit_pte((1 << 63) | 1), "nx")

    def test_fls_correlated_scores(self):
        components = {}
        for flag in (
            "ANON_EXEC_FLS_CALLBACK",
            "FLS_CALLBACK_IN_NONEXEC_PE_SECTION",
            "VAD_EXEC_LEAF_NX_DISCREPANCY",
        ):
            core._record_score(components, flag, 20)
        self.assertEqual(sum(components.values()), 20)
        self.assertEqual(core._fls_severity(sum(components.values())), "LOW")
        core._record_score(components, "yara", 15)
        self.assertEqual(core._fls_severity(sum(components.values())), "HIGH")


class ReleaseBoundaryTests(unittest.TestCase):
    def test_oversized_reads_rejected_before_io(self):
        from unittest.mock import Mock

        layer = Mock()
        for reader in (core.read_unpadded, core.read_with_gaps):
            with (
                self.subTest(reader=reader.__name__),
                self.assertRaisesRegex(ValueError, "single-read limit"),
            ):
                reader(layer, 0x10000, core._MAX_SINGLE_READ_BYTES + 1)
        layer.read.assert_not_called()

    def test_read_limit_inclusive(self):
        from unittest.mock import patch

        layer = SimpleNamespace(read=lambda a, n, pad=False: b"x" * n)
        with patch.object(core, "_MAX_SINGLE_READ_BYTES", 4096):
            self.assertEqual(core.read_unpadded(layer, 0x10000, 4096), b"x" * 4096)
            self.assertEqual(core.read_with_gaps(layer, 0x10000, 4096), (b"x" * 4096, []))

    def test_ring_hard_limit(self):
        from unittest.mock import Mock

        layer = Mock()
        with self.assertRaisesRegex(ValueError, "hop limit"):
            core._walk_fls_ring(layer, 0x10000, False, core._MAX_FLS_RING_HOPS + 1)
        layer.read.assert_not_called()


class A21AuditRegressions(unittest.TestCase):
    """All synthetic. These exercise scanner behavior, not Windows layout accuracy."""

    @staticmethod
    def callback(vad, section=None, leaf="unknown", show_all=False):
        helper = FlsScannerIntegrationTests()
        scanner = helper.scanner({"all": show_all})
        scanner.eng.stats = collections.Counter()
        scanner.eng.get_cache.return_value = SimpleNamespace(
            fls_callbacks={False: {3: 0x50000}},
            fls_mechanism={False: "peb_legacy"},
            fls_context_addrs={},
            fls_callbacks_complete={False: True},
            fls_ring_complete={False: True},
            fls_ring_nodes={False: []},
            vads_complete=True,
            fls_conflicting_contexts=lambda *args: set(),
            find_module=lambda a: None,
            pe_section=lambda a: section,
            find_vad=lambda a: vad,
            page_pte_state=lambda a: leaf,
        )
        with (
            patch.object(
                core, "check_build", return_value=(core.SupportLevel.TARGETED, 17763, "ok")
            ),
            patch.object(core.pslist.PsList, "list_processes", return_value=[helper.process()]),
        ):
            return list(scanner._scan())

    def test_nonexec_callback_visible_in_default_view(self):
        vad = core.VadRec(0x50000, 0x5FFFF, "PAGE_READWRITE", False, "host.dll", True)
        rows = self.callback(vad, (".data", False), "nx")
        self.assertTrue(
            any("FLS_CALLBACK_IN_NONEXEC_PE_SECTION" in r.flags for r in rows),
            "A non-executable section finding disappeared from default output",
        )

    def test_unmapped_registration_needs_followup(self):
        (row,) = self.callback(None, show_all=True)
        self.assertNotEqual(row.verdict, "NO_INDICATORS_DETECTED", row.vad_desc)

    def test_unknown_protection_is_incomplete(self):
        vad = core.VadRec(0x50000, 0x5FFFF, None, True, None, False)
        (row,) = self.callback(vad, show_all=True)
        self.assertNotEqual(row.analysis_status, "complete", row.vad_desc)

    def test_fiber_fls_stage_propagates_missing_data(self):
        engine = core.HeuristicEngine(None, "k", protect_tables=({}, {}))
        r = core.FiberResult(
            is_active=True,
            teb_fls_data_known=True,
            teb_fls_data=0x20000,
            fiber_fls_data_known=True,
            fiber_fls_data=0x20000,
        )
        cache = SimpleNamespace(
            fls_mechanism={False: "rtlp_fls_context"},
            fls_callback_tables={},
            fls_callbacks={},
            fls_context_addrs={},
            fls_callbacks_complete={False: False},
            build_number=26300,
            read_fls_slots=lambda *a: ([], [], False),
            find_vad=lambda a: None,
        )
        engine._fls(r, cache)
        self.assertNotEqual(r.analysis_status, "complete", r.analysis_notes)

    def test_candidate_reads_obey_budget_before_annotation(self):
        config = {
            "all": True,
            "deep": True,
            "deep-max-read-bytes": 512,
            "deep-max-read-attempts": 1,
        }
        scanner = core.FiberScanner(None, config, "k", SimpleNamespace(stats=collections.Counter()))
        scanner._finish = lambda r, *args: [r]  # Exclude annotations and dumps.
        vads = [
            core.VadRec(0x20000, 0x20FFF, "PAGE_READWRITE", True, None, False),
            core.VadRec(0x30000, 0x3FFFF, "PAGE_READWRITE", True, None, False),
            core.VadRec(0x50000, 0x5FFFF, "PAGE_EXECUTE_READ", False, "host.dll", True),
        ]
        cache = SimpleNamespace(
            vads=vads,
            build_number=26300,
            is_wow64=False,
            fiber_fls_offset_override={},
            find_vad=lambda a: next((v for v in vads if v.start <= a <= v.end), None),
        )
        data = bytearray(4096)
        off = core.OFFSETS_X64
        for offset, value in [
            (off.stack_base, 0x40000),
            (off.stack_limit, 0x3F000),
            (off.dealloc_stack, 0x30000),
            (off.context_sp, 0x3FF00),
            (off.context_ip, 0x50100),
        ]:
            struct.pack_into("<Q", data, offset, value)
        calls = []

        def read(a, n, pad=False):
            calls.append((hex(a), n))
            return bytes(data[a - 0x20000 : a - 0x20000 + n])

        list(
            scanner._deep(
                None,
                SimpleNamespace(read=read),
                cache,
                1,
                "demo",
                "demo",
                [(off, off.user_max)],
                set(),
                False,
            )
        )
        self.assertEqual(calls, [("0x20000", 512)], str(scanner.stats))

    def test_stack_cap_accounted_in_summary(self):
        engine = core.HeuristicEngine(None, "k", protect_tables=({}, {}))
        r = core.FiberResult(
            is_active=False,
            stack_base=0x80000,
            stack_limit=0x50000,
            dealloc_stack=0x50000,
            saved_sp=0x50000,
        )
        engine._scan_stack(
            r,
            SimpleNamespace(find_vad=lambda a: None),
            SimpleNamespace(read=lambda a, n, pad=False: bytes(n)),
            0x50000,
        )
        self.assertEqual(engine.stats["stack_unscanned_bytes"], 131072, r.analysis_notes)

    def test_failed_pool_copy_does_not_mask_usable_copy(self):
        helper = FlsScannerIntegrationTests()
        bad, good, virtual = helper.process(), helper.process(), helper.process()
        bad.vol = SimpleNamespace(layer_name="phys", offset=0x10000)
        good.vol = SimpleNamespace(layer_name="phys", offset=0x20000)
        results = []
        for order in ([bad, good], [good, bad]):
            scanner = helper.scanner({"psscan": True, "all": True})
            scanner.eng.stats = collections.Counter()
            scanner.eng.get_cache.return_value = SimpleNamespace(
                fls_callbacks={},
                fls_callbacks_complete={False: True},
                fls_mechanism={False: "peb_legacy"},
                fls_context_addrs={},
            )
            with (
                patch.object(
                    core, "check_build", return_value=(core.SupportLevel.TARGETED, 17763, "ok")
                ),
                patch.object(core.psscan.PsScan, "scan_processes", return_value=order),
                patch.object(
                    core.psscan.PsScan,
                    "virtual_process_from_physical",
                    side_effect=lambda ctx, k, p: None if p is bad else virtual,
                ),
            ):
                list(scanner.scan())
            results.append(scanner.eng.get_cache.call_count)
        self.assertEqual(results, [1, 1], "The readable process should be examined in both orders")


class A21EvidenceTests(unittest.TestCase):
    def test_named_registers_are_consistent_with_preserved_signature(self):
        off = core.OFFSETS_X64
        data = bytearray(off.min_read_size)
        for i, offset in enumerate((0xA8, 0xB0, 0xB8, 0xC0, 0xD8, 0xE0), 1):
            struct.pack_into("<Q", data, offset, 0x10000 * i)
        parsed = core.parse_fiber(data, off)
        regs = dict(zip(parsed.saved_reg_names, parsed.saved_regs, strict=True))
        self.assertEqual(
            [regs[k] for k in ("Rax", "Rcx", "Rdx", "Rbx", "Rsi", "Rdi")],
            [0x10000, 0x20000, 0x30000, 0x40000, 0x50000, 0x60000],
        )

    def test_conflicting_or_single_offset_vote_is_insufficient(self):
        for votes in (
            {},
            {1: 0x518},
            {1: 0x510, 2: 0x510},
            {1: 0x518, 2: None},
            {1: 0x518, 2: 0x518, 3: 0x510},
        ):
            self.assertIsNone(core._corroborated_offset(votes, 0x510))
        self.assertEqual(core._corroborated_offset({1: 0x518, 2: 0x518}, 0x510), 0x518)

    def test_slot_values_remain_aligned_after_scalar(self):
        cache = FlsSlotTests().cache(17763)
        cache.fls_mechanism[False] = "peb_legacy"
        cache.fls_callbacks[False] = {2: 0x90000}
        cache.fls_callbacks_complete[False] = True
        data = struct.pack("<128Q", 0, 9, 0x70000, *([0] * 125))
        row = core.FiberResult(is_active=False, fiber_fls_data=0x40000, fiber_fls_data_known=True)
        engine = core.HeuristicEngine(None, "k", protect_tables=({}, {}))
        with patch.object(core, "read_unpadded", return_value=data):
            engine._fls(row, cache)
        self.assertEqual(row.fls_slot_pointers, [0x70000])
        self.assertEqual(row.fls_slot_indices, [1, 2])
        self.assertEqual(
            row.to_dict()["fls_slot_observations"],
            [
                {
                    "index": 1,
                    "raw_value": "0x9",
                    "context_addr": "0x40000",
                    "callback_addr": None,
                    "pointer_like": False,
                },
                {
                    "index": 2,
                    "raw_value": "0x70000",
                    "context_addr": "0x40000",
                    "callback_addr": "0x90000",
                    "pointer_like": True,
                },
            ],
        )
        self.assertEqual(cache._fls_values[(False, 0x40000)].tolist(), [9, 0x70000])

    def test_known_null_current_teb_does_not_borrow_saved_pointer(self):
        row, cache, engine = FlsHeuristicTests().fixture(is_active=True, teb_fls_data_known=True)
        core.HeuristicEngine._fls(engine, row, cache)
        cache.read_fls_slots.assert_not_called()
        self.assertEqual(row.fls_value_source, "current_teb")
        self.assertEqual(row.analysis_status, "partial")

    def test_modern_layout_gate_for_every_targeted_build(self):
        for build in core.TARGETED_BUILDS:
            if build < 18362:
                continue
            for is32 in (False, True):
                if build in (22000, 26300) and not is32:
                    continue
                with self.subTest(build=build, is32=is32):
                    cache = FlsSlotTests().cache(build)
                    with patch.object(core, "read_unpadded") as reader:
                        self.assertFalse(cache.ensure_rtlp_fls_from_seed(0x40000, is32))
                        reader.assert_not_called()
                    self.assertEqual(cache.fls_resolution[is32], "FLS_LAYOUT_UNSUPPORTED")

    def test_modern_high_index_and_extra_chunk_distinct(self):
        for high, other, reason in [
            (7, 0, "FLS_HIGH_INDEX_UNSUPPORTED"),
            (6, 0x40000, "FLS_EXTRA_CHUNK_UNSUPPORTED"),
        ]:
            cache = FlsSlotTests().cache(26300)
            with (
                patch.object(
                    cache, "_is_ntdll_module", return_value=(0x10000, 0x20000, "ntdll.dll")
                ),
                patch.object(
                    cache, "_validate_fls_layout", return_value=(high, [0x30000, other] + [0] * 6)
                ),
            ):
                self.assertFalse(cache._parse_rtlp_fls_context(0x13000, False))
            self.assertEqual(cache.fls_resolution[False], reason)
            self.assertFalse(cache.fls_callbacks)

    def test_separate_ip_and_target_survive_rendering(self):
        from .plugin import FiberScan

        row = core.FiberResult(
            pid=23,
            fiber_addr=0x20000,
            entry_ip=0x30000,
            target_addr=0x40000,
            target_source="stack_ptr",
            stack_limit=0x70000,
            stack_base=0x74000,
        )
        for schema, fmt in [
            (FiberScan._compact_columns, FiberScan._format_compact_row),
            (FiberScan._verbose_columns, FiberScan._format_verbose_row),
        ]:
            values = dict(zip([name for name, _ in schema()], fmt(row), strict=True))
            self.assertEqual(values["ContextIP"], 0x30000)
            self.assertEqual(values["TargetAddr"], 0x40000)
            self.assertEqual(values["TargetSource"], "stack_ptr")
            self.assertEqual(values["EvidenceID"], row.to_dict()["evidence_id"])
        row.coverage_gap = True
        self.assertNotIn("evidence_id", row.to_dict())

    def test_manifest_only_precedes_binary_export(self):
        from unittest.mock import Mock

        s = ScannerOrchestrationTests().scanner()
        s.cfg = {"dump": True, "manifest-only": True}
        s.dumper = Mock()
        row = core.FiberResult(suspicious=True)
        s.eng.annotate.return_value = row
        self.assertEqual(list(core.FiberScanner._finish(s, row, None, None, False)), [row])
        s.dumper.dump.assert_not_called()
        s.dumper.record.assert_called_once_with(row)

    def test_weighted_fiber_visible_without_review(self):
        s = ScannerOrchestrationTests().scanner()
        s.dumper = None
        row = core.FiberResult(nonexec_section_target=True)
        core.HeuristicEngine._score(None, row)
        self.assertEqual(row.score, 15)
        self.assertFalse(row.review)
        s.eng.annotate.return_value = row
        self.assertEqual(list(core.FiberScanner._finish(s, row, None, None, False)), [row])

    def test_process_retry_order_fibers(self):
        fixture = ScannerOrchestrationTests()
        a, b, v = (fixture.process() for _ in range(3))
        for p, addr in ((a, 0x10000), (b, 0x20000), (v, 0x30000)):
            p.vol = SimpleNamespace(offset=addr, layer_name="kernel" if p is v else "phys")
            p.CreateTime = 123
        for order in ([a, a, b, b], [b, a, b]):
            s = fixture.scanner()
            s.cfg = {"psscan": True}
            s._processes.return_value = order
            with (
                patch.object(
                    core, "check_build", return_value=(core.SupportLevel.TARGETED, 17763, "ok")
                ),
                patch.object(
                    core.psscan.PsScan,
                    "virtual_process_from_physical",
                    side_effect=lambda ctx, k, p: None if p is a else v,
                ),
            ):
                list(core.FiberScanner._scan(s))
            s._scan_process.assert_called_once()
            self.assertEqual(s.stats["physical_conversion_failures"], 1)
            self.assertEqual(s.stats["processes_total"], 1)

    def test_per_index_slot_count_completeness(self):
        helper = FlsScannerIntegrationTests()
        scanner = helper.scanner({"all": True})
        cache = FlsSlotTests().cache(17763)
        cache.fls_mechanism[False] = "peb_legacy"
        cache.fls_callbacks[False] = {1: 0x50000, 2: 0x51000}
        cache.fls_callbacks_complete[False] = cache.fls_ring_complete[False] = True
        cache.fls_ring_nodes[False] = [0x20000]
        vad = core.VadRec(0x50000, 0x5FFFF, "PAGE_READWRITE", True, None, False)
        scanner.eng.get_cache.return_value = cache
        with (
            patch.object(core, "read_unpadded", return_value=struct.pack("<2Q", 0, 123)),
            patch.object(cache, "find_vad", return_value=vad),
            patch.object(cache, "page_pte_state", return_value="nx"),
        ):
            rows = helper.scan(scanner, [helper.process()])
        self.assertEqual(
            [(r.slot_index, r.armed_slots_count, r.slot_count_status) for r in rows],
            [(1, 1, "complete"), (2, 0, "partial")],
        )

    def test_candidate_window_reuse_and_budget(self):
        from unittest.mock import Mock

        layer = SimpleNamespace(read=Mock(return_value=b"abc"))
        stats = collections.Counter()
        reader = core._CandidateReader(layer, stats, 3, 1)
        reader.base, reader.window = 0x10000, b"abcd"
        self.assertEqual(reader.read(0x10001, 3), b"bcd")
        layer.read.assert_not_called()
        with self.assertRaises(core._DeepReadLimit):
            reader.read(0x20000, 4)
        self.assertEqual(reader.read(0x20000, 3), b"abc")
        with self.assertRaises(core._DeepReadLimit):
            reader.read(0x20003, 1)
        layer.read.assert_called_once()
        self.assertEqual(stats["io_bytes"], 3)
        self.assertEqual(stats["candidate_reused_bytes"], 3)

    def test_short_bulk_read_preserves_prefix_without_double_charge(self):
        data = bytes(range(256)) * 32

        def read(a, n, pad=False):
            return data[a : a + min(123 if a == 0 else n, n)]

        stats = {}
        runs = list(
            core.iter_mapped_runs(
                SimpleNamespace(read=read, mapping=lambda *a, **k: [(0, 8192, 0, 8192, "v")]),
                0,
                8192,
                max_read_bytes=512,
                stats=stats,
            )
        )
        self.assertEqual(runs, [(0, data[:512])])
        self.assertEqual(stats["bytes_unscanned"], 7680)
        self.assertEqual(stats["io_bytes"], 512)

    def test_custom_rules_cannot_change_embedded_weight(self):
        import tempfile
        from pathlib import Path

        embedded = (
            'rule Example { meta: confidence="medium" strings: $a="known text" condition: $a }'
        )
        custom = 'rule Example { meta: confidence="high" strings: $a="known text" condition: $a }'
        with tempfile.TemporaryDirectory() as tmp, patch.object(core, "_RULES_SOURCE", embedded):
            path = Path(tmp) / "test.yar"
            path.write_text(custom)
            for backend in ("yara_x_backend", "yara_backend"):
                module = getattr(core, backend)
                if module is None:
                    continue
                with (
                    self.subTest(backend=backend),
                    patch.multiple(
                        core,
                        yara_x_backend=module if backend == "yara_x_backend" else None,
                        yara_backend=module if backend == "yara_backend" else None,
                    ),
                ):
                    scanner = core.YaraScanner(path)
                    self.assertTrue(scanner.metadata["custom_rules_loaded"])
                    hits = scanner.scan(b"known text")
                    self.assertEqual(
                        [(m.rule_name, m.confidence) for m in hits],
                        [("Example", "medium"), ("custom:Example", "low")],
                    )
        if core.yara_x_backend is None and core.yara_backend is None:
            self.skipTest("No optional YARA backend installed")

    def test_independent_position_oracle(self):
        import random

        rng = random.Random(1809)
        for off in (core.OFFSETS_X86, core.OFFSETS_X64):
            for i in range(48):
                run = bytearray(3 * 4096 + 11)
                base = 0x10000 + i % off.ptr_size
                pos = rng.randrange(0, len(run) - off.min_read_size, off.ptr_size)
                pos += (-base) % off.ptr_size
                for field, value in (
                    (off.stack_base, 0x50000),
                    (off.stack_limit, 0x49000),
                    (off.dealloc_stack, 0x40000),
                ):
                    struct.pack_into(off.ptr_fmt, run, pos + field, value)
                self.assertEqual(list(core.candidate_positions(run, off, base)), [pos])


class A23CoverageTests(unittest.TestCase):
    """Exercise scheduling on actual bytes and distinguish list failure modes."""

    def test_budget_reaches_nearby_header(self):
        from volatility3.framework import contexts
        from volatility3.framework.layers.physical import BufferDataLayer

        data = bytearray(0x60000)
        for base in (0x20000, 0x20600):
            for offset, value in (
                (16, 0x40000),
                (24, 0x3F000),
                (32, 0x30000),
                (0xC8, 0x3FF00),
                (0x128, 0x51000),
            ):
                struct.pack_into("<Q", data, base + offset, value)
        ctx = contexts.Context()
        layer = BufferDataLayer(ctx, "test", "fixture", bytes(data))
        ctx.layers.add_layer(layer)
        cache = ProcessCacheTests().make_cache(
            vads=[
                core.VadRec(0x10000, 0x1FFFF, "PAGE_READWRITE", True, None, False),
                core.VadRec(0x20000, 0x20FFF, "PAGE_READWRITE", True, None, False),
                core.VadRec(0x30000, 0x3FFFF, "PAGE_READWRITE", True, None, False),
                core.VadRec(0x50000, 0x5FFFF, "PAGE_EXECUTE_READ", False, "demo.exe", True),
            ]
        )
        cache.build_number = 26300
        cache.layer = layer
        engine = core.HeuristicEngine(ctx, "kernel", protect_tables=({}, {}))
        for seeds, expected in [(set(), []), ({(False, 0x20000)}, [0x20600])]:
            scanner = core.FiberScanner(
                ctx, {"all": True, "deep-max-bytes": 4096}, "kernel", engine
            )
            with patch.object(engine, "get_cache", return_value=cache):
                rows = list(
                    scanner._deep(
                        None,
                        layer,
                        cache,
                        1,
                        "test",
                        "1",
                        [(core.OFFSETS_X64, core.USER_MAX_64)],
                        seeds,
                        False,
                    )
                )
            self.assertEqual([row.fiber_addr for row in rows], expected)
            self.assertEqual(scanner.stats["deep_bytes_read"], 4096)
            self.assertEqual(scanner.stats["deep_bytes_unscanned"], 131072)
            self.assertEqual(scanner.stats["deep_headers_probed"], len(expected))
            self.assertEqual(scanner.stats["deep_seed_vads_prioritized"], len(expected))

    def first_range(self, vads, seeds, small=False):
        fixture = FiberTraversalTests()
        scanner = fixture.scanner()
        scanner.deep_max = 4096
        scanner.deep_small_first = small

        def read(layer, start, length, **kw):
            kw["stats"]["bytes_read"] += length
            return iter([])

        with patch.object(core, "iter_mapped_runs", side_effect=read) as calls:
            fixture.deep(scanner, vads, seeds)
        self.assertEqual(calls.call_count, 1)
        scanner._note_error.assert_not_called()
        return calls.call_args.args[1], scanner.stats

    def test_overlap_excluded_before_priority(self):
        vad = FiberTraversalTests().vad
        first, stats = self.first_range([vad(), vad(0x40000), vad(0x40200)], {(False, 0x40100)})
        self.assertEqual(first, 0x20000)
        self.assertEqual(stats["deep_seed_vads_prioritized"], 0)
        self.assertEqual(stats["deep_bytes_unscanned"], 0)

    def test_capped_prefix_cannot_reach_seed(self):
        vad = FiberTraversalTests().vad
        first, stats = self.first_range([vad(), vad(0x40000, 8192)], {(False, 0x41000)})
        self.assertEqual(first, 0x20000)
        self.assertEqual(stats["deep_seed_vads_prioritized"], 0)
        self.assertEqual(stats["deep_bytes_unscanned"], 8192)

    def test_small_first_explicit_override(self):
        vad = FiberTraversalTests().vad
        first, stats = self.first_range(
            [vad(0x20000, 8192), vad(0x40000)], {(False, 0x20000)}, True
        )
        self.assertEqual(first, 0x40000)
        self.assertEqual(stats["deep_bytes_unscanned"], 8192)

    def test_seed_priority_preserves_order_and_budget(self):
        vad = FiberTraversalTests().vad
        first, stats = self.first_range(
            [vad(), vad(0x60000), vad(0x40000)],
            {(False, 0x40000), (False, 0x60000), (True, 0x60000)},
        )
        self.assertEqual(first, 0x60000)
        self.assertEqual(stats["deep_seed_vads_prioritized"], 2)
        self.assertEqual(stats["deep_bytes_unscanned"], 8192)

    def test_walk_reason_and_prefix(self):
        from collections import Counter

        h, a, b = 0x10000, 0x11000, 0x12000
        for is32 in (True, False):
            for entries, limit, prefix, reason in [
                ({}, 2, [], "unreadable_head"),
                ({h: (a, a)}, 2, [], "unreadable_node"),
                ({h: (a, a), a: (0, h)}, 2, [a], "invalid_link"),
                ({h: (a, b), a: (b, h), b: (h, h)}, 2, [a], "backlink_mismatch"),
                ({h: (a, a), a: (a, h)}, 2, [a], "cycle"),
                ({h: (a, b), a: (h, h)}, 2, [a], "tail_mismatch"),
                ({h: (a, b), a: (b, h)}, 1, [a], "hop_limit"),
                ({h: (a, a), a: (h, h)}, 1, [a], "closed"),
            ]:
                with self.subTest(is32=is32, reason=reason):
                    memory = {
                        v: struct.pack("<II" if is32 else "<QQ", *links)
                        for v, links in entries.items()
                    }
                    layer = SimpleNamespace(
                        read=lambda va, n, pad=False, memory=memory: memory.get(va, b"")[:n]
                    )
                    stats = Counter()
                    self.assertEqual(
                        core._walk_fls_ring(layer, h, is32, limit, stats=stats),
                        (prefix, reason == "closed"),
                    )
                    self.assertEqual(
                        dict(stats), {"fls_ring_nodes_walked": len(prefix), "fls_ring_" + reason: 1}
                    )

    def test_invalid_head_never_read(self):
        from collections import Counter

        stats = Counter()
        self.assertEqual(core._walk_fls_ring(None, 0x10001, False, stats=stats), ([], False))
        self.assertEqual(stats["fls_ring_invalid_head"], 1)


class A24RingTests(unittest.TestCase):
    """Check the ordered walk independently of any specific Windows acquisition."""

    def fixture(self, tail=5, *, broken=False, short=False, overlap=False, zero_last=False):
        # Seven artificial contexts. A head pointing to an earlier node
        # contradicts the final forward link. Neither side proves liveness.
        cache = FlsSlotTests().cache(26300)
        cache.fls_mechanism = {False: "rtlp_fls_context"}
        cache.fls_high_index = {False: 6}
        cache.fls_callbacks = {False: {i: 0x50000 + i * 16 for i in (4, 5, 6)}}
        cache.fls_callbacks_complete = {False: True}
        cache.fls_context_addrs = {False: 0x11000}
        cache.vads_complete = True
        head = 0x11048
        nodes = [0x20000 + i * 0x1000 for i in range(7)]
        chain = [head, *nodes, head]
        data = {head: struct.pack("<QQ", nodes[0], nodes[tail - 1] if tail else 0x62000)}
        for i, node in enumerate(nodes):
            data[node] = struct.pack("<QQ", chain[i + 2], 0 if broken and i == 6 else chain[i])
            chunk = 0x30000 + i * 0x1000 if not overlap or i != 5 else 0x30000
            data[node + 16] = struct.pack("<8Q", chunk, *([0] * 7))
            values = [0] * 8
            if i < 6:
                values[5:7] = [100 + i, 200 + i]
                if i in (0, 4) or (i == 5 and not zero_last):
                    values[7] = 300 + i
            data[chunk] = struct.pack("<8Q", *values)
            if i == 5 and short:
                data[chunk] = data[chunk][:-8]
        cache.layer = SimpleNamespace(read=lambda va, n, pad=False: data.get(va, b"")[:n])
        seen, complete = cache._observe_fls_ring(head, False)
        cache.fls_ring_nodes[False] = seen
        cache.fls_ring_complete[False] = complete
        helper = FlsScannerIntegrationTests()
        scanner = helper.scanner({"all": True})
        scanner.eng.get_cache.return_value = cache
        with (
            patch.object(
                core.Protection,
                "observe",
                return_value=core.Protection(
                    core.VadRec(0x50000, 0x5FFFF, "PAGE_EXECUTE_READ", False, "app.dll", True),
                    "exec",
                    "mapped",
                ),
            ),
            patch.object(cache, "pe_section", return_value=(".text", True)),
        ):
            rows = helper.scan(scanner, [helper.process()])
        self.assertEqual([r.slot_index for r in rows], [4, 5, 6])
        return rows

    def test_earlier_tail_keeps_totals_and_uncertainty(self):
        rows = self.fixture()
        self.assertEqual(
            [(r.armed_slots_count, r.nonzero_through_blink, r.nonzero_after_blink) for r in rows],
            [(6, 5, 1), (6, 5, 1), (3, 2, 1)],
        )
        for row in rows:
            self.assertEqual(
                (row.ring_status, row.ring_nodes_walked, row.head_blink_position),
                ("tail_mismatch", 7, 5),
            )
            self.assertEqual(
                (row.registration_status, row.slot_count_status), ("complete", "partial")
            )
            self.assertIn("FLS_RING_INCOMPLETE", row.flags)
            self.assertIn("FLS_SLOT_COUNT_INCOMPLETE", row.flags)
            self.assertEqual(row.score, 0)

    def test_shifted_boundary_does_not_follow_expected_counts(self):
        for tail in range(1, 7):
            with self.subTest(tail=tail):
                rows = self.fixture(tail)
                self.assertEqual(rows[0].nonzero_through_blink, tail)
                for row in rows:
                    self.assertEqual(
                        row.nonzero_through_blink + row.nonzero_after_blink, row.armed_slots_count
                    )
                    self.assertEqual(row.slot_count_status, "partial")

    def test_complete_walk_has_no_split(self):
        for row in self.fixture(7):
            self.assertEqual(
                (row.ring_status, row.head_blink_position, row.slot_count_status),
                ("closed", 7, "complete"),
            )
            self.assertIsNone(row.nonzero_through_blink)
            self.assertIsNone(row.nonzero_after_blink)

    def test_absent_tail_is_not_position_zero(self):
        for row in self.fixture(0):
            self.assertEqual(row.ring_status, "tail_mismatch")
            self.assertIsNone(row.head_blink_position)
            self.assertIsNone(row.nonzero_through_blink)
            self.assertIsNone(row.nonzero_after_blink)

    def test_failure_before_head_has_no_split(self):
        for row in self.fixture(broken=True):
            self.assertEqual((row.ring_status, row.ring_nodes_walked), ("backlink_mismatch", 6))
            self.assertIsNone(row.nonzero_through_blink)
            self.assertIsNone(row.nonzero_after_blink)

    def test_unreadable_slot_suppresses_only_its_subtotals(self):
        rows = self.fixture(short=True)
        self.assertEqual([r.nonzero_after_blink for r in rows], [1, 1, None])
        self.assertEqual([r.nonzero_through_blink for r in rows], [5, 5, None])
        self.assertIn("FLS_SLOT_DATA_INCOMPLETE", rows[2].flags)

    def test_storage_overlap_withholds_split(self):
        for row in self.fixture(overlap=True):
            self.assertIn("FLS_CONTEXT_RANGE_OVERLAP", row.flags)
            self.assertIsNone(row.nonzero_through_blink)
            self.assertIsNone(row.nonzero_after_blink)

    def test_renderer_zero_vs_unavailable(self):
        from volatility3.framework import interfaces

        from .plugin import FlsScan

        def fields(r):
            return dict(
                zip([c[0] for c in FlsScan._columns()], FlsScan._format_row(r), strict=True)
            )

        values = fields(self.fixture(zero_last=True)[2])
        self.assertEqual(values["NonzeroAfterBlink"], 0)
        self.assertEqual(values["NonzeroThroughBlink"], 2)
        self.assertEqual(values["ObservedNonzeroSlots"], 2)
        self.assertEqual(values["RingStatus"], "tail_mismatch")
        self.assertEqual(values["HeadBlinkPosition"], 5)
        self.assertEqual(values["RingNodesWalked"], 7)
        self.assertIsInstance(
            fields(self.fixture(7)[2])["NonzeroAfterBlink"], interfaces.renderers.BaseAbsentValue
        )

    def test_x86_walk_and_view_isolation(self):
        cache = FlsSlotTests().cache(17763)
        h, a, b = 0x10000, 0x20000, 0x30000
        data = {h: (a, a), a: (b, h), b: (h, a)}
        cache.layer = SimpleNamespace(read=lambda va, n, pad=False: struct.pack("<II", *data[va]))
        self.assertEqual(cache._observe_fls_ring(h, True), ([a, b], False))
        self.assertEqual(cache.fls_ring_observations[True].blink_position, 1)
        self.assertNotIn(False, cache.fls_ring_observations)
        data[h] = (a, b)
        self.assertEqual(cache._observe_fls_ring(h, True), ([a, b], True))
        self.assertEqual(cache.fls_ring_observations[True].status, "closed")

    def test_strict_comparison_does_not_use_segment_totals(self):
        truth, fibers, callbacks, manifest = A22EvidenceTests().harness()
        row = next(r for r in callbacks if r.get("CallbackAddr"))
        row.update(
            RingStatus="tail_mismatch",
            HeadBlinkPosition=1,
            RingNodesWalked=2,
            NonzeroThroughBlink=row["ObservedNonzeroSlots"],
            NonzeroAfterBlink=1,
            ObservedNonzeroSlots=row["ObservedNonzeroSlots"] + 1,
            SlotCountStatus="partial",
        )
        with self.assertRaisesRegex(ValueError, "Incomplete current registration or slot count"):
            compare_capture(truth, fibers, callbacks, manifest)

    def test_strict_comparison_rejects_contradictory_ring(self):
        for change in [
            dict(RingStatus="tail_mismatch"),
            dict(HeadBlinkPosition=1),
            dict(NonzeroAfterBlink=0),
            dict(NonzeroThroughBlink=1),
            dict(RingNodesWalked=True),
            dict(Flags="FLS_RING_INCOMPLETE"),
            dict(ObservedNonzeroSlots=True),
        ]:
            with self.subTest(change=change):
                t, f, c, m = A22EvidenceTests().harness()
                c[0].update(
                    RingStatus="closed",
                    RingNodesWalked=2,
                    HeadBlinkPosition=2,
                    NonzeroThroughBlink=None,
                    NonzeroAfterBlink=None,
                )
                self.assertEqual(compare_capture(t, f, c, m)["verified_slot_values"], 1)
                c[0].update(change)
                with self.assertRaisesRegex(ValueError, "Contradictory ring completeness"):
                    compare_capture(t, f, c, m)

    def test_hop_budget_never_becomes_a_tail_mismatch(self):
        cache = FlsSlotTests().cache()
        h, a, b = 0x10000, 0x20000, 0x30000
        data = {h: (a, a), a: (b, h), b: (h, a)}
        cache.layer = SimpleNamespace(read=lambda va, n, pad=False: struct.pack("<QQ", *data[va]))
        review = core._RingObservation()
        nodes, complete = core._walk_fls_ring(cache.layer, h, False, 1, observation=review)
        self.assertEqual((nodes, complete, review.status), ([a], False, "hop_limit"))
        self.assertIsNone(review.split_at(nodes, complete))


class VolatilityLayerTests(unittest.TestCase):
    """Check read boundaries and column types with a real BufferDataLayer and TreeGrid."""

    def test_layer_to_treegrid(self):
        from volatility3.framework import contexts, renderers
        from volatility3.framework.layers.physical import BufferDataLayer

        from .plugin import FiberScan

        # Independent layout fixture. The nominal FLS field fits in the same
        # private page as the header, so discovery must not fetch it twice.
        data = bytearray(0x60000)
        for offset, value in [
            (0x10, 0x40000),
            (0x18, 0x3F000),
            (0x20, 0x30000),
            (0xC8, 0x3FF00),
            (0x128, 0x51000),
            (0x510, 0x41000),
        ]:
            struct.pack_into("<Q", data, 0x20000 + offset, value)
        context = contexts.Context()
        layer = BufferDataLayer(context, "test", "fixture", bytes(data))
        context.layers.add_layer(layer)
        vads = [
            core.VadRec(0x20000, 0x20FFF, "PAGE_READWRITE", True, None, False),
            core.VadRec(0x30000, 0x3FFFF, "PAGE_READWRITE", True, None, False),
            core.VadRec(0x50000, 0x5FFFF, "PAGE_EXECUTE_READ", False, "demo.exe", True),
        ]
        cache = ProcessCacheTests().make_cache(vads=vads)
        cache.build_number = 26300
        cache.layer = layer
        cache.fls_callbacks_complete[False] = True
        cache.fls_mechanism[False] = "rtlp_fls_context"
        cache.fls_resolution[False] = "RESOLVED"
        cache.fls_high_index[False] = 6
        engine = core.HeuristicEngine(context, "kernel", protect_tables=({}, {}))
        config = {"all": True, "deep-max-read-attempts": 1, "deep-max-read-bytes": 4096}
        scan = core.FiberScanner(context, config, "kernel", engine)
        with patch.object(engine, "get_cache", return_value=cache):
            rows = list(
                scan._deep(
                    None,
                    layer,
                    cache,
                    1,
                    "demo",
                    "1",
                    [(core.OFFSETS_X64, core.USER_MAX_64)],
                    set(),
                    False,
                )
            )
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.heuristic_errors, [])
        self.assertEqual(
            (row.fiber_addr, row.fiber_fls_data, row.entry_ip), (0x20000, 0x41000, 0x51000)
        )
        self.assertEqual(scan.stats["deep_candidate_reused_bytes"], 8)
        self.assertEqual(scan.stats["deep_read_attempts"], 1)
        self.assertEqual(scan.stats["deep_io_bytes"], 4096)
        self.assertEqual(scan.stats["deep_bytes_unscanned"], 65536)
        for schema, formatter in [
            (FiberScan._compact_columns, FiberScan._format_compact_row),
            (FiberScan._verbose_columns, FiberScan._format_verbose_row),
        ]:
            grid = renderers.TreeGrid(
                schema(), iter([(0, formatter(row)), (0, formatter(scan._summary_row()))])
            )
            grid.populate()
            self.assertEqual(grid.row_count, 2)

    def test_real_empty_layer_has_no_candidates(self):
        from volatility3.framework import contexts
        from volatility3.framework.layers.physical import BufferDataLayer

        layer = BufferDataLayer(contexts.Context(), "test", "zero", bytes(0x12000))
        report = {}
        runs = list(core.iter_mapped_runs(layer, 0x10000, 0x3000, stats=report))
        self.assertEqual((report["bytes_read"], report["bytes_missing"]), (8192, 4096))
        for off in (core.OFFSETS_X86, core.OFFSETS_X64):
            self.assertFalse(
                [p for va, run in runs for p in core.candidate_positions(run, off, va)]
            )


def _capture_metrics(flags):
    # Summary values include free text as well as integers. Match whole fields,
    # so a malformed number cannot be read as its leading integer.
    if not isinstance(flags, str):
        raise ValueError("Invalid summary flags")
    totals = {}
    keys = set()
    for token in flags.split(","):
        key, sep, value = token.strip().partition("=")
        if sep and re.fullmatch(r"\w+", key):
            if key in keys:
                raise ValueError("Duplicate summary metric")
            keys.add(key)
            if re.fullmatch(r"[0-9]+", value):
                totals[key] = value
    return totals


def _capture_view(truth, metrics, callback_metrics, arch, strict):
    for summary in (metrics, callback_metrics):
        if "selected_pid" in summary and summary["selected_pid"] != str(truth["pid"]):
            raise ValueError("Selected PID conflicts with ground truth")
    build = metrics.get("build_number")
    other = callback_metrics.get("build_number")
    if (build and other and build != other) or (
        strict and (not build or not other or build == "0")
    ):
        raise ValueError("Missing or inconsistent Windows build")
    if strict and callback_metrics.get("selected_pid") != str(truth["pid"]):
        raise ValueError("Inconclusive callback process identity")
    if strict and (
        not 0 < int(metrics.get(f"teb_read_{arch}", 0)) <= int(metrics["threads_total"])
        or "fibers_found" not in metrics
    ):
        raise ValueError("Inconclusive thread coverage or fiber count")


def _capture_manifest(manifest, metrics, truth, count):
    overview = manifest["scan_overview"]
    if (
        manifest.get("manifest_schema_version") != 2
        or manifest.get("coverage_gaps")
        or manifest.get("omitted_coverage_gaps")
        or overview["omitted_fiber_records"]
        or overview["coverage_gaps_count"]
        or type(overview["total_fibers_evaluated"]) is not int
        or overview["total_fibers_evaluated"] != count
        or len(manifest["fibers"]) != count
    ):
        raise ValueError("Missing or incomplete manifest records")
    if manifest.get("dump_config", {}).get("pid", [truth["pid"]]) != [truth["pid"]]:
        raise ValueError("Manifest selected PID mismatch")
    summary = manifest.get("summary")
    if summary is not None and (
        summary["verdict"] != "SUMMARY" or _capture_metrics(", ".join(summary["flags"])) != metrics
    ):
        raise ValueError("Manifest summary differs from grid")
    # The bounded metrics dictionary can be truncated. Check every supplied
    # numeric field against its originating grid, including counters of zero.
    for key, value in overview.get("metrics", {}).items():
        if key in metrics and (type(value) is not int or value != int(metrics[key])):
            raise ValueError("Manifest summary metric mismatch")


def _capture_identity(truth, entry, row):
    """Recompute the join key from the process instance and compare both projections."""
    identity = entry.get("process_identity")
    wanted = core._evidence_id(
        "fiber", identity, truth["pid"], truth["pointer_width"] == 32, row["FiberAddr"]
    )
    if not identity or entry.get("evidence_id") != wanted or row["EvidenceID"] != wanted:
        raise ValueError("Manifest identity mismatch")
    if entry.get("association_status") == "ambiguous" or entry.get("fls_ownership") == "shared":
        raise ValueError("Ambiguous thread or shared FLS ownership")
    for column, field in (
        ("Discovery", "discovery_source"),
        ("Analysis", "analysis_status"),
        ("Verdict", "verdict"),
        ("FlsRegistration", "fls_registration_status"),
        ("FlsSlots", "fls_slot_status"),
        ("FlsAssociation", "fls_association"),
    ):
        if row.get(column) != entry[field]:
            raise ValueError(f"Grid/manifest mismatch for {column}")
    if row.get("FlsIndices") != (",".join(map(str, entry["fls_slot_indices"])) or "-"):
        raise ValueError("Grid/manifest slot index mismatch")
    return identity


def _capture_registrations(observed, identity, truth):
    for idx, row in observed.items():
        expected_id = core._evidence_id(
            "fls",
            identity,
            truth["pid"],
            truth["pointer_width"] == 32,
            row.get("FlsContext") or 0,
            idx,
            row["CallbackAddr"],
        )
        if row.get("EvidenceID") != expected_id:
            raise ValueError("Callback process identity mismatch")


def _capture_rows(rows, truth, fiber_scan):
    # An empty artifact list is ambiguous until the summary confirms a scan took place.
    summaries = [row for row in rows if row["Verdict"] == "SUMMARY"]
    if len(summaries) != 1:
        raise ValueError("Missing or duplicate scan summary")
    flags = summaries[0]["Flags"]
    totals = _capture_metrics(flags)
    if totals.get("processes_total") != "1" or (
        fiber_scan and int(totals.get("threads_total", "0")) < 1
    ):
        raise ValueError("No confirmation of single-process and thread enumeration")
    if any(r["Verdict"] in {"ERROR", "COVERAGE_GAP"} for r in rows):
        raise ValueError("Scan error or explicit coverage gap needs manual review")
    artifacts = [r for r in rows if r["Verdict"] != "SUMMARY"]
    if any(type(r["PID"]) is not int or r["PID"] != truth["pid"] for r in artifacts):
        raise ValueError("Results are not restricted to the ground-truth PID")
    field = "FiberAddr" if fiber_scan else "CallbackAddr"
    if any(
        not r.get(field) and (fiber_scan or "NO_CALLBACKS_OBSERVED" not in r["Flags"])
        for r in artifacts
    ):
        raise ValueError("Unrecognized result without an address")
    addressed = [r for r in artifacts if r.get(field)]
    if any(type(row[field]) is not int or row[field] <= 0 for row in addressed):
        raise ValueError("Invalid observed address")
    if len(addressed) != len(artifacts) and len(artifacts) != 1:
        raise ValueError("Contradictory empty callback table")
    return addressed, flags, totals


def _capture_slots(truth, rows, manifest, registered, observed, node_count):
    """Verify both the logical slot and its unique ownership in this known workload."""
    contexts = set()
    identities = set()
    callback_table = {i: r["CallbackAddr"] for i, r in observed.items()}
    # Join by address and evidence ID. Scan order can differ between the grid and manifest.
    by_addr = {r["FiberAddr"]: r for r in rows}
    actual = {}
    seen = set()
    for entry in manifest["fibers"]:
        address = int(entry["fiber_addr"], 16)
        if (
            address in seen
            or address not in by_addr
            or type(entry["pid"]) is not int
            or entry["pid"] != truth["pid"]
            or entry["is_32bit"] is not (truth["pointer_width"] == 32)
            or not entry.get("evidence_id")
            or entry["evidence_id"] != by_addr[address]["EvidenceID"]
        ):
            raise ValueError("Manifest identity mismatch")
        seen.add(address)
        rendered = by_addr[address]
        identities.add(_capture_identity(truth, entry, rendered))
        indices = entry["fls_callback_indices"]
        pointers = entry["fls_callback_pointers"]
        if (
            len(indices) != len(set(indices))
            or dict(zip(indices, (int(ptr, 16) for ptr in pointers), strict=True)) != callback_table
        ):
            raise ValueError("Manifest callback table mismatch")
        if (
            type(entry["is_active"]) is not bool
            or entry["is_active"] != (rendered["State"] == "Active")
            or (entry["is_active"] and entry["tid"] != truth["tid"])
            or entry["tid"] != (rendered["TID"] or 0)
        ):
            raise ValueError("Manifest thread or state mismatch")
        if entry["fls_slot_status"] == "known_null":
            source = "teb_fls_data" if entry["is_active"] else "fiber_fls_data"
            if entry[source + "_known"] is not True or int(entry[source], 16) != 0:
                raise ValueError("Unconfirmed null FLS context")
            if entry["fls_association"] != "no_context" or not entry["fls_slots_complete"]:
                raise ValueError("Inconsistent null context state")
            if entry["fls_slot_observations"] or entry["fls_slot_indices"]:
                raise ValueError("Null FLS context with observations")
            continue
        if (
            entry["fls_slot_status"] != "complete"
            or entry["fls_association"] != "member"
            or entry["fls_registration_status"] != "complete"
        ):
            raise ValueError("Unverified or unreadable slot association")
        if (
            entry["fls_callbacks_complete"] is not True
            or entry["fls_slots_complete"] is not True
            or entry["fls_slots_attempted"] is not True
            or entry["fls_value_source"] != ("current_teb" if entry["is_active"] else "fiber")
        ):
            raise ValueError("Unverified slot source")
        source = "teb_fls_data" if entry["is_active"] else "fiber_fls_data"
        if entry[source + "_known"] is not True or not 0 < int(entry[source], 16) < (
            1 << truth["pointer_width"]
        ):
            raise ValueError("Unconfirmed slot context")
        context = int(entry[source], 16)
        if context in contexts:
            raise ValueError("Shared FLS context in controlled workload")
        contexts.add(context)
        indices = set()
        for obs in entry["fls_slot_observations"]:
            idx = obs["index"]
            if (
                type(idx) is not int
                or idx < 0
                or idx in indices
                or int(obs["context_addr"], 16) != context
                or not int(obs["context_addr"], 16)
            ):
                raise ValueError("Slot context or uniqueness mismatch")
            indices.add(idx)
            if idx in registered:
                if not obs["callback_addr"] or int(obs["callback_addr"], 16) != registered[idx]:
                    raise ValueError("Slot callback mismatch")
                actual[address, idx] = int(obs["raw_value"], 16)
        if sorted(indices) != sorted(entry["fls_slot_indices"]):
            raise ValueError("Slot observations missing from manifest")
    if seen != set(by_addr) or len(identities) != 1:
        raise ValueError("Manifest coverage or process mismatch")
    if contexts and (node_count is None or len(contexts) > node_count):
        raise ValueError("More populated contexts than ring members")
    _capture_registrations(observed, identities.pop(), truth)
    expected = {
        (int(f["address"], 16), s["index"]): int(s["value_address"], 16)
        for f in truth["fibers"]
        for s in f["slots"]
    }
    if actual != expected:
        raise ValueError("Per-fiber slot identity or raw value mismatch")
    return len(actual)


def compare_capture(truth, fibers, callbacks, manifest=None, *, counts_only=False):
    """Verify the controlled harness. Archived counts require explicit opt-in."""
    for field in ("pid", "tid", "live_fibers", "harness_populated_slots"):
        if type(truth[field]) is not int or truth[field] < 0:
            raise ValueError(f"Invalid ground-truth {field}")
    frows, fflags, metrics = _capture_rows(fibers, truth, True)
    crows, cflags, callback_metrics = _capture_rows(callbacks, truth, False)
    width = truth.get("pointer_width")
    if type(width) is not int or width not in (32, 64):
        raise ValueError("Missing or invalid ground-truth pointer width")
    arch = "x86" if width == 32 else "x64"
    strict = manifest is not None or "mode" in truth
    _capture_view(truth, metrics, callback_metrics, arch, strict)
    if manifest is not None:
        _capture_manifest(manifest, metrics, truth, len(frows))
    if any(r.get("Arch") != arch for r in frows + crows):
        raise ValueError("Capture architecture mismatch")
    expected = {int(f["address"], 16): f for f in truth["fibers"]}
    if len(expected) != len(truth["fibers"]) or len(expected) != truth["live_fibers"]:
        raise ValueError("Ground-truth count or uniqueness mismatch")
    if set(expected).intersection(int(a, 16) for a in truth["deleted_fibers"]):
        raise ValueError("Ambiguous live and deleted ground-truth address")
    if {int(a, 16) for a in truth["deleted_fibers"]}.intersection(r["FiberAddr"] for r in frows):
        raise ValueError("A deleted address was returned")
    if len(frows) != len(expected) or {r["FiberAddr"] for r in frows} != set(expected):
        raise ValueError("Missing, duplicated or unexpected fiber addresses")
    if "fibers_found" in metrics and int(metrics["fibers_found"]) != len(frows):
        raise ValueError("Fiber summary count mismatch")
    if expected and sum(f["state"] == "active" for f in expected.values()) != 1:
        raise ValueError("Expected exactly one active harness fiber")
    for row in frows:
        state = expected[row["FiberAddr"]]["state"]
        if state == "active":
            if row["State"] != "Active" or row["TID"] != truth["tid"] or row["Discovery"] != "teb":
                raise ValueError("Active thread association mismatch")
        elif state not in ("never_executed", "suspended") or (
            row["State"],
            row["Discovery"],
        ) not in {("Candidate(Deep)", "deep_scan"), ("Candidate(Reference)", "pointer_graph")}:
            raise ValueError("Dormant candidate state mismatch")
    registered = {cb["index"]: int(cb["address"], 16) for cb in truth["callbacks"]}
    if any(type(i) is not int or i < 0 for i in registered):
        raise ValueError("Invalid expected callback index")
    if len(registered) != len(truth["callbacks"]):
        raise ValueError("Duplicate expected callback registration")
    counts = collections.Counter()
    for f in expected.values():
        indices = [s["index"] for s in f["slots"]]
        if (
            any(type(i) is not int for i in indices)
            or len(set(indices)) != len(indices)
            or not set(indices).issubset(registered)
        ):
            raise ValueError("Duplicate or unregistered harness slot")
        counts.update(indices)
    if sum(counts.values()) != truth["harness_populated_slots"]:
        raise ValueError("Inconsistent harness slot total")
    observed = {r["SlotIndex"]: r for r in crows}
    if len(observed) != len(crows):
        raise ValueError("Duplicate observed callback registration")
    # A20 archives may lack list diagnostics. Current runs must supply
    # a consistent walk for every index, including runtime registrations.
    ring_fields = {
        "RingStatus",
        "RingNodesWalked",
        "HeadBlinkPosition",
        "NonzeroThroughBlink",
        "NonzeroAfterBlink",
    }
    has_ring_fields = strict or any(ring_fields.intersection(row) for row in crows)
    node_count = None
    # The harness may share the process with runtime-owned callback indices.
    for idx, addr in registered.items():
        row = observed.get(idx)
        if not row or row["CallbackAddr"] != addr:
            raise ValueError("Callback registration mismatch")
        if manifest is not None and (
            row.get("SlotCountStatus") != "complete" or row.get("RegistrationStatus") != "complete"
        ):
            raise ValueError("Incomplete current registration or slot count")
        if (
            row.get("SlotCountStatus", "complete") != "complete"
            or row.get("RegistrationStatus", "complete") != "complete"
            or "FLS_SLOT_COUNT_INCOMPLETE" in row["Flags"]
            or "FLS_CALLBACKS_INCOMPLETE" in row["Flags"]
        ):
            raise ValueError("Incomplete callback registration or slot count")
    for idx, row in observed.items():
        if type(idx) is not int or idx < 0:
            raise ValueError("Invalid callback index")
        total = row["ObservedNonzeroSlots"]
        if "FLS_RING_INCOMPLETE" in row["Flags"]:
            raise ValueError("Contradictory ring completeness")
        if has_ring_fields:
            walked = row.get("RingNodesWalked")
            position = row.get("HeadBlinkPosition")
            if (
                not ring_fields.issubset(row)
                or row["RingStatus"] != "closed"
                or type(walked) is not int
                or not 0 <= walked <= core._MAX_FLS_RING_HOPS
                or (node_count is not None and walked != node_count)
                or (walked and (type(position) is not int or position != walked))
                or (not walked and position is not None)
                or row["NonzeroThroughBlink"] is not None
                or row["NonzeroAfterBlink"] is not None
                or type(total) is not int
                or not 0 <= total <= walked
            ):
                raise ValueError("Contradictory ring completeness")
            node_count = walked
        if idx in registered and (type(total) is not int or total != counts[idx]):
            raise ValueError("Per-index slot count mismatch")
    if node_count is not None:
        for summary in (metrics, callback_metrics):
            if "fls_ring_closed" in summary and int(summary["fls_ring_closed"]) == 0:
                raise ValueError("Ring closure summary mismatch")
            if (
                summary.get("fls_ring_closed", "1") == "1"
                and "fls_ring_nodes_walked" in summary
                and int(summary["fls_ring_nodes_walked"]) != node_count
            ):
                raise ValueError("Ring node summary mismatch")
    if "fls_callbacks_evaluated" in callback_metrics and int(
        callback_metrics["fls_callbacks_evaluated"]
    ) != len(crows):
        raise ValueError("Callback summary count mismatch")
    verified = None
    if not expected:
        # Zero findings only count as a negative control when the intended thread was observed.
        if registered or truth.get("mode", "control") != "control":
            raise ValueError("Invalid negative control")
        proof = f"negative_teb_{truth['pid']}_{truth['tid']}_{arch}"
        if (
            metrics.get(proof) != "1"
            or not int(metrics.get(f"teb_read_{arch}", 0))
            or int(metrics.get("fibers_found", -1)) != 0
        ):
            raise ValueError(
                "Inconclusive control: no confirmed negative user TEB for expected PID/TID/view"
            )
        if callback_metrics.get("selected_pid") != str(truth["pid"]):
            raise ValueError("Inconclusive control: missing callback process identity")
        scope = "observed_negative_teb"
    elif truth.get("mode", "fibers") != "fibers":
        raise ValueError("Unexpected workload mode")
    elif manifest is not None:
        verified = _capture_slots(truth, frows, manifest, registered, observed, node_count)
        scope = "addresses_registrations_and_slot_values"
    elif counts_only and "mode" not in truth:
        # Older captures lack per-slot manifests. Keep that weaker result explicit.
        scope = "historical_counts_only"
    else:
        raise ValueError("Positive comparison requires the FiberScan master manifest")
    return {
        "comparison_schema_version": 2,
        "scope": scope,
        "matched_fibers": len(expected),
        "matched_callbacks": len(registered),
        "extra_callbacks": len(crows) - len(registered),
        "aggregate_nonzero": sum(counts.values()),
        "verified_slot_values": verified,
        "partial_fibers": sum(r["Analysis"] != "complete" for r in frows),
        "summary_flags": [fflags, cflags],
    }


class CaptureComparisonTests(unittest.TestCase):
    def test_control_and_pid_mismatch(self):
        truth = dict(
            pid=7,
            tid=19,
            pointer_width=64,
            fibers=[],
            callbacks=[],
            deleted_fibers=[],
            live_fibers=0,
            harness_populated_slots=0,
        )
        summary = dict(
            Verdict="SUMMARY",
            FiberAddr=None,
            CallbackAddr=None,
            Flags="processes_total=1, threads_total=1, selected_pid=7, teb_read_x64=1, negative_teb_7_19_x64=1, fibers_found=0",
        )
        self.assertEqual(compare_capture(truth, [summary], [summary])["matched_fibers"], 0)
        for flags in (
            "",
            "processes_total=1, threads_total=0",
            "processes_total=2, threads_total=1",
        ):
            with self.subTest(flags=flags), self.assertRaisesRegex(ValueError, "enumeration"):
                compare_capture(truth, [dict(summary, Flags=flags)], [summary])
        with self.assertRaisesRegex(ValueError, "PID"):
            compare_capture(truth, [summary, dict(PID=8, Verdict="INFO")], [summary])
        with self.assertRaisesRegex(ValueError, "summary"):
            compare_capture(truth, [], [summary])

    def test_duplicate_or_incomplete_callback_is_rejected(self):
        truth = dict(
            pid=7,
            tid=19,
            pointer_width=64,
            fibers=[],
            callbacks=[dict(index=2, address="0x50000")],
            deleted_fibers=[],
            live_fibers=0,
            harness_populated_slots=0,
        )
        summary = dict(
            Verdict="SUMMARY",
            FiberAddr=None,
            CallbackAddr=None,
            Flags="processes_total=1, threads_total=1, selected_pid=7, teb_read_x64=1, negative_teb_7_19_x64=1, fibers_found=0",
        )
        row = dict(
            PID=7,
            Arch="x64",
            Verdict="INFO",
            SlotIndex=2,
            CallbackAddr=0x50000,
            ObservedNonzeroSlots=0,
            Flags="FLS_SLOT_COUNT_INCOMPLETE",
        )
        with self.assertRaisesRegex(ValueError, "Incomplete"):
            compare_capture(truth, [summary], [row, summary])
        with self.assertRaisesRegex(ValueError, "registration"):
            compare_capture(truth, [summary], [row, row, summary])


class A22EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.engine = core.HeuristicEngine(None, "k", protect_tables=({}, {}))

    def test_private_nonexec_registration_is_visible_without_score_inflation(self):
        vad = core.VadRec(0x50000, 0x5FFFF, "PAGE_READWRITE", True, None, False)
        rows = A21AuditRegressions.callback(vad, leaf="nx")
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0].score, rows[0].verdict), (0, "INFO"))
        self.assertIn("FLS_CALLBACK_PRIVATE_NONEXEC_NX", rows[0].flags)
        self.assertNotIn(
            "FLS_CALLBACK_PRIVATE_NONEXEC_NX",
            A21AuditRegressions.callback(vad, leaf="unknown")[0].flags,
        )

    def test_filename_cannot_change_protection_evidence(self):
        for filename in (
            "normal.dll",
            "EXECUTE.dll",
            "PTE_LEAF:UNAVAILABLE",
            "PRIVATE_RW_VAD_LEAF_NX_CLEAR",
            "VAD_PROTECTION_UNREADABLE",
        ):
            with self.subTest(name=filename):
                vad = core.VadRec(0x50000, 0x5FFFF, "PAGE_READWRITE", False, filename, True)
                row = core.FiberResult(
                    target_addr=0x50000, target_source="saved_ip", stack_limit=0x50000
                )
                self.engine._vad(
                    row,
                    SimpleNamespace(find_vad=lambda a, vad=vad: vad, page_pte_state=lambda a: "nx"),
                )
                self.engine._score(row)
                self.assertEqual(row.analysis_notes, [])
                self.assertFalse(row.target_rw_leaf_clear or row.protection_missing)
                cb = A21AuditRegressions.callback(
                    vad, section=(".text", True), leaf="nx", show_all=True
                )[0]
                self.assertEqual(
                    (cb.analysis_status, cb.protection_status), ("complete", "initial_and_leaf")
                )

    def ring(self, nodes, complete=True, active=False):
        vad = core.VadRec(0x90000, 0x9FFFF, "PAGE_EXECUTE_READ", True, None, False)
        cache = ProcessCacheTests().make_cache(vads=[vad])
        cache.build_number = 17763
        cache.fls_ring_nodes[False] = nodes
        cache.fls_ring_complete[False] = complete
        cache.fls_mechanism[False] = "peb_legacy"
        cache.fls_callbacks_complete[False] = True
        cache.fls_callbacks[False] = {2: 0x90000}
        cache.page_pte_state = lambda addr: "exec"
        row = core.FiberResult(
            is_active=active,
            fiber_fls_data_known=True,
            fiber_fls_data=0x40000,
            teb_fls_data_known=active,
            teb_fls_data=0x40000 if active else 0,
        )
        with patch.object(
            core, "read_unpadded", return_value=struct.pack("<128Q", 0, 0, 9, *([0] * 125))
        ):
            self.engine._fls(row, cache)
        self.engine._score(row)
        return row

    def test_ring_membership_and_overlap(self):
        for active in (False, True):
            for nodes, complete, status in [
                ([0x40000], True, "member"),
                ([0x50000], True, "outside_ring"),
                ([0x40000], False, "ring_incomplete"),
                ([0x40000, 0x40000], True, "duplicate_nodes"),
                ([0x40000, 0x40020], True, "overlap"),
            ]:
                with self.subTest(active=active, status=status):
                    row = self.ring(nodes, complete, active)
                    self.assertEqual(row.fls_association, status)
                    self.assertEqual(row.fls_slot_observations[0]["raw_value"], "0x9")
                    self.assertEqual(row.score, 20 if status == "member" else 0)
                    self.assertEqual(
                        row.fls_callback_confidence, "high" if status == "member" else ""
                    )
                    if status != "member":
                        self.assertEqual(row.analysis_status, "partial")
                        self.assertFalse(row.fls_exec_callbacks)
                        self.assertIn("FLS_ASSOCIATION_UNVERIFIED", row.flags)

    def test_known_null_never_seeds_from_stale_pointer(self):
        row, cache, _ = FlsHeuristicTests().fixture(is_active=True, teb_fls_data_known=True)
        cache.build_number = 26300
        cache.fls_mechanism.clear()
        self.engine._fls(row, cache)
        cache.ensure_rtlp_fls_from_seed.assert_not_called()
        cache.read_fls_slots.assert_not_called()
        self.assertEqual(row.fls_slot_status, "known_null")

    def test_resolution_registration_and_slot_states(self):
        from .plugin import FiberScan

        for known, registered in [(False, True), (True, True), (True, False)]:
            cache = FlsSlotTests().cache(17763)
            cache.fls_mechanism[False] = "peb_legacy"
            cache.fls_resolution[False] = "RESOLVED"
            cache.fls_callbacks_complete[False] = registered
            row = core.FiberResult(is_active=False, fiber_fls_data_known=known)
            self.engine._fls(row, cache)
            fields = dict(
                zip(
                    [n for n, _ in FiberScan._verbose_columns()],
                    FiberScan._format_verbose_row(row),
                    strict=True,
                )
            )
            self.assertEqual(fields["FlsRegistration"], "complete" if registered else "partial")
            self.assertEqual(fields["FlsSlots"], "known_null" if known else "unavailable")
            self.assertEqual(row.analysis_status, "complete" if known and registered else "partial")

    def test_stack_window_unknown_sp(self):
        row = core.FiberResult(
            is_active=False,
            stack_limit=0x50000,
            stack_base=0x80000,
            dealloc_stack=0x50000,
            saved_sp=0,
            saved_ip=0x99000,
        )
        self.engine._resolve(
            row,
            SimpleNamespace(find_vad=lambda a: None, vads_complete=True),
            SimpleNamespace(read=lambda a, n, pad=False: bytes(n)),
        )
        self.assertEqual(self.engine.stats["stack_unscanned_bytes"], 131072)
        self.assertEqual(row.stack_excluded_prefix, 131072)
        self.assertIn("bounded_stack", row.scope_limits)

    def test_stack_retention_counts_distinct_and_repeated(self):
        vad = core.VadRec(0x90000, 0x9FFFF, "PAGE_EXECUTE_READ", True, None, False)
        cache = SimpleNamespace(
            find_vad=lambda a: vad if a >= vad.start else None, page_pte_state=lambda a: "exec"
        )
        for n, unique in ((16, 16), (17, 17), (48, 1), (49, 1), (512, 512)):
            with self.subTest(total=n, unique=unique):
                stack = struct.pack(
                    "<512Q", *([0x90080 + (i % unique) * 8 for i in range(n)] + [0] * (512 - n))
                )

                def read(a, length, pad=False, data=stack):
                    return (
                        data[a - 0x50000 : a - 0x50000 + length]
                        if 0x50000 <= a < 0x51000
                        else bytes(length)
                    )

                row = core.FiberResult(
                    is_active=False, stack_base=0x51000, stack_limit=0x50000, saved_sp=0x50000
                )
                self.engine._scan_stack(row, cache, SimpleNamespace(read=read), 0x50000)
                self.assertEqual(sum(row.stack_hits.values()), n)
                self.assertEqual(
                    len(row.stack_evidence) + sum(row.stack_records_omitted.values()), n
                )
                self.assertEqual(
                    len(row.unbacked_stack_ptrs) + sum(row.stack_addresses_omitted.values()),
                    unique,
                )
                self.assertEqual(
                    "stack_evidence_truncated" in row.scope_limits, n > 48 or unique > 16
                )

    def test_entropy_sample_includes_target(self):
        from .plugin import FiberScan

        self.engine.s_size = 256
        page = bytes(range(256)) + bytes(4096 - 256)
        vad = core.VadRec(0x50000, 0x50FFF, "PAGE_READWRITE", True, None, False)
        layer = SimpleNamespace(read=lambda a, n, pad=False: page[a - 0x50000 : a - 0x50000 + n])
        for target in (0x50000, 0x50F00, 0x50FFF):
            row = core.FiberResult(target_addr=target)
            self.engine._entropy(row, SimpleNamespace(find_vad=lambda a: vad), layer)
            self.assertEqual(row.high_entropy, target == 0x50000)
            self.assertIn("contains_target=yes", FiberScan._format_verbose_row(row)[-1])
            self.assertTrue(
                row.entropy_sample_va <= target < row.entropy_sample_va + row.entropy_sample_size
            )

    def test_invalid_custom_rules_always_reported(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "bad.yar")
            path.write_text("deliberately invalid rule")
            self.engine.yara_scanner = core.YaraScanner(path)
            for summary in (
                core.FlsScanner(None, {}, "k", self.engine)._summary(),
                core.FiberScanner(None, {}, "k", self.engine)._summary_row(),
            ):
                self.assertEqual(summary.analysis_status, "partial")
                self.assertIn("yara_custom=rejected", summary.flags)
                self.assertIn("yara_source_bytes_scanned=0", summary.flags)

    def test_control_requires_observed_negative_teb(self):
        from .plugin import FiberScan

        fixture = FlsScannerIntegrationTests()
        proc = fixture.process()
        thread = SimpleNamespace(
            CrossThreadFlags=0, Tcb=SimpleNamespace(Teb=0), Cid=SimpleNamespace(UniqueThread=19)
        )
        proc.ThreadListHead.to_list.return_value = [thread]
        for address in (0, 0x20000):
            thread.Tcb.Teb = address
            helper = fixture.scanner()
            helper.eng.stats = collections.Counter()
            scanner = core.FiberScanner(helper.ctx, {"pid": [7], "all": True}, "k", helper.eng)
            with (
                patch.object(
                    core, "check_build", return_value=(core.SupportLevel.TARGETED, 17763, "ok")
                ),
                patch.object(core.pslist.PsList, "list_processes", return_value=[proc]),
                patch.object(scanner, "_user_boundary", return_value=core.USER_MAX_64),
                patch.object(
                    scanner,
                    "_read_teb",
                    return_value=core.TebInfo(0, core.ReadStatus.READABLE, has_fiber=False),
                ),
            ):
                rows = list(scanner.scan())
            self.assertEqual(len(rows), 1)
            row = dict(
                zip(
                    [n for n, _ in FiberScan._verbose_columns()],
                    FiberScan._format_verbose_row(rows[0]),
                    strict=True,
                )
            )
            truth = dict(
                pid=7,
                tid=19,
                pointer_width=64,
                fibers=[],
                callbacks=[],
                deleted_fibers=[],
                live_fibers=0,
                harness_populated_slots=0,
            )
            callbacks = [dict(Verdict="SUMMARY", Flags="processes_total=1, selected_pid=7")]
            if not address:
                self.assertEqual(row["Analysis"], "partial")
                with self.assertRaisesRegex(ValueError, "Inconclusive"):
                    compare_capture(truth, [row], callbacks)
            else:
                self.assertEqual(
                    compare_capture(truth, [row], callbacks)["scope"], "observed_negative_teb"
                )
                with self.assertRaisesRegex(ValueError, "Inconclusive"):
                    compare_capture(dict(truth, tid=20), [row], callbacks)

    def harness(self):
        truth = dict(
            pid=7,
            tid=19,
            mode="fibers",
            pointer_width=64,
            live_fibers=1,
            deleted_fibers=[],
            callbacks=[dict(index=2, address="0x90000")],
            harness_populated_slots=1,
            fibers=[
                dict(
                    address="0x20000",
                    state="active",
                    slots=[dict(index=2, value_address="0x70000")],
                )
            ],
        )
        row = core.FiberResult(
            pid=7,
            tid=19,
            process_identity="(7,1)",
            fiber_addr=0x20000,
            is_active=True,
            teb_fls_data=0x40000,
            teb_fls_data_known=True,
            analysis_status="partial",
            verdict="PARTIAL",
            fls_value_source="current_teb",
            fls_slots_attempted=True,
            fls_callback_indices=[2],
            fls_callback_pointers=[0x90000],
            fls_slot_indices=[2],
            fls_registration_status="complete",
            fls_association="member",
            fls_slot_status="complete",
            fls_slots_complete=True,
            fls_callbacks_complete=True,
            fls_slot_observations=[
                dict(index=2, context_addr=0x40000, callback_addr=0x90000, raw_value="0x70000")
            ],
        )
        summary = dict(
            Verdict="SUMMARY",
            Flags="processes_total=1, threads_total=1, fibers_found=1, teb_read_x64=1, build_number=26300",
        )
        fibers = [
            dict(
                PID=7,
                TID=19,
                Arch="x64",
                FiberAddr=row.fiber_addr,
                State="Active",
                Discovery="teb",
                EvidenceID=row.evidence_id,
                FlsAssociation="member",
                FlsSlots="complete",
                FlsRegistration="complete",
                FlsIndices="2",
                Analysis="partial",
                Verdict="PARTIAL",
            ),
            summary,
        ]
        callbacks = [
            dict(
                PID=7,
                Arch="x64",
                SlotIndex=2,
                CallbackAddr=0x90000,
                EvidenceID=core._evidence_id("fls", row.process_identity, 7, False, 0, 2, 0x90000),
                RingStatus="closed",
                RingNodesWalked=1,
                HeadBlinkPosition=1,
                NonzeroThroughBlink=None,
                NonzeroAfterBlink=None,
                ObservedNonzeroSlots=1,
                RegistrationStatus="complete",
                SlotCountStatus="complete",
                Flags="",
                Verdict="INFO",
            ),
            dict(Verdict="SUMMARY", Flags="processes_total=1, selected_pid=7, build_number=26300"),
        ]
        manifest = dict(
            manifest_schema_version=2,
            scan_overview=dict(
                omitted_fiber_records=0, coverage_gaps_count=0, total_fibers_evaluated=1
            ),
            fibers=[row.to_dict()],
        )
        return truth, fibers, callbacks, manifest

    def test_strict_slot_and_identity_validation(self):
        truth, fibers, callbacks, manifest = self.harness()
        self.assertEqual(
            compare_capture(truth, fibers, callbacks, manifest)["verified_slot_values"], 1
        )
        with self.assertRaisesRegex(ValueError, "manifest"):
            compare_capture(truth, fibers, callbacks, counts_only=True)
        # Changing a slot value can preserve every count while changing the evidence.
        for field, value in (
            ("raw_value", "0x77777"),
            ("callback_addr", "0x80000"),
            ("context_addr", "0x10000"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                g, f, c, m = self.harness()
                m["fibers"][0]["fls_slot_observations"][0][field] = value
                compare_capture(g, f, c, m)
        for field, value in (
            ("Arch", "x86"),
            ("State", "Candidate(Deep)"),
            ("EvidenceID", "other"),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                g, f, c, m = self.harness()
                f[0][field] = value
                compare_capture(g, f, c, m)
        truth["callbacks"].append(truth["callbacks"][0])
        with self.assertRaisesRegex(ValueError, "Duplicate expected"):
            compare_capture(truth, fibers, callbacks, manifest)

    def test_historical_counts_cannot_validate_new_slot_claims(self):
        g, f, c, m = self.harness()
        del g["mode"]
        with self.assertRaisesRegex(ValueError, "manifest"):
            compare_capture(g, f, c)
        self.assertIsNone(compare_capture(g, f, c, counts_only=True)["verified_slot_values"])
        g["fibers"][0]["slots"][0]["value_address"] = "0x1234"
        with self.assertRaisesRegex(ValueError, "raw value"):
            compare_capture(g, f, c, m)

    def test_manifest_contradictions_are_rejected(self):
        for field, value in (
            ("fls_association", "outside_ring"),
            ("tid", 20),
            ("fls_callbacks_complete", False),
            ("teb_fls_data_known", False),
            ("fls_slot_status", "known_null"),
            ("is_active", False),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                g, f, c, m = self.harness()
                m["fibers"][0][field] = value
                compare_capture(g, f, c, m)

    def test_serialized_master_roundtrip(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory

        g, f, c, _ = self.harness()
        # Use actual registration and slot parsing with a known harness value.
        cache = FlsSlotTests().cache(17763)
        cache.fls_mechanism[False] = "peb_legacy"
        cache.fls_callbacks[False] = {2: 0x90000}
        cache.fls_callbacks_complete[False] = True
        cache.fls_ring_nodes[False] = [0x40000]
        cache.fls_ring_complete[False] = True
        result = core.FiberResult(
            pid=7,
            tid=19,
            process_identity="(7,1)",
            fiber_addr=0x20000,
            teb_fls_data=0x40000,
            teb_fls_data_known=True,
        )
        with patch.object(
            core, "read_unpadded", return_value=struct.pack("<128Q", 0, 0, 0x70000, *([0] * 125))
        ):
            self.engine._fls(result, cache)
        # Match the rendered fixture to this independent parser result.
        f[0].update(Analysis=result.analysis_status, Verdict=result.verdict)
        f[-1]["Flags"] = f[-1]["Flags"].replace("26300", "17763")
        c[-1]["Flags"] = c[-1]["Flags"].replace("26300", "17763")
        with TemporaryDirectory() as tmp:

            def create(name):
                return (Path(tmp) / name).open("wb")

            dumper = core.FiberDumper(create, dump_binaries=False)
            try:
                self.assertTrue(dumper.record(result))
                name = dumper.finalize(
                    core.FiberResult(verdict="SUMMARY", flags=f[-1]["Flags"].split(", "))
                )
                published = json.loads((Path(tmp) / name).read_bytes())
            finally:
                dumper.close()
            self.assertEqual(compare_capture(g, f, c, published)["verified_slot_values"], 1)


class A25ComparisonTests(unittest.TestCase):
    """Alter one observation at a time to test the boundary of a passing claim."""

    @staticmethod
    def fixture():
        return A22EvidenceTests().harness()

    def test_summary_provenance(self):
        for table, key, replacement in (
            (1, "teb_read_x64=1", "teb_read_x64=0"),
            (1, "teb_read_x64=1", "unrelated=1"),
            (1, "fibers_found=1", "unrelated=1"),
            (1, "fibers_found=1", "fibers_found=1.5"),
            (2, "selected_pid=7", "selected_pid=999"),
            (2, "selected_pid=7", "unrelated=7"),
            (2, "build_number=26300", "build_number=22000"),
            (2, "build_number=26300", "unrelated=7"),
        ):
            with self.subTest(table=table, key=key, replacement=replacement):
                data = self.fixture()
                summary = data[table][-1]
                summary["Flags"] = summary["Flags"].replace(key, replacement)
                with self.assertRaises(ValueError):
                    compare_capture(*data)

    def test_grid_manifest_disagreement(self):
        for field, value in [
            ("FlsSlots", "unavailable"),
            ("FlsRegistration", "partial"),
            ("FlsAssociation", "outside_ring"),
            ("FlsIndices", "3"),
            ("Analysis", "complete"),
            ("Verdict", "REVIEW"),
            ("PID", 7.0),
        ]:
            with self.subTest(field=field):
                data = self.fixture()
                data[1][0][field] = value
                with self.assertRaises(ValueError):
                    compare_capture(*data)

    def test_summary_and_coverage_claims_in_manifest(self):
        for field, value in [
            ("coverage_gaps", [{"pid": 7}]),
            ("omitted_coverage_gaps", 1),
            ("manifest_schema_version", 99),
            ("summary", {"verdict": "SUMMARY", "flags": ["fibers_found=2"]}),
            ("dump_config", {"pid": [8]}),
        ]:
            with self.subTest(field=field):
                data = self.fixture()
                data[3][field] = value
                with self.assertRaises(ValueError):
                    compare_capture(*data)
        data = self.fixture()
        data[3]["scan_overview"]["metrics"] = {"fibers_found": 2}
        with self.assertRaises(ValueError):
            compare_capture(*data)

    def test_ids_must_bind_both_scans_to_the_same_process(self):
        for field in ["source", "fiber_id", "callback_id", "claim", "ownership"]:
            with self.subTest(field=field):
                g, f, c, m = self.fixture()
                entry = m["fibers"][0]
                if field == "source":
                    entry["discovery_source"] = "pointer_graph"
                elif field == "fiber_id":
                    f[0]["EvidenceID"] = entry["evidence_id"] = "fiber:unrelated"
                elif field == "callback_id":
                    c[0]["EvidenceID"] = core._evidence_id("fls", "(7,2)", 7, False, 0, 2, 0x90000)
                elif field == "claim":
                    entry["association_status"] = "ambiguous"
                else:
                    entry["fls_ownership"] = "shared"
                with self.assertRaises(ValueError):
                    compare_capture(g, f, c, m)

    def test_extra_registrations_share_one_walk(self):
        g, f, c, m = self.fixture()
        entry = m["fibers"][0]
        entry["fls_callback_indices"].append(3)
        entry["fls_callback_pointers"].append("0x92000")
        eid = core._evidence_id("fls", entry["process_identity"], 7, False, 0, 3, 0x92000)
        c.insert(
            1,
            dict(c[0], SlotIndex=3, CallbackAddr=0x92000, EvidenceID=eid, ObservedNonzeroSlots=0),
        )
        self.assertEqual(compare_capture(g, f, c, m)["extra_callbacks"], 1)
        for change in [
            dict(RingStatus="tail_mismatch"),
            dict(RingNodesWalked=2, HeadBlinkPosition=2),
            dict(Flags="FLS_RING_INCOMPLETE"),
            dict(NonzeroThroughBlink=0),
            dict(ObservedNonzeroSlots=-1),
        ]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare_capture(g, f, [c[0], dict(c[1], **change), c[-1]], m)

    def test_no_implicit_ring_downgrade(self):
        data = self.fixture()
        for field in (
            "RingStatus",
            "RingNodesWalked",
            "HeadBlinkPosition",
            "NonzeroThroughBlink",
            "NonzeroAfterBlink",
        ):
            del data[2][0][field]
        with self.assertRaises(ValueError):
            compare_capture(*data)

    def test_summary_ring_disagreement(self):
        for field in ["fls_ring_nodes_walked=2", "fls_ring_closed=0", "fls_callbacks_evaluated=2"]:
            with self.subTest(field=field):
                data = self.fixture()
                data[2][-1]["Flags"] += ", " + field
                with self.assertRaises(ValueError):
                    compare_capture(*data)

    def test_distinct_fibers_cannot_verify_one_shared_context(self):
        from copy import deepcopy

        g, f, c, m = self.fixture()
        other = deepcopy(m["fibers"][0])
        eid = core._evidence_id("fiber", other["process_identity"], 7, False, 0x30000)
        g.update(live_fibers=2, harness_populated_slots=2)
        g["fibers"].append(
            dict(
                address="0x30000",
                state="suspended",
                slots=[dict(index=2, value_address="0x80000")],
            )
        )
        f.insert(
            1,
            dict(
                f[0],
                FiberAddr=0x30000,
                TID=None,
                State="Candidate(Deep)",
                Discovery="deep_scan",
                EvidenceID=eid,
            ),
        )
        f[-1]["Flags"] = f[-1]["Flags"].replace("fibers_found=1", "fibers_found=2")
        c[0].update(ObservedNonzeroSlots=2, RingNodesWalked=2, HeadBlinkPosition=2)
        m["scan_overview"]["total_fibers_evaluated"] = 2
        other.update(
            fiber_addr="0x30000",
            tid=0,
            is_active=False,
            evidence_id=eid,
            discovery_source="deep_scan",
            fls_value_source="fiber",
            teb_fls_data_known=False,
            teb_fls_data="0x0",
            fiber_fls_data_known=True,
            fiber_fls_data="0x50000",
        )
        obs = other["fls_slot_observations"][0]
        obs.update(context_addr="0x50000", raw_value="0x80000")
        m["fibers"].append(other)
        self.assertEqual(compare_capture(g, f, c, m)["verified_slot_values"], 2)
        other["fiber_fls_data"] = obs["context_addr"] = "0x00040000"
        for raw in ["0x80000", "0x70000"]:
            with self.subTest(raw=raw):
                obs["raw_value"] = g["fibers"][1]["slots"][0]["value_address"] = raw
                with self.assertRaisesRegex(ValueError, "Shared FLS context"):
                    compare_capture(g, f, c, m)


class A25AttributionTests(unittest.TestCase):
    """Confirm that association decisions survive changes of discovery order."""

    @staticmethod
    def scanner(cfg=None):
        helper = ScannerOrchestrationTests()
        scanner = core.FiberScanner(
            helper.scanner().ctx,
            cfg or {},
            "k",
            SimpleNamespace(stats=collections.Counter(), get_cache=lambda *args: SimpleNamespace()),
        )
        scanner._raw_allowed = True
        scanner._native_user_max = core.USER_MAX_64
        return scanner

    def conflict(self, order):
        s = self.scanner()
        proc = ScannerOrchestrationTests().process()
        proc.ThreadListHead.to_list.return_value = [
            SimpleNamespace(
                Cid=SimpleNamespace(UniqueThread=i),
                Tcb=SimpleNamespace(Teb=i * 0x10000),
                CrossThreadFlags=0,
            )
            for i in order
        ]
        s._read_teb = lambda layer, addr, is32: core.TebInfo(
            0x20000,
            core.ReadStatus.READABLE,
            0x90000,
            0x80000,
            0x70000,
            has_fiber=True,
            current_reference=True,
            stack_known=True,
            fls_data=addr + 0x4000,
            fls_known=True,
        )
        s._live_context = lambda thread, *a: (0x60000 + thread.Cid.UniqueThread, 0x88000)
        s._finish = lambda r, *a: [r]
        parsed = core.ParsedFiber(
            0x90000,
            0x80000,
            0x70000,
            0x61000,
            0x88000,
            0,
            (0,) * len(core.OFFSETS_X64.context_reg_names),
            fls_data_known=True,
        )
        with (
            patch.object(core, "read_unpadded", return_value=b""),
            patch.object(core, "parse_fiber", return_value=parsed),
        ):
            rows = list(s._scan_process(proc, 7, "sample", "identity"))
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_conflicting_claims_do_not_assign_owner(self):
        from .plugin import FiberScan

        a = self.conflict([19, 20, 19])
        b = self.conflict([20, 19])
        self.assertEqual(a.to_dict(), b.to_dict())
        self.assertEqual([x["tid"] for x in a.thread_references], [19, 20])
        self.assertEqual((a.live_ip, a.tid, a.teb_addr, a.is_active), (0, 0, 0, False))
        self.assertEqual(FiberScan._state_label(a), "Ambiguous(TEB)")
        self.assertEqual(a.discovery_confidence, "low")
        self.assertEqual(a.analysis_status, "partial")
        core.HeuristicEngine._resolve(None, a, None, None)
        core.HeuristicEngine._fls(None, a, None)
        core.HeuristicEngine._score(None, a)
        self.assertIn("AMBIGUOUS_TEB_REFERENCE", a.flags)
        self.assertEqual((a.target_addr, a.score), (0, 0))
        self.assertEqual(a.active_sp, 0)
        self.assertEqual(a.saved_sp, 0x88000)
        self.assertEqual(a.stack_scan_window(1024), (0, 0))

    def test_shared_context_is_unscored_in_both_orders(self):
        for order in ([True, False], [False, True]):
            index = core._DiscoveryIndex()
            cache = ProcessCacheTests().make_cache(
                vads=[core.VadRec(0x90000, 0x9FFFF, "PAGE_EXECUTE_READ", True, None, False)]
            )
            cache.build_number = 17763
            cache.fls_ring_nodes[False] = [0x40000]
            cache.fls_ring_complete[False] = True
            cache.fls_mechanism[False] = "peb_legacy"
            cache.fls_callbacks_complete[False] = True
            cache.fls_callbacks[False] = {2: 0x90000}
            cache.page_pte_state = lambda addr: "exec"
            for active in order:
                row = core.FiberResult(
                    fiber_addr=0x20000 if active else 0x30000,
                    pid=7,
                    process_identity="same",
                    is_active=active,
                    discovery_source="teb" if active else "deep_scan",
                    fiber_fls_data_known=True,
                    fiber_fls_data=0x40000,
                    teb_fls_data_known=active,
                    teb_fls_data=0x40000 if active else 0,
                )
                index.register(row)
            core._resolve_claims(index)
            self.assertEqual(len({r.fls_group_id for r in index.rows.values()}), 1)
            with patch.object(
                core, "read_unpadded", return_value=struct.pack("<128Q", 0, 0, 9, *([0] * 125))
            ):
                for row in index.rows.values():
                    core.HeuristicEngine._fls(None, row, cache)
                    core.HeuristicEngine._score(None, row)
                    self.assertEqual(
                        (row.fls_association, row.fls_ownership, row.fls_reference_count),
                        ("member", "shared", 2),
                    )
                    self.assertEqual(row.fls_slot_observations[0]["raw_value"], "0x9")
                    self.assertIn("SHARED_FLS_CONTEXT", row.flags)
                    self.assertFalse(row.fls_exec_callbacks)
                    self.assertEqual(row.score, 0)

    def test_view_isolation_and_null_precedence(self):
        index = core._DiscoveryIndex()
        for is32 in (False, True):
            index.register(
                core.FiberResult(
                    is_32bit=is32, fiber_addr=0x11100, teb_fls_data_known=True, teb_fls_data=0x70000
                )
            )
        index.register(
            core.FiberResult(
                fiber_addr=0x22200,
                teb_fls_data_known=True,
                teb_fls_data=0,
                fiber_fls_data_known=True,
                fiber_fls_data=0x70000,
            )
        )
        core._resolve_claims(index)
        self.assertEqual([r.fls_reference_count for r in index.rows.values()], [1, 1, 0])

    def test_reference_record_limit(self):
        index = core._DiscoveryIndex()
        target = core.FiberResult(fiber_addr=0x40000)
        parent = core.FiberResult(fiber_addr=0x50000, teb_fls_data=0x70000, teb_fls_data_known=True)
        index.register(target)
        index.reference((False, 0x40000), parent, "fls", 6)
        for i in range(34):
            index.reference((False, 0x40000), parent, "stack", 0x80000 + 8 * i)
        self.assertEqual(len(target.reference_sources), 32)
        self.assertEqual(target.references_omitted, 3)
        refs = target.to_dict()["reference_sources"]
        self.assertEqual((refs[0]["context_addr"], refs[0]["index"]), ("0x70000", 6))
        self.assertEqual(refs[1]["source_va"], "0x80000")

    def test_linked_sources_preserved(self):
        s = self.scanner()
        parent = core.FiberResult(
            fiber_addr=0x10000, fiber_data=0x20000, user_address_max=core.USER_MAX_64
        )
        seen = core._DiscoveryIndex()
        seen.register(parent)
        s._candidate = lambda *args: core.ParsedFiber(
            0x90000,
            0x80000,
            0x70000,
            0x61000,
            0x88000,
            0,
            (0,) * len(core.OFFSETS_X64.context_reg_names),
        )
        cache = SimpleNamespace(find_vad=lambda addr: SimpleNamespace(private=True))
        with patch.object(
            core, "iter_mapped_runs", return_value=[(0x81000, struct.pack("<QQ", 0, 0x20000))]
        ):
            rows = list(s._linked(parent, None, cache, seen))
        self.assertEqual(len(rows), 1)
        self.assertEqual(
            rows[0].reference_sources,
            [
                dict(parent_addr=0x10000, source="fiber_data"),
                dict(parent_addr=0x10000, source="stack", source_va=0x81008),
            ],
        )

    def test_missing_pid_unknown_architecture(self):
        from .plugin import FiberScan, FlsScan

        s = self.scanner()
        row = s._gap(7, "?", 0, core.ReadStatus.PROCESS_UNREADABLE)
        self.assertIsNone(row.to_dict()["is_32bit"])
        self.assertEqual(FiberScan._format_verbose_row(row)[4], "unknown")
        self.assertEqual(FiberScan._format_compact_row(row)[4], "unknown")
        h = FlsScannerIntegrationTests()
        cb = h.scan(h.scanner({"pid": [7]}), [])[0]
        self.assertEqual(FlsScan._format_row(cb)[2], "unknown")

    def test_no_thread_coverage_in_both_modes(self):
        for cfg in [{}, {"pid": [7]}]:
            s = self.scanner(cfg)
            list(s._scan_process(ScannerOrchestrationTests().process(), 7, "sample", "x"))
            self.assertIn("no_readable_user_teb", s.coverage_reasons)
            self.assertEqual(s._summary_row().analysis_status, "partial")

    def test_empty_registration_status(self):
        h = FlsScannerIntegrationTests()
        s = h.scanner({"all": True})
        s.eng.get_cache.return_value = SimpleNamespace(
            fls_callbacks={},
            fls_callbacks_complete={False: True},
            fls_mechanism={False: "peb_legacy"},
            fls_context_addrs={},
        )
        row = h.scan(s, [h.process()])[0]
        self.assertEqual(
            (row.registration_status, row.slot_count_status), ("complete", "not_applicable")
        )

    def test_mapping_kind(self):
        vad = core.VadRec(0x50000, 0x5FFFF, "PAGE_EXECUTE_READ", False, "example.dat", False)
        r = A21AuditRegressions.callback(vad, leaf="exec")[0]
        self.assertIn("MAPPED_NONIMAGE_EXEC_FLS_CALLBACK", r.flags)
        self.assertNotIn("ANON_EXEC_FLS_CALLBACK", r.flags)
        self.assertEqual(r.score, 0)
        self.assertFalse(core.Protection(vad, "exec", "mapped").describe(True)[0])

    def test_cli_empty_pid_filter(self):
        import argparse

        from volatility3 import cli

        from .plugin import FiberScan, FlsScan

        for cls in [FiberScan, FlsScan]:
            parser = argparse.ArgumentParser()
            cli.CommandLine().populate_requirements_argparse(parser, cls)
            with self.assertRaises(ValueError):
                core._validated_pids(parser.parse_args(["--pid"]).pid)
            self.assertEqual(core._validated_pids(parser.parse_args([]).pid), set())
            self.assertEqual(
                core._validated_pids(parser.parse_args(["--pid", "7", "9", "7"]).pid), {7, 9}
            )

    def test_renderer_to_comparator(self):
        """The examiner's actual JSON uses numeric Hex values and null absent cells."""
        import contextlib
        import io
        import json

        from volatility3.cli.text_renderer import JsonRenderer
        from volatility3.framework import renderers

        from .plugin import FiberScan, FlsScan

        def render(columns, formatter, *rows):
            buf = io.StringIO()
            grid = renderers.TreeGrid(columns(), iter((0, formatter(row)) for row in rows))
            with contextlib.redirect_stdout(buf):
                JsonRenderer().render(grid)
            return json.loads(buf.getvalue())

        truth, _, _, manifest = A22EvidenceTests().harness()
        fiber = core.FiberResult(
            pid=7,
            tid=19,
            process_identity="(7,1)",
            fiber_addr=0x20000,
            teb_addr=0x30000,
            teb_fls_data=0x40000,
            association_status="unique_reference",
            fls_ownership="single_reference",
            fls_reference_count=1,
            fls_group_id=core._evidence_id("fls_context", "(7,1)", 7, False, 0x40000),
            is_active=True,
            teb_fls_data_known=True,
            analysis_status="partial",
            verdict="PARTIAL",
            fls_slot_indices=[2],
            fls_callback_indices=[2],
            fls_callback_pointers=[0x90000],
            fls_value_source="current_teb",
            fls_association="member",
            fls_slot_status="complete",
            fls_registration_status="complete",
            fls_callbacks_complete=True,
            fls_slots_complete=True,
            fls_slots_attempted=True,
            fls_slot_observations=[
                dict(index=2, context_addr=0x40000, callback_addr=0x90000, raw_value="0x70000")
            ],
        )
        s = self.scanner({"pid": [7]})
        s.stats.update(
            processes_total=1, threads_total=1, teb_read_x64=1, fibers_found=1, build_number=26300
        )
        s._problem("partial_fiber_analysis")
        summary = s._summary_row()
        f = render(FiberScan._verbose_columns, FiberScan._format_verbose_row, fiber, summary)
        manifest.update(summary=summary.to_dict(), fibers=[fiber.to_dict()])
        manifest["scan_overview"]["metrics"] = core.FiberDumper._parse_summary_metrics(summary)
        cbs = FlsScannerIntegrationTests().scanner({"pid": [7]})
        cbs.eng = s.eng
        cbs.stats.update(
            processes_total=1, fls_callbacks_evaluated=1, build_number=26300, selected_pid=7
        )
        reg = core.FlsCallbackResult(
            pid=7,
            process_identity="(7,1)",
            slot_index=2,
            callback_addr=0x90000,
            armed_slots_count=1,
            registration_status="complete",
            slot_count_status="complete",
            ring_status="closed",
            ring_nodes_walked=1,
            head_blink_position=1,
        )
        c = render(FlsScan._columns, FlsScan._format_row, reg, cbs._summary())
        self.assertEqual(compare_capture(truth, f, c, manifest)["verified_slot_values"], 1)
        f[0]["FlsSlots"] = "partial"
        with self.assertRaises(ValueError):
            compare_capture(truth, f, c, manifest)

    def test_unmeasured_liveness_and_scope(self):
        r = core.FiberResult(target_addr=0x80100, teb_addr=0x40000, fiber_addr=0x21000)
        core.HeuristicEngine._score(None, r)
        self.assertIsNone(r.to_dict()["possibly_freed"])
        self.assertEqual(r.verdict, "NO_INDICATORS_DETECTED")
        self.assertIn("EXECUTION_HISTORY_UNKNOWN", r.flags)


class A25SparseTraversalTests(unittest.TestCase):
    """Known holes may interrupt a sweep. No header may bridge a gap."""

    def sweep(self, cap, *, seed=None, low_first=False, attempts=0, per_vad=0, spread=True):
        width = core._MAPPING_WINDOW
        first = width
        later = 8 * width
        page = core.PAGE
        runs = [(first + width, width), (later, page)]
        calls = []

        def mapping(start, length, **kwargs):
            for base, size in runs:
                lo = max(base, start)
                hi = min(base + size, start + length)
                if lo < hi:
                    yield lo, hi - lo, 0, hi - lo, "page"

        def read(start, length, pad=False):
            calls.append((start, length))
            return bytes(length)

        fixture = FiberTraversalTests()
        scanner = fixture.scanner()
        scanner.deep_max = cap
        scanner.deep_attempt_max = attempts
        scanner.deep_small_first = low_first
        scanner.deep_spread = spread
        scanner.deep_vad_max = per_vad or 4 * width
        layer = SimpleNamespace(mapping=mapping, read=read)
        vads = [fixture.vad(first, 3 * width), fixture.vad(later)]
        seen = set() if seed is None else {(False, seed)}
        rows = list(
            core.FiberScanner._deep(
                scanner,
                None,
                layer,
                SimpleNamespace(vads=vads),
                7,
                "fixture",
                "id",
                [(core.OFFSETS_X64, core.USER_MAX_64)],
                seen,
                False,
            )
        )
        scanner._note_error.assert_not_called()
        self.assertEqual(rows, [])
        s = scanner.stats
        self.assertEqual(s["deep_bytes_examined"], s["deep_bytes_read"] + s["deep_bytes_missing"])
        self.assertEqual(s["deep_bytes_examined"] + s["deep_bytes_unscanned"], 3 * width + page)
        self.assertLessEqual(s["deep_bytes_requested"], cap)
        return calls, s

    def test_legacy_order_by_default(self):
        self.assertFalse(core.FiberScanner(None, {}, "k", None).deep_spread)
        self.assertTrue(core.FiberScanner(None, {"deep-spread": True}, "k", None).deep_spread)
        w = core._MAPPING_WINDOW
        calls, s = self.sweep(2 * w, spread=False)
        self.assertEqual(calls, [(2 * w, w)])
        self.assertFalse(s["deep_sparse_deferrals"])

    def test_sparse_tail_resumes_without_double_charge(self):
        w, p = core._MAPPING_WINDOW, core.PAGE
        calls, stats = self.sweep(2 * w)
        self.assertEqual(calls, [(8 * w, p), (2 * w, w - p)])
        self.assertEqual(stats["deep_sparse_deferrals"], 1)
        self.assertEqual(stats["deep_bytes_unscanned"], w + p)
        self.assertEqual(stats["deep_io_bytes"], w)

    def test_deferred_suffix_keeps_vad_and_attempt_limits(self):
        w, p = core._MAPPING_WINDOW, core.PAGE
        calls, s = self.sweep(4 * w, per_vad=w + 2 * p)
        self.assertEqual(calls, [(8 * w, p), (2 * w, 2 * p)])
        self.assertEqual(s["deep_bytes_requested"], w + 3 * p)
        calls, s = self.sweep(4 * w, attempts=1)
        self.assertEqual(calls, [(8 * w, p)])
        self.assertEqual(s["deep_bytes_unscanned"], 2 * w)

    def test_preserve_reachable_seed_and_small_first_override(self):
        w, p = core._MAPPING_WINDOW, core.PAGE
        calls, s = self.sweep(2 * w, seed=2 * w + 0x80)
        self.assertEqual(calls, [(2 * w, w)])
        self.assertFalse(s["deep_sparse_deferrals"])
        calls, s = self.sweep(2 * w, seed=2 * w + 0x80, low_first=True)
        self.assertEqual(calls, [(8 * w, p), (2 * w, w - p)])
        self.assertFalse(s["deep_sparse_deferrals"])

    def test_page_batches_respect_holes(self):
        p = core.PAGE
        calls = []

        def read(a, n, pad=False):
            calls.append((a, n))
            return bytes(n)

        mapping = [(a, p, 0, p, "v") for a in (0, p, 3 * p, 4 * p)]
        layer = SimpleNamespace(mapping=lambda *a, **kw: mapping, read=read)
        s = {}
        rows = list(core.iter_mapped_runs(layer, 0, 5 * p, coalesce_pages=True, stats=s))
        self.assertEqual(calls, [(0, 2 * p), (3 * p, 2 * p)])
        self.assertEqual([(a, len(b)) for a, b in rows], calls)
        self.assertEqual(s["bytes_missing"], p)

    def test_limit_coalesced_page_reads(self):
        p = core.PAGE
        calls = []

        def read(a, n, pad=False):
            calls.append(n)
            return bytes(n)

        mapping = [(a, p, 0, p, "v") for a in range(0, 33 * p, p)]
        layer = SimpleNamespace(mapping=lambda *a, **kw: mapping, read=read)
        rows = list(core.iter_mapped_runs(layer, 0, 33 * p, coalesce_pages=True))
        self.assertEqual(calls, [16 * p, 16 * p, p])
        self.assertEqual(rows, [(0, bytes(33 * p))])

    def test_mapping_exception_flushes_pending_pages(self):
        p = core.PAGE

        def mapping(*args, **kwargs):
            yield (0, p, 0, p, "v")
            raise ValueError("short table")

        data = bytes(range(256)) * 48
        layer = SimpleNamespace(mapping=mapping, read=lambda a, n, pad=False: data[a : a + n])
        s = {}
        runs = list(core.iter_mapped_runs(layer, 0, len(data), coalesce_pages=True, stats=s))
        self.assertEqual(runs, [(0, data)])
        self.assertEqual(s["mapping_fallbacks"], 1)
        self.assertEqual(s["io_bytes"], len(data))

    def test_mapped_batch_falls_back_and_accounts_for_failed_attempt(self):
        p = core.PAGE

        def read(a, n, pad=False):
            if n > p:
                raise core.exceptions.InvalidAddressException("test", a)
            return bytes(n)

        mapping = [(a, p, 0, p, "v") for a in (0, p, 2 * p)]
        s = {}
        layer = SimpleNamespace(mapping=lambda *a, **kw: mapping, read=read)
        runs = list(
            core.iter_mapped_runs(
                layer, 0, 3 * p, coalesce_pages=True, stats=s, max_read_attempts=3
            )
        )
        self.assertEqual(runs, [(0, bytes(2 * p))])
        self.assertEqual(s["read_attempts"], 3)
        self.assertEqual(s["bytes_unscanned"], p)
        self.assertEqual(s["io_bytes"], 2 * p)


def _compare_cli(args):
    """Run from the checkout root against JSON artifacts from a single acquisition."""
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Compare controlled Windows fiber capture outputs")
    for name in ("truth", "fibers", "callbacks"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--historical-counts-only", action="store_true")
    options = parser.parse_args(args)

    def unique_fields(pairs):
        # json.loads normally lets the final occurrence silently replace the first.
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("Duplicate JSON field in comparison input")
        return record

    def read(path):
        return json.loads(path.read_text(encoding="utf-8-sig"), object_pairs_hook=unique_fields)

    try:
        result = compare_capture(
            read(options.truth),
            read(options.fibers),
            read(options.callbacks),
            read(options.manifest) if options.manifest else None,
            counts_only=options.historical_counts_only,
        )
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as exc:
        parser.error(f"Comparison failed or inconclusive: {exc}")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    import sys

    if sys.argv[1:2] == ["--compare"]:
        _compare_cli(sys.argv[2:])
    else:
        unittest.main()
