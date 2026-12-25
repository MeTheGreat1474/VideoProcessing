"""End-to-end parity, recovery and rejection tests for the compiled I2 core.

The native binary is built with:
    cd native && zig build -Doptimize=ReleaseFast
Tests skip cleanly when the binary or the generated Python references are
absent, so they can run before/after the slower Python generation job.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "native" / "zig-out" / "bin" / ("vp_native.exe" if os.name == "nt" else "vp_native")
COVERS = ROOT / "outputs" / "g2_v2" / "streams"
STEGO = ROOT / "outputs" / "i2_adaptive" / "stego"
EVIDENCE = ROOT / "outputs" / "i2_adaptive" / "evidence" / "i2_adaptive_embedding_evidence.json"

CLIPS = (
    "uvg_bosphorus_1080p",
    "uvg_honeybee_1080p",
    "uvg_jockey_720p",
    "uvg_yacht_ride_720p",
    "cctv_retail_720p",
    "cctv_residential_720p",
)
MODES = ("local-consistency", "uniform-control")
PENALIZED = "local-penalized"
PLAINTEXT = b"I2 adaptive pkt!"
PLAINTEXT_HEX = PLAINTEXT.hex()
PACKET_HEX = "111000000000c8679e4ed31e2a24ca8c11ca0da11c2ec643bbc234415248"


def _run(args: list[str], *, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(BINARY), *args],
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def _json_stdout(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, f"exit={result.returncode} stderr={result.stderr!r}"
    return json.loads(result.stdout)


def _evidence_records() -> list[dict]:
    if not EVIDENCE.exists():
        return []
    payload = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    return payload.get("records", payload) if isinstance(payload, dict) else payload


def _find_evidence(clip: str, mode: str) -> dict | None:
    for record in _evidence_records():
        if record.get("clip") == clip and record.get("mode") == mode:
            return record
    return None


class NativeCoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.exists():
            raise unittest.SkipTest(f"native binary not built: {BINARY}")
        cls._tmp = tempfile.TemporaryDirectory(prefix="vp_native_test_")
        cls.tmp = Path(cls._tmp.name)

    @classmethod
    def tearDownClass(cls) -> None:
        tmp = getattr(cls, "_tmp", None)
        if tmp is not None:
            tmp.cleanup()

    def _embed(self, clip: str, mode: str, *, trace_weights: bool = False) -> tuple[Path, Path | None]:
        cover = COVERS / f"{clip}.h264"
        if not cover.exists():
            self.skipTest(f"cover missing: {cover}")
        out = self.tmp / f"{clip}__{mode}.h264"
        trace = self.tmp / f"{clip}__{mode}.trace.json"
        args = [
            "embed",
            "--cover", str(cover),
            "--out", str(out),
            "--key", clip,
            "--mode", mode,
            "--trace", str(trace),
        ]
        if trace_weights:
            args.append("--trace-weights")
        result = _run(args)
        summary = _json_stdout(result)
        self.assertTrue(summary["ok"])
        return out, trace

    def test_bosphorus_local_matches_python_reference_byte_for_byte(self) -> None:
        native_out, _ = self._embed("uvg_bosphorus_1080p", "local-consistency")
        reference = STEGO / "uvg_bosphorus_1080p__p64-30b-adaptive-A-local-consistency.h264"
        if not reference.exists():
            self.skipTest("Python Bosphorus local reference stego not available yet")
        native_bytes = native_out.read_bytes()
        reference_bytes = reference.read_bytes()
        self.assertEqual(len(native_bytes), len(reference_bytes))
        self.assertEqual(hashlib.sha256(native_bytes).hexdigest(), hashlib.sha256(reference_bytes).hexdigest())
        self.assertEqual(native_bytes, reference_bytes)

    def test_all_generated_references_match_byte_for_byte(self) -> None:
        compared = 0
        for clip in CLIPS:
            for mode in (*MODES, PENALIZED):
                reference_name = {
                    "local-consistency": f"{clip}__p64-30b-adaptive-A-local-consistency.h264",
                    "uniform-control": f"{clip}__p64-30b-adaptive-A-uniform-control.h264",
                    PENALIZED: f"{clip}__p64-30b-adaptive-B-local-penalized.h264",
                }[mode]
                reference = STEGO / reference_name
                if not reference.exists():
                    continue
                native_out, _ = self._embed(clip, mode)
                with self.subTest(clip=clip, mode=mode):
                    self.assertEqual(native_out.read_bytes(), reference.read_bytes())
                compared += 1
        if compared == 0:
            self.skipTest("no Python reference stego files available")
        self.assertGreaterEqual(compared, 2)

    def test_bosphorus_trace_and_dp_match_python_evidence(self) -> None:
        from videoprocessing import syndrome

        clip = "uvg_bosphorus_1080p"
        mode = "local-consistency"
        evidence = _find_evidence(clip, mode)
        if evidence is None:
            self.skipTest("Bosphorus evidence record not available yet")
        native_out, trace_path = self._embed(clip, mode, trace_weights=True)
        trace = json.loads(trace_path.read_text(encoding="utf-8"))

        self.assertEqual(trace["eligible_sites"], evidence["eligible_sites"])
        self.assertEqual(trace["sites_per_block"], evidence["sites_per_block"])
        self.assertEqual(trace["flipped_sites"], evidence["flipped_sites"])
        self.assertEqual(trace["selected_sha256"], evidence["selected_sha256"])
        self.assertEqual(trace["parity_columns_sha256"], evidence["parity_columns_sha256"])
        self.assertEqual(trace["flipped_candidate_indices_sha256"], evidence["flipped_candidate_indices_sha256"])
        self.assertEqual(
            {int(k): v for k, v in trace["weight_histogram"].items()},
            {int(k): v for k, v in evidence["weight_quarters_histogram"].items()},
        )
        self.assertEqual(len(trace["block_trace"]), syndrome.BLOCK_COUNT)
        for native_block, py_block in zip(trace["block_trace"], evidence["block_trace"]):
            for field in (
                "block_index",
                "target_syndrome",
                "cover_syndrome",
                "delta_syndrome",
                "chosen_positions",
                "total_weight_quarters",
            ):
                self.assertEqual(native_block[field], py_block[field], field)
            if "syndrome_recovered" in py_block:
                self.assertEqual(py_block["syndrome_recovered"], py_block["target_syndrome"], "syndrome_recovered")

        # The native DP solution must equal Python's solve_min_weight for every block.
        nb = trace["sites_per_block"]
        weights = trace["weights"]
        selected = trace["selected"]
        flipped: list[int] = []
        for block in trace["block_trace"]:
            b = block["block_index"]
            columns = syndrome.parity_columns(b, nb)
            indices = selected[b * nb : (b + 1) * nb]
            block_weights = [weights[i] for i in indices]
            chosen, total = syndrome.solve_min_weight(columns, block_weights, block["delta_syndrome"])
            self.assertEqual(list(chosen), block["chosen_positions"], f"block {b}")
            self.assertEqual(total, block["total_weight_quarters"], f"block {b}")
            flipped.extend(indices[pos] for pos in chosen)
        self.assertEqual(flipped, trace["flipped"])

        # Recover the packet from the native stego and verify it bit-for-bit.
        recover = _run([
            "recover",
            "--cover", str(native_out),
            "--key", clip,
            "--trace", str(self.tmp / "recover.trace.json"),
        ])
        recovered = _json_stdout(recover)
        self.assertTrue(recovered["ok"])
        self.assertEqual(recovered["plaintext_hex"], PLAINTEXT_HEX)
        self.assertEqual(recovered["packet_hex"], PACKET_HEX)
        self.assertEqual(recovered["packet_hex"], evidence["packet_hex"])
        self.assertEqual(recovered["eligible_sites"], evidence["eligible_sites"])
        recover_trace = json.loads((self.tmp / "recover.trace.json").read_text(encoding="utf-8"))
        self.assertEqual(
            recover_trace["block_syndromes"],
            [block["target_syndrome"] for block in trace["block_trace"]],
        )

    def test_recover_plaintext_file_and_replay_rejection(self) -> None:
        clip = "uvg_bosphorus_1080p"
        native_out, _ = self._embed(clip, "local-consistency")
        plain_out = self.tmp / "plaintext.bin"
        result = _run(["recover", "--cover", str(native_out), "--key", clip, "--out", str(plain_out)])
        summary = _json_stdout(result)
        self.assertTrue(summary["ok"])
        self.assertEqual(plain_out.read_bytes(), PLAINTEXT)
        self.assertEqual(summary["plaintext_hex"], PLAINTEXT_HEX)
        self.assertEqual(summary["packet_hex"], PACKET_HEX)

        # Immediate replay: counter 0 was already accepted; the receiver must refuse.
        replay = _run([
            "recover", "--cover", str(native_out), "--key", clip,
            "--last-accepted-counter", "0",
        ])
        self.assertEqual(replay.returncode, 3, replay.stderr)
        self.assertIn("Replay", replay.stderr)
        self.assertEqual(json.loads(replay.stdout)["error"], "Replay")

    def test_authentication_rejects_ciphertext_bit_tamper(self) -> None:
        """Flip one chosen sign bit in a block that carries ciphertext bits."""
        clip = "uvg_bosphorus_1080p"
        native_out, trace_path = self._embed(clip, "local-consistency")
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        nb = trace["sites_per_block"]
        selected = trace["selected"]
        block_index = None
        position = None
        for block in trace["block_trace"]:
            # Rows 0..11 of blocks 4..10 cover packet bits 48..131; bits 48..127
            # are the 80-bit ciphertext/tag area, so any such flip must fail
            # AEAD authentication rather than packet framing.
            if 4 <= block["block_index"] <= 10 and block["chosen_positions"]:
                block_index = block["block_index"]
                position = block["chosen_positions"][0]
                break
        if block_index is None:
            self.fail("no chosen position in ciphertext blocks; unexpected embedding")
        site_index = selected[block_index * nb + position]

        sites_path = self.tmp / "sites.txt"
        inspect = _run(["inspect", "--cover", str(COVERS / f"{clip}.h264"), "--trace", str(sites_path), "--quiet"])
        self.assertEqual(inspect.returncode, 0, inspect.stderr)
        lines = sites_path.read_text(encoding="utf-8").splitlines()
        offset_str, _slice_str, mask_str = lines[site_index].split()
        offset, mask = int(offset_str), int(mask_str)

        tampered = bytearray(native_out.read_bytes())
        tampered[offset] ^= mask
        tampered_path = self.tmp / "tampered.h264"
        tampered_path.write_bytes(tampered)

        result = _run(["recover", "--cover", str(tampered_path), "--key", clip])
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("AuthenticationFailed", result.stderr)
        self.assertEqual(json.loads(result.stdout)["error"], "AuthenticationFailed")

    def test_wrong_key_and_header_tamper_are_rejected(self) -> None:
        native_out, trace_path = self._embed("uvg_bosphorus_1080p", "local-consistency")
        wrong = _run(["recover", "--cover", str(native_out), "--key", "uvg_jockey_720p"])
        self.assertNotEqual(wrong.returncode, 0)
        self.assertFalse(json.loads(wrong.stdout)["ok"])

        # Flip a carried bit in block 0 (packet header/version field).
        trace = json.loads(trace_path.read_text(encoding="utf-8"))
        nb = trace["sites_per_block"]
        block = trace["block_trace"][0]
        self.assertTrue(block["chosen_positions"])
        site_index = trace["selected"][block["chosen_positions"][0]]
        sites_path = self.tmp / "sites0.txt"
        inspect = _run([
            "inspect", "--cover", str(COVERS / "uvg_bosphorus_1080p.h264"),
            "--trace", str(sites_path), "--quiet",
        ])
        self.assertEqual(inspect.returncode, 0, inspect.stderr)
        offset_str, _slice_str, mask_str = sites_path.read_text(encoding="utf-8").splitlines()[site_index].split()
        tampered = bytearray(native_out.read_bytes())
        tampered[int(offset_str)] ^= int(mask_str)
        tampered_path = self.tmp / "tampered_header.h264"
        tampered_path.write_bytes(tampered)
        header_result = _run(["recover", "--cover", str(tampered_path), "--key", "uvg_bosphorus_1080p"])
        self.assertNotEqual(header_result.returncode, 0)
        self.assertFalse(json.loads(header_result.stdout)["ok"])
        self.assertNotEqual(json.loads(header_result.stdout).get("error"), "")

    def test_inspect_counts_match_evidence(self) -> None:
        checked = 0
        for clip in CLIPS:
            evidence = _find_evidence(clip, "local-consistency")
            cover = COVERS / f"{clip}.h264"
            if evidence is None or not cover.exists():
                continue
            result = _run(["inspect", "--cover", str(cover)])
            summary = _json_stdout(result)
            with self.subTest(clip=clip):
                self.assertEqual(summary["eligible_sites"], evidence["eligible_sites"])
                self.assertEqual(summary["sites_per_block"], evidence["sites_per_block"])
            checked += 1
        if checked == 0:
            self.skipTest("no evidence/covers available")


if __name__ == "__main__":
    unittest.main()
