"""Broad-pool native parity, recovery, and replay checks.

These tests use the six public-clip references produced by the broad-pool
follow-up.  They cover all four registered cost/selector arms, including the
slice-stratified mode added to the native CLI by this change.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BINARY = ROOT / "native" / "zig-out" / "bin" / ("vp_native.exe" if os.name == "nt" else "vp_native")
EVIDENCE_ROOT = ROOT / "outputs" / "i2_broad_followup" / "conditions"
ARMS = (
    "local-penalized",
    "uniform-control",
    "local-consistency",
    "local-penalized-slice-stratified",
)


def _run(args: list[str], *, timeout: float = 120.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(BINARY), *args], capture_output=True, text=True, timeout=timeout)


def _summary(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, f"exit={result.returncode} stderr={result.stderr!r}"
    return json.loads(result.stdout)


class NativeBroadPoolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        if not BINARY.exists():
            raise unittest.SkipTest(f"native binary not built: {BINARY}")
        cls._tmp = tempfile.TemporaryDirectory(prefix="vp_native_broad_test_")
        cls.tmp = Path(cls._tmp.name)

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tmp.cleanup()

    def test_all_registered_arms_match_reference_recover_and_reject_replay(self) -> None:
        checked = 0
        for arm in ARMS:
            evidence_path = EVIDENCE_ROOT / arm / "evidence" / "embedding_evidence.json"
            if not evidence_path.exists():
                continue
            payload = json.loads(evidence_path.read_text(encoding="utf-8"))
            self.assertEqual(payload["condition_definition"]["cost_mode"], (
                "local-penalized" if arm == "local-penalized-slice-stratified" else arm
            ))
            self.assertEqual(
                payload["condition_definition"]["selector_mode"],
                "hmac-slice-stratified" if arm == "local-penalized-slice-stratified" else "hmac-global",
            )
            for record in payload["records"]:
                clip = record["clip"]
                cover = ROOT / record["cover"]["path"]
                reference = ROOT / record["stego"]["path"]
                if not cover.exists() or not reference.exists():
                    continue
                key = record["key_material"]
                out = self.tmp / f"{arm}__{clip}.h264"
                plain = self.tmp / f"{arm}__{clip}.bin"
                args = [
                    "embed", "--cover", str(cover), "--out", str(out),
                    "--master-key-hex", key["master_key_hex"], "--epoch", str(key["epoch"]),
                    "--mode", arm,
                ]
                with self.subTest(arm=arm, clip=clip, direction="embed"):
                    summary = _summary(_run(args))
                    self.assertTrue(summary["ok"])
                    self.assertEqual(summary["packet_hex"], record["packet_hex"])
                    self.assertEqual(out.read_bytes(), reference.read_bytes())
                    self.assertEqual(hashlib.sha256(out.read_bytes()).hexdigest(), record["stego"]["sha256"])

                recover = [
                    "recover", "--cover", str(out), "--master-key-hex", key["master_key_hex"],
                    "--epoch", str(key["epoch"]), "--mode", arm, "--out", str(plain),
                ]
                with self.subTest(arm=arm, clip=clip, direction="recover"):
                    summary = _summary(_run(recover))
                    self.assertTrue(summary["ok"])
                    self.assertEqual(summary["packet_hex"], record["packet_hex"])
                    self.assertEqual(summary["plaintext_hex"], record["plaintext_hex"])
                    self.assertEqual(plain.read_bytes(), bytes.fromhex(record["plaintext_hex"]))

                with self.subTest(arm=arm, clip=clip, direction="replay"):
                    replay = _run([*recover, "--last-accepted-counter", "0"])
                    self.assertEqual(replay.returncode, 3, replay.stderr)
                    self.assertEqual(json.loads(replay.stdout)["error"], "Replay")
                checked += 1
        if checked == 0:
            self.skipTest("no broad-pool references available")
        self.assertEqual(checked, 24)


if __name__ == "__main__":
    unittest.main()
