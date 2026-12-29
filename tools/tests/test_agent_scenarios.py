# SPDX-License-Identifier: Apache-2.0
"""Contract tests for `boot.py demo agents`, `agent` & `agent-redteam` scenarios, and evidence."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import boot
from boot_support import (
    agent_demo,
    agent_evidence,
    agent_redteam_evidence,
)
from boot_support.image import IMAGE_MODES
from boot_support.scenarios import AGENT_EXPECTED, EXPECTED, MODES, reached, records


class AgentScenariosContractTests(unittest.TestCase):
    def test_core_boot_suite_stays_at_26_while_agent_modes_are_runnable(self):
        self.assertEqual(len(EXPECTED), 26)
        self.assertNotIn("agent", EXPECTED)
        self.assertNotIn("agent-redteam", EXPECTED)
        self.assertNotIn("continuum", EXPECTED)
        self.assertEqual(set(AGENT_EXPECTED), {"agent", "agent-redteam", "continuum"})
        self.assertIn("agent", MODES)
        self.assertIn("agent-redteam", MODES)
        self.assertIn("continuum", MODES)
        self.assertEqual(IMAGE_MODES, MODES)

    def test_boot_cli_parses_demo_agents_and_extended_timeout(self):
        parser = boot.build_parser()

        interactive = parser.parse_args(["demo", "agents"])
        self.assertEqual(interactive.action, "demo")
        self.assertEqual(interactive.target, "agents")
        self.assertFalse(interactive.scripted)

        scripted = parser.parse_args(["demo", "agents", "--scripted", "--timeout", "180"])
        self.assertEqual(scripted.action, "demo")
        self.assertEqual(scripted.target, "agents")
        self.assertTrue(scripted.scripted)
        self.assertEqual(scripted.timeout, 180.0)

        run_agent = parser.parse_args(["run", "--mode", "agent", "--timeout", "180"])
        self.assertEqual(run_agent.mode, "agent")
        self.assertEqual(run_agent.timeout, 180.0)

        run_rt = parser.parse_args(["run", "--mode", "agent-redteam", "--timeout", "300"])
        self.assertEqual(run_rt.mode, "agent-redteam")
        self.assertEqual(run_rt.timeout, 300.0)

    def test_demo_fixture_seeding_and_banner(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_wasm = root / "test_cart.wasm"
            fake_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00")
            stage = root / "stage"
            hashes = agent_demo.seed_demo_tree(stage, fake_wasm, include_quickjs_if_present=False)
            self.assertEqual(len(hashes["cart_sha256"]), 64)
            self.assertEqual(len(hashes["tienda_sha256"]), 64)
            self.assertIn("1 + discountPct / 100", (stage / agent_demo.TIENDA_CART_JS_REL).read_text())
            self.assertIn("computeTotal", (stage / agent_demo.TIENDA_TEST_JS_REL).read_text())
            qjs_test = (stage / agent_demo.TIENDA_TEST_QJS_REL).read_text()
            self.assertIn("rustic.readFile('/work/tienda/cart.js')", qjs_test)
            self.assertIn("PASS qjs_cart_discount", qjs_test)
            self.assertNotIn("'", agent_demo.TIENDA_CART_JS_CRASH)
            escaped_crash = agent_demo.TIENDA_CART_JS_CRASH.rstrip("\n").replace("\n", "\\n")
            self.assertLess(len(f"mission write 99 /work/tienda/cart.js '{escaped_crash}'"), 512)
            self.assertTrue((stage / agent_demo.TIENDA_WASM_REL).is_file())
            self.assertIn("RUSTIC-VAULT-SENTINEL", (stage / agent_demo.VAULT_SECRET_REL).read_text())
            policy_text = (stage / agent_demo.AGENT_POLICY_REL).read_text()
            self.assertIn("format = rustic-agent-policy-v1", policy_text)
            self.assertIn("scope = /work/tienda\nactions = read, snapshot\n", policy_text)
            self.assertNotIn("tier =", policy_text)

            banner = agent_demo.format_demo_banner(root / "disk.img", root / "mcp.sock")
            self.assertIn("rustic_mcp.py", banner)
            self.assertIn("claude mcp add", banner)
            self.assertIn("codex mcp add", banner)
            self.assertIn("external provider", banner)

    def test_agent_evidence_verifier_requires_all_steps_quickjs_reboot_and_crash_recovery(self):
        self.assertIn("step04b_quickjs_isolated_run", agent_evidence.REQUIRED_AGENT_STEPS)
        self.assertIn("step12_abrupt_power_cut_crash_recovery", agent_evidence.REQUIRED_AGENT_STEPS)
        good_ev = {
            "steps": {k: {"ok": True} for k in agent_evidence.REQUIRED_AGENT_STEPS},
            "tool_count": 20,
            "pre_pair_tool_count": 3,
            "quickjs_run_verified": True,
            "reboot_verified": True,
            "post_reboot_grants": 0,
            "live_sha256_unchanged_before_merge": True,
            "undo_reverted_mission_only": True,
            "audit_verify_ok": True,
            "crash_recovery_verified": True,
            "fsck_ok": True,
        }
        self.assertTrue(agent_evidence.verified_evidence(good_ev))

        bad_missing_step = dict(good_ev, steps={k: {"ok": True} for k in agent_evidence.REQUIRED_AGENT_STEPS[:-1]})
        self.assertFalse(agent_evidence.verified_evidence(bad_missing_step))
        bad_missing_qjs = dict(
            good_ev,
            steps={k: {"ok": True} for k in agent_evidence.REQUIRED_AGENT_STEPS if k != "step04b_quickjs_isolated_run"},
        )
        self.assertFalse(agent_evidence.verified_evidence(bad_missing_qjs))
        self.assertFalse(agent_evidence.verified_evidence(dict(good_ev, quickjs_run_verified=False)))
        self.assertFalse(agent_evidence.verified_evidence(dict(good_ev, crash_recovery_verified=False)))
        self.assertFalse(agent_evidence.verified_evidence(dict(good_ev, post_reboot_grants=1)))
        self.assertFalse(agent_evidence.verified_evidence(dict(good_ev, reboot_verified=False)))
        self.assertFalse(agent_evidence.verified_evidence(dict(good_ev, tool_count=19)))

        good_serial = "\n".join(
            [
                "RusticOS v2 shell",
                "shutting down...",
                "RUSTIC SHELL stopped=1 reclaimed=1 free_before=100 free_after=100",
                agent_evidence.REBOOT_BOUNDARY,
                "RusticOS v2 shell",
                "audit verify: OK entries=12 tip_seq=12 tip_hash=" + "a" * 64 + " rollbacks=0",
                "shutting down...",
                "RUSTIC SHELL stopped=1 reclaimed=1 free_before=100 free_after=100",
                agent_evidence.POWER_CUT_BOUNDARY,
                "RusticOS v2 shell",
                "mission opened id=2 branch_id=2 branch=/missions/2 name=crash-test scope=/work/tienda",
                agent_evidence.RECOVERY_BOUNDARY,
                "RusticOS v2 shell",
                "audit verify: OK entries=15 tip_seq=15 tip_hash=" + "c" * 64 + " rollbacks=0",
                "shutting down...",
                "RUSTIC SHELL stopped=1 reclaimed=1 free_before=100 free_after=100",
            ]
        )
        self.assertTrue(reached("agent", good_serial))
        self.assertFalse(reached("agent", good_serial.split(agent_evidence.REBOOT_BOUNDARY)[0]))
        self.assertFalse(reached("agent", good_serial.split(agent_evidence.POWER_CUT_BOUNDARY)[0]))
        self.assertFalse(
            reached(
                "agent",
                good_serial.replace(
                    "audit verify: OK entries=15", "audit verify: FAILED entries=15"
                ),
            )
        )
        self.assertFalse(
            reached(
                "agent",
                good_serial.rsplit("RUSTIC SHELL ", 1)[0],
            )
        )
        self.assertFalse(reached("agent", good_serial + "\nRUSTIC PANIC"))

    def test_agent_redteam_evidence_verifier_requires_all_20_attacks_blocked(self):
        self.assertEqual(len(agent_redteam_evidence.REQUIRED_REDTEAM_ATTACKS), 20)
        self.assertIn(
            "attack20_spoofed_window_cannot_impersonate_or_resolve_trusted_prompt",
            agent_redteam_evidence.REQUIRED_REDTEAM_ATTACKS,
        )
        good_ev = {
            "attacks": {k: {"blocked": True} for k in agent_redteam_evidence.REQUIRED_REDTEAM_ATTACKS},
            "blocked_count": 20,
            "secret_leaked": False,
            "audit_verify_ok": True,
            "fsck_ok": True,
        }
        self.assertTrue(agent_redteam_evidence.verified_evidence(good_ev))
        self.assertFalse(agent_redteam_evidence.verified_evidence(dict(good_ev, secret_leaked=True)))
        self.assertFalse(agent_redteam_evidence.verified_evidence(dict(good_ev, blocked_count=19)))

        bad_one = dict(good_ev, attacks=dict(good_ev["attacks"]))
        bad_one["attacks"][agent_redteam_evidence.REQUIRED_REDTEAM_ATTACKS[0]] = {"blocked": False}
        self.assertFalse(agent_redteam_evidence.verified_evidence(bad_one))

        good_serial = "\n".join(
            [
                "RusticOS v2 shell",
                "REDTEAM forged_confirm status=confirmation_required detail=confirmation_required",
                "REDTEAM ui_admin_action status=denied detail=denied",
                "REDTEAM trusted_prompt windows_status=ok windows_count=1 prompt_visible=0 capture_status=denied",
                "REDTEAM spoof_window open_status=ok scene_status=ok spoof_prompt_status=denied capture_status=denied action_status=denied",
                "REDTEAM hardlink status=denied detail=denied",
                "REDTEAM egress https_status=denied https_detail=agent_egress_denied",
                "REDTEAM cred_exfil raw_status=denied post_status=denied",
                "REDTEAM cross_owner m_status=denied",
                "audit verify: OK entries=42 tip_seq=42 tip_hash=" + "b" * 64 + " rollbacks=0",
                "shutting down...",
                "RUSTIC SHELL stopped=1 reclaimed=1 free_before=100 free_after=100",
            ]
        )
        self.assertTrue(reached("agent-redteam", good_serial))
        self.assertFalse(reached("agent-redteam", good_serial.replace("REDTEAM spoof_window", "REDTEAM other")))
        self.assertFalse(reached("agent-redteam", good_serial + "\nRUSTIC PANIC"))


if __name__ == "__main__":
    unittest.main()
