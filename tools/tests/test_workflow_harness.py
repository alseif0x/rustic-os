# SPDX-License-Identifier: Apache-2.0
"""Unit tests for the `#316` 4-Domain Daily-Work Workflow Harness."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
TOOLS_DIR = ROOT / "tools"
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from boot_support import workflow_harness as wh  # noqa: E402
import workflow_harness as wf_cli  # noqa: E402


class WorkflowManifestSchemaTests(unittest.TestCase):
    def test_all_four_manifests_conform_to_versioned_schema(self):
        catalog = wh.list_workflow_manifests()
        self.assertEqual(catalog["format"], "rustic-workflow-manifest-v1")
        self.assertEqual(catalog["schema_version"], 1)
        self.assertEqual(tuple(catalog["workflow_ids"]), ("development", "office", "music", "business"))

        safety = catalog["safety_attestations"]
        self.assertTrue(safety["disposable_workspace_only"])
        self.assertTrue(safety["zero_real_submissions"])
        self.assertTrue(safety["zero_production_writes"])
        self.assertTrue(safety["zero_private_certificates"])
        self.assertTrue(safety["zero_paid_transactions"])
        self.assertTrue(safety["zero_external_network_calls"])

        for wid in wh.WORKFLOW_IDS:
            wf = catalog["workflows"][wid]
            val = wh.validate_workflow_manifest(wf)
            self.assertTrue(val["valid"])
            self.assertGreaterEqual(len(wf["steps"]), 2)
            for step in wf["steps"]:
                for key in wh.REQUIRED_STEP_FIELDS:
                    self.assertIn(key, step, f"{wid}.{step.get('step_id')} missing {key}")
                self.assertIn(step["execution_path"], wh.VALID_EXECUTION_PATHS)
                self.assertIsInstance(step["blocking"], bool)

    def test_manifest_validator_fails_closed_on_invalid_inputs(self):
        valid = wh.list_workflow_manifests()["workflows"]["development"]

        bad_format = dict(valid, format="wrong-format")
        with self.assertRaises(wh.WorkflowHarnessError):
            wh.validate_workflow_manifest(bad_format)

        bad_version = dict(valid, schema_version=True)
        with self.assertRaises(wh.WorkflowHarnessError):
            wh.validate_workflow_manifest(bad_version)

        bad_path = dict(valid)
        bad_path["steps"] = [dict(valid["steps"][0], execution_path="imaginary")]
        with self.assertRaises(wh.WorkflowHarnessError):
            wh.validate_workflow_manifest(bad_path)

        missing_qc = dict(valid)
        bad_step = dict(valid["steps"][0])
        del bad_step["quality_check"]
        missing_qc["steps"] = [bad_step]
        with self.assertRaises(wh.WorkflowHarnessError):
            wh.validate_workflow_manifest(missing_qc)


class DevelopmentJourneyTests(unittest.TestCase):
    def test_development_end_to_end_real_git_and_repeat_after_update(self):
        res = wh.run_workflow("development", repeat_after_update=True)
        self.assertEqual(res["format"], wh.WORKFLOW_FORMAT)
        self.assertEqual(res["schema_version"], 1)
        self.assertEqual(res["status"], "passed")
        self.assertIsNone(res["first_blocker"])
        self.assertEqual(res["blockers"], [])
        self.assertEqual(res["failure_points"], [])
        self.assertTrue(res["reproducible_artifacts_match"])
        self.assertTrue(res["zero_external_machine_dependency"])
        self.assertTrue(res["redacted"])
        self.assertEqual(len(res["passes"]), 2)

        clean_pass, updated_pass = res["passes"]
        self.assertEqual(clean_pass["profile_state"], "clean_profile")
        self.assertEqual(updated_pass["profile_state"], "after_profile_update")
        self.assertEqual(
            clean_pass["committed_artifact_sha256"],
            updated_pass["committed_artifact_sha256"],
        )
        self.assertEqual(len(clean_pass["committed_artifact_sha256"]), 64)

        for p in res["passes"]:
            self.assertEqual(p["status"], "passed")
            self.assertGreater(p["elapsed_ms"], 0.0)
            self.assertEqual(len(p["steps"]), 5)
            for step in p["steps"]:
                self.assertEqual(step["execution_path"], "native")
                self.assertEqual(step["status"], "passed")
                self.assertTrue(step["quality_check_passed"])
                self.assertEqual(step["process_exit_code"], 0)
                self.assertEqual(len(step["artifact_sha256"]), 64)

            publish_step = p["steps"][-1]
            self.assertEqual(publish_step["step_id"], "dev_publish_local_remote")
            self.assertTrue(publish_step["evidence"]["local_bare_remote_only"])
            self.assertEqual(
                publish_step["evidence"]["local_commit_sha"],
                publish_step["evidence"]["remote_commit_sha"],
            )


class PartiallySupportedDomainBlockersTests(unittest.TestCase):
    def test_office_music_business_run_native_steps_and_report_concrete_blockers(self):
        office = wh.run_workflow("office", repeat_after_update=True)
        self.assertEqual(office["status"], "blocked")
        self.assertEqual(office["first_blocker"], "guest_app_domain_office_bundle_not_installed")
        self.assertIn("tier3_external_hardware_and_network", office["blockers"])
        self.assertEqual(office["failure_points"], [])
        self.assertTrue(office["reproducible_artifacts_match"])
        o_steps = {s["step_id"]: s for s in office["passes"][0]["steps"]}
        self.assertEqual(o_steps["office_local_doc_csv_html"]["status"], "passed")
        self.assertTrue(o_steps["office_local_doc_csv_html"]["quality_check_passed"])
        self.assertEqual(o_steps["office_libreoffice_docx_xlsx_pdf"]["execution_path"], "guest")
        self.assertEqual(o_steps["office_libreoffice_docx_xlsx_pdf"]["status"], "blocked")
        self.assertEqual(o_steps["office_webrtc_test_call"]["execution_path"], "browser")
        self.assertTrue(o_steps["office_webrtc_test_call"]["optional"])
        self.assertFalse(o_steps["office_webrtc_test_call"]["blocking"])

        music = wh.run_workflow("music", repeat_after_update=True)
        self.assertEqual(music["status"], "blocked")
        self.assertEqual(music["first_blocker"], "tier3_physical_midi_and_rt_audio_hardware_required")
        self.assertEqual(music["failure_points"], [])
        self.assertTrue(music["reproducible_artifacts_match"])
        m_steps = {s["step_id"]: s for s in music["passes"][0]["steps"]}
        self.assertEqual(m_steps["music_local_wav_pcm_fixture"]["status"], "passed")
        self.assertTrue(m_steps["music_local_wav_pcm_fixture"]["quality_check_passed"])
        self.assertEqual(m_steps["music_local_wav_pcm_fixture"]["evidence"]["sample_rate_hz"], 48000)
        self.assertGreater(m_steps["music_local_wav_pcm_fixture"]["evidence"]["pcm_rms"], 5000.0)
        self.assertEqual(m_steps["music_rt_audio_midi_daw_chain"]["execution_path"], "unsupported")
        self.assertIn("#344", m_steps["music_rt_audio_midi_daw_chain"]["linked_issues"])
        self.assertIn("#287", m_steps["music_rt_audio_midi_daw_chain"]["linked_issues"])

        biz = wh.run_workflow("business", repeat_after_update=True)
        self.assertEqual(biz["status"], "blocked")
        self.assertEqual(biz["first_blocker"], "external_odoo_sandbox_not_configured")
        self.assertIn("tier3_physical_dnie_smartcard_and_autofirma_required", biz["blockers"])
        self.assertEqual(biz["failure_points"], [])
        self.assertTrue(biz["reproducible_artifacts_match"])
        b_steps = {s["step_id"]: s for s in biz["passes"][0]["steps"]}
        self.assertEqual(b_steps["business_synthetic_invoice_ledger"]["status"], "passed")
        self.assertTrue(b_steps["business_synthetic_invoice_ledger"]["quality_check_passed"])
        self.assertEqual(b_steps["business_synthetic_invoice_ledger"]["evidence"]["grand_total_cents"], 72600)
        self.assertEqual(b_steps["business_odoo_sandbox_sync"]["execution_path"], "remote")
        self.assertEqual(b_steps["business_dnie_autofirma_sign"]["execution_path"], "unsupported")


class NegativeQualityCheckAndSafetyTests(unittest.TestCase):
    def test_corrupted_output_fails_quality_check_even_when_process_exits_zero(self):
        # 1. Development step 3: tests/test_calculator.py exited 0, then artifact JSON was corrupted.
        dev_bad = wh.run_workflow(
            "development",
            inject_corruption={"dev_build_and_test": "corrupt_report"},
        )
        self.assertEqual(dev_bad["status"], "failed")
        self.assertIn("dev_build_and_test", dev_bad["failure_points"])
        s3 = next(s for s in dev_bad["passes"][0]["steps"] if s["step_id"] == "dev_build_and_test")
        self.assertEqual(s3["process_exit_code"], 0)
        self.assertFalse(s3["quality_check_passed"])
        self.assertEqual(s3["status"], "failed")

        # 2. Development step 5: git push exited 0, then verified remote blob bytes failed match.
        dev_bad_remote = wh.run_workflow(
            "development",
            inject_corruption={"dev_publish_local_remote": "corrupt_remote_blob"},
        )
        self.assertEqual(dev_bad_remote["status"], "failed")
        s5 = next(s for s in dev_bad_remote["passes"][0]["steps"] if s["step_id"] == "dev_publish_local_remote")
        self.assertEqual(s5["process_exit_code"], 0)
        self.assertFalse(s5["quality_check_passed"])

        # 3. Office native CSV total mismatch fails quality check despite exit_code == 0.
        office_bad = wh.run_workflow(
            "office",
            inject_corruption={"office_local_doc_csv_html": "bad_csv_total"},
        )
        self.assertEqual(office_bad["status"], "failed")
        self.assertIn("office_local_doc_csv_html", office_bad["failure_points"])
        self.assertEqual(office_bad["passes"][0]["steps"][0]["process_exit_code"], 0)
        self.assertFalse(office_bad["passes"][0]["steps"][0]["quality_check_passed"])

        # 4. Music silent WAV fails RMS waveform quality check despite valid header & exit_code == 0.
        music_bad = wh.run_workflow(
            "music",
            inject_corruption={"music_local_wav_pcm_fixture": "silent_wav"},
        )
        self.assertEqual(music_bad["status"], "failed")
        self.assertIn("music_local_wav_pcm_fixture", music_bad["failure_points"])
        self.assertEqual(music_bad["passes"][0]["steps"][0]["process_exit_code"], 0)
        self.assertFalse(music_bad["passes"][0]["steps"][0]["quality_check_passed"])

        # 5. Business checksum mismatch fails quality check despite exit_code == 0.
        biz_bad = wh.run_workflow(
            "business",
            inject_corruption={"business_synthetic_invoice_ledger": "bad_checksum"},
        )
        self.assertEqual(biz_bad["status"], "failed")
        self.assertIn("business_synthetic_invoice_ledger", biz_bad["failure_points"])
        self.assertEqual(biz_bad["passes"][0]["steps"][0]["process_exit_code"], 0)
        self.assertFalse(biz_bad["passes"][0]["steps"][0]["quality_check_passed"])

    def test_redaction_strips_host_paths_and_private_keys(self):
        raw = {
            "path": "/home/alice/work/cert.pem",
            "mac": "/Users/bob/Desktop/key",
            "key": "-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----",
            "token": "Bearer eyJhbGciOiJIUzI1NiJ9.abcdef123456",
        }
        redacted = wh.redact_workflow_report(raw)
        dumped = json.dumps(redacted)
        self.assertNotIn("alice", dumped)
        self.assertNotIn("bob", dumped)
        self.assertNotIn("SECRET", dumped)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", dumped)


class WorkflowHarnessCliTests(unittest.TestCase):
    def test_cli_list_and_run_all_repeat_after_update(self):
        parser = wf_cli.build_parser()
        parsed = parser.parse_args(["run", "--workflow", "all", "--repeat-after-update", "--json"])
        self.assertEqual(parsed.command, "run")
        self.assertEqual(parsed.workflow, "all")
        self.assertTrue(parsed.repeat_after_update)
        self.assertTrue(parsed.json)

        proc_list = subprocess.run(
            [sys.executable, str(TOOLS_DIR / "workflow_harness.py"), "list", "--json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc_list.returncode, 0, proc_list.stderr)
        list_doc = json.loads(proc_list.stdout)
        self.assertEqual(list_doc["format"], wh.WORKFLOW_FORMAT)
        self.assertEqual(list_doc["workflow_ids"], ["development", "office", "music", "business"])

        with tempfile.TemporaryDirectory(prefix="rustic-wf-cli-") as tmp:
            out_path = Path(tmp) / "workflow_report.json"
            proc_run = subprocess.run(
                [
                    sys.executable,
                    str(TOOLS_DIR / "workflow_harness.py"),
                    "run",
                    "--workflow",
                    "all",
                    "--repeat-after-update",
                    "--output",
                    str(out_path),
                    "--json",
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
            self.assertEqual(proc_run.returncode, 0, proc_run.stderr)
            run_doc = json.loads(proc_run.stdout)
            self.assertEqual(run_doc["overall_status"], "partial_with_honest_blockers")
            self.assertEqual(run_doc["unexpected_failures"], 0)
            self.assertEqual(run_doc["summary"]["development"]["status"], "passed")
            self.assertEqual(run_doc["summary"]["office"]["first_blocker"], "guest_app_domain_office_bundle_not_installed")
            self.assertEqual(run_doc["summary"]["music"]["first_blocker"], "tier3_physical_midi_and_rt_audio_hardware_required")
            self.assertEqual(run_doc["summary"]["business"]["first_blocker"], "external_odoo_sandbox_not_configured")
            self.assertTrue(out_path.is_file())
            dumped_file = out_path.read_text(encoding="utf-8")
            self.assertNotIn("PRIVATE KEY", dumped_file)
            self.assertTrue(run_doc["safety_attestations"]["zero_real_submissions"])
            self.assertTrue(run_doc["safety_attestations"]["zero_private_certificates"])
            self.assertTrue(run_doc["safety_attestations"]["zero_paid_transactions"])


if __name__ == "__main__":
    unittest.main()
