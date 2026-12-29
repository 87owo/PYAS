import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from PYAS_RansomGuard import (
    BLOCK_SCORE,
    DECOY_MARKER,
    DECOY_NAMES,
    RansomGuardMixin,
    build_decoy_targets,
    detect_intent,
    ensure_decoy_files,
    is_ransom_decoy_file,
    remove_decoy_files,
    score_evidence,
)
from PYAS_ThreatTrace import ThreatHistory


class FakeKernel32:
    def __init__(self, harness):
        self.harness = harness
        self.next_handle = 9000

    def OpenProcess(self, access, inherit, pid):
        handle = self.next_handle
        self.next_handle += 1
        path = self.harness.process_paths.get(pid, "")
        self.harness.handle_paths[handle] = path
        return handle

    def CloseHandle(self, handle):
        self.harness.closed_handles.append(handle)
        return True


class GuardHarness(RansomGuardMixin):
    def __init__(self):
        self.file_pyas = r"C:\Tools\PYAS.exe"
        self.process_paths = {}
        self.handle_paths = {}
        self.process_info = {}
        self.signatures = {}
        self.terminated = []
        self.logs = []
        self.closed_handles = []
        self.kernel32 = FakeKernel32(self)
        self.properties = None
        self.threat_history = ThreatHistory()

    def norm_path(self, path):
        return os.path.normpath(path) if path else path

    @staticmethod
    def path_equal(first, second):
        if not first or not second:
            return False
        return os.path.normcase(os.path.normpath(first)) == os.path.normcase(
            os.path.normpath(second)
        )

    @staticmethod
    def is_in_whitelist(path):
        return False

    def get_exe_info(self, pid, include_identity=False):
        name, path, created = self.process_info.get(pid, (None, None, None))
        return (name, path, created) if include_identity else (name, path)

    def get_process_file(self, handle):
        return self.handle_paths.get(handle, "")

    def _ransom_signature_state(self, file_path):
        return self.signatures.get(os.path.normcase(file_path))

    def _terminate_process_handle(self, handle, pid=None, expected_path=None):
        self.terminated.append((pid, expected_path))
        return True

    def _threat_incident(self, pid, handle, image):
        return {"actor": f"{pid}:1", "actor_image": image, "processes": [], "network": [], "registry": []}

    def calc_file_hash(self, path):
        return "hash:" + os.path.basename(path)

    def write_log(self, level, action, **kwargs):
        entry = {"level": level, "action": action}
        entry.update(kwargs)
        self.logs.append(entry)


class DecoyFileTests(unittest.TestCase):
    def make_profile(self, base):
        for folder in ("Documents", "Desktop", "Pictures"):
            (Path(base) / folder).mkdir()

    def test_targets_cover_profile_folders_and_data_drive_without_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_profile(directory)
            existing = Path(directory) / "Desktop" / "Project_Archive_2025.bak"
            existing.write_bytes(b"user backup data")

            targets = build_decoy_targets(directory, drive_roots=[])
            names = [Path(path).name for path, _ in targets]
            self.assertEqual(sorted(names), sorted(DECOY_NAMES[:-1]))

            created = ensure_decoy_files(targets)
            self.assertEqual(len(created), 2)
            self.assertEqual(existing.read_bytes(), b"user backup data")
            self.assertFalse(is_ransom_decoy_file(str(existing)))

            for path in created:
                self.assertTrue(is_ransom_decoy_file(path))
                self.assertGreater(os.path.getsize(path), 120 * 1024)
                self.assertIn(DECOY_MARKER, Path(path).read_bytes()[-256:])
                self.assertEqual(ensure_decoy_files([(path, "mdf")]), [])

    def test_sql_decoy_and_cleanup_only_removes_marked_files(self):
        with tempfile.TemporaryDirectory() as directory:
            targets = build_decoy_targets(directory, drive_roots=[directory])
            sql_target = next(
                (path, kind) for path, kind in targets if kind == "sql"
            )
            created = ensure_decoy_files([sql_target])
            self.assertEqual(len(created), 1)
            data = Path(created[0]).read_bytes()
            self.assertTrue(data.startswith(b"-- SQL Server backup snapshot"))
            self.assertIn(DECOY_MARKER, data)

            Path(created[0]).write_bytes(b"user replaced file")
            self.assertEqual(remove_decoy_files(created), [])
            self.assertTrue(Path(created[0]).exists())


class IntentScoringTests(unittest.TestCase):
    def test_sorry_precursor_intents_are_detected(self):
        cases = {
            r'C:\Windows\System32\net.exe stop MSSQLSERVER': (45, "service_stop", "mass_encryption"),
            r'net stop "MSSQL$INSTANCE"': (45, "service_stop", "mass_encryption"),
            r'sc.exe stop MSSQLSERVER': (45, "service_stop", "mass_encryption"),
            r'powershell -Command "Stop-Service -Name MSSQLSERVER"': (45, "service_stop", "mass_encryption"),
            r'vssadmin.exe delete shadows /all /quiet': (45, "shadow_copy_delete", "mass_encryption"),
            r'wmic shadowcopy delete': (45, "shadow_copy_delete", "mass_encryption"),
            r'bcdedit /set {default} recoveryenabled no': (45, "recovery_disable", "mass_encryption"),
            r'bcdedit /set {default} bootstatuspolicy ignoreallfailures': (45, "recovery_disable", "mass_encryption"),
            r'msiexec.exe /q /i http://example.invalid/update.msi': (30, "remote_msi_install", "remote_payload_install"),
            r'wevtutil cl Security': (20, "log_clear", "anti_forensics"),
            r'fsutil usn deletejournal /d C:': (20, "usn_deletejournal", "anti_forensics"),
        }
        for cmdline, (weight, label, prediction) in cases.items():
            with self.subTest(cmdline=cmdline):
                intent = detect_intent(cmdline)
                self.assertEqual(intent["weight"], weight)
                self.assertIn(label, intent["labels"])
                self.assertEqual(intent["prediction"], prediction)

    def test_normal_service_stop_is_not_flagged(self):
        intent = detect_intent(r'"C:\Windows\System32\net.exe" stop Spooler')
        self.assertEqual(intent["weight"], 0)
        self.assertEqual(intent["prediction"], "none")

    def test_admin_signed_net_stop_scores_below_block(self):
        risk = score_evidence(
            r"C:\Windows\System32\net.exe",
            r'"C:\Windows\System32\net.exe" stop MSSQLSERVER',
            signed=True,
        )
        self.assertEqual(risk["score"], 45)
        self.assertEqual(risk["verdict"], "ignore")

    def test_unsigned_user_writable_creator_with_prep_intent_blocks(self):
        child = detect_intent(r'"C:\Windows\System32\net.exe" stop MSSQLSERVER')
        risk = score_evidence(
            r"C:\Users\User\AppData\Local\Temp\payload.exe",
            "",
            signed=False,
            child_intent=child,
        )
        self.assertGreaterEqual(risk["score"], BLOCK_SCORE)
        self.assertEqual(risk["verdict"], "block")
        self.assertEqual(risk["prediction"], "mass_encryption")
        self.assertIn("unsigned", risk["evidence"])
        self.assertIn("child_intent:service_stop", risk["evidence"])

    def test_signed_user_writable_creator_only_watches(self):
        child = detect_intent(r'vssadmin delete shadows /all /quiet')
        risk = score_evidence(
            r"C:\Users\User\Downloads\setup.exe",
            "",
            signed=True,
            child_intent=child,
        )
        self.assertEqual(risk["score"], 65)
        self.assertEqual(risk["verdict"], "watch")

    def test_unsigned_program_files_creator_blocks_on_recovery_disable(self):
        child = detect_intent(r"bcdedit /set {default} recoveryenabled no")
        risk = score_evidence(
            r"C:\Program Files\Vendor\agent.exe",
            "",
            signed=False,
            child_intent=child,
        )
        self.assertEqual(risk["score"], 85)
        self.assertEqual(risk["verdict"], "block")

    def test_unmarked_unsigned_process_without_intent_is_ignored(self):
        risk = score_evidence(
            r"C:\Users\User\AppData\Local\Temp\portable.exe", "", signed=False
        )
        self.assertEqual(risk["score"], 45)
        self.assertEqual(risk["verdict"], "ignore")


class CreatorTerminationTests(unittest.TestCase):
    def test_creator_process_block_reuses_existing_action_and_scope(self):
        harness = GuardHarness()
        payload = r"C:\Users\User\AppData\Local\Temp\payload.exe"
        net = r"C:\Windows\System32\net.exe"
        harness.process_paths[400] = payload
        harness.process_info[400] = ("payload.exe", payload, "123")
        harness.signatures[os.path.normcase(payload)] = False
        harness.signatures[os.path.normcase(net)] = True

        blocked = harness._check_ransom_precursor(
            500,
            1,
            net,
            r'"C:\Windows\System32\net.exe" stop MSSQLSERVER',
            ("net.exe", 400, 999),
        )

        self.assertTrue(blocked)
        self.assertIn((400, payload), harness.terminated)
        self.assertIn((500, None), harness.terminated)
        blocks = [entry for entry in harness.logs if entry["level"] == "BLOCK"]
        self.assertEqual(len(blocks), 1)
        block = blocks[0]
        self.assertEqual(block["action"], "Process Block")
        self.assertEqual(block["pid"], 400)
        self.assertEqual(block["source"], payload)
        self.assertEqual(block["block_scope"], "process")
        self.assertTrue(block["success"])
        self.assertEqual(block["file_hash"], "hash:payload.exe")
        self.assertIn("prediction=mass_encryption", block["detail"])
        self.assertIn("service_stop", block["detail"])
        self.assertIsNotNone(block["threat"])

    def test_signed_admin_shell_chain_is_not_terminated(self):
        harness = GuardHarness()
        net = r"C:\Windows\System32\net.exe"
        cmd = r"C:\Windows\System32\cmd.exe"
        explorer = r"C:\Windows\explorer.exe"
        harness.process_paths[300] = cmd
        harness.process_info[300] = ("cmd.exe", cmd, "123")
        harness.process_info[200] = ("explorer.exe", explorer, "100")
        for path in (net, cmd, explorer):
            harness.signatures[os.path.normcase(path)] = True
        harness.threat_history.processes["300:123"] = {
            "id": "300:123",
            "pid": 300,
            "name": "cmd.exe",
            "parent": "200:100",
        }
        harness.threat_history.processes["200:100"] = {
            "id": "200:100",
            "pid": 200,
            "name": "explorer.exe",
            "parent": None,
        }

        blocked = harness._check_ransom_precursor(
            500,
            1,
            net,
            r'"C:\Windows\System32\net.exe" stop MSSQLSERVER',
            ("net.exe", 300, 999),
        )

        self.assertFalse(blocked)
        self.assertEqual(harness.terminated, [])
        self.assertEqual(harness.logs, [])

    def test_shell_chain_blocks_unsigned_grandparent_payload(self):
        harness = GuardHarness()
        vssadmin = r"C:\Windows\System32\vssadmin.exe"
        cmd = r"C:\Windows\System32\cmd.exe"
        payload = r"C:\Users\User\Downloads\invoice.exe"
        harness.process_paths[400] = payload
        harness.process_paths[300] = cmd
        harness.process_info[400] = ("invoice.exe", payload, "122")
        harness.process_info[300] = ("cmd.exe", cmd, "123")
        harness.signatures[os.path.normcase(vssadmin)] = True
        harness.signatures[os.path.normcase(cmd)] = True
        harness.signatures[os.path.normcase(payload)] = False
        harness.threat_history.processes["400:122"] = {
            "id": "400:122",
            "pid": 400,
            "name": "invoice.exe",
            "parent": None,
        }
        harness.threat_history.processes["300:123"] = {
            "id": "300:123",
            "pid": 300,
            "name": "cmd.exe",
            "parent": "400:122",
        }

        blocked = harness._check_ransom_precursor(
            500,
            1,
            vssadmin,
            r'"C:\Windows\System32\vssadmin.exe" delete shadows /all /quiet',
            ("vssadmin.exe", 300, 999),
        )

        self.assertTrue(blocked)
        self.assertIn((400, payload), harness.terminated)
        self.assertIn((300, cmd), harness.terminated)
        self.assertIn((500, None), harness.terminated)
        blocks = [entry for entry in harness.logs if entry["level"] == "BLOCK"]
        self.assertEqual(len(blocks), 1)
        self.assertEqual(blocks[0]["action"], "Process Block")
        self.assertEqual(blocks[0]["pid"], 400)
        self.assertEqual(blocks[0]["source"], payload)
        self.assertIn("prediction=mass_encryption", blocks[0]["detail"])


class StaticRuleTests(unittest.TestCase):
    def test_driver_rule_covers_all_visible_decoys_without_code_conflict(self):
        rules_path = ROOT / "Plugins" / "Rules" / "Rules_Driver_P1.json"
        rules = json.loads(rules_path.read_text(encoding="utf-8-sig"))["DynamicRules"]
        codes = [rule["Code"] for rule in rules]
        names = [rule["Name"] for rule in rules]
        self.assertEqual(len(codes), len(set(codes)))
        self.assertEqual(len(names), len(set(names)))

        decoy_rule = next(rule for rule in rules if rule["Code"] == 2011)
        self.assertEqual(decoy_rule["Category"], "File")
        self.assertIs(decoy_rule["Kill"], True)
        self.assertEqual(set(decoy_rule["Operations"]), {"Write", "Delete", "Rename"})
        self.assertEqual(
            decoy_rule["Target"], [f"*\\{name}" for name in DECOY_NAMES]
        )
        self.assertIn("*\\PYAS.exe", decoy_rule["InitiatorExclude"])
        self.assertIn(
            "\\Device\\HarddiskVolume*\\Windows\\explorer.exe",
            decoy_rule["InitiatorExclude"],
        )
        other_priorities = [
            rule.get("Priority", 0) for rule in rules if rule["Code"] != 2011
        ]
        self.assertGreater(decoy_rule["Priority"], max(other_priorities))

    def test_runtime_rule_exclusions_cover_shell_and_notepad(self):
        rules_path = ROOT / "Plugins" / "Rules" / "Rules_Driver_P1.json"
        rules = json.loads(rules_path.read_text(encoding="utf-8-sig"))["DynamicRules"]
        decoy_rule = next(rule for rule in rules if rule["Code"] == 2011)
        self.assertTrue(any("explorer.exe" in item for item in decoy_rule["InitiatorExclude"]))
        self.assertTrue(any("notepad" in item for item in decoy_rule["InitiatorExclude"]))


class DecoyLifecycleTests(unittest.TestCase):
    def test_mixin_ensure_and_remove_without_profile_are_noops(self):
        harness = GuardHarness()
        self.assertEqual(harness.ensure_ransom_decoys(), [])
        self.assertEqual(harness.remove_ransom_decoys(), [])

    def test_signature_state_distinguishes_missing_signer(self):
        harness = GuardHarness()
        with tempfile.NamedTemporaryFile() as temp:
            self.assertIsNone(RansomGuardMixin._ransom_signature_state(harness, temp.name))

        class Signer:
            WinVerifyTrust = object()

            @staticmethod
            def sign_verify(path):
                return False

        harness.properties = type("Properties", (), {"signer": Signer()})()
        with tempfile.NamedTemporaryFile() as temp:
            self.assertIs(RansomGuardMixin._ransom_signature_state(harness, temp.name), False)


if __name__ == "__main__":
    unittest.main()
