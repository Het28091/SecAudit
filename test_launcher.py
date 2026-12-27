import hmac
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch, Mock

import launcher as launch
import launcher_backup as safety


class Backup(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name)
        self.db = self.path / "original.db"
        self.key = self.path / "key"
        self.key.write_text(bytes(32).hex())
        self.copy = self.path / "copy.db"
        with closing(sqlite3.connect(self.db)) as db, db:
            db.executescript("""
            CREATE TABLE uploads (id INTEGER PRIMARY KEY, state TEXT);
            CREATE TABLE local_keys (id INTEGER PRIMARY KEY, check_tag TEXT);
            CREATE TABLE project_requests (state TEXT);
            CREATE TABLE finding_events (id INTEGER PRIMARY KEY, reason TEXT);
            INSERT INTO uploads VALUES (83, 'Unconfirmed');
            INSERT INTO finding_events VALUES (5, 'Synthetic review');
            """)
            tag = hmac.digest(bytes(32), b"key-check\0v1", "sha256").hex()
            db.execute("INSERT INTO local_keys VALUES (1,?)", (tag,))

    def test_restore_all_rows_and_original_key(self):
        safety.backup(self.db, self.key, self.path)
        key, original = safety.restore(self.path, self.copy)
        with safety.read_only(self.copy) as copy:
            self.assertEqual(key,bytes(32))
            self.assertEqual(safety.snapshot(copy),original)
            self.assertEqual(copy.execute("SELECT * FROM uploads").fetchall(),[(83,"Unconfirmed")])
            self.assertEqual(copy.execute("SELECT * FROM finding_events").fetchall(),[(5,"Synthetic review")])
        self.assertRaises(FileExistsError,safety.backup,self.db,self.key,self.path)

    def test_corrupt_copy_blocks_restore(self):
        safety.backup(self.db,self.key,self.path)
        (self.path/"settings.db").write_bytes(b"synthetic corruption")
        self.assertRaises(sqlite3.DatabaseError,safety.restore,self.path,self.copy)

    def test_wrong_key_blocks_backup(self):
        self.key.write_text(bytes([1]*32).hex())
        self.assertRaises(RuntimeError,safety.backup,self.db,self.key,self.path)

    def test_active_import_blocks_backup(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("INSERT INTO uploads VALUES(84,'Pending')")
        self.assertRaises(RuntimeError,safety.backup,self.db,self.key,self.path)
        self.assertFalse((self.path/"settings.db").exists())


class Launcher(unittest.TestCase):
    def test_service_image_mismatch_blocks_update(self):
        for tag in (None, "different"):
            with patch.object(launch, "docker", side_effect=["old", tag]):
                self.assertRaises(launch.Stop, launch.verify_services)
        with patch.object(launch, "docker", return_value="same") as inspect:
            launch.verify_services()
            self.assertEqual(inspect.call_count, 2 * len(launch.SERVICES))

    def test_reviewed_build_inputs(self):
        import hashlib
        for file, pin in (("compose.yaml", launch.COMPOSE),
                          ("images/Dockerfile", launch.SERVICE_BUILD)):
            data = (Path(__file__).parent / file).read_bytes().replace(b"\r\n", b"\n")
            blob = b"blob %d\0" % len(data) + data
            self.assertEqual(hashlib.sha1(blob).hexdigest(), pin)

    def test_branch_and_commit_gate(self):
        self.assertEqual(launch.branch_name("codex/test-app"),"codex/test-app")
        for bad in ("","../main","--help","main:other","abc & echo"):
            self.assertRaises(launch.Stop,launch.branch_name,bad)
        good = dict(path=".github/workflows/check.yml",head_sha="a",head_branch="main",
                    event="push",status="completed",conclusion="success")
        launch.verify_run("a","main",[good])
        for change in (dict(head_sha="b"),dict(head_branch="other"),dict(status="queued"),
                       dict(conclusion="failure"),dict(conclusion="skipped"),dict(event="pull_request")):
            self.assertRaises(launch.Stop,launch.verify_run,"a","main",[{**good,**change}])

    def test_backup_or_restore_error_prevents_candidate_start(self):
        for step in ("backup","restore"):
            with self.subTest(step=step), tempfile.TemporaryDirectory() as temp, \
                 patch.object(launch,"PRIVATE",Path(temp)), patch.object(launch,"docker") as docker, \
                 patch.object(launch,"running",return_value=set()), patch.object(launch,"save") as save, \
                 patch.object(launch,"backup_step") as helper:
                def fail(image,action,folder=None):
                    if action == step:
                        raise launch.Stop("synthetic failure")
                helper.side_effect=fail
                self.assertRaises(launch.Stop,launch.start_main,"a"*40,"new",
                                  {"name":launch.ORIGINAL,"sha":None},Mock())
                save.assert_not_called()
                self.assertFalse(any(c.args[0] in ("run","start") for c in docker.call_args_list))

    def test_unchanged_build_reused(self):
        with patch.object(launch,"docker") as docker, patch.object(launch,"ready",return_value=True), \
             patch.object(launch,"running",return_value={launch.ORIGINAL}), patch.object(launch,"backup_step") as helper:
            launch.start_main("a"*40,None,{"name":launch.ORIGINAL,"sha":"a"*40},Mock())
            helper.assert_not_called()
            self.assertFalse(any(c.args[0] in ("run","start","stop","build") for c in docker.call_args_list))
