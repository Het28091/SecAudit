from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import json

import cold_copy as copy


class ColdCopy(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.dest = self.root / "new"
        self.archive = self.root / "archive"
        self.archive.mkdir()
        for name in [*copy.FILES, *(v + ".tar" for v in copy.VOLUMES)]:
            (self.archive / name).write_text("PRIVATE_DIR='old'\n")
        (self.archive / "manifest.json").write_text(json.dumps(dict(
            project="old", format=1, sha256=copy.inventory(self.archive))))

    @patch("cold_copy.docker")
    def test_tampered_copy_never_touches_docker(self, docker):
        (self.archive / "db.tar").write_bytes(b"damaged")
        with self.assertRaises(ValueError):
            copy.run("restore", self.archive, "new", self.dest)
        docker.assert_not_called()
        self.assertFalse(self.dest.exists())

    @patch("cold_copy.docker")
    def test_existing_project_or_volume_refused(self, docker):
        docker.side_effect = ["", "new_db"]
        for project in ("old", "new"):
            with self.assertRaises(ValueError):
                copy.run("restore", self.archive, project, self.dest)
        self.assertFalse(self.dest.exists())

    @patch("cold_copy.docker", return_value="running")
    def test_live_backup_refused(self, docker):
        with self.assertRaises(ValueError):
            copy.run("save", self.dest, "old", self.root)
        self.assertFalse(self.dest.exists())

    @patch("cold_copy.docker", return_value="")
    @patch("cold_copy.transfer")
    def test_restore_config_points_only_to_copy(self, transfer, docker):
        copy.run("restore", self.archive, "new", self.dest)
        self.assertEqual(transfer.call_count, 4)
        self.assertIn(self.dest.resolve().as_posix(), (self.dest / "dojo.env").read_text())
        self.assertIn("'old'", (self.archive / "dojo.env").read_text())
