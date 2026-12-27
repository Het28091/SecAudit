from tempfile import TemporaryDirectory
from pathlib import Path
from subprocess import CompletedProcess
from unittest import TestCase
from unittest.mock import patch

from first_product import initialize


class FirstProduct(TestCase):
    @patch("first_product.subprocess.run")
    def test_fail_closed_and_never_replace(self, run):
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            key = folder / "token"
            key.touch()
            for status, output in ((1, b""), (0, b"unexpected result")):
                run.return_value = CompletedProcess([], status, output)
                with self.assertRaises(SystemExit):
                    initialize(folder, "trial")
                self.assertFalse(key.read_bytes())
            run.return_value = CompletedProcess([], 0, b"LOCAL_ONLY=" + b"a" * 40 + b"\n")
            initialize(folder, "trial")
            self.assertEqual(key.read_bytes(), b"a" * 40)
            with self.assertRaises(ValueError):
                initialize(folder, "trial")
            self.assertEqual(run.call_count, 3)
