import os
import sys
import shutil
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TempHome(unittest.TestCase):
    """Every test gets its own ~/.llmc and a stand-in for the real Freehand home, so nothing of yours is touched."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix="llmc-test-"))
        self.old = {k: os.environ.get(k) for k in ("LLMC_HOME", "LLMC_REAL_FREEHAND_HOME", "LLMC_SANDBOX")}
        os.environ["LLMC_HOME"] = os.path.join(self.base, "llmc")
        os.environ["LLMC_REAL_FREEHAND_HOME"] = os.path.join(self.base, "freehand-real")
        os.environ.pop("LLMC_SANDBOX", None)
        os.makedirs(os.environ["LLMC_REAL_FREEHAND_HOME"])
        self.proj = os.path.join(self.base, "proj")
        os.makedirs(self.proj)

    def tearDown(self):
        for k, v in self.old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.base, ignore_errors=True)


def put(path, text):
    with open(path, "w") as f:
        f.write(text if isinstance(text, str) else __import__("json").dumps(text))


def get_json(path):
    with open(path) as f:
        return __import__("json").load(f)
