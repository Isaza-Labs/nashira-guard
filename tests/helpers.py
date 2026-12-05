import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "fakes"))                      # test-only upstream pages
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "guard"))


def private_dir():
    d = tempfile.mkdtemp(prefix="nashira-guard-test-")
    os.chmod(d, 0o700)
    return d


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s
