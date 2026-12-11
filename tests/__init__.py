"""The suite always uses the local directory, whatever the shell exported."""

import os
import unittest

_ARCHIL_PREFIX = "ARCHIL_"


def force_local_backend():
    """Drop Archil settings so a test cannot open a disk or spend an exec."""
    os.environ["SQUATSCOPE_BACKEND"] = "local"
    for key in list(os.environ):
        if key.startswith(_ARCHIL_PREFIX):
            del os.environ[key]


force_local_backend()

_original_run = unittest.TestCase.run


def _run_local(self, result=None):
    force_local_backend()
    return _original_run(self, result)


unittest.TestCase.run = _run_local
