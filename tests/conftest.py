"""pytest runs the same guard as unittest. The suite does not use Archil."""

import pytest

from tests import force_local_backend


@pytest.fixture(autouse=True)
def local_backend():
    force_local_backend()
    yield
    force_local_backend()
