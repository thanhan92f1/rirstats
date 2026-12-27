from __future__ import annotations

from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def snap1() -> Path:
    return FIXTURES / "snap1"


@pytest.fixture
def snap2() -> Path:
    return FIXTURES / "snap2"
