from pathlib import Path

import pytest

SAMPLES = Path(__file__).resolve().parents[2] / "samples" / "caso-demo"


@pytest.fixture
def samples() -> Path:
    return SAMPLES
