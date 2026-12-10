import gzip
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
EVIDENCE = ROOT / "evidence"


@pytest.fixture(scope="session")
def image_path(tmp_path_factory) -> Path:
    """Decompressed copy of the committed evidence image (never the original)."""
    gz = EVIDENCE / "EVIDENCE_USB.img.gz"
    if not gz.exists():
        pytest.skip("evidence image not built")
    out = tmp_path_factory.mktemp("img") / "EVIDENCE_USB.img"
    with gzip.open(gz, "rb") as src, open(out, "wb") as dst:
        shutil.copyfileobj(src, dst)
    return out


@pytest.fixture(scope="session")
def journal_path() -> Path:
    return EVIDENCE / "extracted" / "UsnJrnl_J.bin"


@pytest.fixture(scope="session")
def truth_path() -> Path:
    return EVIDENCE / "ground_truth.csv"
