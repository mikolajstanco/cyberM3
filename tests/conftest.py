import os
import sys
import tempfile
from pathlib import Path

# Osobna baza na czas testów – ustawiana przed importem aplikacji.
os.environ.setdefault(
    "DB_PATH", os.path.join(tempfile.mkdtemp(prefix="devsecops-test-"), "test.db")
)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
