"""Coupled optional distributions must not drift in the hash-locked CI input."""

from pathlib import Path
import re


def test_postgres_python_and_binary_distributions_pin_the_same_release():
    lock = Path(__file__).resolve().parents[1] / "requirements/coordinator-postgres.txt"
    pins = re.findall(r"^(psycopg(?:-binary)?)==([^\s]+)", lock.read_text(), re.MULTILINE)
    assert len(pins) == 2
    versions = dict(pins)
    assert set(versions) == {"psycopg", "psycopg-binary"}
    assert versions["psycopg"] == versions["psycopg-binary"], (
        "Update the Python driver and native binary together: mixed releases can fail on import."
    )
