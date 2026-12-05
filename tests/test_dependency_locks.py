"""Coupled optional distributions must not drift in the hash-locked CI input."""

from importlib import import_module
from pathlib import Path
import re
import sys

from packaging.requirements import Requirement


def test_postgres_python_and_binary_distributions_pin_the_same_release():
    lock = Path(__file__).resolve().parents[1] / "requirements/coordinator-postgres.txt"
    pins = re.findall(r"^(psycopg(?:-binary)?)==([^\s]+)", lock.read_text(), re.MULTILINE)
    assert len(pins) == 2
    versions = dict(pins)
    assert set(versions) == {"psycopg", "psycopg-binary"}
    assert versions["psycopg"] == versions["psycopg-binary"], (
        "Update the Python driver and native binary together: mixed releases can fail on import."
    )


def test_autogen_protobuf_lock_satisfies_the_adapter_requirement():
    root = Path(__file__).resolve().parents[1]
    tomllib = import_module("tomllib" if sys.version_info >= (3, 11) else "tomli")
    project = tomllib.loads(
        (root / "integrations/swarm/pyproject.toml").read_text(encoding="utf-8")
    )
    requirements = map(Requirement, project["project"]["optional-dependencies"]["autogen"])
    protobuf = next(requirement for requirement in requirements if requirement.name == "protobuf")
    lock = (root / "requirements/swarm-autogen.txt").read_text(encoding="utf-8")
    pins = re.findall(r"^protobuf==([^\s]+)", lock, re.MULTILINE)
    assert len(pins) == 1
    assert protobuf.specifier.contains(pins[0]), f"AutoGen lock pins {pins[0]} outside {protobuf}"
