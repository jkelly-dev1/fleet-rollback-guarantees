"""Imports the nine files the function check holds before any test module
is collected, and records what each name of their modules and of their
top-level classes held then: BOUND_AT_IMPORT maps each module's name to
{owner's qualified name ("" for the module): {name: value}} for every value
that is a function, a class or a module, and TYPE_AT_IMPORT maps each module's
name to the type it had then, and LOADED_AT_RECORD holds the repository file
each module loaded then names by its __file__ or its spec's origin
(conftest.py and the virtual environment aside). Of this repository's modules,
only those nine files and the modules they import are loaded when they are taken.
Code that runs before them (pytest, and this file's own bytecode as pytest loads
it) is outside what they can see."""
import inspect
import pathlib
import sys

# Bytecode is neither written nor read beside the sources: the nine files and
# what they import are compiled from their source for this run.
NO_BYTECODE = str(pathlib.Path(__file__).resolve().parent / "no-bytecode")
sys.dont_write_bytecode = True
sys.pycache_prefix = NO_BYTECODE

from experiments import common, m1_rollback, m7_regions  # noqa: E402
from fleet import network, robot  # noqa: E402
from registry import audit, lineage, replicated, store  # noqa: E402


def _held_objects(namespace):
    return {k: v for k, v in namespace.items()
            if inspect.isfunction(v) or inspect.isclass(v) or inspect.ismodule(v)}


def repository_files(modules, tree):
    """The file under tree that each module names by its __file__ or its
    spec's origin, conftest.py and the virtual environment aside."""
    files = set()
    for loaded in modules:
        held = vars(loaded) if inspect.ismodule(loaded) else {}
        spec = held.get("__spec__")
        for name in (held.get("__file__"), spec.origin if spec is not None else None):
            if (name and pathlib.Path(name).is_absolute()
                    and pathlib.Path(name).resolve().is_relative_to(tree)):
                files.add(pathlib.Path(name).resolve().relative_to(tree).as_posix())
    return {rel for rel in files if rel != "tests/conftest.py" and not rel.startswith(".venv/")}


def cached_elsewhere(modules, tree, prefix):
    """The file under tree of each module whose spec caches its bytecode
    anywhere but under prefix, conftest.py and the virtual environment aside."""
    files = set()
    for loaded in modules:
        held = vars(loaded) if inspect.ismodule(loaded) else {}
        spec = held.get("__spec__")
        cached = spec.cached if spec is not None else None
        origin = spec.origin if spec is not None else None
        if (cached and origin and pathlib.Path(origin).is_absolute()
                and pathlib.Path(origin).resolve().is_relative_to(tree)
                and not pathlib.Path(cached).is_relative_to(prefix)):
            files.add(pathlib.Path(origin).resolve().relative_to(tree).as_posix())
    return {rel for rel in files if rel != "tests/conftest.py" and not rel.startswith(".venv/")}


_LOADED_NOW = list(sys.modules.values())
LOADED_AT_RECORD = repository_files(_LOADED_NOW, pathlib.Path(__file__).resolve().parent.parent)
CACHED_ELSEWHERE = cached_elsewhere(_LOADED_NOW, pathlib.Path(__file__).resolve().parent.parent, NO_BYTECODE)
BOUND_AT_IMPORT = {}
TYPE_AT_IMPORT = {}
for _module in (store, audit, replicated, network, lineage, m7_regions, m1_rollback, common, robot):
    _owners = {"": _held_objects(vars(_module))}
    for _value in list(_owners[""].values()):
        if inspect.isclass(_value) and _value.__module__ == _module.__name__:
            _owners[_value.__qualname__] = _held_objects(vars(_value))
    BOUND_AT_IMPORT[_module.__name__] = _owners
    TYPE_AT_IMPORT[_module.__name__] = type(_module)
