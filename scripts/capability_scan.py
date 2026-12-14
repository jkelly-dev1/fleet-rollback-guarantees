#!/usr/bin/env python3
"""The capability scan: what a module behind a published figure may reach for.

    python3 scripts/capability_scan.py

SECURITY.md claims that nothing on the reproduction path reads a credential or
opens a socket. This is the code that holds it to that, and the two tests in
tests/test_experiments.py that publish the claim call straight into it.

Why it lives here and not among the tests that call it. A scan is not a test: it
is the thing a test asserts about. Inside a test file, an edit to these
allowlists reads as test maintenance: adding `socket` to _ALLOWED_IMPORTS
disarms the scan while looking like a test being adjusted, and the tools that
would object are the ones aimed at source: this repository's mutation entries aim
at source, a test file only where a test's own guard is the subject, and a
checker asking whether a changed test fails without the change is asking the
wrong question of a loosened allowlist. As a module it is source,
`scripts/mutation_suite.py` aims an entry at exactly that weakening, and
disarming the scan means a named test has to stay green while it happens.

The scan is not one of the advertised gates. It is run by the suite on every
pytest run, which is stricter than a checker a reader has to remember, and
`python3 scripts/capability_scan.py` exists so a reader can see what it says
without reading pytest output.
"""
import ast
import builtins
import os
import pathlib
import sys


# --- the claim that nothing here reaches the network ---------------------
#
# The scan matches capability, not text. `from os import environ as _env`
# contains neither "os.environ" nor "getenv", so a substring scan sees nothing,
# and `__import__("so" "cket")` is a Call and not an Import node, so a scan
# that walks import statements sees nothing either.
#
# The rule is now the capability and not the spelling. A module behind a
# published figure may not name the environment, and may not acquire a module
# by any route a reader of its import statements cannot see. The second half
# is what makes the first half worth anything, because a module that can turn
# a string into a module can reach anything at all, and no scan of its imports
# is sound while that is allowed.
# The list is a whitelist. A list of dangerous names misses whatever is not on
# it: os.getenvb, which reads the environment; open(), which reads a
# credentials file without naming the environment at all; and subprocess,
# which reaches the network through a child process. The robot policy and the
# release policy are allowlists for the same reason: a blacklist is a guess
# about what the next person will think of.
#
# Every entry below was MEASURED off the reproduction path rather than chosen,
# so the allowlist is what the measurements actually need and nothing else.
_ALLOWED_IMPORTS = {
    # the standard library these measurements use
    "hashlib", "json", "math", "os", "pathlib", "random", "statistics", "sys",
    # and the repository's own packages
    "experiments", "fleet", "generator", "monitor", "registry", "trainer",
}
# `os` is on the list for os.path and for nothing else. Every environment
# accessor in the standard library is an attribute of it, so naming the one
# attribute that is used closes environ, environb, getenv, getenvb, putenv,
# popen and system in a single rule.
_ALLOWED_OS_ATTRIBUTES = {"path"}
# The same rule for every other module on the list, because restricting
# only `os` left `sys.modules` open, and sys.modules is a route to every module
# in the interpreter: `sys.modules["builtins"].__import__("socket")` acquires a
# socket without an import statement mentioning one.
#
# MEASURED off the reproduction path, like every other list in this file, by
# resolving each imported name and collecting the attributes actually reached
# through it. The measurements need eleven attributes across eight modules.
# A module that needs a twelfth has to add it here, which is the intended cost.
_ALLOWED_MODULE_ATTRIBUTES = {
    "hashlib": {"sha256"},
    "json": {"dumps"},
    "math": {"exp"},
    "os": _ALLOWED_OS_ATTRIBUTES,
    "pathlib": {"Path"},
    "random": {"Random"},
    "statistics": {"fmean", "median", "stdev"},
    "sys": {"argv", "exit"},
}
# What may be handed to a path constructor. A literal `".."` is refused below,
# and a literal is not the only way to write one: `".".join(["", "", ""])`
# evaluates to `..` while every constant in it is innocent, and `Path`,
# `resolve` and `read_bytes` are all permitted names. So the ARGUMENT is
# checked as well as the name. The reproduction path hands a path
# constructor only a name or an attribute (`Path(__file__)`,
# `relpath(p, RESULTS.parent)`), never a computed string. A scan cannot
# evaluate a string it did not see written down, so it refuses to be handed one.
_PATH_CONSTRUCTORS = {"Path", "open", "joinpath", "relpath", "PurePath",
                      "PurePosixPath", "with_segments"}
# Dunder attributes are a route to everything, so names beginning with `_` are
# scanned too. `().__class__.__base__.__subclasses__()` walks from any literal
# to `object` and down to a class whose `__init__.__globals__` carries
# `__builtins__` and therefore `__import__`, so a module with no import
# statement, no forbidden builtin name and no non-dunder attribute could reach
# socket and os. The reproduction path uses exactly ONE dunder attribute:
# `self.reg.__dict__.pop("admit")` in m5_governance's teardown. Everything else
# is refused, which severs the chain at its first hop, `().__class__`.
_ALLOWED_DUNDER_ATTRS = {"__dict__"}
# Computed from the module, not typed: every os attribute with "env" in its
# name. Other readers of the environment (os.get_exec_path, expandvars, Path.home,
# expanduser) are not in it; on the reproduction path the os attribute list
# refuses them, and the environment walk names them in its own list.
_ENVIRONMENT_NAMES = {n for n in dir(os) if "env" in n.lower()}
# Builtins that acquire something the import list cannot see: a module from a
# string, an attribute from a string, or a file from a path.
# MEASURED off the reproduction path, like the import list, and inverted for
# the same reason: naming the dangerous builtins meant open() and vars() were
# absent from the list rather than refused by a rule, twice. Anything not used
# here is refused, which covers eval, exec, compile, __import__, getattr,
# input, globals, locals, dir and whatever is invented next.
_ALLOWED_BUILTINS = {
    # An exception class has no reach. This list exists to refuse names that
    # could open a socket or read a credential, and `FileExistsError` is how
    # run_all.py's rebuild check claims its scratch directory atomically, as
    # the readable alternative to `os.getpid()` or `tempfile`, both of which
    # this scan refuses and should.
    "Exception", "FileExistsError", "ValueError", "__name__", "all", "any",
    "bool", "dict",
    "enumerate", "int", "isinstance", "len", "list", "max", "min", "next",
    "print", "range", "round", "set", "sorted", "str", "sum", "tuple", "zip",
}
# Names that resolve a path OUTSIDE the repository without ever writing one
# down. A blacklist here would repeat the import mistake: os.path is permitted
# for os.path.relpath, and os.path.expanduser("~/.aws/credentials") reads a
# credential with no absolute literal and no open() anywhere. The path
# vocabulary, inverted, and the reason it is computed rather than typed.
# Naming the dangerous path operations (expanduser, `..` literals, a `.parent`
# depth limit) leaves parents[5], os.path.dirname and joinpath('..','..')
# still walking out of the repository. pathlib.Path and os.path have
# ENUMERABLE public APIs, so the rule is that a name in that vocabulary which
# the measurements do not use is refused, and one nobody has thought of is
# refused the same way.
_ALLOWED_PATH_NAMES = {
    "Path", "parent", "path", "resolve", "exists", "glob", "mkdir",
    "read_bytes", "relpath", "rmdir", "unlink", "write_text", "name",
}


def _path_vocabulary():
    """Path API names that are not used here and are not ordinary methods.

    Ordinary types are subtracted. os.path offers `split`, and so does every
    string in the tree; a rule that could not tell them apart flagged
    m3_lineage.py for splitting a version identifier. What is left is the
    vocabulary that only a path has.
    """
    import os.path
    names = {n for n in dir(pathlib.Path) if not n.startswith("_")}
    names |= {n for n in dir(os.path) if not n.startswith("_")}
    for ordinary in (str, bytes, list, dict, set, tuple, int, float):
        names -= {n for n in dir(ordinary) if not n.startswith("_")}
    return names - _ALLOWED_PATH_NAMES


_FORBIDDEN_PATH_NAMES = _path_vocabulary()
# `__dict__` is NOT here. experiments/m5_governance.py uses it once, to remove
# a patched method in a teardown, and banning it would break a real thing to
# close a route that os.__dict__ already fails on: the os rule above admits
# `path` and nothing else, whatever the attribute is.
_SHIPPED_PACKAGES = ("experiments", "fleet", "generator", "monitor",
                     "registry", "trainer")
# scripts/ is not scanned wholesale and this file is the exception, because
# the claim is about the reproduction path. run_all.py is what README tells a
# reader to run, and its own docstring says "no credentials, no network", so
# it is on the path whatever directory it sits in. The rest of scripts/ is
# off it: the scanners are Docker wrappers that really do pull images, and
# the checkers are run by a reviewer rather than by the measurement.
_SHIPPED_FILES = ("scripts/run_all.py",)

# WHERE A `.parent` CHAIN MAY START. From `__file__` a module may climb its
# own depth, which reaches the repository root. From any other path the depth
# is not in the source, so only the names below may climb, and only as far as
# their measured depth under the root: RESULTS is `<root>/results`, and
# run_all's `shipped` is RESULTS by another name.
_FILE_ROOTS = {"__file__", "Path(__file__)", "Path(__file__).resolve()",
               "pathlib.Path(__file__)", "pathlib.Path(__file__).resolve()"}
_PATH_DEPTHS = {"RESULTS": 1, "shipped": 1}


def capability_offenders(source, where):
    """(network, credential) offenders in one module's source.

    Takes text rather than a path so the self-test below can put the exact
    payloads that defeated the older scans through the same code the gate
    runs, without writing a file into the tree.
    """
    network, credential = [], []
    tree = ast.parse(source)
    # What each local name is bound to. Without this the rules below read the
    # SPELLING of a receiver: `node.value.id == "os"` is true of `os.environ`
    # and false of `import os as x; x.environ`, which is the same capability
    # wearing a different name. The rule is the capability and not the
    # spelling; this is what makes that true.
    bound = {}
    # The same for a name imported out of a module. `from pathlib import Path
    # as _P` binds a path constructor to a name this file has never heard of,
    # and a rule keyed on the string "Path" does not see it. That is the same
    # hazard one layer along, and resolving only the receiver leaves it open,
    # so both directions are resolved.
    bound_names = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                base = alias.name.split(".")[0]
                bound[alias.asname or base] = base
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                bound_names[alias.asname or alias.name] = alias.name
    # The inner links of a `.parent.parent` chain, so the chain is reported
    # once from its outermost node instead of once per hop.
    inner = {id(n.value) for n in ast.walk(tree)
             if isinstance(n, ast.Attribute) and n.attr == "parent"
             and isinstance(n.value, ast.Attribute) and n.value.attr == "parent"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                base = alias.name.split(".")[0]
                if base not in _ALLOWED_IMPORTS:
                    network.append("%s imports %s, which the measurements do "
                                   "not need" % (where, base))
        elif isinstance(node, ast.ImportFrom):
            base = (node.module or "").split(".")[0]
            if base not in _ALLOWED_IMPORTS:
                network.append("%s imports %s, which the measurements do not "
                               "need" % (where, base))
            elif base in _SHIPPED_PACKAGES:
                # A module taken from one of our own packages is a module whose
                # import statement is somewhere else, so the rules keyed on
                # the receiver's binding never see what it is.
                for alias in node.names:
                    if alias.name in sys.stdlib_module_names:
                        network.append(
                            "%s takes the module %s out of %s, a route its "
                            "imports do not show" % (where, alias.name,
                                                     node.module))
            elif base in _ALLOWED_MODULE_ATTRIBUTES:
                for alias in node.names:
                    if alias.name not in _ALLOWED_MODULE_ATTRIBUTES[base]:
                        credential.append("%s imports %s.%s, which the "
                                          "measurements do not use"
                                          % (where, base, alias.name))
        elif isinstance(node, ast.Attribute):
            if node.attr == "parent" and id(node) not in inner:
                # A path can leave the repository without any literal saying
                # so: enough `.parent` hops from __file__ reach `/`, and the
                # segments after that are ordinary words. The limit is
                # MEASURED, a module may walk up to its own depth, which is
                # exactly what reaches the repository root and no further.
                hops, walk = 0, node
                while isinstance(walk, ast.Attribute) and walk.attr == "parent":
                    hops += 1
                    walk = walk.value
                if ast.unparse(walk) in _FILE_ROOTS:
                    budget = len(pathlib.PurePosixPath(where).parts)
                else:
                    start = (walk.attr if isinstance(walk, ast.Attribute)
                             else walk.id if isinstance(walk, ast.Name)
                             else None)
                    budget = _PATH_DEPTHS.get(start, 0)
                if hops > budget:
                    credential.append(
                        "%s walks %d parents from %s, which may leave the "
                        "repository" % (where, hops, ast.unparse(walk)[:40]))
            if node.attr in _FORBIDDEN_PATH_NAMES:
                credential.append("%s names %s, which resolves a path outside "
                                  "the repository" % (where, node.attr))
            if (node.attr.startswith("__") and node.attr.endswith("__")
                    and node.attr not in _ALLOWED_DUNDER_ATTRS):
                credential.append(
                    "%s reaches the dunder attribute %s, which is a route to "
                    "any module through object.__subclasses__"
                    % (where, node.attr))
            if isinstance(node.value, ast.Name):
                module = bound.get(node.value.id)
                if (module in _ALLOWED_MODULE_ATTRIBUTES
                        and node.attr not in _ALLOWED_MODULE_ATTRIBUTES[module]):
                    # Named for the MODULE, not for the local name, so the
                    # message says what was reached rather than what it was
                    # called here.
                    credential.append("%s names %s.%s through `%s`"
                                      % (where, module, node.attr,
                                         node.value.id))
        elif isinstance(node, ast.Name):
            if (isinstance(node.ctx, ast.Load)
                    and (hasattr(builtins, node.id) or node.id == "__builtins__")
                    and node.id not in _ALLOWED_BUILTINS):
                network.append("%s names the builtin %s, which the "
                               "measurements do not use" % (where, node.id))
        elif isinstance(node, ast.Call):
            func = node.func
            name = (func.id if isinstance(func, ast.Name)
                    else func.attr if isinstance(func, ast.Attribute) else None)
            if bound_names.get(name, name) in _PATH_CONSTRUCTORS:
                for arg in list(node.args) + [k.value for k in node.keywords]:
                    if not isinstance(arg, (ast.Constant, ast.Name, ast.Attribute)):
                        credential.append(
                            "%s hands %s a path computed at runtime, which no "
                            "scan can read" % (where, name))
        elif isinstance(node, ast.Subscript):
            index = node.slice
            if isinstance(index, ast.Constant) and isinstance(index.value, str):
                reaches_dict = (isinstance(node.value, ast.Attribute)
                                and node.value.attr == "__dict__")
                is_dunder = (index.value.startswith("__")
                             and index.value.endswith("__"))
                reaches_builtins = (isinstance(node.value, ast.Name)
                                    and node.value.id == "__builtins__")
                if reaches_dict or is_dunder or reaches_builtins:
                    credential.append(
                        "%s reaches %r by string subscript, which names an "
                        "attribute the import statements do not show"
                        % (where, index.value[:32]))
        elif isinstance(node, ast.Constant):
            if not isinstance(node.value, str):
                continue
            value = node.value
            if value.startswith("/"):
                credential.append("%s names the absolute path %r"
                                  % (where, value[:40]))
            elif value.startswith("~"):
                credential.append("%s names the home-relative path %r"
                                  % (where, value[:40]))
            elif value == ".." or (".." in value and "/" in value):
                credential.append("%s names the escaping path %r"
                                  % (where, value[:40]))

    return network, credential


def read_as_python_does(path):
    """The source of `path` as its UTF-8 text, refused with ValueError when
    the interpreter would read another program from its bytes: a coding
    cookie naming another encoding can turn a comment in the text into a
    statement in the program that runs."""
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not UTF-8 text (%s)" % (path.name, exc.reason)) from None
    try:
        same = ast.dump(ast.parse(raw)) == ast.dump(ast.parse(text))
    except (ValueError, SyntaxError, RecursionError, MemoryError) as exc:
        raise ValueError("%s cannot be compared with its UTF-8 text (%s: %s)"
                         % (path.name, type(exc).__name__, exc)) from None
    if not same:
        raise ValueError("%s declares a source encoding under which Python reads "
                         "another program than its UTF-8 text" % path.name)
    return text


def scan_shipped_packages():
    """The same scan over every module that produces a published figure."""
    root = pathlib.Path(__file__).resolve().parent.parent
    paths = []
    for package in _SHIPPED_PACKAGES:
        paths += sorted((root / package).rglob("*.py"))
    for rel in _SHIPPED_FILES:
        path = root / rel
        if not path.exists():
            # Raised and not asserted: `python3 -O` discards an assert, and
            # the failure would then be a FileNotFoundError naming an
            # absolute path and nothing about coverage. The raise keeps the
            # diagnostic, and keeps a missing file from merely shrinking the
            # file list.
            raise RuntimeError(
                "%s is named as being on the reproduction path and is not "
                "there, so the scan has quietly stopped covering it" % rel)
        paths.append(path)
    network, credential = [], []
    for path in paths:
        try:
            source = read_as_python_does(path)
        except ValueError as exc:
            credential.append(str(exc))
            continue
        n, c = capability_offenders(source, str(path.relative_to(root)))
        network += n
        credential += c
    return len(paths), network, credential


def main():
    scanned, network, credential = scan_shipped_packages()
    print("scanned %d module(s) on the reproduction path" % scanned)
    for line in network + credential:
        print("  " + line)
    if network or credential:
        print("A MODULE BEHIND A PUBLISHED FIGURE REACHES FOR SOMETHING THE "
              "MEASUREMENTS DO NOT NEED.")
        sys.exit(1)
    print("none uses a capability or spelling this scan refuses (the "
          "environment, the network, a subprocess, a module by a route its "
          "imports do not show, a path it reads as outside the repository)")


if __name__ == "__main__":
    main()
