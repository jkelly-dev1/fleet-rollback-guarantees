#!/usr/bin/env python3
"""Hold the manifests to what this repository actually contains.

    python3 scripts/check_k8s_commands.py

Every `command:` in k8s/ names a Python module, and a `command:` that does
not, a script path or a binary, is reported, because this check cannot
resolve it. No run can fail on a missing module, because the manifests are
definitions for a cluster that has never existed.

This closes that gap in the only way available without building the cluster.
Each command is resolved against the tree, and every one that does not resolve
must appear in UNIMPLEMENTED below. The list is the claim: these are the
entrypoints the deployment shape names and this repository does not provide.

It fails in both directions. A command that stops resolving and is not
declared is a manifest gone stale without notice. A declared name that has
been implemented is a stale confession, which is the same defect wearing the
other mask: the repository would be disclaiming something it now does.
"""
import collections.abc
import pathlib
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent
K8S = ROOT / "k8s"

# Named in the manifests, absent from this repository, and deliberately so.
# The offline measurements run through scripts/run_all.py. Nothing here is
# packaged as a container process, and building these would mean a cloud SDK,
# credentials and code no test in this repository could reach.
UNIMPLEMENTED = {
    "fleet.entrypoint",
    "trainer.entrypoint",
    "trainer.evaluate_entrypoint",
    "registry.entrypoint",
}

# The manifests are parsed. A container is any mapping that carries an image,
# a command or args, wherever the manifest puts it, except in labels,
# annotations and a ConfigMap's or Secret's data; command and args are read
# as the lists YAML decodes them to, comments and quoting included.
INTERPRETERS = {"python", "python3"}

# The options the interpreter reads past on its way to what it runs: single
# letters that set a flag, which may be grouped (-uB), -X / -W, which take a
# value written apart or joined (-X dev, -Xdev), and the one long option that
# takes a value, written apart, from a fixed set.
FLAG_LETTERS = set("bBdEiIOPqRsSuvx")
VALUE_LETTERS = set("XW")
LONG_VALUES = {"--check-hash-based-pycs": {"default", "always", "never"}}

# Fields with which Argo rewrites a pod or a template after the manifest is
# read; a command they carry is not written in the manifest.
POD_REWRITES = ("podSpecPatch", "templateDefaults")
# Fields of an Argo resource template holding a whole object as text or as an
# artifact, which Argo creates as written; a command inside is not read here.
EMBEDDED_OBJECTS = ("manifest", "manifestFrom")


class _StrictLoader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping key written twice, a key that
    is not a scalar, and a merge key, which kubectl expands and this does
    not."""


def _no_repeated_keys(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            raise yaml.constructor.ConstructorError(
                None, None, "a merge key (<<) is not expanded here",
                key_node.start_mark)
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, collections.abc.Hashable):
            raise yaml.constructor.ConstructorError(
                None, None, "a mapping key is not a scalar",
                key_node.start_mark)
        if key in seen:
            raise yaml.constructor.ConstructorError(
                None, None, "the key %r is written twice" % (key,),
                key_node.start_mark)
        seen.add(key)
    return loader.construct_mapping(node, deep=deep)


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_repeated_keys)


def manifests():
    """Every manifest in k8s/: kubectl reads .yaml and .yml alike."""
    return sorted(set(K8S.glob("*.yaml")) | set(K8S.glob("*.yml")))


def _containers(text):
    """(command, args) of every container in a manifest's text, each a list
    of strings or None; ValueError for text that does not parse or that
    carries a pod rewrite or an embedded resource object."""
    try:
        docs = list(yaml.load_all(text, Loader=_StrictLoader))
    except yaml.YAMLError as exc:
        raise ValueError("does not parse as YAML: %s"
                         % str(exc).replace("\n", " ")[:120]) from None
    found, stack = [], list(docs)
    while stack:
        node = stack.pop(0)
        if isinstance(node, dict):
            rewrite = [k for k in POD_REWRITES if k in node]
            if rewrite:
                raise ValueError("carries %s, which Argo applies after the "
                                 "manifest is read" % rewrite[0])
            embedded = [k for k in EMBEDDED_OBJECTS if k in node]
            if embedded:
                raise ValueError("carries %s, an object Argo creates from text "
                                 "this check does not read" % embedded[0])
            if {"image", "command", "args"} & set(node):
                found.append((_strings(node.get("command")),
                              _strings(node.get("args"))))
            stack.extend(value for key, value in node.items()
                         if not _opaque(key, node))
        elif isinstance(node, list):
            stack.extend(node)
    return found


def _opaque(key, node):
    """Whether node[key] is data rather than configuration: labels,
    annotations, or the payload of a ConfigMap or Secret, wherever that
    object sits (a list item included)."""
    if key in ("labels", "annotations"):
        return True
    return node.get("kind") in ("ConfigMap", "Secret") \
        and key in ("data", "stringData", "binaryData")


def _strings(value):
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("a command or args that is not a list: %r"
                         % (value,))
    if not all(isinstance(v, str) for v in value):
        raise ValueError("a command or args element that is not a string: %r"
                         % (value,))
    return list(value)


def commands(text):
    """Every non-empty command and args list in a manifest."""
    return [part for pair in _containers(text) for part in pair if part]


def modules(text):
    """The module each container of a manifest runs, where it names one.

    Kubernetes runs `command:` followed by `args:` as one argument list, so
    the two are read together. A container with only `args:` hands them to
    the image's entrypoint, which is read as the interpreter.
    """
    found = []
    for command, args in _containers(text):
        if command:
            module = module_of(command + (args or []))
        elif args:
            module = module_of(args, interpreter=False)
        else:
            module = None
        if module is not None:
            found.append(module)
    return found


def unexamined(text):
    """The `command:` entries this check cannot resolve.

    A command is read with its container's `args:` after it, as Kubernetes
    runs them, and one that names no module is reported. `args:` alone is
    not reported: it is passed to the image's own entrypoint, which no file
    here provides.
    """
    out = []
    for command, args in _containers(text):
        if not command:
            continue
        if module_of(command + (args or [])) is None:
            out.append(", ".join(command))
    return out


def module_of(argv, interpreter=True):
    """The module an argument list such as [python3, -m, x] names, or None.

    Each element is one argument, as Kubernetes passes it; a comma or a space
    inside one is part of it. `-m` is read where Python reads it. The list
    starts with the interpreter; with interpreter=False it is what the
    interpreter receives, so a leading `python3` there is a script path.
    Options that set a flag (-u, -I, -X dev, grouped as -uB, and
    --check-hash-based-pycs with its value) are read past; `-m` names the
    module, and anything else, `-c`, a script path, `-`, `--`, -h, any other
    long option, runs something else and names none.
    """
    parts = list(argv)
    if interpreter:
        if not parts or parts[0] not in INTERPRETERS:
            return None
        parts = parts[1:]
    while parts:
        option = parts.pop(0)
        if option in LONG_VALUES:
            if not parts or parts.pop(0) not in LONG_VALUES[option]:
                return None
            continue
        if not option.startswith("-") or option in ("-", "--") \
                or option.startswith("--"):
            return None
        letters = option[1:]
        while letters:
            letter, letters = letters[0], letters[1:]
            if letter in FLAG_LETTERS:
                continue
            if letter == "m" or letter in VALUE_LETTERS:
                value = letters or (parts.pop(0) if parts else None)
                if letter == "m":
                    return value
                break
            return None
    return None


def resolves(module):
    """Is there a file in this repository that `-m module` would run. Python
    imports only a dotted name of identifiers, so any other name resolves to
    nothing."""
    parts = module.split(".")
    if not all(part.isidentifier() for part in parts):
        return False
    base = ROOT / pathlib.Path(*parts)
    return base.with_suffix(".py").exists() or (base / "__main__.py").exists()


def main():
    found, problems = set(), []
    for path in manifests():
        try:
            unresolved = unexamined(path.read_text())
            listed = modules(path.read_text())
        except ValueError as exc:
            problems.append("%s %s, so this check cannot read it"
                            % (path.name, exc))
            continue
        for raw in unresolved:
            problems.append(
                "%s: command [%s] names no Python module, so this check "
                "cannot resolve it" % (path.name, raw))
        for module in listed:
            found.add(module)
            if resolves(module) and module in UNIMPLEMENTED:
                problems.append(
                    "%s: %s is declared unimplemented and now exists"
                    % (path.name, module))
            elif not resolves(module) and module not in UNIMPLEMENTED:
                problems.append(
                    "%s: %s does not exist and is not declared"
                    % (path.name, module))
    for module in sorted(UNIMPLEMENTED - found):
        problems.append("%s is declared unimplemented and no manifest names "
                        "it any more" % module)

    print("checked %d module name(s) across %d manifests"
          % (len(found), len(manifests())))
    if problems:
        print("THE MANIFESTS AND THE TREE DISAGREE:")
        for p in problems:
            print("  " + p)
        sys.exit(1)
    # The sentence states the expected answer: a reader cannot otherwise tell
    # whether "0 resolve" is expected or a broken checker. Nothing here has
    # been applied, so every module command the manifests name is declared
    # unimplemented. Each count is asked of the tree and the list again.
    resolved = {module for module in found if resolves(module)}
    print("%d of the %d module name(s) the manifests' commands give resolve to code "
          "in this repository, and %d are declared unimplemented and are "
          "absent by design -- no cluster has ever been applied from this "
          "tree, so the manifests are a deployment SHAPE and not a running "
          "system."
          % (len(resolved), len(found), len(found & UNIMPLEMENTED)))


if __name__ == "__main__":
    main()
