#!/usr/bin/env python3
"""Hold the infrastructure to the promises the prose makes about it.

    python3 scripts/check_infra_claims.py

A scanner reads these files and finds what a scanner knows. Trivy catches a
suspended bucket versioning and an unconfined seccomp profile (MEDIUM) and an
AWS-managed table key (LOW), and does not catch a role gaining a write
permission or a condition operator inverted from deny to allow, at any
severity. Nothing is wrong with the scanner. Those last two are wrong only
because sentences here say they are, and no general tool can know that. The
scanner is also not one of the gates, because it needs Docker, which a clone
is not asked for, so the covering set has to be in this file.

Every invariant ships with its own falsifiers, which is the whole design. A
predicate that has never been shown to fail is not a check. A predicate that
reads presence and exact literals instead of meaning passes a condition
operator flipped from StringNotEquals to StringEquals and a seccompProfile
set to Unconfined, and a test that mutates one dimension, such as the values
list, cannot tell.

Each entry therefore declares the edits that must flip it. The harness applies
every one to an in-memory copy and fails if the predicate still holds, so a
predicate blind to a dimension cannot ship. An invariant with no falsifier
fails. A falsifier whose target text has gone fails too, because a falsifier
that no longer applies is a check that has stopped checking and says nothing.

It also fails in both directions on the prose, like check_k8s_commands.py.
Configuration that stops matching its sentence is the obvious failure. A
sentence that disappears while the configuration stays is the same defect
wearing the other mask, and would leave a check enforcing something the
repository no longer claims.

The Terraform has never been applied. This reads the definitions, which is
what a reader of SECURITY.md is being asked to believe.

The Kubernetes manifests are parsed, with PyYAML, the one dependency this
checker has beyond python3 and the version CI installs. Everything else here,
the Terraform and the CI file, is read as text.

It reads .github/workflows/ci.yml as well. That file is infrastructure that
DOES run, on every push, and SECURITY.md makes a claim about how its actions
are pinned.
"""
import collections.abc
import hashlib
import pathlib
import posixpath
import re
import sys

import yaml

ROOT = pathlib.Path(__file__).resolve().parent.parent

# Set only by the falsifier harness, so a predicate can be run against an
# edited tree without touching the disk.
_OVERRIDES = {}
# The same, for a file that is not there. A text substitution can only break a
# claim about what a file SAYS, and some claims here are about what files
# EXIST: the .gitignore invariant below refuses a nested ignore file that
# would decide what ships. Nothing in a substitution can express "and this
# file must not appear", so such a clause would have no falsifier at all, and
# an unfalsifiable clause is what this file exists to refuse. A falsifier
# written (rel, None, text) declares that rel is absent from the tree and
# creates it in memory.
_CREATED = {}


def _text(rel):
    if rel in _OVERRIDES:
        return _OVERRIDES[rel]
    if rel in _CREATED:
        return _CREATED[rel]
    return (ROOT / rel).read_text()


#: `set +<flags>`, `set +o <option>` or `shopt -u -o <option>` at the start of
#: any command: the line's start, or after ;, &, |, an opening parenthesis or a
#: reserved word.
_ERREXIT_OFF = re.compile(
    r"(?:^|[;&|(]|\b(?:then|do|else)\b)\s*(?:set\s+\+[a-z]|set\s+\+o\b|shopt\s+-u\s+-o\b)", re.M)


def _code_before_comment(line, start):
    """`line` up to an unquoted "#" that begins a word, as bash reads a
    comment: outside single and double quotes and not after a backslash, at
    the start of the line or after an unescaped blank or one of ;&|()<>. A
    character after a backslash is part of the word. `start` says whether
    the line begins a word (a command line, or a continuation of text that
    ends at a word break). A quote still open at the end of the line (a
    backslash ending a line inside double quotes included) raises
    ValueError: a quote that spans lines is not read here. $'...' is a quote
    in which a backslash escapes the next character. A "#" that would begin
    a comment inside $(...), ${...}, <(...), >(...) or backticks raises
    ValueError: a comment inside a substitution is not read here. The ")"
    that closes a substitution does not end the word, so a "#" right after
    it is part of the word; a "#" after any other ")" begins a comment. An
    unquoted "<<" (a heredoc, whose body lines are not read here) raises
    ValueError, and so does a "#" that would begin a comment anywhere on a
    line whose substitution holds a quote or a case pattern: a ")" there
    may or may not close it, and that is not read here."""
    quote, i, escaped, depth, tick, closed, unread = None, 0, -1, 0, False, -1, False
    while i < len(line):
        c = line[i]
        if depth and (c in "'\"" or re.match(r"(?<![\w-])case(?![\w-])", line[i:i + 5])
                      and (i == 0 or not (line[i - 1].isalnum() or line[i - 1] in "_-"))):
            unread = True
        if quote == "'":
            quote = None if c == "'" else quote
        elif quote == "$'":
            if c == "\\":
                i += 2
                continue
            quote = None if c == "'" else quote
        elif c == "\\":
            escaped = i + 1
            i += 2
            continue
        elif c == "$" and line[i + 1:i + 2] in ("(", "{"):
            depth += 1
            i += 2
            continue
        elif c in "<>" and line[i + 1:i + 2] == "(" and quote is None:
            depth += 1
            i += 2
            continue
        elif c == "<" and line[i + 1:i + 2] == "<" and quote is None:
            raise ValueError("a shell script holds a heredoc, which is not read here")
        elif c == "$" and line[i + 1:i + 2] == "'" and quote is None:
            quote = "$'"
            i += 2
            continue
        elif c == "`":
            tick = not tick
        elif depth and c in "({":
            depth += 1
        elif depth and c in ")}":
            depth -= 1
            closed = i if depth == 0 else closed
        elif quote == '"':
            quote = None if c == '"' else quote
        elif c in "'\"":
            quote = c
        elif c == "#" and ((i == 0 and start) or (
                i > 0 and i - 1 not in (escaped, closed) and line[i - 1] in " \t;&|()<>")):
            if depth or tick:
                raise ValueError("a shell script holds a comment inside a substitution, which is not read here")
            if unread:
                raise ValueError("a shell script holds a comment after a substitution holding a quote or a "
                                 "case pattern, which is not read here")
            return line[:i]
        i += 1
    if quote is not None:
        raise ValueError("a shell script holds a quote that spans lines, which is not read here")
    return line


def _shell_code_lines(text, keep_trailing_comments=False):
    """A shell script's command lines as bash reads them: split at "\n"; a
    line whose first non-blank is "#" is a comment; a code line ending,
    before any comment, in an odd number of backslashes is joined to the
    next with the pair deleted, and the joined text is read as one line, so
    a "#" there begins a comment exactly where it would on one line; a
    backslash inside a comment continues nothing. A quote that spans lines
    raises ValueError. With `keep_trailing_comments`, a line that a comment
    ends is returned with its comment."""
    out, held = [], None
    for raw in text.split("\n"):
        if held is None and raw.lstrip(" \t").startswith("#"):
            continue
        joined = (held or "") + raw
        code = _code_before_comment(joined, True)
        if code != joined:
            out.append(joined if keep_trailing_comments else code)
            held = None
            continue
        if (len(joined) - len(joined.rstrip("\\"))) % 2:
            held = joined[:-1]
            continue
        out.append(joined)
        held = None
    if held is not None:
        out.append(held)
    return out


def _paths(pattern):
    """Repo-relative matches for `pattern`, from the disk AND from _CREATED.

    A predicate that walks the filesystem itself cannot be falsified, because
    the harness edits memory and the walk reads the disk. Predicates that ask
    what exists go through here instead, and then a creation falsifier reaches
    them.
    """
    found = {p.relative_to(ROOT).as_posix() for p in ROOT.rglob(pattern)}
    found |= {rel for rel in _CREATED
              if pathlib.PurePosixPath(rel).match(pattern)}
    return sorted(found)


def _workflow_files():
    """Every file GitHub would run, BOTH YAML EXTENSIONS.

    GitHub runs everything under .github/workflows/, so a check bound to one
    filename enforces the file somebody remembered.
    """
    return sorted(set(_paths(".github/workflows/*.yml"))
                  | set(_paths(".github/workflows/*.yaml")))


def _workflow_uses(rel):
    """Every `uses` value in a workflow, read as YAML the way GitHub reads it,
    so a quoted key or a value on a later line is a `uses` like any other."""
    try:
        docs = list(yaml.load_all(_text(rel), Loader=_StrictLoader))
    except yaml.YAMLError as e:
        raise ValueError("%s is not YAML this checker can read: %s" % (rel, e))
    out = []

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "uses":
                    out.append(value if isinstance(value, str) else repr(value))
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(docs)
    return out


# A version as a pin comment writes one, first in the comment or after the
# tool's name: `# v4`, `# v7.0.1`, `# trivy 0.74.0`, `# 3.1`. A bare number
# needs a dot or a leading `v`, since `# step 1` names no version. Four or
# more leading digits make a number a date, and a number further into the
# comment, such as a path segment in a URL, is not the pin's version.
_VERSION_COMMENT = re.compile(
    r"#\s*(?:[A-Za-z][\w.-]*\s+)?"
    r"(?:v(?!\d{4})\d+(?:\.\d+){0,3}|(?!\d{4})\d+(?:\.\d+){1,3})(?![\w.])")


def _k8s_manifests():
    """Every manifest in k8s/, BOTH YAML EXTENSIONS.

    `kubectl apply -f k8s/` reads .yaml and .yml alike, so a glob bound to one
    of them reads the directory somebody remembered rather than the directory
    kubectl does. `.json` is not here. The claim below, "this stack is HCL and
    YAML only", refuses any JSON manifest, so a JSON file fails the check
    instead of going unread.
    """
    return sorted(set(_paths("k8s/*.yaml")) | set(_paths("k8s/*.yml")))


def _whole(body, name, rhs):
    """Whether `name` is assigned exactly once in `body`, to `rhs` and
    nothing more on its line: a prefix of the right expression followed by
    `|| true` is a different expression."""
    got = re.findall(r"(?m)^[ \t]*%s[ \t]*=[ \t]*(.*?)[ \t]*$" % re.escape(name), body)
    return got == [rhs]


def _tf(rel):
    """A .tf file with its COMMENTS BLANKED, which is what a predicate wants.

    This is the default and `_text` IS NOT. Every HCL predicate in this file
    is a regex over text, and commented-out configuration is still text: a
    `/* ... */` around a live block leaves every pattern that describes it
    matching while terraform reads none of it.

    Every predicate reads through this, and `_text` is left for the prose
    side, where claims are quoted out of comments and blanking them would
    break the thing this file exists to do.
    """
    return _without_hcl_comments(_text(rel))


class _StrictLoader(yaml.SafeLoader):
    """PyYAML's safe loader, refusing a mapping key written twice: YAML keeps
    the last one, and a check reading the first would read a value the
    cluster never sees.

    It also refuses a key that is not a scalar, and a merge key (`<<`):
    kubectl expands one and this loader does not. YAML 1.1's `y` and `n` stay
    strings here where Kubernetes reads them as booleans; every predicate
    compares against True and False, so such a value fails its check rather
    than passing it."""


_MERGE_TAG = "tag:yaml.org,2002:merge"


def _no_repeated_keys(loader, node, deep=False):
    seen = set()
    for key_node, _ in node.value:
        if key_node.tag == _MERGE_TAG:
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


def _manifest(rel):
    """Every document in one manifest, parsed; ValueError when it does not
    parse, so main() reports the manifest as one it cannot check."""
    try:
        docs = list(yaml.load_all(_text(rel), Loader=_StrictLoader))
    except yaml.YAMLError as exc:
        raise ValueError("%s does not parse as YAML: %s"
                         % (rel, str(exc).replace("\n", " ")[:120])) from None
    return [d for d in docs if d is not None]


def _walk(node, parents=()):
    """Every mapping under `node`, with the mappings that enclose it,
    outermost first."""
    if isinstance(node, dict):
        yield node, parents
        for value in node.values():
            yield from _walk(value, parents + (node,))
    elif isinstance(node, list):
        for value in node:
            yield from _walk(value, parents)


def _walk_keyed(node, keys=(), parents=()):
    """Every mapping under `node`, with the mapping keys that lead to it from
    the root (list positions left out) and the mappings that enclose it,
    outermost first."""
    if isinstance(node, dict):
        yield node, keys, parents
        for key, value in node.items():
            yield from _walk_keyed(value, keys + (key,), parents + (node,))
    elif isinstance(node, list):
        for value in node:
            yield from _walk_keyed(value, keys, parents)


def _at(node, *keys):
    """node[k1][k2]..., or None where a step is missing or not a mapping."""
    for key in keys:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


def _terraform_tf():
    """Every .tf in the stack, repo-relative, THROUGH _paths AND NOT rglob.

    `(ROOT / "terraform").rglob("*.tf")` enumerates the DISK while the harness
    falsifies IN MEMORY, so a predicate built on it cannot be reached by a
    creation falsifier and the dimension "a file appeared" is UNPROVABLE for
    it. On disk such a predicate is correct; what it cannot do is be SHOWN to
    be, and shown is what this file means by an invariant.

    The provider cache is excluded: a directory NAMED `.terraform` holds
    vendored module source, which is not a declaration this repository makes.
    The test is on whole path components, so a directory whose name merely
    ends in ".terraform" is read like any other.
    """
    return [rel for rel in _paths("*.tf")
            if rel.startswith("terraform/")
            and ".terraform" not in rel.split("/")]


def _flat(s):
    """Collapse whitespace, and drop comment markers so a promise written as a
    Terraform comment reads the same as one written as prose."""
    return re.sub(r"\s+", " ", re.sub(r"(?m)^\s*#\s?", "", s))


def _string_braces_masked(text):
    """`text` with every brace inside a double-quoted string, interpolations
    and template directives included, replaced by `_`: the same length, so an
    index into one is an index into the other, and a brace a string holds
    cannot open or close a block. `${` and `%{` open code in which a quote
    starts a nested string; the escapes `$${` and `%%{` are literal text.
    Read it on comment-blanked text."""
    out, stack, i, n = list(text), [], 0, len(text)
    while i < n:
        c = text[i]
        if not stack:
            if c == '"':
                stack.append(None)
            i += 1
        elif stack[-1] is None:
            if c == "\\":
                for k in (i, i + 1):
                    if k < n and text[k] in "{}":
                        out[k] = "_"
                i += 2
            elif text.startswith("$${", i) or text.startswith("%%{", i):
                out[i + 2] = "_"
                i += 3
            elif text.startswith("${", i) or text.startswith("%{", i):
                out[i + 1] = "_"
                stack.append(0)
                i += 2
            elif c == '"':
                stack.pop()
                i += 1
            else:
                if c in "{}":
                    out[i] = "_"
                i += 1
        else:
            end = _code_comment_end(text, i)
            if end is not None:
                for k in range(i, end):
                    if text[k] in '{}"':
                        out[k] = "_"
                i = end
                continue
            if c == '"':
                stack.append(None)
            elif c == "{":
                out[i] = "_"
                stack[-1] += 1
            elif c == "}":
                out[i] = "_"
                if stack[-1]:
                    stack[-1] -= 1
                else:
                    stack.pop()
            i += 1
    return "".join(out)


def _code_comment_end(text, j):
    """In the code of an interpolation or template directive: the index just
    past the comment that starts at `j`, or None when none starts there.
    `#` and `//` run to the end of the line and `/* */` to its close, as at
    the top level, so a quote or brace inside one is comment text. A heredoc
    there raises: it is not read inside a string."""
    if text[j] == "#" or text.startswith("//", j):
        k = text.find("\n", j)
        return len(text) if k == -1 else k
    if text.startswith("/*", j):
        k = text.find("*/", j + 2)
        return len(text) if k == -1 else k + 2
    if text.startswith("<<", j):
        raise ValueError("a heredoc inside an interpolation or template "
                         "directive at index %d is not read" % j)
    return None


def _string_end(text, i, comments=None):
    """The index just past the double-quoted string whose opening quote is
    at `i`, or len(text) when it is not closed. `${` and `%{` open code, in
    which braces nest, a quote starts a nested string and a comment is
    skipped (`_code_comment_end`); the escapes `$${` and `%%{` and a
    backslash escape are literal text. The same grammar as
    `_string_braces_masked`. Each skipped comment's (start, end) is appended
    to `comments` when it is given."""
    stack, j, n = [None], i + 1, len(text)
    while j < n and stack:
        c = text[j]
        if stack[-1] is None:
            if c == "\\":
                j += 2
            elif text.startswith("$${", j) or text.startswith("%%{", j):
                j += 3
            elif text.startswith("${", j) or text.startswith("%{", j):
                stack.append(0)
                j += 2
            else:
                if c == '"':
                    stack.pop()
                j += 1
        else:
            end = _code_comment_end(text, j)
            if end is not None:
                if comments is not None:
                    comments.append((j, end))
                j = end
                continue
            if c == '"':
                stack.append(None)
            elif c == "{":
                stack[-1] += 1
            elif c == "}":
                if stack[-1]:
                    stack[-1] -= 1
                else:
                    stack.pop()
            j += 1
    return min(j, n)


def the_image_repository_uses_the_stack_key():
    """The one ECR repository is encrypted with the stack's customer managed
    key: one encryption block, type KMS, the key named, each line whole."""
    repos = [c for rel in _terraform_tf()
             for _, c in _hcl_blocks(_tf(rel), "resource", "aws_ecr_repository")]
    if len(repos) != 1:
        return False
    enc = _inner_blocks(repos[0], "encryption_configuration")
    return (len(enc) == 1 and _whole(enc[0], "encryption_type", '"KMS"')
            and _whole(enc[0], "kms_key", "aws_kms_key.this.arn"))


# The only lines in the stack that branch or compare, whitespace-normalized,
# with how many times each occurs. Every predicate reads an argument as text,
# and an operator after the expected text (`"Enabled" == "" ? "Enabled" :
# "Suspended"`, `[...] == null ? null : ["*"]`, `true && false`) makes the
# argument another expression whose value the text before it does not decide.
_BRANCHES_ALLOWED = {
    ("terraform/modules/cluster/main.tf",
     "endpoint_public_access = length(var.public_access_cidrs) > 0"): 1,
    ("terraform/modules/identity/main.tf",
     "count = var.create_overpermissive_role ? 1 : 0"): 2,
    ("terraform/versions.tf", 'required_version = ">= 1.5.0"'): 1,
    ("terraform/versions.tf", 'version = "~> 5.60"'): 1,
    ("terraform/versions.tf", 'version = "~> 4.0"'): 1,
}
_SPLIT_FOR = re.compile(r"(?<![\w.])for\s+\w+(?:\s*,\s*\w+)?\s+in\b")
_BRANCHING = re.compile(r"\?|\|\||&&|==|!=|!|(?<![<=])>(?!>)|(?<!<)<(?!<)"
                        r"|(?<![\w.])for\s+\w+(?:\s*,\s*\w+)?\s+in\b|%\{")


def no_argument_in_the_stack_branches_or_compares_but_the_listed_ones():
    """Outside comments, a conditional, a logical operator, a comparison, a
    for-expression (whose `if` filters) or a template directive appears only
    on the lines listed in _BRANCHES_ALLOWED, each as often as listed."""
    seen = {}
    for rel in _terraform_tf():
        text = _tf(rel)
        lines = text.split("\n")
        # A for-expression may break its line anywhere inside its brackets;
        # the line it starts on is the one that branches.
        split_for = {text.count("\n", 0, m.start()) for m in _SPLIT_FOR.finditer(text)
                     if "\n" in m.group(0)}
        for k, line in enumerate(lines):
            if _BRANCHING.search(line) or k in split_for:
                key = (rel, " ".join(line.split()))
                seen[key] = seen.get(key, 0) + 1
    return seen == _BRANCHES_ALLOWED


def _closing_brace(text, at):
    """The index of the brace that closes the one at `at`, or None."""
    depth = 0
    for i in range(at, len(text)):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return i
    return None


def _block(body, opener):
    """The text from `opener` to the line that closes it at column zero, or
    "" when there is no such opener."""
    if opener not in body:
        return ""
    rest = body[body.index(opener):]
    end = rest.find("\n}")
    return rest[:end if end != -1 else len(rest)]


_HEREDOC_OPEN = re.compile(r"<<-?([A-Za-z_][A-Za-z0-9_-]*)")
#: The characters Go's bytes.TrimSpace removes, which is how HCL finds a
#: heredoc's closing marker: Unicode white space, without \x1c-\x1f.
_HCL_SPACE = "".join(ch for ch in map(chr, range(0x3001))
                     if ch.isspace() and ch not in "\x1c\x1d\x1e\x1f")


def _opens_a_template(line):
    """Whether `line` opens an interpolation or a directive, read left to
    right as HCL reads it: `$${` and `%%{` are escapes and consume three
    characters, any other `$` or `%` one."""
    k = 0
    while k < len(line):
        if line.startswith(("$${", "%%{"), k):
            k += 3
        elif line.startswith(("${", "%{"), k):
            return True
        else:
            k += 1
    return False


def _skip_heredoc(text, i):
    """Index just past the heredoc opening at `i`, or None if none opens there.

    HCL HEREDOC bodies are literal text and the two scanners below are
    structural: one counts braces, the other tracks quotes and comments. Both
    must skip heredocs: a single `}` in a description would close a resource
    block early, hiding a `managed_policy_arns` that follows it, and a single
    `"` would put the comment blanker into a string it never leaves, so a
    commented-out decoy variable would be read as live text.

    The terminator is a line whose stripped content is the tag, which is what
    `<<-` indentation means; the unterminated case runs to end of text, which
    is what terraform does with it too. A tag that is not ASCII, and a body
    holding `${` or `%{` (whose code can hold the tag itself), raise
    ValueError: the scanner cannot end those where terraform does.
    """
    m = _HEREDOC_OPEN.match(text, i)
    if not m:
        if re.match(r"<<-?[^\s\x00-\x7f]", text[i:i + 4]):
            raise ValueError("a heredoc tag at index %d that is not ASCII is not read" % i)
        return None
    if m.end() < len(text) and not text[m.end()].isspace():
        raise ValueError("a heredoc tag at index %d holds a character this scanner "
                         "does not read" % i)
    line_end = text.find("\n", m.end())
    if line_end == -1:
        return len(text)
    tag, j = m.group(1), line_end + 1
    while j < len(text):
        end = text.find("\n", j)
        body = text[j:] if end == -1 else text[j:end]
        if body.strip(_HCL_SPACE) == tag:
            return len(text) if end == -1 else end
        if _opens_a_template(body):
            raise ValueError("a heredoc at index %d holds an interpolation or "
                             "directive, whose code this scanner does not read" % i)
        if end == -1:
            return len(text)
        j = end + 1
    return len(text)


def _heredoc_jump(text, i):
    """Where to resume scanning after a heredoc at `i`, or None if none opens.

    Progress or nothing. Both scanners below advance their scan index to
    whatever this returns, and a loop that takes its index from a function
    has to prove the index advanced. Otherwise any value the function can
    return that is not an index is a loop that never ends and an accumulator
    that never stops growing. `if end is not None` is not that proof: it
    accepts `True`, which sets the index to 1 on every heredoc in the file.
    Both scanners read HCL of arbitrary length with no other bound, so the
    failure is unbounded memory rather than a wrong answer.

    `type(end) is int` and not `isinstance`: `bool` is a subclass of `int`,
    so `isinstance(True, int)` is True and `True > 0` is True, and `True`
    would pass an isinstance check at i == 0.
    """
    end = _skip_heredoc(text, i)
    if type(end) is int and end > i:
        return end
    return None


def _resume_at(end, i, scanner):
    """`end` if it is a real advance, else raise. Never returns a bad index.

    THE GUARD IN `_heredoc_jump` is the same guard, and that is why this
    exists. A loop that takes its index from a function is only as bounded as
    that function; a `_heredoc_jump` that returned a non-advancing value
    would make both scanners below spin on one index while the accumulator
    grows.

    The bound belongs at the loop and not only at the helper. With it, a
    `_heredoc_jump` that returns anything non-advancing produces an immediate,
    named exception instead of unbounded memory, so the failure is
    OBSERVABLE.

    It raises and does not fall through. Treating a bad index as "no heredoc
    here" would let the scanner finish with plausible output, and a silent
    wrong answer from a security checker is worse than a crash.
    """
    if type(end) is int and end > i:
        return end
    raise RuntimeError(
        "%s: _heredoc_jump returned %r at index %d, which is not an advancing "
        "index. The loop would not terminate and the accumulator would grow "
        "without bound." % (scanner, end, i))


def _without_hcl_comments(text):
    """`text` with every HCL comment blanked, outside quoted strings.

    HCL has three comment forms: `#`, `//` and `/* */`. A commented-out copy
    of a variable --

        /* Superseded definition, kept for the peering cutover.
        variable "public_access_cidrs" {
          type        = list(string)
          default     = []
        }
        */
        variable "public_access_cidrs" {
          ...
          default     = ["0.0.0.0/0"]
        }

    -- puts a second `variable "public_access_cidrs"` earlier in the file, and
    the block finder anchors on the FIRST match, which is the one inside the
    comment. The checker would read `default = []` out of dead text while
    terraform reads 0.0.0.0/0 out of live text, and SECURITY.md's headline
    claim that the public endpoint is off by default would be false with
    every gate green.

    Comments are blanked rather than deleted, newlines are kept, so line
    structure, and therefore every line-oriented reader below, is unchanged.
    """
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text[i:i + 2] == "<<":
            # A HEREDOC body is literal and is copied through unscanned. An
            # unpaired quote in a description otherwise flips this scanner
            # into a string it does not leave until the next quote anywhere in
            # the file, and every comment in between survives unblanked.
            end = _heredoc_jump(text, i)
            if end is not None:
                end = _resume_at(end, i, "comment blanker")
                out.append(text[i:end])
                i = end
                continue
        if c == '"':
            # Interpolation and template directives nest, and a string inside
            # them is still a string. `"${replace(var.name, "/*", "")}-x"` and
            # `"%{ if var.name == "/*" }x%{ endif }"` are legal HCL, and a
            # scanner that ended the outer string at the first inner quote
            # would resume at `/*` and blank live text as a comment. The
            # escape `$${` is literal text: read as an interpolation, it would
            # carry the string past its closing quote and copy a commented-out
            # line through as live. _string_end reads all of these, and a
            # comment inside an interpolation is blanked like any other.
            spans = []
            j = _string_end(text, i, spans)
            piece, at = [], i
            for lo, hi in spans:
                piece.append(text[at:lo])
                piece.append("".join("\n" if ch == "\n" else " " for ch in text[lo:hi]))
                at = hi
            piece.append(text[at:j])
            out.append("".join(piece))
            i = j
        elif c == "#" or text[i:i + 2] == "//":
            j = text.find("\n", i)
            j = n if j == -1 else j
            out.append(" " * (j - i))
            i = j
        elif text[i:i + 2] == "/*":
            j = text.find("*/", i + 2)
            j = n if j == -1 else j + 2
            # Keep the newlines so line numbers and line-oriented reads hold.
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


def _variable(name):
    """The variable block, read from a file with its comments blanked.

    The comments go first, because a block finder that anchors on the first
    `variable "<name>"` in raw text can be aimed at a commented-out decoy. See
    _without_hcl_comments.
    """
    return _block(_without_hcl_comments(_text("terraform/variables.tf")),
                  'variable "%s"' % name)


# --- the predicates ------------------------------------------------------

def public_endpoint_is_off_by_default():
    """The default is empty AND the module wiring follows the variable, read
    whole: the endpoint is public exactly when a CIDR is listed, it admits
    exactly the listed CIDRs, and private access stays on.

    The default alone says nothing. A literal in the module turns the endpoint
    on unconditionally while `default = []` still reads exactly as before, and
    an enabled endpoint with no CIDRs is 0.0.0.0/0. That is the CRITICAL
    finding SECURITY.md headlines as fixed, and it is reachable without
    touching the variable at all, so reading the variable alone is not enough.
    """
    # the same inversion as the overpermissive Role: this is the claim
    # SECURITY.md headlines, so it takes the stronger read. A presence test
    # for `default = []` is satisfied by a comment holding that literal
    # beside a default of ["0.0.0.0/0"].
    if _default_of("public_access_cidrs") != "[]":
        return False
    eks = _hcl_blocks(_tf("terraform/modules/cluster/main.tf"), "resource", "aws_eks_cluster")
    return (len(eks) == 1
            and _whole(eks[0][1], "endpoint_public_access", "length(var.public_access_cidrs) > 0")
            and _whole(eks[0][1], "public_access_cidrs", "var.public_access_cidrs")
            and _whole(eks[0][1], "endpoint_private_access", "true"))


_HEREDOC = re.compile(r"<<-?([A-Za-z_][\w-]*)\s*$")


def _default_of(name):
    """The variable's ACTUAL default value, or None if it cannot be read once.

    Reading the presence of `default = false` anywhere in the block would be a
    presence-not-meaning read, and the block is full of places a convincing
    literal can sit that is not the assignment: a `#` comment, and a
    description HEREDOC whose prose talks about the default in the same words
    the assignment uses. Either can keep a stale literal alive beside a
    default that reads the other way.

    Comment tails go, heredoc bodies are skipped, and what is left must hold
    EXACTLY ONE default assignment. None or two returns None rather than a
    value, because a block that cannot be read unambiguously has not been
    shown to be safe, and None fails every caller below, which is the
    direction a reader wants this to fail in.

    The `#` strip does not know about `#` inside a quoted string. That is
    deliberate and safe in this direction: it would corrupt the value and
    return None, refusing the block loudly, never passing it.
    """
    values = []
    pending = None
    for line in _variable(name).split("\n"):
        if pending is not None:
            if line.strip(_HCL_SPACE) == pending:
                pending = None
            continue
        code = re.sub(r"#.*$", "", line)
        opener = _HEREDOC.search(code)
        if opener:
            pending = opener.group(1)
            continue
        assigned = re.match(r"\s*default\s*=\s*(.+?)\s*$", code)
        if assigned:
            values.append(assigned.group(1))
    return values[0] if len(values) == 1 else None


def overpermissive_role_is_off_by_default():
    """The default IS false, not `false` written somewhere in the block.

    The assignment is read, not the PRESENCE of the literal: a comment or a
    line of description prose carrying `default     = false` would satisfy a
    presence test while the real assignment said true. This is the same
    inversion the rest of this file uses.
    """
    return _default_of("create_overpermissive_role") == "false"


# What each identity-module argument is fed in the root call, and what each
# of those module outputs names. The policies name `var.registry_table_arn`
# and the rest, so a policy reads as the table it names only while these hold.
IDENTITY_WIRING = {
    "oidc_provider_arn": "module.cluster.oidc_provider_arn",
    "oidc_provider_url": "module.cluster.oidc_provider_url",
    "artifacts_bucket_arn": "module.storage.artifacts_bucket_arn",
    "registry_table_arn": "module.storage.registry_table_arn",
    "audit_table_arn": "module.storage.audit_table_arn",
    "kms_key_arn": "module.storage.kms_key_arn",
}
OUTPUT_WIRING = {
    "storage": {
        "artifacts_bucket_arn": "aws_s3_bucket.artifacts.arn",
        "registry_table_arn": "aws_dynamodb_table.registry.arn",
        "audit_table_arn": "aws_dynamodb_table.audit.arn",
        "kms_key_arn": "aws_kms_key.this.arn",
    },
    "cluster": {
        "oidc_provider_arn": "aws_iam_openid_connect_provider.this.arn",
        "oidc_provider_url":
            'replace(aws_iam_openid_connect_provider.this.url, "https://", "")',
    },
}


def _identity_module_is_wired():
    """One identity module call, each argument in IDENTITY_WIRING fed exactly
    that expression, and each module output in OUTPUT_WIRING declared once
    with exactly that value."""
    calls = [b for rel in _terraform_tf()
             for n, b in _hcl_blocks(_tf(rel), "module") if n == "identity"]
    if len(calls) != 1:
        return False
    for arg, want in IDENTITY_WIRING.items():
        fed = re.findall(r"^\s*%s\s*=\s*(.+?)\s*$" % re.escape(arg),
                         calls[0], re.M)
        if fed != [want]:
            return False
    for module, outputs in OUTPUT_WIRING.items():
        prefix = "terraform/modules/%s/" % module
        declared = [(n, _output_value(b)) for rel in _terraform_tf()
                    if rel.startswith(prefix)
                    for n, b in _hcl_blocks(_tf(rel), "output")]
        for name, want in outputs.items():
            if [v for n, v in declared if n == name] != [want]:
                return False
    return True


def _output_value(block):
    """The `value` expression of an output block. A description or a
    sensitive flag beside it is read past; any other argument, or a value
    not on one line, raises ValueError."""
    code = _without_hcl_comments(block)
    lines = [ln.strip() for ln in code.split("\n") if ln.strip()]
    values = [ln for ln in lines if re.match(r"value\s*=", ln)]
    others = [ln for ln in lines if ln not in values]
    if len(values) != 1 or any(
            not re.match(r'(description\s*=\s*"[^"]*"|sensitive\s*=\s*(true|false))$',
                         ln) for ln in others):
        raise ValueError("an output holding an argument this check does not read")
    return re.sub(r"^value\s*=\s*", "", values[0]).strip()


_EFFECT_ARG = re.compile(r"(?<!\w)effect\s*=")
_EFFECT_LINE = re.compile(r'^[ \t]*effect[ \t]*=[ \t]*"(Allow|Deny)"[ \t]*$', re.M)


def _effect(statement):
    """A `statement { }` block's own `effect`: "Allow" or "Deny".

    Read from the statement's own argument line, at the statement's depth,
    written as a literal. No `effect` at all is "Allow", the provider's
    default. Any other text that assigns `effect` (an expression, a second
    assignment, one inside a nested block or an object constructor) raises
    ValueError: the effect cannot be read, which is not the same as Deny.
    """
    found = list(_EFFECT_ARG.finditer(statement))
    if not found:
        return "Allow"
    line = _EFFECT_LINE.search(statement)
    if len(found) != 1 or line is None or line.start(0) > found[0].start() \
            or found[0].start() > line.end(0):
        raise ValueError("a statement whose effect is not one literal "
                         "argument cannot be checked")
    before = _string_braces_masked(statement)[:found[0].start()]
    if before.count("{") - before.count("}") != 1:
        raise ValueError("an effect assignment inside a nested block")
    return line.group(1)


def trainer_cannot_write_the_approval_field():
    """Both halves: the attributes listed, and the operator that denies them.

    ForAllValues:StringNotEquals allows a write only when none of the
    attributes are the listed ones. ForAllValues:StringEquals allows it
    whenever every attribute IS one of them, which permits exactly the write
    this separation exists to forbid. Reading the list alone cannot tell an
    allow from a deny.

    The policy names its tables by variable, so the root call must feed each
    variable the storage output of the same name, and that output must be
    the resource of its name: _identity_module_is_wired.
    """
    if not _identity_module_is_wired():
        return False
    body = _tf("terraform/modules/identity/main.tf")
    # Every Allow Statement is one of the three shapes the trainer needs,
    # read as a whitelist like the robot's and release's. A blacklist on one
    # action and one resource spelling misses every other write that reaches
    # the pointer: UpdateItem, BatchWriteItem, a wildcard action, or the
    # registry reached through "*" or a literal ARN.
    statements = _policy_statements(body, '%s "trainer"' % DOC)
    # An explicit Deny covers every registry write naming either
    # attribute, so the separation holds even beside an Allow added later.
    if not any(_denies_the_pointer_attributes(st) for st in statements):
        return False
    if not any(_denies_partiql_writes(st) for st in statements):
        return False
    for statement in statements:
        if _effect(statement) == "Deny":
            continue
        actions = _actions_in(statement)
        resources = _resources_in(statement)
        # The statement's OWN condition, and only that one: a PutItem on the
        # registry is allowed only when no attribute written is a pointer.
        conditioned = _conditions(statement) == [(
            "ForAllValues:StringNotEquals", "dynamodb:Attributes",
            POINTER_ATTRIBUTES)]
        if not any(resources == want and actions <= allowed
                   and (needs_condition is False or conditioned
                        or "dynamodb:PutItem" not in actions)
                   for want, allowed, needs_condition in TRAINER_SHAPES):
            return False
    return True


POINTER_ATTRIBUTES = frozenset({"desired", "approved_by"})


def _conditions(statement):
    """[(test, variable, frozenset(values))] for each `condition { }` block
    of a statement, its three arguments read in any order. A block whose
    arguments are not three literal strings and a literal list raises
    ValueError: it cannot be checked, which is not the same as wrong."""
    out = []
    for m in re.finditer(r"(?<!\w)condition\s*\{([^{}]*)\}", statement):
        inner = m.group(1)
        args = dict(re.findall(r'(?m)^\s*(test|variable)\s*=\s*"([^"]*)"\s*$',
                               inner))
        vals = re.findall(r"(?m)^\s*values\s*=\s*\[([^\]]*)\][ \t]*$", inner)
        rest = re.sub(r"(?m)^\s*values\s*=\s*\[[^\]]*\][ \t]*$", "", inner)
        lines = [ln.strip() for ln in rest.split("\n") if ln.strip()]
        if set(args) != {"test", "variable"} or len(vals) != 1 or len(lines) != 2:
            raise ValueError("a condition block whose arguments are not a "
                             "literal test, variable and values list")
        items = [v.strip() for v in vals[0].split(",") if v.strip()]
        if not all(len(v) >= 2 and v[0] == v[-1] == '"' for v in items):
            raise ValueError("a condition whose values are not literals")
        out.append((args["test"], args["variable"],
                    frozenset(v.strip('"') for v in items)))
    if len(out) != len(re.findall(r"(?<!\w)condition\s*\{", statement)):
        raise ValueError("a condition block holding a nested block")
    return out


REGISTRY_WRITES = {"dynamodb:PutItem", "dynamodb:UpdateItem",
                   "dynamodb:BatchWriteItem", "dynamodb:DeleteItem"}

# The item writes DynamoDB authorizes through PartiQL, apart from the four.
PARTIQL_WRITES = {"dynamodb:PartiQLInsert", "dynamodb:PartiQLUpdate",
                  "dynamodb:PartiQLDelete"}


def _denies_partiql_writes(statement):
    """An unconditioned Deny on the registry of every PartiQL write."""
    return (_effect(statement) == "Deny"
            and "condition" not in statement
            and _resources_in(statement) == ["var.registry_table_arn"]
            and PARTIQL_WRITES <= _actions_in(statement))


def _denies_the_pointer_attributes(statement):
    """A Deny on every registry write action, conditioned on either pointer
    attribute being present (ForAnyValue, so one of them is enough)."""
    if _effect(statement) != "Deny":
        return False
    if _resources_in(statement) != ["var.registry_table_arn"]:
        return False
    if not REGISTRY_WRITES <= _actions_in(statement):
        return False
    # Exactly this one condition: IAM ANDs a statement's conditions, so a
    # second one narrows when the Deny applies.
    conds = _conditions(statement)
    return (len(conds) == 1
            and conds[0][:2] == ("ForAnyValue:StringEquals",
                                 "dynamodb:Attributes")
            and POINTER_ATTRIBUTES <= conds[0][2])


# (resources exactly, actions allowed, PutItem needs the attribute condition)
TRAINER_SHAPES = (
    (['"${var.artifacts_bucket_arn}/models/*"'],
     {"s3:PutObject", "s3:GetObject"}, False),
    (["var.registry_table_arn"], {"dynamodb:PutItem", "dynamodb:GetItem"}, True),
    (["var.audit_table_arn"], {"dynamodb:PutItem"}, False),
    (["var.kms_key_arn"], {"kms:GenerateDataKey", "kms:Decrypt"}, False),
)


def _policy_statements(body, opener):
    """The `statement { ... }` blocks of the one policy document under
    `opener`, comments blanked, read up to the document's own closing brace
    with every brace inside a quoted string skipped. A `dynamic` statement
    block is refused, because its contents are generated and not readable
    here."""
    chunk = _without_hcl_comments(body[body.index(opener):])
    nxt = chunk.find(DOC, len(DOC))
    if nxt != -1:
        chunk = chunk[:nxt]
    stop = chunk.find("\nresource ")
    if stop != -1:
        chunk = chunk[:stop]
    if re.search(r'dynamic\s+"statement"', chunk):
        raise ValueError("a dynamic statement block cannot be read as text")
    # A heredoc body is text at any depth: an `effect` line or a whole
    # `statement { }` inside one reads as policy that terraform never sees.
    if re.search(r"<<-?[ \t]*[\"']?[A-Za-z_]", chunk):
        raise ValueError("a heredoc inside a policy document cannot be read as text")
    if re.search(r"(source|override)_policy_documents\s*=", chunk):
        raise ValueError("this document merges another, and IAM evaluates "
                         "the merge")
    masked = _string_braces_masked(chunk)
    first = masked.find(DOC)
    if first != -1:
        end = _closing_brace(masked, masked.find("{", first + len(DOC)))
        if end is None:
            raise ValueError("a policy document whose braces do not close")
        chunk, masked = chunk[:end + 1], masked[:end + 1]
    out = []
    for m in re.finditer(r"(?<!\w)statement\s*\{", masked):
        end = _closing_brace(masked, m.end() - 1)
        if end is None:
            raise ValueError("a statement whose braces do not close")
        out.append(chunk[m.start():end + 1])
    if not out:
        raise ValueError("no statement block found in " + opener)
    return out


def _resources_in(statement):
    """The literal items of a statement's `resources` list, or ValueError."""
    if re.search(r"\bnot_resources\b", statement):
        raise ValueError("inverted `not_resources` cannot be read as a set")
    # The list is the WHOLE right-hand side, assigned once: a list followed
    # by an operator, `[...] == null ? null : ["*"]`, is another expression,
    # and reading its first list would report the resources of text terraform
    # discards.
    assigned = re.findall(r"(?<!\w)resources\s*=", statement)
    m = re.search(r"(?<!\w)resources\s*=\s*\[([^\]]*)\][ \t]*(?:\n|$)",
                  statement)
    if m is None or len(assigned) != 1:
        raise ValueError("unreadable resources expression")
    return [r.strip() for r in m.group(1).split(",") if r.strip()]


DOC = 'data "aws_iam_policy_document"'


def _policy_actions(body, opener):
    """Every action allowed by the ONE policy document under `opener`.

    Bounded at the next policy document, not at the next resource. The robot
    comment is followed by the robot policy and then by the deliberately
    overpermissive `loose` policy, so a scan that runs to the end of the file
    reads dynamodb:* and reports the robot as holding a write it does not
    have.
    """
    # Sliced on raw text, then blanked. The opener is itself a comment (it is
    # how these two documents are located), so the slice has to happen before
    # comments go. Everything read out of the chunk afterwards must not
    # come from a comment, or a `/* */` around the statements leaves the
    # actions matching while terraform sees none of them.
    chunk = _without_hcl_comments(body[body.index(opener):])
    first = chunk.find(DOC)
    if first == -1:
        return set()
    nxt = chunk.find(DOC, first + len(DOC))
    if nxt != -1:
        chunk = chunk[:nxt]
    stop = chunk.find("\nresource ")
    if stop != -1:
        chunk = chunk[:stop]
    return _actions_in(chunk)


def _actions_in(chunk):
    """Every action allowed by the statements in `chunk`, comments blanked.

    Raises ValueError for anything whose allowed set cannot be read from the
    text: a merged document, an inverted argument, or a non-literal list.
    """
    # an expression this cannot read is reported, not skipped, and that is the
    # whole of the difference. Matching only `actions = [ ... ]` would let a
    # statement written any other legal way contribute NOTHING to the set, so
    # `allowed <= READS` would be true of a policy whose writes the regex could
    # not see: `actions = concat(["dynamodb:PutItem"], [])` is valid HCL and
    # would give the robot role a write on the registry table with every gate
    # green. A set built by skipping what it does not understand is not a set
    # of the actions a policy allows; it is a set of the actions somebody wrote
    # in a shape this regex likes.
    actions = set()
    # A document that merges another document is not readable from its own
    # text, and that is the same rule as the one below. `aws_iam_policy_
    # document` takes `source_policy_documents` and
    # `override_policy_documents`, real attributes of the provider this tree
    # pins, and IAM evaluates the MERGED result. Every predicate here reads one
    # document's `actions` lines, so a merged-in `dynamodb:PutItem` would go
    # unseen. The merge target is named by a reference, not by text, so this
    # cannot follow it, and a set built by skipping what it cannot follow is
    # the defect named above. It is REPORTED instead.
    for m in re.finditer(r"(source|override)_policy_documents\s*=", chunk):
        raise ValueError("this document merges %s, and IAM evaluates the "
                         "merge; one document's own text does not say what "
                         "the result allows" % m.group(0))
    # An inverted argument is not a set of allowed actions, it is its
    # complement. `not_actions`, `not_resources` and `not_principals` are real
    # arguments of `aws_iam_policy_document.statement`, and every one of them
    # means "everything EXCEPT this". A reader that matched `actions` without a
    # left boundary would match INSIDE `not_actions` and record the exception
    # list as the permission list, so a `not_actions = ["s3:GetObject"]`, every
    # S3 action on models/* except reading, would pass as read-only.
    #
    # This refuses and does not invert. Computing the complement means
    # knowing the universe of IAM actions, which no text in this tree
    # contains; a reader that guessed at it would be inventing the answer.
    for m in re.finditer(r"\bnot_(actions|resources|principals)\b", chunk):
        raise ValueError("inverted policy argument `%s`: it names what the "
                         "statement does NOT cover, and the set it allows "
                         "cannot be read from this text" % m.group(0))
    # `(?<!\w)` AND NOT `\b`: a word boundary does not fall between `_` and
    # `a`, so `\bactions` matches inside `not_actions`.
    for m in re.finditer(r"(?<!\w)actions\s*=\s*(\S.*)", chunk):
        value = m.group(1).strip()
        if value.startswith("["):
            end = chunk.find("]", m.start(1))
            if end == -1:
                raise ValueError("unterminated actions list: " + value[:40])
            inner = chunk[m.start(1) + 1:end]
            # The list is the whole right-hand side. `["s3:GetObject"] ==
            # null ? null : ["s3:*"]` allows what follows the operator.
            eol = chunk.find("\n", end)
            if chunk[end + 1:len(chunk) if eol == -1 else eol].strip():
                raise ValueError("an actions list followed by more expression: "
                                 + value[:40])
            items = [a.strip() for a in inner.split(",") if a.strip()]
            # Every element must be a quoted literal. `[for a in
            # local.robot_actions : a]`, `[var.x]` and `[tolist(...)]` are all
            # bracketed and none is a list of action strings. Splitting them on
            # commas would turn expression fragments into "actions", and the
            # predicate would report the robot has a write, in the same
            # sentence a real write gets, about an expression it had not read.
            # That is the fabricated finding this function's own comment
            # refuses, arriving through the branch that looks readable.
            for a in items:
                if not (len(a) >= 2 and a[0] == '"' and a[-1] == '"'):
                    raise ValueError(
                        "unreadable actions expression: the list holds %s, "
                        "which is not a quoted action" % a[:40])
            actions |= {a.strip('"') for a in items}
        else:
            # A definite finding about a target nothing examined is a
            # fabricated finding. Putting a sentinel string into the set so
            # `allowed <= READS` fails would make the checker print "the tree
            # no longer does it", the sentence a REAL violation gets, about an
            # expression it had not read. Raising instead reaches main()'s
            # honest channel: "cannot be checked, <reason>".
            raise ValueError("unreadable actions expression: " + value[:40])
    return actions


READS = {"dynamodb:GetItem", "dynamodb:Query", "s3:GetObject", "s3:ListBucket",
         "kms:Decrypt",
         "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage",
         "ecr:GetAuthorizationToken", "ecr:BatchCheckLayerAvailability"}


def the_robot_has_no_write_anywhere():
    """Every action the robot policy allows is a read."""
    # located by the declaration, not by a comment above it. Slicing from
    # `# THE ROBOT reads` on RAW text would let a commented-out COPY of a
    # document placed above the real one aim this at the decoy: the predicate
    # would read the decoy's read-only actions while the live document granted
    # writes. The document's own `data` block is the thing being asked about,
    # and it cannot be forged by a comment because comments are blanked first.
    allowed = _policy_actions(_tf("terraform/modules/identity/main.tf"),
                              'data "aws_iam_policy_document" "robot"')
    return bool(allowed) and allowed <= READS and _statements_fit(
        '%s "robot"' % DOC, ROBOT_SHAPES)


# (resources exactly, actions allowed) for each statement the robot and the
# release identity hold. The actions alone say nothing about which table or
# bucket they reach.
ROBOT_SHAPES = (
    (['"${var.artifacts_bucket_arn}/models/*"'], {"s3:GetObject"}),
    (["var.registry_table_arn"], {"dynamodb:GetItem", "dynamodb:Query"}),
    (["var.kms_key_arn"], {"kms:Decrypt"}),
)
RELEASE_SHAPES = (
    (["var.registry_table_arn"], {"dynamodb:PutItem", "dynamodb:GetItem"}),
    (["var.audit_table_arn"], {"dynamodb:PutItem"}),
)

# The tables' key, held only for calls DynamoDB makes on the caller's behalf.
VIA_DYNAMODB = [("StringLike", "kms:ViaService",
                 frozenset({"dynamodb.*.amazonaws.com"}))]


def _is_table_key_decrypt(statement):
    """An Allow of kms:Decrypt alone on the stack key, conditioned on
    kms:ViaService being DynamoDB and on nothing else."""
    return (_effect(statement) == "Allow"
            and _actions_in(statement) == {"kms:Decrypt"}
            and _resources_in(statement) == ["var.kms_key_arn"]
            and _conditions(statement) == VIA_DYNAMODB)


def _statements_fit(opener, shapes, table_key=False):
    """Every statement of the document under `opener` is an Allow matching
    one shape: its resources exactly, its actions within that shape's. With `table_key`, one statement may instead be the tables'
    key through DynamoDB (_is_table_key_decrypt)."""
    for statement in _policy_statements(
            _tf("terraform/modules/identity/main.tf"), opener):
        if table_key and _is_table_key_decrypt(statement):
            continue
        if _effect(statement) != "Allow":
            return False
        actions, resources = _actions_in(statement), _resources_in(statement)
        if not any(resources == exact and actions <= allowed
                   for exact, allowed in shapes):
            return False
    return True


RELEASE_ALLOWED = {"dynamodb:PutItem", "dynamodb:GetItem", "kms:Decrypt"}


def the_release_identity_cannot_write_artifacts():
    """Every action the release policy allows is a DynamoDB action.

    A WHITELIST, like the robot's predicate above: a blacklist on a string
    prefix such as s3:Put passes s3:DeleteObject, and a falsifier injecting
    s3:PutObject only exercises the dimension such a predicate already sees.
    The falsifiers below name a delete and an ECR write because those are
    dimensions a Put-only pair cannot reach.
    """
    allowed = _policy_actions(_tf("terraform/modules/identity/main.tf"),
                              'data "aws_iam_policy_document" "release"')
    return bool(allowed) and allowed <= RELEASE_ALLOWED and _statements_fit(
        '%s "release"' % DOC, RELEASE_SHAPES, table_key=True)


# --- what terraform/outputs.tf SAYS, against what the policies DO ---------
# The file outputs.tf has no aws_iam_role_policy resources, so the predicates that
# walk the .tf tree for them never look at it. The role descriptions there
# are held to the policies by the predicate below: a description such as
# "Read-write across the whole registry table" on robot_role_arn would
# publish a permission the stack does not grant, even though the enforced
# policy stays read-only.
_DESCRIBED_ROLES = {
    "trainer_role_arn": '"trainer"',
    "release_role_arn": '"release"',
    "robot_role_arn": '"robot"',
    # The overpermissive Role is in the map though it carries no description.
    # It is the one role in the stack with broad write access, so it is the
    # one whose description would matter most, and leaving it out would mean a
    # permission claim could be attached to it and read by nothing.
    "overpermissive_role_arn": '"loose"',
}

# The role outputs that MUST carry a description: the ones the root module
# publishes. Silence is refused for these, because a description that is
# simply deleted would otherwise be the cheapest way past this check.
_MUST_DESCRIBE = ("trainer_role_arn", "release_role_arn", "robot_role_arn")

# A description CLAIMS A WRITE if it uses one of these. Anchored at BOTH ends,
# per the standing rule about \b: "append" must match "appends" only through
# its own alternative, and must not match "appendix".
#
# This list is a blacklist and it fails closed, which is the only reason a
# blacklist is defensible here. A description using a permission word NOBODY
# LISTED, "Full access", "Broad reach", "Unrestricted", matches neither this
# pattern nor the read-only one, and the predicate refuses a description it
# cannot classify and does not pass it. So the failure mode of an incomplete
# list is a false alarm that a person must resolve, never a permission claim
# slipping through unread, which is what this claim exists to prevent.
_WRITE_CLAIM = re.compile(
    r"\b(write|writes|writing|read-write|append|appends|appending|modify|"
    r"modifies|delete|deletes|put|puts|approve|approves)\b", re.I)
_READONLY_CLAIM = re.compile(r"\bread[- ]only\b", re.I)

def _hcl_blocks(body, kind, subtype=None):
    r"""(name, inner) for every `<kind> "<name>" { ... }` block, brace-matched.

    A regex would be a defect here. `output "(\w+)" \{(.*?)\n\}` requires the
    closing brace at COLUMN ZERO, so a block whose `}` is indented by even
    one space would never match and its description would never be read: a
    "Read-only" description on the overpermissive role, the one role in the
    stack holding dynamodb:*, would then go unchecked.

    Brace counting instead of layout, because layout is not the grammar.
    Double-quoted strings are skipped so a brace inside a description cannot
    close the block, and `#`, `//` and `/* */` comments are skipped so a brace
    inside a comment cannot either.
    """
    out = []
    if subtype is None:
        opener = re.compile(r'%s\s+"([^"]+)"\s*\{' % re.escape(kind))
    else:
        opener = re.compile(r'%s\s+"%s"\s+"([^"]+)"\s*\{'
                            % (re.escape(kind), re.escape(subtype)))
    for m in opener.finditer(body):
        i, depth, start = m.end(), 1, m.end()
        while i < len(body) and depth:
            c = body[i]
            if body[i:i + 2] == "<<":
                # Same reason as the blanker: a brace in a description is
                # prose, and counting it closes the block in the wrong place.
                skip = _heredoc_jump(body, i)
                if skip is not None:
                    i = _resume_at(skip, i, "brace counter")
                    continue
            if c == '"':
                i = _string_end(body, i)
                continue
            elif c == "#" or body[i:i + 2] == "//":
                nl = body.find("\n", i)
                i = len(body) if nl == -1 else nl
                continue
            elif body[i:i + 2] == "/*":
                end = body.find("*/", i + 2)
                i = len(body) if end == -1 else end + 2
                continue
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if not depth:
                    out.append((m.group(1), body[start:i]))
                    break
            i += 1
    return out


def _locals_bodies(body):
    """The inner text of every `locals { }` block, brace-matched, one-line
    form included, read on comment-blanked text. A brace inside a string or
    a heredoc body is not counted."""
    out = []
    for m in re.finditer(r"(?<![\w.])locals\s*\{", body):
        depth, i = 1, m.end()
        while i < len(body) and depth:
            if body[i:i + 2] == "<<":
                skip = _heredoc_jump(body, i)
                if skip is not None:
                    i = _resume_at(skip, i, "locals reader")
                    continue
            if body[i] == '"':
                i = _string_end(body, i)
                continue
            elif body[i] == "{":
                depth += 1
            elif body[i] == "}":
                depth -= 1
            i += 1
        out.append(body[m.end():i - 1])
    return out


def every_role_output_describes_the_policy_it_names():
    """Each role output's description agrees with the policy it points at.

    Read-only in the prose has to mean every action in that policy document is
    a read; a write named in the prose has to mean the policy grants one.

    EVERY .tf in the tree is read, not just terraform/outputs.tf, because this
    is named for a property of EVERY role output and one declared in another
    file would be exactly the unread permission prose this claim exists to
    close. The module's own one-line outputs carry no description and are
    plumbing, so they are passed over. What is checked is every role output
    that makes a claim, plus the three the root module must not go silent on.

    The policy is read through _policy_actions, the same reader the robot and
    release predicates use, so an actions expression it cannot parse raises
    and the claim is reported as unreadable.
    """
    identity = _tf("terraform/modules/identity/main.tf")
    described = {}
    for rel in _paths("*.tf"):
        # BLANKED. `_hcl_blocks`' opener regex matches inside a comment, so a
        # `/* */` copy of an output carrying the description would let a
        # SILENT live output pass the "every role output describes" test, and
        # the predicate would fail open, which is the direction that matters.
        for name, inner in _hcl_blocks(_tf(rel), "output"):
            if not name.endswith("_role_arn"):
                continue
            prose = re.search(r'(?<!\w)description\s*=\s*"([^"]*)"', inner)
            if prose is not None:
                described.setdefault(name, []).append(prose.group(1))

    for name, proses in sorted(described.items()):
        # A Role output that makes a claim this map cannot bind to a policy is
        # unchecked prose, which this refuses; and one described twice in the
        # tree has no single description to be held to.
        if name not in _DESCRIBED_ROLES or len(proses) != 1:
            return False
        allowed = _policy_actions(identity, DOC + " " + _DESCRIBED_ROLES[name])
        if not allowed:
            return False
        grants_write = not allowed <= READS
        claims_write = _WRITE_CLAIM.search(proses[0]) is not None
        claims_readonly = _READONLY_CLAIM.search(proses[0]) is not None
        if claims_write == claims_readonly:
            # Both, or neither. A description that says it is read-only AND
            # names a write describes nothing, and one that says neither
            # cannot be compared with a policy at all.
            return False
        if claims_write and not grants_write:
            return False
        if claims_readonly and grants_write:
            return False
    return set(_MUST_DESCRIBE) <= set(described)


# The only roles in this stack that may carry an attached managed policy, as
# an ALLOWLIST. Naming the workload identities instead would mean matching
# them by word boundary, and `module.identity.trainer_role_name` has no
# boundary after "trainer"; dropping the boundary is no fix either, since
# "maintainer" contains "trainer". What is stable is which two roles are
# allowed to have one. A reference matches only when it names one of them
# exactly, inside the cluster module: `aws_iam_role.cluster_autoscaler.name`
# is a different role, and so is a role labeled `node` in another module.
ATTACHABLE_ROLES = ("aws_iam_role.cluster", "aws_iam_role.node")
_ATTACHABLE_REF = re.compile(
    r"(?:%s)\.(?:name|id|arn)" % "|".join(re.escape(a) for a in ATTACHABLE_ROLES))


def every_identity_permission_comes_from_the_policy_beside_it():
    """No attachment ANYWHERE in the stack reaches a workload identity.

    Every predicate in this file that reads a policy document reads an INLINE
    document. An aws_iam_role_policy_attachment carrying, say,
    AdministratorAccess leaves every one of those documents untouched, so
    every claim about them stays true in isolation while the role it names can
    do anything at all.

    It reads every .tf IN THE STACK, not the identity module alone. Terraform
    accepts an attachment written in any file, so a check that reads one file
    proves nothing about a role declared in it.

    The cluster module legitimately attaches AWS managed policies to the EKS
    cluster and node roles, so this cannot be a blanket ban on attachments. It
    is a ban on an attachment that names one of the four workload identities.

    There are two ways to attach a managed policy. A separate
    aws_iam_role_policy_attachment resource is one; `managed_policy_arns`
    INSIDE the aws_iam_role block is the other, and it is not a spelling or a
    layout variant of the first. It is a different construct that creates no
    attachment resource at all. Both routes are read, and this is checkable
    because the roles are enumerated from the tree, so the question is only
    ever "what can grant this role something", never "which roles exist".
    """
    identities = _identity_roles()
    for rel in _terraform_tf():
        body = _tf(rel)
        for _label, block in _hcl_blocks(
                body, "resource", "aws_iam_role_policy_attachment"):
            role = re.search(r"(?<!\w)role\s*=\s*(.+)", block)
            if role is None:
                return False
            # The cluster and node roles are the cluster module's: the same
            # label in another module is another role.
            if not (rel.startswith("terraform/modules/cluster/")
                    and _ATTACHABLE_REF.fullmatch(role.group(1).strip())):
                return False
        # The in-block form. Only the workload identities are banned from
        # it: the cluster and node roles may carry managed policies, which is
        # the same exception the attachment rule above already makes.
        for name, block in _hcl_blocks(body, "resource", "aws_iam_role"):
            if name not in identities:
                continue
            if "managed_policy_arns" in block:
                return False
            # AND THE NESTED inline_policy BLOCK, which is a THIRD construct:
            # not an attachment resource, not managed_policy_arns, and not an
            # aws_iam_role_policy resource, so the predicate beside this one
            # does not see it either. It carries a policy document inline and
            # can grant *:* to a workload identity.
            if "inline_policy" in block:
                return False
    return True


def _identity_roles():
    """The identities this claim is about, read from the tree and not listed.

    A hardcoded tuple decides by exclusion: an identity added later is one
    nobody listed, so it is skipped and the claim stops covering it without
    a word. The roles declared beside those documents are what "a role here"
    means, so the module is what says which they are.
    """
    return set(re.findall(r'resource\s+"aws_iam_role"\s+"([^"]+)"',
                          _tf("terraform/modules/identity/main.tf")))


# A line that brings in code from somewhere else, or builds it at runtime.
# `source x` and `. x` are the same directive; `eval` constructs a command
# from data.
# Not anchored at line start: comments are BLANKED before this runs, so a
# leading `^\s*` would buy nothing and would miss every form that is not the
# first word of its line:
#     [ -f "$HERE/x.sh" ] && source "$HERE/x.sh"
#     true && . x          if cond; then source x; fi          v=$(eval ...)
# `source` and `eval` are matched as WORDS anywhere; the bare `.` still needs
# a command position, because a dot is also a path and `./x` or
# `$(dirname "$0")` must not match.
_SHELL_INDIRECTION = re.compile(
    r"\bsource\s+\S|\beval\s|(?:^|[;&|(){]|\bthen\b|\bdo\b|\belse\b)\s*\.\s+\S",
    re.M)


def no_override_file_replaces_a_definition():
    """Terraform loads `override.tf` and `*_override.tf` LAST and lets them
    replace matching attributes of a block already defined elsewhere, with no
    duplicate-definition error.

    Every predicate in this file reads a definition and believes it. An
    override file is the one terraform mechanism that makes that wrong without
    touching the line being read: `create_overpermissive_role = true` in
    `terraform/override.tf` flips the toggle that
    `the_root_module_passes_the_toggles_it_does_not_decide` reads out of
    main.tf, and main.tf still says `var.create_overpermissive_role`.

    There is no such file here, so this refuses the mechanism and does not
    model the merge. Modeling it would mean reimplementing terraform's
    precedence rules in a checker, which is how a checker starts being wrong
    in a way nobody can see.
    """
    return not (_paths("override.tf") or _paths("*_override.tf")
                or _paths("override.tf.json") or _paths("*_override.tf.json")
                or _auto_loaded_values())


def _auto_loaded_values():
    """Variable files terraform reads WITHOUT BEING ASKED.

    `terraform.tfvars`, `terraform.tfvars.json` and anything matching
    `*.auto.tfvars` are loaded on a bare `terraform apply`, and they set
    VARIABLES, which is where every safe default in this stack lives. A file
    holding

        create_overpermissive_role = true
        public_access_cidrs        = ["0.0.0.0/0"]

    turns on the role SECURITY.md calls off by default and reopens the
    endpoint it calls closed, while every predicate here reads variables.tf
    and reports the defaults unchanged. It is not ignored either, so it would
    ship in a clone.
    """
    return [r for r in (_paths("terraform.tfvars") + _paths("*.auto.tfvars")
                        + _paths("terraform.tfvars.json")
                        + _paths("*.auto.tfvars.json"))
            if r.startswith("terraform/")]


# Every resource the stack declares, by file, type and label. A grant need
# not be a policy: a KMS grant, a bucket ACL, an access point or a second
# role with an inline policy each give access no policy predicate reads, so
# the inventory is named, not screened, and a resource outside it is refused.
STACK_RESOURCES = frozenset({
    ("terraform/modules/cluster/main.tf", "aws_eks_addon", "vpc_cni"),
    ("terraform/modules/cluster/main.tf", "aws_eks_cluster", "this"),
    ("terraform/modules/cluster/main.tf", "aws_eks_node_group", "this"),
    ("terraform/modules/cluster/main.tf", "aws_iam_openid_connect_provider", "this"),
    ("terraform/modules/cluster/main.tf", "aws_iam_role", "cluster"),
    ("terraform/modules/cluster/main.tf", "aws_iam_role", "node"),
    ("terraform/modules/cluster/main.tf", "aws_iam_role_policy_attachment", "cluster"),
    ("terraform/modules/cluster/main.tf", "aws_iam_role_policy_attachment", "node"),
    ("terraform/modules/cluster/main.tf", "aws_launch_template", "node"),
    ("terraform/modules/identity/main.tf", "aws_iam_role", "loose"),
    ("terraform/modules/identity/main.tf", "aws_iam_role", "release"),
    ("terraform/modules/identity/main.tf", "aws_iam_role", "robot"),
    ("terraform/modules/identity/main.tf", "aws_iam_role", "trainer"),
    ("terraform/modules/identity/main.tf", "aws_iam_role_policy", "loose"),
    ("terraform/modules/identity/main.tf", "aws_iam_role_policy", "release"),
    ("terraform/modules/identity/main.tf", "aws_iam_role_policy", "robot"),
    ("terraform/modules/identity/main.tf", "aws_iam_role_policy", "trainer"),
    ("terraform/modules/network/main.tf", "aws_cloudwatch_log_group", "flow"),
    ("terraform/modules/network/main.tf", "aws_eip", "nat"),
    ("terraform/modules/network/main.tf", "aws_flow_log", "this"),
    ("terraform/modules/network/main.tf", "aws_iam_role", "flow"),
    ("terraform/modules/network/main.tf", "aws_iam_role_policy", "flow"),
    ("terraform/modules/network/main.tf", "aws_internet_gateway", "this"),
    ("terraform/modules/network/main.tf", "aws_nat_gateway", "this"),
    ("terraform/modules/network/main.tf", "aws_route_table", "private"),
    ("terraform/modules/network/main.tf", "aws_route_table", "public"),
    ("terraform/modules/network/main.tf", "aws_route_table_association", "private"),
    ("terraform/modules/network/main.tf", "aws_route_table_association", "public"),
    ("terraform/modules/network/main.tf", "aws_subnet", "private"),
    ("terraform/modules/network/main.tf", "aws_subnet", "public"),
    ("terraform/modules/network/main.tf", "aws_vpc", "this"),
    ("terraform/modules/storage/main.tf", "aws_dynamodb_table", "audit"),
    ("terraform/modules/storage/main.tf", "aws_dynamodb_table", "registry"),
    ("terraform/modules/storage/main.tf", "aws_ecr_repository", "images"),
    ("terraform/modules/storage/main.tf", "aws_kms_alias", "this"),
    ("terraform/modules/storage/main.tf", "aws_kms_key", "this"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket", "artifacts"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket_lifecycle_configuration", "artifacts"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket_policy", "artifacts"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket_public_access_block", "artifacts"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket_server_side_encryption_configuration", "artifacts"),
    ("terraform/modules/storage/main.tf", "aws_s3_bucket_versioning", "artifacts"),
})

# A block header whose labels are not all quoted.
_UNQUOTED_LABEL = re.compile(
    r'(?m)^[ \t]*(?:(?:resource|data)[ \t]+(?!"[^"\n]*"[ \t]+"[^"\n]*"[ \t]*\{)'
    r'[^\s=]\S*[ \t]+[^\s=]\S*|(?:module|output|variable|provider)[ \t]+'
    r'(?!"[^"\n]*"[ \t]*\{)[^\s=]\S*)[ \t]*\{')

# A provisioner or connection block header, whatever its label is written
# as: the keyword opens its line and at most one label, quoted (with or
# without a space before it) or bare, stands before the brace, which may
# follow on a later line once comments are blanked. An argument of that name
# is not a block, and a string holding the word mid-line is not a header.
_PROVISIONER = re.compile(
    r'(?m)^[ \t]*(?:provisioner|connection)'
    r'(?:[ \t]*"[^"\n]*"|[ \t]+[^\s"={]+)?\s*\{')

# Each policy attachment's body, whitespace collapsed: the cluster role's one
# EKS policy, and the node role's three named in its for_each.
_POLICY_ARN = "arn:${data.aws_partition.current.partition}:iam::aws:policy/"
ATTACHMENTS = {
    "cluster": 'role = aws_iam_role.cluster.name policy_arn = "%s'
               'AmazonEKSClusterPolicy"' % _POLICY_ARN,
    "node": 'for_each = toset([ "AmazonEKSWorkerNodePolicy", '
            '"AmazonEKS_CNI_Policy", "AmazonEC2ContainerRegistryReadOnly", ]) '
            'role = aws_iam_role.node.name policy_arn = "%s${each.value}"'
            % _POLICY_ARN,
}

# The flow-log role's one inline policy, whitespace collapsed: the three log
# actions on its own log group.
FLOW_POLICY = (
    'role = aws_iam_role.flow.id policy = jsonencode({ Version = "2012-10-17" '
    'Statement = [{ Effect = "Allow" Action = ["logs:CreateLogStream", '
    '"logs:PutLogEvents", "logs:DescribeLogStreams"] Resource = '
    '"${aws_cloudwatch_log_group.flow.arn}:*" }] })')


def the_stack_declares_only_the_resources_named():
    """Who can use the key, the bucket and the tables is decided by the
    identity policies alone, so nothing else in the stack grants.

    The resources declared are exactly STACK_RESOURCES, no role carries an
    `inline_policy` or `managed_policy_arns` block, the one inline policy
    outside modules/identity is FLOW_POLICY, each policy attachment names
    exactly the policy in ATTACHMENTS, the key carries no `policy` of its own
    (so its default key policy stands), and no block runs a provisioner.
    Every block label is quoted, the form every block reader in this file
    matches; the inventory alone also reads labels unquoted.
    """
    found = []
    for rel in _terraform_tf():
        body = _tf(rel)
        code = _without_hcl_comments(body)
        if _UNQUOTED_LABEL.search(code):
            return False
        if _PROVISIONER.search(code):
            return False
        for name, block in _hcl_blocks(body, "resource",
                                       "aws_iam_role_policy_attachment"):
            if " ".join(block.split()) != ATTACHMENTS.get(name):
                return False
        for _, block in _hcl_blocks(body, "resource", "aws_kms_key"):
            if re.search(r"(?<!\w)policy\s*=", _without_hcl_comments(block)):
                return False
        found += [(rel, t, n) for t, n in re.findall(
            r'(?<![\w.])resource\s+"?([A-Za-z0-9_]+)"?\s+"?([A-Za-z0-9_-]+)"?\s*\{',
            body)]
        for _, block in _hcl_blocks(body, "resource", "aws_iam_role"):
            if re.search(r"(?<!\w)(?:inline_policy|managed_policy_arns)\b",
                         block):
                return False
    if set(found) != STACK_RESOURCES:
        return False
    flow = [" ".join(b.split()) for rel in _terraform_tf()
            for n, b in _hcl_blocks(_tf(rel), "resource", "aws_iam_role_policy")
            if n == "flow"]
    return flow == [FLOW_POLICY]


def no_resource_policy_grants_an_aws_principal():
    """Permission can be granted from the RESOURCE END, which no identity-side
    predicate reads.

    Every predicate here that asks what an identity may do reads the IDENTITY
    side: its inline policy, its attachments, its `managed_policy_arns`, its
    `inline_policy`, its trust document. A RESOURCE-BASED policy, an
    `aws_s3_bucket_policy`, or a `policy` on a KMS key, grants access without
    touching any of them. A bucket policy naming the robot's role ARN as
    Principal would give it `s3:PutObject` on the artifacts bucket while "THE
    ROBOT reads. It has no write anywhere" stays true of every document those
    predicates examine.

    Every Principal in this stack today is a Service Principal, flow logs, EKS,
    EC2, which are trust policies for AWS itself and grant nothing to anyone
    here. So the property is that no policy names an AWS principal at all: not
    the robot, not any role, not an account. That is checkable without modeling
    IAM, and a stack that genuinely needs one has to say so here first, which
    is the right order.

    The OIDC trust documents are untouched by this: they express their
    principal as `principals { type = "Federated" ... }` inside an
    `aws_iam_policy_document`, which `each_identity_is_assumable_only_by_its_
    own_service_account` reads, and "Federated" is not "AWS".
    """
    for rel in _terraform_tf():
        body = _tf(rel)
        # 1. Every policy-bearing Resource is an identity policy, or a bucket
        # policy that only denies. A `aws_s3_bucket_policy`,
        # `aws_kms_key_policy`, `aws_ecr_repository_policy` and their kin
        # attach a policy to a RESOURCE, which is the whole mechanism this
        # claim is about. The one exception is a bucket policy whose document
        # holds nothing but Deny statements, which grants nothing to anyone.
        deny_only_stars = 0
        for m in re.finditer(r'resource\s+"(aws_[a-z0-9_]*policy[a-z0-9_]*)"', body):
            if m.group(1) in ("aws_iam_role_policy",
                              "aws_iam_role_policy_attachment"):
                continue
            if m.group(1) != "aws_s3_bucket_policy":
                return False
            stars = _deny_only_bucket_policy_stars(body, m.start())
            if stars is None:
                return False
            deny_only_stars += stars
        # 2. And its body is in a form this checker can read. `policy =
        # file("x.json")` and a heredoc put the statements somewhere no
        # predicate here looks, which is indistinguishable from granting
        # anything at all.
        for m in re.finditer(r"(?m)^\s*(?:assume_role_)?policy\s*=\s*(\S.*)", body):
            v = m.group(1).strip()
            if not (v.startswith("jsonencode(")
                    or re.fullmatch(r'data\.aws_iam_policy_document\.[a-z_]+'
                                    r'(?:\["[a-z_]+"\])?\.json', v)):
                return False
        # 3. NO `NotPrincipal` ANYWHERE. It grants to everyone EXCEPT a list,
        # which is an AWS principal written inside out.
        if re.search(r"\bNotPrincipal\b", body):
            return False
        # The same thing in the other syntax. The policy-document form is
        # `not_principals { type = "AWS" ... }`, which step 5 below cannot see
        # at all: it enumerates blocks named `principals`, and `\bprincipals`
        # does not match inside `not_principals` because `_` is a word
        # character. A second statement carrying it could grant every AWS
        # principal but one the right to assume trainer, release AND robot.
        if re.search(r"\bnot_principals\b", body):
            return False
        # 4. And every Principal names a Service and nothing else. Written as
        # a block or as an attribute, with the key quoted or bare, with `=` or
        # `:`, at the start of a line or inside a one-line object, every key
        # the Principal holds must be `Service`, which covers the spellings
        # without listing them.
        for m in re.finditer(r'(?<![\w"])"?Principal"?\s*[=:]\s*(\S.*)', body):
            v = m.group(1).strip()
            if not v.startswith("{"):
                return False
            block = _inner_blocks(body[m.start():], "Principal")
            if not block:
                return False
            keys = re.findall(r'(?<![\w"])"?(\w+)"?\s*[=:]', block[0])
            if set(keys) != {"Service"}:
                return False
        # 5. And the policy-document form of the same thing. An
        # `aws_iam_policy_document` names its principal in a `principals`
        # block with a `type`, and "AWS" there is the identical grant written
        # in the other syntax this stack uses.
        stars = 0
        for block in _inner_blocks(body, "principals"):
            # Service or federated, and nothing else. `Federated` is the OIDC
            # trust the workload identities are built on, and
            # `each_identity_is_assumable_only_by_its_own_service_account`
            # already constrains WHICH subject it admits. `AWS` is the one
            # that hands a role to a principal, and it is what this refuses.
            # `*` is accepted only inside the Deny statements counted in
            # step 1: the number found here must equal the number there.
            if re.search(r'(?<!\w)type\s*=\s*"\*"', block):
                stars += 1
                continue
            if not re.search(r'(?<!\w)type\s*=\s*"(Service|Federated)"', block):
                return False
        if stars != deny_only_stars:
            return False
    return True


def _deny_only_bucket_policy_stars(body, at):
    """For the `aws_s3_bucket_policy` starting at `at`: the number of `*`
    principals in its document when every statement there is a Deny, or None
    when the policy is not a readable deny-only document."""
    chunk = _block(body[at:], "resource ")
    m = re.search(r"(?<!\w)policy\s*=\s*data\.aws_iam_policy_document\."
                  r"([A-Za-z0-9_]+)\.json\s*$", chunk, re.M)
    if m is None:
        return None
    opener = '%s "%s"' % (DOC, m.group(1))
    if opener not in body:
        return None
    stars = 0
    for statement in _policy_statements(body, opener):
        if _effect(statement) != "Deny":
            return None
        stars += sum(bool(re.search(r'(?<!\w)type\s*=\s*"\*"', b))
                     for b in _inner_blocks(statement, "principals"))
    return stars


def every_module_source_is_local_and_called_once():
    """Where a module's code comes from, and how many copies of it exist.

    EVERY "reads every .tf in the stack" predicate is bounded by
    `_terraform_tf()`, which returns `*.tf` under `terraform/`. Three things
    defeat that bound without a `count` or a `for_each` anywhere:

      A SECOND CALL of the same module. `module "network_b"` beside `module
      "network"` instantiates every resource inside it twice, two NAT gateways,
      two addresses, twice the standing charge the comment rules out, and the
      gateway predicate counts SOURCE BLOCKS, of which there is still one.

      A source outside terraform/. `source = "../shared/nat"` is read by
      terraform and by nothing here.

      A source that is a SYMLINK, which `rglob` does not follow, or a REMOTE
      source, whose code is vendored under the excluded `.terraform/`.

    The property is not about meta-arguments at all: it is that every
    module's code is IN the tree this file reads, and that each one is
    instantiated once. A stack that genuinely needs a module twice has to say
    so here first, which is the right order.
    """
    seen = {}
    for rel in _terraform_tf():
        body = _tf(rel)
        for name, block in _hcl_blocks(body, "module"):
            src = re.search(r'(?<!\w)source\s*=\s*"([^"]+)"', block)
            if src is None:
                return False
            path = src.group(1)
            # Local, and under terraform/. A registry or git source is not a
            # path at all, and `../` leaves the directory this file reads.
            if not path.startswith("./") or ".." in path:
                return False
            # Resolved from the CALLING file's directory, as terraform does.
            # No link at ANY component of the path: rglob follows none of
            # them, so code behind a linked parent is read by nothing here.
            base = (ROOT / rel).parent
            step = base
            for part in pathlib.PurePosixPath(path).parts:
                step = step / part
                if step.is_symlink():
                    return False
            here = (base / path).resolve()
            if not here.is_relative_to((ROOT / "terraform").resolve()):
                return False
            # The module's code is the .tf files directly in its directory,
            # and at least one of them must be among the files every other
            # predicate reads; a directory that contributes none is code
            # nothing here has read.
            where = here.relative_to(ROOT.resolve()).as_posix()
            if not any(posixpath.dirname(t) == where for t in _terraform_tf()):
                return False
            # Keyed on the resolved path, not the source string. `./modules/
            # network`, `./modules/network/` and `./modules//network` are the
            # same directory to terraform and three different dict keys to a
            # string compare, so "called once" would be satisfied by writing
            # the slash differently.
            seen.setdefault(str(here), []).append(name)
    if not seen:
        return False
    return all(len(names) == 1 for names in seen.values())


def no_module_call_is_multiplied():
    """A `count` or `for_each` on a MODULE CALL instantiates everything inside
    that module once per key.

    The claims here read a module's source text ONCE: "exactly one NAT
    gateway" counts the `aws_nat_gateway` blocks in the tree and finds one,
    and that stays true when the CALLER asks for two copies of the whole
    module. Two gateways, two "nat" addresses, twice the standing charge the
    comment rules out, through the same two meta-arguments the gateway
    predicate already refuses, applied one scope up.

    The pair is the same because the language is the same: `count` and
    `for_each` are the only two things that multiply a block, whether that
    block is a resource or a module call.
    """
    for rel in _terraform_tf():
        body = _without_hcl_comments(_text(rel))
        for _name, block in _hcl_blocks(body, "module"):
            if re.search(r"^\s*(count|for_each)\s*=", block, re.M):
                return False
    return True


# The blocks that carry `count` or `for_each`, with the meta-argument's whole
# expression, whitespace removed. Every other resource and data block is
# declared once.
MULTIPLIED = {
    ("terraform/modules/network/main.tf", "resource", "aws_subnet", "public"):
        "count=length(local.azs)",
    ("terraform/modules/network/main.tf", "resource", "aws_subnet", "private"):
        "count=length(local.azs)",
    ("terraform/modules/network/main.tf", "resource",
     "aws_route_table_association", "public"):
        "count=length(aws_subnet.public)",
    ("terraform/modules/network/main.tf", "resource",
     "aws_route_table_association", "private"):
        "count=length(aws_subnet.private)",
    ("terraform/modules/cluster/main.tf", "resource",
     "aws_iam_role_policy_attachment", "node"):
        'for_each=toset(["AmazonEKSWorkerNodePolicy","AmazonEKS_CNI_Policy",'
        '"AmazonEC2ContainerRegistryReadOnly",])',
    ("terraform/modules/identity/main.tf", "data",
     "aws_iam_policy_document", "assume"):
        'for_each=toset(["trainer","robot","release","loose"])',
    ("terraform/modules/identity/main.tf", "resource", "aws_iam_role", "loose"):
        "count=var.create_overpermissive_role?1:0",
    ("terraform/modules/identity/main.tf", "resource",
     "aws_iam_role_policy", "loose"):
        "count=var.create_overpermissive_role?1:0",
}
# What the SUBNET counts are the length of: two zones.
MULTIPLIED_BY = ("terraform/modules/network/main.tf",
                 "azs=slice(data.aws_availability_zones.available.names,0,2)")

_BLOCK_HEAD = re.compile(r'^\s*(resource|data)\s+"([^"]+)"\s+"[^"]+"\s*\{', re.M)
_META = re.compile(r"^\s*(count|for_each)\s*=", re.M)


def _expression(text, at):
    """The expression starting at `at`, to the end of its line or, when it
    opens brackets, to where they close; whitespace removed."""
    depth, i = 0, at
    while i < len(text):
        c = text[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "\n" and depth <= 0:
            break
        i += 1
    return re.sub(r"\s+", "", text[at:i])


def only_the_listed_blocks_are_multiplied():
    """`count` and `for_each` appear on the MULTIPLIED blocks, each with its
    listed expression, and nowhere else; and the zones the subnets count are
    the two MULTIPLIED_BY names.

    Every claim about a single resource reads that resource's block, and a
    `count = 0` on it removes the resource while the block reads the same.
    A `for_each` anywhere inside a block counts, so a `dynamic` block is
    refused as well.
    """
    found = {}
    for rel in _terraform_tf():
        body = _tf(rel)
        for kind, typ in sorted(set(_BLOCK_HEAD.findall(body))):
            for name, block in _hcl_blocks(body, kind, typ):
                metas = list(_META.finditer(block))
                if not metas:
                    continue
                if len(metas) != 1 or (rel, kind, typ, name) in found:
                    return False
                m = metas[0]
                found[(rel, kind, typ, name)] = (
                    m.group(1) + "=" + _expression(block, m.end()))
    rel, local = MULTIPLIED_BY
    stated = [_expression(t, 0) for t in
              re.findall(r"(?m)^\s*(azs\s*=.*)$", _tf(rel))]
    return found == MULTIPLIED and stated == [local]


EXPECTED_SCRIPT_SHA256 = {
    "scripts/tf_check.sh": "371905103aa1bd97be0280105111e91bffcf4b4297cb0121e90206f911228e86",
    "scripts/security_scan.sh": "f1e79bc8e908394c95a7d1f81133dacd1277535de59574719113d190d0ff10f2",
}


def the_pinned_scripts_are_the_files_these_claims_were_written_against():
    """The two scripts that run containers, pinned WHOLE, as ci.yml is.

    The word-match below is not enough. `source x` is refused, and none of
    these forms is refused by it.

        sou\\rce "x"     "source" "x"     "." "x"     \\. "x"
        $(<"$HERE/cmd")   ev\\al "$X"     bash "x"     "$HERE/x"

    Quote removal and backslash removal happen AFTER the shell has decided
    where words begin, so a regex over the text cannot see the word the shell
    will see; and `$(<f)` executes a file's contents without naming any of
    them. Each of those redefines `run()` in a real bash 5.2, turning `run`
    into `apply -auto-approve` with the caller's AWS credentials mounted.

    A content hash is the only honest answer for a file this small. These are
    twenty-odd lines each and change rarely; anything that makes a step run
    something else changes these bytes, which is the same property `ci.yml` is
    held to and for the same reason. The word-match predicate stays beside it
    because it NAMES the defect when it fires, which a hash cannot do.
    """
    import hashlib as _h
    for rel, want in sorted(EXPECTED_SCRIPT_SHA256.items()):
        if _h.sha256(_text(rel).encode()).hexdigest() != want:
            return False
    return True


def the_pinned_scripts_run_only_the_code_they_show():
    """Every claim about these two scripts is a claim about their TEXT.

    `the_terraform_check_runs_only_fmt_init_and_validate` and
    `the_security_scan_tolerates_only_a_findings_exit` read the file and match
    what they find. Neither asks whether the text it matched is the code that
    RUNS, and in shell those are different questions, because a later
    definition silently replaces the one before it.

        run() { ... the pinned, audited invocation ... }
        source "$HERE/scripts/.shim.sh"      # redefines run()

    leaves the pinned line present as text, the `docker run` count at one, and
    the three `run fmt|init|validate` call sites exactly where they were,
    while `run` resolves at execution to whatever the shim defined, which can
    be `apply -auto-approve` with the caller's AWS credentials mounted.

    The property these scripts must have is not "the right text appears"
    but "no code arrives from anywhere this file does not show". They are
    twenty-odd lines each and source nothing, which is what makes a flat
    refusal the right shape rather than a whitelist of safe includes.
    """
    for rel in ("scripts/tf_check.sh", "scripts/security_scan.sh"):
        body = "\n".join(_shell_code_lines(_text(rel)))
        if _SHELL_INDIRECTION.search(body):
            return False
    return True


def each_workload_trust_document_belongs_to_its_own_role():
    """A trust document names WHO may become a role, and only the role it is
    named for may use it.

    Under IRSA a Pod authenticates to any Role whose trust policy accepts its
    OIDC subject. It does not have to go "through" the role that happens to
    share its name. So the permissions a service account can reach are the
    UNION over every role that trusts it, and a SECOND role reusing
    `assume["robot"]` is a second, unexamined set of permissions for the robot.

    That is the route the other predicates here do not cover.
    `the_robot_has_no_write_anywhere` reads the document named `robot` and
    stays true. `every_inline_policy_is_the_one_beside_its _identity`
    requires a policy's label, role and document to agree, and a backdoor
    role whose three parts agree with EACH OTHER satisfies it. Each predicate
    is true; the claim is false.

    The property that closes it is neither a permission nor a count of roles:
    it is that a trust document has exactly ONE user and that user carries its
    name. A second role wanting the robot's subject must then either reuse the
    name, which terraform refuses in a module, or declare its own document,
    which `each_identity_is_assumable_only_by_its_own_service_account` reads.
    """
    used = {}
    for rel in _terraform_tf():
        body = _without_hcl_comments(_text(rel))
        for name, block in _hcl_blocks(body, "resource", "aws_iam_role"):
            ref = re.search(r"(?<!\w)assume_role_policy\s*=\s*(.+)", block)
            if ref is None:
                continue
            key = re.fullmatch(r'data\.aws_iam_policy_document\.assume\["([^"]+)"\]\.json',
                               ref.group(1).strip())
            if key is None:
                # A key this cannot read is refused and never skipped. Skipping
                # would pass over `assume[local.robot_key]`, `assume[var.k]` or
                # `assume[each.key]`, all valid HCL naming the SAME document,
                # so a second role reaching the robot's OIDC subject could slip
                # in through an indirection while the literal spelling is
                # caught. The whole reference is read: a literal key followed
                # by an operator is another expression and is refused too.
                if "aws_iam_policy_document.assume[" in ref.group(1):
                    return False
                continue
            if key.group(1) != name:
                return False
            used.setdefault(key.group(1), []).append(rel)
    if not used:
        return False
    return all(len(where) == 1 for where in used.values())


def every_inline_policy_is_the_one_beside_its_identity():
    """An inline policy on an identity is the one named beside it.

    The attachment check above closes one door and this closes the other. IAM
    UNIONS every inline policy on a role, so a SECOND aws_iam_role_policy
    naming an identity leaves the document beside that identity untouched, and
    every claim about that document stays true in isolation while the role
    gains whatever the second one grants. It is not an attachment, so the
    check above never sees it, and it is not the document any per-role
    predicate reads, so none of those see it either.

    It reads every .tf IN THE STACK, for the same reason the attachment check
    does: terraform accepts an inline policy written in any file, so reading
    the identity module alone would prove nothing about a role declared in it.

    The label, the Role and the document must all agree, and that one
    agreement is the whole check. "Beside it" is the claim, so a policy
    resource is either the one named for the identity it wires and carrying
    the document of that same name, or it is not beside it. Terraform will not
    accept two resources of one type under the same label, so a SECOND inline
    policy on an identity necessarily carries a different label and is refused
    here on that ground.

    This does not also count one policy per identity. Such a count can be
    deleted outright with every declared falsifier still going red, because
    each of them is caught by the agreement above, and two guards over one
    property hide rot: either can decay while the other keeps the check
    green. A missing policy does not make this sentence false either, because
    an identity with no inline policy holds no permission for the sentence to
    be wrong about.
    """
    identities = _identity_roles()
    if not identities:
        return False
    for rel in _terraform_tf():
        body = _tf(rel)
        for label, block in _hcl_blocks(
                body, "resource", "aws_iam_role_policy"):
            roles = re.findall(r"(?m)^[ \t]*role[ \t]*=[ \t]*(.*?)[ \t]*$", block)
            role = (re.fullmatch(r"aws_iam_role\.([a-z_]+)(?:\[0\])?\.(?:id|name)",
                                 roles[0]) if len(roles) == 1 else None)
            if role is None:
                return False
            name = role.group(1)
            if name not in identities:
                continue
            # The whole line, not a prefix: `<document>.json == "" ? "" :
            # <another>.json` hands the role the other document.
            if label != name or not _whole(
                    block, "policy", "data.aws_iam_policy_document.%s.json" % name):
                return False
    return True


def the_stack_is_written_in_hcl_and_yaml_only():
    """Every checker in this file reads HCL as text or the manifests as YAML,
    so a definition written in another syntax is one nothing here examines.

    Terraform loads `*.tf.json` from the same directory as `*.tf`, and
    `kubectl apply -f` reads `.json` beside `.yaml`. Both are legal, both
    declare the same objects, and no predicate in this file reads either,
    the HCL ones read `.tf` text and the manifest ones glob `.yaml` and
    `.yml`, so a resource declared that way is invisible to every claim in
    this file while being entirely real to the tools.

    This predicate refuses the input and does not guess at it. It does not
    parse JSON; it requires that there is none, which turns "a file nobody
    could read" into a failure with a name. If this stack ever genuinely
    needs a JSON definition, this claim is what has to be rewritten first,
    and that is the correct order.
    """
    # Not `terraform/**/*.tf.json`: `_paths` matches a created path with
    # PurePosixPath.match, which has no `**`, so that pattern would find the
    # file on disk and miss the one the falsifier creates, and the predicate
    # would read as blind for a reason that has nothing to do with the claim.
    tf_json = [r for r in _paths("*.tf.json") if r.startswith("terraform/")]
    if tf_json or _paths("k8s/*.json"):
        return False
    return True


def exactly_one_nat_gateway_is_declared():
    """One gateway, not one per zone, which is what the comment claims.

    A NAT gateway per zone is the resilient shape and multiplies the largest
    standing charge in the stack by the number of zones. The comment rules it
    out and this predicate reads the resource.
    """
    # EVERY .tf IN THE STACK, not the network module's main.tf alone.
    # Terraform reads the DIRECTORY, so a second gateway declared in a file
    # beside it costs exactly the same money every hour and would leave this
    # claim reading true. Brace-matched blocks rather than `_block`, whose
    # opener search ends at the first `\n}` and so depends on a closing brace
    # sitting at column zero.
    gateways, addresses = [], []
    for rel in _terraform_tf():
        # BLANKED, for the same reason: with the only gateway wrapped in
        # `/* */` this would count the commented one and report "exactly one"
        # about a stack that declares none.
        body = _tf(rel)
        gateways += _hcl_blocks(body, "resource", "aws_nat_gateway")
        addresses += [(n, b) for n, b
                      in _hcl_blocks(body, "resource", "aws_eip") if n == "nat"]
    if len(gateways) != 1:
        return False
    # Neither the gateway nor its address may be MULTIPLIED. `count` and
    # `for_each` are terraform's ONLY two meta-arguments that turn one
    # resource block into many, so this pair is closed by the language rather
    # than by a list somebody has to keep extending.
    for _name, block in gateways + addresses:
        if re.search(r"^\s*(count|for_each)\s*=", block, re.M):
            return False
    return True


#: Inline suppressions trivy honors in a file it scans, in either spelling.
_TRIVY_SKIP = re.compile(r"(?i)(?:trivy|tfsec)\s*:\s*ignore")
#: The kinds of file `trivy config` reads here.
_TRIVY_READS = ("*.tf", "*.tfvars", "*.yaml", "*.yml", "*.json", "*.hcl",
                "Dockerfile*", "*.Dockerfile", "Containerfile*")
#: Ignore lists and configs trivy (or tfsec before it) loads beside a scan.
_TRIVY_SETTINGS = (".trivyignore*", "trivy.yaml", "trivy.yml", "trivy.json",
                   "tfsec.yml", "tfsec.yaml", "tfsec.json", ".tfsec")


def _ours(rel):
    """Whether a path is this repository's text, not a cache or a copy: a
    file in a .venv, .git, .terraform or .results_rebuild* folder is not."""
    parts = rel.split("/")[:-1]
    return not ({".venv", ".git", ".terraform"} & set(parts)) \
        and not any(p.startswith(".results_rebuild") for p in parts)


def no_scanned_file_tells_trivy_to_skip_a_check():
    """No file trivy scans carries a `trivy:ignore` or `tfsec:ignore` comment,
    and no ignore list or trivy config sits anywhere in the tree.

    Either one silences a finding while the scan still reports no
    misconfiguration, which is the exemption security_scan.sh refuses for
    gitleaks.
    """
    for pattern in _TRIVY_READS:
        for rel in _paths(pattern):
            if _ours(rel) and ((ROOT / rel).is_file() or rel in _CREATED):
                if _TRIVY_SKIP.search(_text(rel)):
                    return False
    for pattern in _TRIVY_SETTINGS:
        if any(_ours(rel) for rel in _paths(pattern)):
            return False
    return True


def the_storage_controls_trivy_rates_above_low_are_set():
    """The artifacts bucket blocks public access all four ways, in one block
    whose `bucket` is the artifacts bucket, both tables keep point-in-time
    recovery, and the image repository's tags are immutable: each one literal
    and assigned once. Trivy rates the absence of each above LOW, and the
    defaults are the absence."""
    body = _without_hcl_comments(_tf("terraform/modules/storage/main.tf"))
    blocks = _hcl_blocks(body, "resource", "aws_s3_bucket_public_access_block")
    if len(blocks) != 1:
        return False
    if len(re.findall(r"(?<!\w)bucket\s*=", blocks[0][1])) != 1 or not re.search(
            r"(?m)^\s*bucket\s*=\s*aws_s3_bucket\.artifacts\.id\s*$", blocks[0][1]):
        return False
    for flag in ("block_public_acls", "block_public_policy", "ignore_public_acls",
                 "restrict_public_buckets"):
        if len(re.findall(r"(?<!\w)%s\s*=" % flag, blocks[0][1])) != 1 \
                or not re.search(r"(?m)^\s*%s\s*=\s*true\s*$" % flag, blocks[0][1]):
            return False
    tables = _hcl_blocks(body, "resource", "aws_dynamodb_table")
    if len(tables) != 2:
        return False
    for _name, table in tables:
        if table.count("point_in_time_recovery") != 1 or not re.search(
                r"point_in_time_recovery\s*\{\s*enabled\s*=\s*true\s*\}", table):
            return False
    repos = _hcl_blocks(body, "resource", "aws_ecr_repository")
    return (len(repos) == 1 and repos[0][1].count("image_tag_mutability") == 1
            and re.search(r'(?m)^\s*image_tag_mutability\s*=\s*"IMMUTABLE"\s*$', repos[0][1])
            is not None)


def images_are_scanned_on_push():
    """The ECR repository scans on push.

    Turning this off raises a HIGH trivy finding, and trivy is not one of the
    gates, so SECURITY.md's statement that nothing above LOW remains needs a
    check here.
    """
    chunk = _block(_tf("terraform/modules/storage/main.tf"),
                   'resource "aws_ecr_repository"')
    return _whole(chunk, "scan_on_push", "true")


def the_vpc_flow_log_records_all_of_its_traffic():
    """One flow log, on the VPC, of accepted and rejected traffic alike:
    an egress that was allowed is the one a reviewer needs to see."""
    logs = _hcl_blocks(_tf("terraform/modules/network/main.tf"), "resource", "aws_flow_log")
    return (len(logs) == 1
            and _whole(logs[0][1], "traffic_type", '"ALL"')
            and _whole(logs[0][1], "vpc_id", "aws_vpc.this.id")
            and not re.search(r"(?<!\w)(subnet_id|eni_id|transit_gateway_id)\s*=", logs[0][1]))


def _manifests_sit_where_the_checks_read():
    """Every YAML file is a manifest directly in k8s/ or the CI workflow, and
    every JSON file is a reading in results/ or security/: a manifest one
    directory down is applied by `kubectl apply -R` and read by no check."""
    for pattern, places in (("*.yaml", ("k8s/*.yaml",)),
                            ("*.yml", ("k8s/*.yml", ".github/workflows/*.yml")),
                            ("*.json", ("results/*.json", "security/*.json"))):
        for rel in _paths(pattern):
            if _ours(rel) and not any(pathlib.PurePosixPath(rel).match(w)
                                      and rel.count("/") == w.count("/") for w in places):
                return False
    return True


def the_only_log_group_declared_is_vpc_flow_logs():
    """SECURITY.md accepts AWS-0017 on the grounds that there is only one.

    That sentence is the reason an unencrypted log group is an accepted
    finding and not a fixed one, so the check depends on it: a second log
    group added anywhere in the stack makes the acceptance cover something it
    was never argued for. This counts them.
    """
    declared = []
    for rel in _terraform_tf():
        declared += re.findall(
            r'resource\s+"aws_cloudwatch_log_group"\s+"([^"]+)"',
            _tf(rel))
    return declared == ["flow"]


# The trust document, whitespace collapsed and comments blanked: one
# statement, the web-identity action from the cluster's OIDC provider, the
# subject equal to the one account, and the audience equal to STS.
ASSUME_DOCUMENT = (
    'data "aws_iam_policy_document" "assume" { for_each = toset(["trainer", '
    '"robot", "release", "loose"]) statement { effect = "Allow" actions = '
    '["sts:AssumeRoleWithWebIdentity"] principals { type = "Federated" '
    'identifiers = [var.oidc_provider_arn] } condition { test = '
    '"StringEquals" variable = "${var.oidc_provider_url}:sub" values = '
    '["system:serviceaccount:${local.namespace}:${each.value}"] } condition '
    '{ test = "StringEquals" variable = "${var.oidc_provider_url}:aud" values '
    '= ["sts.amazonaws.com"] } }')


OIDC_PROVIDER = (
    'url = aws_eks_cluster.this.identity[0].oidc[0].issuer client_id_list = '
    '["sts.amazonaws.com"] thumbprint_list = '
    '[data.tls_certificate.oidc.certificates[0].sha1_fingerprint]')


def each_identity_is_assumable_only_by_its_own_service_account():
    """The trust policy names one service account exactly, per role.

    Every other invariant reads a PERMISSION document; this reads the ASSUME
    document. Widening its condition to StringLike on a wildcard would let any
    service account in the namespace assume any role, including the release
    identity that holds the pointer write, while the robot's own action list
    is untouched and the predicate that says the robot cannot write stays
    true.
    """
    block = _block(_tf("terraform/modules/identity/main.tf"),
                   '%s "assume"' % DOC)
    # The document is read whole, as ASSUME_DOCUMENT, because IAM unions its
    # statements and ORs a condition's values: a second statement, or a
    # second value beside the account's own, widens the trust while the
    # first condition still reads correctly.
    if " ".join(block.split()) != ASSUME_DOCUMENT:
        return False
    # The document names its namespace and its issuer by reference, so both
    # are read where they are defined: the one `namespace` local, and the one
    # OIDC provider, whose issuer is the cluster's own.
    bodies = [" ".join(b.split()) for rel in _terraform_tf()
              if rel.startswith("terraform/modules/identity/")
              for b in _locals_bodies(_without_hcl_comments(_tf(rel)))]
    if bodies != ['namespace = "%s"' % NAMESPACE]:
        return False
    providers = [" ".join(b.split()) for rel in _terraform_tf()
                 for n, b in _hcl_blocks(_tf(rel), "resource",
                                         "aws_iam_openid_connect_provider")]
    if providers != [OIDC_PROVIDER]:
        return False
    # Every Role must actually use that document. Checking the condition
    # proves the conditioned document is correct; it says nothing about which
    # document a role references. A second, unconditioned trust policy added
    # beside it and wired onto the release role leaves this document exactly
    # as it was and makes that identity assumable by anyone. EVERY .tf, not
    # the identity module alone: a workload role declared in another file
    # would take whatever trust document that file gave it. The cluster and
    # node roles are excluded by name, because they legitimately carry their
    # own EKS service-principal trust and never the OIDC one. What counts as
    # a workload identity is decided by the trust, not by a list of names.
    # Listing the four admits a FIFTH role, trusted by StringLike on every
    # service account in the namespace, which such a loop skips because
    # nobody listed it. _identity_roles() above names that mistake. A role is
    # a workload identity if it is declared in the identity module, or if its
    # trust reaches the cluster's OIDC provider from anywhere else in the
    # stack. The cluster, node and flow-log roles are AWS service roles:
    # their trust is an inline service-principal document that names no
    # service account at all, and they are not what this sentence is about.
    seen = 0
    for rel in _terraform_tf():
        for name, block in _hcl_blocks(
                _tf(rel), "resource", "aws_iam_role"):
            in_identity_module = "modules/identity/" in rel
            # NOT `"assume" in block`: every role's attribute is called
            # assume_role_policy, so that would match the service roles too.
            reaches_oidc = ("oidc_provider" in block
                            or "Federated" in block)
            if not (in_identity_module or reaches_oidc):
                continue
            seen += 1
            ref = re.search(r"(?<!\w)assume_role_policy\s*=\s*(.+)", block)
            if ref is None or not re.fullmatch(
                    r'data\.aws_iam_policy_document\.assume\["[a-z_]+"\]\.json',
                    ref.group(1).strip()):
                return False
    return seen > 0


def the_root_module_passes_the_toggles_it_does_not_decide():
    """The safe defaults live in variables.tf, so the root must not override.

    Every predicate in this file that reads a toggle reads its DEFAULT. A
    literal in the root module call leaves that default untouched and every
    claim about it true, while the stack that gets built has the toggle on.
    Each is read whole, in its own module call: `var.x || true` begins with
    the variable and is not it.
    """
    body = _tf("terraform/main.tf")
    calls = dict(_hcl_blocks(body, "module"))
    if not (_whole(calls.get("identity", ""), "create_overpermissive_role",
                   "var.create_overpermissive_role")
            and _whole(calls.get("cluster", ""), "public_access_cidrs",
                       "var.public_access_cidrs")):
        return False
    for name in ("create_overpermissive_role", "public_access_cidrs"):
        # `(?<!\w)` for the same reason as every other attribute pattern here:
        # without it `bucket\s*=` matches inside `log_bucket =`. This one is
        # built by `%` formatting, so a scan of literal patterns does not see
        # it; the anchor is written out here.
        if not re.search(r"(?<!\w)%s\s*=\s*var\.%s\b" % (name, name), body):
            return False
    return True


# The entrypoint's steps, in order, one to a step group.
PIPELINE = ("train", "evaluate", "register", "approve", "promote")

# The fields a step of the pipeline may carry. Any other field (a
# condition, continueOn, a loop over a possibly empty list, hooks,
# arguments, a templateRef) changes whether or how the step runs.
STEP_FIELDS = {"name", "template"}

# The fields the Workflow's spec may carry. Any other field (an exit
# handler, hooks, arguments, a workflowTemplateRef, an artifact repository,
# volumes, a pod rewrite) adds a step, a source of code or a pod nobody
# judged.
WORKFLOW_SPEC_FIELDS = {"serviceAccountName", "automountServiceAccountToken",
                        "executor", "entrypoint",
                        "securityContext", "templates", "activeDeadlineSeconds"}

# Every template the Workflow holds, and exactly the fields each carries. Any
# other field (memoize, inputs or outputs artifacts, steps or a dag outside
# the entrypoint, initContainers, sidecars, hooks, an exit handler) changes
# whether a template runs, what it runs or what runs beside it.
TEMPLATE_FIELDS = {
    "pipeline": {"name", "steps"},
    "train": {"name", "metadata", "container"},
    "evaluate": {"name", "metadata", "container"},
    "register": {"name", "metadata", "container"},
    "approve": {"name", "suspend"},
    "promote": {"name", "serviceAccountName", "container"},
}

# Fields any template may also carry: a retry reruns the same template, and
# a deadline can only stop it.
TEMPLATE_OPTIONS = {"retryStrategy", "activeDeadlineSeconds"}


def the_promote_step_runs_as_release_and_approval_suspends():
    """Who promotes, and that approval is a pause rather than a flag.

    The promote template runs as release, the approve template is a suspend,
    and the entrypoint's steps call register, then approve, then promote: a
    template nothing invokes is dead YAML, and a pipeline whose sequence
    skips approve promotes with no approval at all.

    The sequence is named whole: the entrypoint's step groups are exactly
    PIPELINE, one step to a group. Argo runs the steps of one group in
    parallel, so a promote beside approve would run while approve waits, and
    a step added anywhere is a step nobody judged. No step carries `when`,
    `continueOn` or a loop: each carries a name and a template and nothing
    else.

    The fields are named, not screened. The spec carries only the fields
    named in WORKFLOW_SPEC_FIELDS, and every template is one named in
    the table TEMPLATE_FIELDS, carrying exactly its fields there plus any of
    those in TEMPLATE_OPTIONS. A template whose name is not a string raises ValueError: which template it
    is cannot be told. So the entrypoint is the only template with steps,
    approve is a suspend plus at most TEMPLATE_OPTIONS, no memoize, which
    Argo reads before the suspend, and no exit handler, hook, artifact, init
    container, sidecar or template fetched from outside the Workflow exists
    to run promote or to run beside it.
    """
    spec = _at(_workflow(), "spec")
    if not isinstance(spec, dict) or not set(spec) <= WORKFLOW_SPEC_FIELDS:
        return False
    templates = _at(spec, "templates")
    if not isinstance(templates, list):
        return False
    named = {}
    for t in templates:
        if not isinstance(t, dict):
            return False
        if not isinstance(t.get("name"), str):
            raise ValueError("k8s/pipeline-workflow.yaml holds a template "
                             "whose name is not a string")
        if t["name"] in named:
            return False
        named[t["name"]] = t
    for name, t in named.items():
        fields = TEMPLATE_FIELDS.get(name)
        if fields is None or not fields <= set(t) <= fields | TEMPLATE_OPTIONS:
            return False
    if _at(named.get("promote"), "serviceAccountName") != "release":
        return False
    if _at(named.get("approve"), "suspend") != {}:
        return False
    steps = _at(named.get(_at(spec, "entrypoint")), "steps")
    if not isinstance(steps, list) or not all(
            isinstance(group, list)
            and all(isinstance(step, dict) for step in group)
            for group in steps):
        return False
    if [[step.get("template") for step in group] for group in steps] \
            != [[name] for name in PIPELINE]:
        return False
    return all(set(step) <= STEP_FIELDS for group in steps for step in group)


def only_the_promote_step_runs_as_release():
    """Each workload runs as the identity its role was written for.

    The release identity appears exactly once, on the promote template; the
    fleet runs as robot; the pipeline's default identity is trainer. A role's
    policy says nothing about which pods assume it, so this is the half of
    the separation that lives in the manifests.

    Every account named is a ServiceAccount declared in k8s/, written as a
    plain name: an Argo parameter there is substituted before the pod starts.
    """
    uses = [(rel, m[k]) for rel, doc in _k8s_documents()
            for m, keys, up in _walk_keyed(doc) if not _opaque(keys, up)
            for k in ("serviceAccountName", "serviceAccount") if k in m]
    # A name, not an expression: Argo substitutes `{{...}}` before the pod
    # starts, so a parameter can name release while the text names nothing.
    declared = {_at(d, "metadata", "name") for _, d in _k8s_documents()
                if d["kind"] == "ServiceAccount"}
    if any(not isinstance(v, str) or v not in declared for _, v in uses):
        return False
    if [u for u in uses if u[1] == "release"] != [
            ("k8s/pipeline-workflow.yaml", "release")]:
        return False
    spec = _at(_workflow(), "spec")
    promote = [t for t in (_at(spec, "templates") or [])
               if _at(t, "name") == "promote"]
    if [_at(t, "serviceAccountName") for t in promote] != ["release"]:
        return False
    if [n for rel, n in uses if rel == "k8s/fleet.yaml"] != ["robot"]:
        return False
    return _at(spec, "serviceAccountName") == "trainer"


def every_service_account_carries_its_role_binding():
    """One role-arn annotation on every ServiceAccount, or the account has
    no AWS identity.

    Every manifest, not the one named for them: a ServiceAccount declared in
    another file would carry no binding. Per document, because a count is not
    a binding: the annotation has to be on the ServiceAccount itself, which
    is the only place Kubernetes reads it from, and its value has to be a
    non-empty string. A key with no value is a null to YAML, and the account
    then has no role at all.

    The annotation is the only binding because the stack declares no other:
    an EKS Pod Identity association, served by the pod-identity agent addon,
    hands a role to a service account with no annotation at all. So no
    `pod_identity_association` appears anywhere, as a resource or as an
    add-on's block, and every add-on is named by the literal "vpc-cni": a
    name read from a variable, a local or an interpolation could be the
    agent's.
    """
    for rel in _terraform_tf():
        tf = _tf(rel)
        if re.search(r'pod_identity_association(?![A-Za-z0-9_])', tf):
            return False
        for name in re.findall(r'(?<![A-Za-z0-9_])addon_name\s*=\s*(.*)', tf):
            if name.strip() != '"vpc-cni"':
                return False
    seen = 0
    for _rel, doc in _k8s_documents():
        if doc.get("kind") != "ServiceAccount":
            continue
        seen += 1
        arn = _at(doc, "metadata", "annotations", "eks.amazonaws.com/role-arn")
        if not isinstance(arn, str) or not arn.strip():
            return False
    return seen > 0


def every_pin_carries_its_version_in_a_comment():
    """SECURITY.md promises the digest AND the comment, and both are held.

    "each with its version in a comment beside it" is half the pinning claim
    and the half a READER uses: a digest says which artifact runs and tells a
    human nothing about what it is, so the comment is how anybody decides
    whether `v7.0.1` is the version they meant to be running. Both halves are
    enforced; stripping every version comment would otherwise leave the
    document promising something the tree does not do.
    """
    # every Workflow and every shell script, not `ci.yml` and two names.
    # The sentence this is held to says "every GitHub Action in
    # `.github/workflows/`" and "every scanner image in `scripts/`". Bound to
    # one filename and two script names, it would enforce "the files we happen
    # to know about": a second workflow pinned to a SHA with no version
    # comment, or a new `scripts/extra_scan.sh` running an unpinned image,
    # would pass every claim.
    # Each `uses` value is read as YAML, and every line carrying it must have
    # a comment naming a version after it, not just any text.
    ok = False
    for rel in _workflow_files():
        lines = _text(rel).split("\n")
        for ref in _workflow_uses(rel):
            if not re.search(r"@[0-9a-f]{40}$", ref):
                continue
            ok = True
            beside = [line.split(ref, 1)[1] for line in lines if ref in line]
            if not beside or not all(_VERSION_COMMENT.search(rest)
                                     for rest in beside):
                return False
    for rel in _paths("scripts/*.sh"):
        for line in _shell_code_lines(_text(rel), keep_trailing_comments=True):
            # An image reference that is not pinned at all. The comment check
            # below only sees lines that already carry a digest, so a script
            # naming `aquasec/trivy:latest` is not a pin missing a comment. It
            # is not a pin at all, and it matches nothing. Every scanner image
            # here is `<registry-path>@sha256:<64>`; an assignment holding a
            # `/` and a `:` and no digest is a mutable tag.
            ref = re.match(r'\s*[A-Z_]+="([^"]*/[^"]*:[^"]*)"', line)
            if ref and "@sha256:" not in ref.group(1):
                return False
            m = re.match(r'\s*[A-Z_]+="[^"]*@sha256:[0-9a-f]{64}"(.*)$', line)
            if not m:
                continue
            ok = True
            if not _VERSION_COMMENT.search(m.group(1)):
                return False
    return ok


def the_cluster_still_declares_the_log_types_aws_0017_accepts():
    """The accepted trivy finding's REASONING, not just the finding.

    SECURITY.md accepts AWS-0017 by arguing that the only log group this stack
    DECLARES is VPC flow logs, and that an applied cluster would create a
    second one Terraform does not own, because `enabled_cluster_log_types`
    sends control-plane logs to a group the EKS service creates. An invariant
    already holds the first half. The second half is a property of this line:
    empty that list and the paragraph explaining why the finding is accepted
    describes a cluster this stack no longer asks for, while the finding stays
    accepted on reasoning that no longer applies.
    """
    block = _block(_without_hcl_comments(_text("terraform/modules/cluster/main.tf")),
                   'resource "aws_eks_cluster"')
    m = re.search(r"(?<!\w)enabled_cluster_log_types\s*=\s*\[([^\]]*)\]", block)
    if not m:
        return False
    # The audit and API logs are the ones a bypassed promotion is
    # reconstructed from.
    return {'"api"', '"audit"'} <= {t.strip() for t in m.group(1).split(",")}


def every_provider_used_is_declared_and_pinned():
    """Used, declared, and locked: the three must name the same set.

    A provider that is used but not declared is resolved anyway. terraform
    reads `data "tls_certificate"` and fetches hashicorp/tls whether or not
    `required_providers` mentions it, so its version is whatever the registry
    offers on the day and the lock records it with no `constraints` line, the
    only visible difference between a pinned dependency and an accidental one.
    That is what `.terraform.lock.hcl` exists to remove, and a lock nobody
    compares against the configuration removes nothing.

    The prefixes are the evidence. `resource "aws_s3_bucket"` and
    `data "tls_certificate"` name their provider in the text before the
    first `_`, which is how terraform itself resolves them,
    so the set of prefixes across terraform/ is the set of providers in use.
    """
    # Through _paths and _text, never rglob + read_text. The harness falsifies
    # by editing an in-memory copy, so a predicate that walks the disk itself
    # cannot be falsified: it reads the unmutated file and reports success.
    used = set()
    for rel in _paths("*.tf"):
        if not rel.startswith("terraform/"):
            continue
        text = _without_hcl_comments(_text(rel))
        for _kind, name in re.findall(r'^\s*(resource|data)\s+"([a-z0-9]+)_',
                                      text, re.M):
            used.add(name)
    if not used:
        return False
    versions = _without_hcl_comments(_text("terraform/versions.tf"))
    block = _block(versions, "required_providers")
    declared = set(re.findall(r'^\s{4}([a-z0-9]+)\s*=\s*\{', block, re.M))
    if used != declared:
        return False
    # Every declared provider carries a constraint. A `source` with no
    # `version` is a declaration that pins nothing.
    for name in declared:
        # Brace-matched, not bounded by the next column-0 brace. `_block`
        # would end this entry at the `}` that closes `terraform {`, so
        # `aws`'s "entry" would contain the `tls` block too and aws could lose
        # its `version` line entirely while tls's satisfied the search. The
        # constraint read would then be the OTHER provider's.
        entries = _inner_blocks(block, name)
        if len(entries) != 1:
            return False
        if not re.search(r'(?<!\w)version\s*=\s*"', entries[0]):
            return False
    lock = _without_hcl_comments(_text("terraform/.terraform.lock.hcl"))
    locked = set(re.findall(r'provider "registry\.terraform\.io/[^/]+/([a-z0-9]+)"',
                            lock))
    if locked != declared:
        return False
    # The version the lock pins must satisfy the constraint that declares it,
    # and carry hashes. Matching the NAMES is what "pins exactly the declared
    # set" means, and it is a weaker property than the sentence this claim is
    # held to: the document says the lock "records the exact version and
    # hashes resolved for each", and a recorded version that the constraint
    # forbids, inconsistent with the hash list beside it, is a version the
    # configuration would never resolve, so it is not that.
    for name in sorted(declared):
        # The source, not just the local name. Matching on the short name
        # alone would let `source = "evil/aws"` in versions.tf leave the lock's
        # hashicorp/aws entry corresponding to nothing declared. The namespace
        # is read from the source rather than hardcoded, so a legitimately
        # non-hashicorp provider is not misreported as unreadable.
        src = re.search(r'(?<!\w)source\s*=\s*"([^"]+)"',
                        _block(block, "%s = {" % name))
        if src is None or not re.fullmatch(r"[a-z0-9-]+/%s" % re.escape(name),
                                           src.group(1)):
            return False
        entry = _block(lock, 'provider "registry.terraform.io/%s"' % src.group(1))
        got = re.search(r'(?<!\w)version\s*=\s*"([^"]+)"', entry)
        if got is None or not re.search(r'"h1:[^"]+"', entry):
            return False
        want = re.search(r'(?<!\w)version\s*=\s*"([^"]+)"',
                         _block(block, "%s = {" % name))
        if want is None or not _version_satisfies(got.group(1), want.group(1)):
            return False
        # The constraint the lock records beside the version is the declared
        # one: an entry with none, or with another, was resolved for a
        # configuration other than this one.
        recorded = re.findall(r'(?<!\w)constraints\s*=\s*"([^"]+)"', entry)
        if recorded != [want.group(1)]:
            return False
    return True


def the_terraform_core_version_floor_is_the_one_published():
    """The `required_version` floor is read, and it matches the published
    one.

    Every other pin in this stack, providers, actions, scanner images, has an
    invariant or a falsifier behind it, and so does the core-version floor:
    loosening it to `>= 0.0.1` would otherwise pass. A floor that no check
    reads is not a floor.

    The value is published rather than merely required to EXIST, because
    "there is a lower bound" is satisfied by any bound at all, including one
    that excludes nothing.
    """
    got = re.search(r'(?<!\w)required_version\s*=\s*"([^"]+)"',
                    _without_hcl_comments(_text("terraform/versions.tf")))
    return got is not None and got.group(1).strip() == ">= 1.5.0"


def _version_satisfies(version, constraint):
    """Does `version` satisfy a `~>` or `>=` terraform constraint?

    Only the two operators this configuration uses are implemented, and an
    operator that is not one of them returns False. A constraint this cannot
    read is a constraint it must not accept without a word.

    `~> 5.60` is the pessimistic operator: it allows the last named component
    to grow and the one before it to stay, so >= 5.60 and < 6.0. Comparison is
    componentwise on integers, because "5.100.0" is ABOVE "5.60.0" and string
    order says the opposite.
    """
    def parts(v):
        return [int(x) for x in re.findall(r"\d+", v)]

    con = constraint.strip()
    # A constraint with more than one term is not read here, and is refused.
    # `parts(">= 5.60, < 5.70")` would return [5,60,5,70] and compare as one
    # version, so `5.100.0` would satisfy a constraint that forbids it. A
    # constraint this cannot read must not be silently accepted, that is the
    # same rule as the `return False` at the end.
    if "," in con:
        return False
    got = parts(version)
    # A pre-release is not the release. `5.100.0-beta1` compares equal to
    # `5.100.0` componentwise, and terraform matches a pre-release only
    # against an exact constraint.
    if re.search(r"\d-[0-9A-Za-z.]+", version):
        return False
    if con.startswith("~>"):
        want = parts(con[2:])
        if not want:
            return False
        # `~> 5` means >= 5, < 6: the pessimistic operator allows the last
        # named component to grow. With one component there is no prefix to
        # hold fixed, and treating the empty prefix as a match would let 6.0.0
        # satisfy `~> 5`.
        if len(want) == 1:
            return got[:1] == want
        if got[:len(want) - 1] != want[:len(want) - 1]:
            return False
        return got[len(want) - 1:len(want)] >= want[len(want) - 1:]
    if con.startswith(">="):
        return got >= parts(con[2:])
    return False


def the_overpermissive_role_is_scoped_to_the_two_tables():
    """SECURITY.md names WHAT the deliberately loose role can reach.

    The document says it "can create a role with broad write access to the
    registry and audit tables". That is a scope claim, and stating the scope is
    why naming the role beats leaving it to be discovered. The default is not
    the scope: invariant 2 holds that `create_overpermissive_role` is off,
    which says nothing about what the role reaches when somebody turns it on.
    Widening `loose` to `resources = ["*"]`, or adding `s3:*` beside the
    DynamoDB action, leaves every other invariant and the whole suite green, so
    without this predicate the sentence bounding the blast radius of the one
    overpermissive role this stack ships is unbounded.

    Two dimensions, because a whitelist on one of them is not enough (see
    the_release_identity_cannot_write_artifacts): the service must stay
    DynamoDB, and the resources must stay the two table ARNs and never a
    wildcard. `dynamodb:*` on those two tables is broad and is meant to
    be; `dynamodb:*` on `*` is a different claim, and so is `s3:*` on
    anything.
    """
    body = _tf("terraform/modules/identity/main.tf")
    statements = _policy_statements(body, '%s "loose"' % DOC)
    tables = [s for s in statements if not _is_table_key_decrypt(s)]
    if len(tables) != 1:
        return False
    block = tables[0]
    allowed = _actions_in(block)
    if not allowed or any(not a.startswith("dynamodb:") for a in allowed):
        return False
    # `(?<!\w)` for the same reason as in _policy_actions: `not_resources =
    # [the two tables]` is dynamodb:* on every table EXCEPT them, and would
    # match here as the scope.
    names = _resources_in(block)
    # A wildcard is not a table. `"*"` and `"arn:aws:dynamodb:*:*:table/*"`
    # both read as "the tables" to a careless eye and neither is the two this
    # module was handed.
    if any('"' in n and "*" in n for n in names):
        return False
    return sorted(names) == ["var.audit_table_arn", "var.registry_table_arn"]


def the_security_scan_tolerates_only_a_findings_exit():
    """`|| true` would swallow a scanner that never started, and pins."""
    raw = _text("scripts/security_scan.sh")
    # Comments are stripped first. The script explains in prose why a blanket
    # `|| true` would be wrong, so a check reading the whole file finds the
    # string it is looking for inside the sentence warning against it.
    body = "\n".join(_shell_code_lines(raw))
    # Without this a failing scanner does not stop the run at all, and every
    # question below about which failures are tolerated becomes moot.
    if not re.search(r"^set -euo pipefail$", body, re.M):
        return False
    # Nothing turns it back off. `set +e` six lines later swallows a
    # scanner that never started without ever writing `|| true`, which is the
    # outcome the paragraph argues against reached by another spelling.
    if _ERREXIT_OFF.search(body):
        return False
    # A whitelist. The claim is that ONE failure is tolerated, so one
    # suppression is what the script may contain; naming the forbidden
    # spellings instead would pass anything nobody thought to name.
    tolerated = [t.strip() for t in re.findall(r"\|\|\s*(.+)$", body, re.M)]
    if tolerated != ["[ $? -eq 1 ]"]:
        return False
    images = re.findall(r'^(?:TRIVY|GITLEAKS|BANDIT)="([^"]+)"', raw, re.M)
    return len(images) == 3 and all("@sha256:" in i for i in images)


# The Workflow is pinned by content, not parsed. A line-oriented regex parser
# reading `^\s*run:` and `^\s*if:` would not see YAML as YAML: `"run":` in
# quotes is the same key to a real parser and invisible to that regex, `if :`
# with a space before the colon is the same key too, and `defaults: {run:
# {shell: ...}}` in flow style changes the shell every step uses without ever
# writing `run:` at the start of a line. Each of those can hide a step that
# GitHub would run, including one carrying `terraform apply` with AWS secrets
# in `env:`. Parsing the steps would still leave the question of which
# commands are safe to a list somebody keeps; a pin leaves nothing to judge.
#
# The claim is not "the steps parse to the right commands" but "this file is
# the file the claim was written against". Any edit at all, a quoted key, a
# spaced colon, a new job, a reordered step, one changed flag, moves the
# digest. A deliberate change to CI is a change of intent: re-take the digest
# in the same commit that rewrites the sentence it defends.
EXPECTED_CI_SHA256 = "eeb130529236daffedf57f72f426a6a5eae229e260aa3899067fda4ad959e629"


def the_ci_workflow_is_the_file_this_claim_was_written_against():
    """The workflow that runs the gates, pinned whole, and the only file in
    .github/workflows/, since GitHub runs every file there.

    Anything that makes a step not run, run something else, or run something
    extra changes these bytes. That is the only property a check without a
    YAML parser can honestly enforce, and it is stronger than a parse would
    be.
    """
    if _workflow_files() != [".github/workflows/ci.yml"]:
        return False
    body = _text(".github/workflows/ci.yml").encode()
    return hashlib.sha256(body).hexdigest() == EXPECTED_CI_SHA256


def the_ci_scanner_floor_is_the_one_the_comment_names():
    """The trivy step must still refuse what the prose says it refuses.

    Silencing the step is one route and lowering it is the other: dropping
    MEDIUM, or turning `--exit-code 1` into 0, leaves a step that runs, prints
    and passes. Both are one-token edits, and neither changes a step name.
    """
    body = _text(".github/workflows/ci.yml")
    return ("--exit-code 1" in body
            and "--severity CRITICAL,HIGH,MEDIUM" in body)


EXPECTED_TF_DOCKER_LINE = (
    # Pinned whole and deliberately. A credential reaches a container by bind
    # mount as readily as by `-e`, so listing forbidden flags pins nothing;
    # the whole invocation is the constant, and changing it is a change of
    # intent that must rewrite this and the sentence it defends together.
    # `--user` and the TF_DATA_DIR mount keep the container from writing
    # root-owned provider binaries into the caller's working tree; neither
    # adds a path for a credential to arrive by.
    'run() {\n'
    '  docker run --rm --user "$(id -u):$(id -g)" \\\n'
    '    -e TF_DATA_DIR=/tfdata \\\n'
    '    -v "$TFDATA:/tfdata" \\\n'
    '    -v "$HERE/terraform:/tf" -w /tf "$IMAGE" "$@"\n'
    '}')


def the_terraform_check_runs_only_fmt_init_and_validate():
    """`tf_check.sh` runs only fmt, init and validate, through one invocation.

    SECURITY.md's Credentials section is the claim a reader is most entitled
    to trust, and this script is the only file it names that runs docker. A
    `terraform plan` appended here, forwarding the credentials held as
    variables (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN)
    into the container, would make "Nothing in this repository reads a
    credential" false while every other gate stays green, because no other
    gate reads this file.

    A whitelist of subcommands and a whitelist of the invocation itself, for
    the reason `the_security_scan_tolerates_only_a_findings_exit` gives one
    screen up: naming `plan`, `apply` and `destroy` as forbidden passes
    whatever nobody thought to name. Exactly fmt, init and validate may run,
    through exactly one docker invocation, and that invocation must be
    character-for-character the expected one.

    BANNING `-e`, `--env` AND `--env-file` IS NOT ENOUGH, and neither is
    listing other flags. A credential reaches a container by
    BIND MOUNT just as well: adding `-v "$HOME/.aws:/root/.aws:ro"` to the
    existing invocation passes no environment, keeps the docker-run count at
    one and leaves the subcommand list untouched, while terraform inside the
    container finds real credentials. --network, --user, --privileged and
    --mount are all further spellings nobody would have listed. So the line
    is pinned whole, and a deliberate change to it is a change of intent that
    rewrites this constant and the sentence it defends together.
    """
    raw = _text("scripts/tf_check.sh")
    body = "\n".join(_shell_code_lines(raw))
    if not re.search(r"^set -euo pipefail$", body, re.M):
        return False
    if _ERREXIT_OFF.search(body):
        return False
    # Nothing is tolerated here at all: unlike the scanner, none of these
    # three commands has a meaningful non-zero exit to swallow.
    if re.findall(r"\|\|", body):
        return False
    if len(re.findall(r"docker\s+run", body)) != 1:
        return False
    if "\n".join(_shell_code_lines(EXPECTED_TF_DOCKER_LINE)) not in body:
        return False
    return sorted(set(re.findall(r"^\s*run\s+(\S+)", body, re.M))) == [
        "fmt", "init", "validate"]


EXPECTED_GITIGNORE_PATTERNS = (
    '.venv/',
    '__pycache__/',
    '*.pyc',
    '*.pyo',
    '.pytest_cache/',
    '.DS_Store',
    'terraform/.terraform/',
    '*.tfstate',
    '*.tfstate.*',
    '*.tfplan',
    # The glob is deliberate and this is where it argues its case, because the
    # list above is a whitelist and the predicate below refuses anything it
    # does not name. `run_all.py --check` takes a numbered rebuild directory
    # per run, so concurrent runs do not share one and the pattern has to
    # cover them all.
    '.results_rebuild*/',
)


def only_what_a_clone_can_rebuild_is_ignored():
    """The ignore list is a whitelist, because its own comment says so.

    The comment above it names five directories as deliberately tracked and
    says an edit dropping any of them "has to argue with this comment first".
    Nothing else reads the file, so this is where the argument happens.
    Ignoring `k8s/` or `terraform/modules/` makes that comment false and also
    means `git add -A` never stages a manifest or a module written afterwards,
    so a checker reading the filesystem and a reader of the pushed tree
    disagree about what the stack contains.
    """
    lines = [l.strip() for l in _text(".gitignore").split("\n")
             if l.strip() and not l.startswith("#")]
    if tuple(lines) != EXPECTED_GITIGNORE_PATTERNS:
        return False
    # No other .gitignore may decide what ships. Git honors a nested one
    # in every directory, so `k8s/.gitignore` holding `*.yaml` excludes
    # non-rebuildable manifests and hides a new one from `git add -A` while
    # this file, and the check above, stay exactly as they were.
    #
    # A nested file is allowed only where it cannot affect shipped content:
    # inside a directory this file already ignores, which is where tools like
    # pytest write their own. That is decided by reading the patterns above
    # rather than by naming the tools, so a new tool's cache needs no edit
    # here. `.git` is git's own directory and is never shipped.
    ignored_dirs = {l.rstrip("/") for l in lines if l.endswith("/")} | {".git"}
    for rel in _paths(".gitignore"):
        if rel == ".gitignore":
            continue
        if not (set(pathlib.PurePosixPath(rel).parts[:-1]) & ignored_dirs):
            return False
    return True


# Pinned by content for the same reason as the workflow. Checking that the
# file starts with "MIT License" and contains two familiar phrases would pass
# a license that opens "MIT License is NOT granted for this software",
# reserves all rights, forbids commercial use and terminates on benchmarking,
# with every marker present and every permission withdrawn. Markers are not
# meaning.
EXPECTED_LICENSE_SHA256 = "2e604761404631557f027c3f2f33fb5c46c404fbb1ff099d01c8e13ebee177c5"


def the_license_is_the_one_the_readme_names():
    """README says MIT, and this is the MIT text it means."""
    return (hashlib.sha256(_text("LICENSE").encode()).hexdigest()
            == EXPECTED_LICENSE_SHA256)


def every_github_action_is_pinned_to_a_commit_sha():
    """Every `uses:` in EVERY workflow names a 40-character commit SHA.

    SECURITY.md argues that a tag is a pointer its owner can move, and the
    workflow runs with a token.

    It reads every file under .github/workflows/, and the name is why. GitHub
    runs all of them, so a check bound to one filename says nothing about the
    rest: a second workflow whose action is pinned to a movable tag is a
    permission this repository grants and does not read. The falsifier below
    creates such a workflow and leaves the existing one alone, because a
    substitution can only break a claim about what a file SAYS and this is a
    claim about every file that EXISTS.

    Through _paths, never rglob: the harness falsifies in memory, so a
    predicate that walks the disk itself cannot be reached by a creation
    falsifier.
    """
    uses = []
    for rel in _workflow_files():
        uses += _workflow_uses(rel)
    return bool(uses) and all(
        re.search(r"@[0-9a-f]{40}$", u) is not None for u in uses)


# Both attributes name the same bucket. `aws_s3_bucket.x.id` and
# `aws_s3_bucket.x.bucket` are both that bucket's name, and a checker that
# accepts only one of them reports "the tree no longer does it" about a tree
# that still does. That false sentence is the failure mode this file is least
# able to afford, because it is the one that gets a check switched off.
_BUCKET_REF = re.compile(
    r"(?<!\w)bucket\s*=\s*aws_s3_bucket\.([A-Za-z0-9_]+)\.(?:id|bucket)\b")


def _configures_bucket(chunk, name):
    """The block's `bucket =` names THIS bucket, and not some other one.

    A block located by its RESOURCE NAME says nothing about what it is
    attached to. `resource "aws_s3_bucket_versioning" "artifacts"` whose
    `bucket =` points somewhere else leaves the artifacts bucket unversioned
    while the resource is still called artifacts. Terraform reads the
    attribute, and the name after the type is a label a reader supplies.
    Both bucket claims below are therefore about which bucket a block
    configures, and not only about a block.
    """
    m = _BUCKET_REF.search(chunk)
    return m is not None and m.group(1) == name


def _the_bucket_sets_only_its_name():
    """The one artifacts aws_s3_bucket holds `bucket` and `force_destroy`
    and nothing else, so no inline versioning, encryption, policy, ACL,
    lifecycle or logging block competes with the separate resources the
    predicates below read."""
    chunks = [c for n, c in _hcl_blocks(_tf("terraform/modules/storage/main.tf"),
                                        "resource", "aws_s3_bucket")
              if n == "artifacts"]
    if len(chunks) != 1:
        return False
    names = [line.split("=")[0].strip() for line in chunks[0].split("\n")
             if line.strip()]
    return sorted(names) == ["bucket", "force_destroy"]


def the_artifacts_bucket_is_versioned():
    """Versioning is what makes a rollback possible at all.

    Comments are blanked before anything is matched. Every HCL test below is
    a regex over text, and commented-out configuration is still text: a block
    disabled by prefixing its lines with `#` goes on matching every pattern
    that describes it while terraform reads none of it.
    """
    chunk = _block(_without_hcl_comments(
                       _tf("terraform/modules/storage/main.tf")),
                   'resource "aws_s3_bucket_versioning" "artifacts"')
    return (_the_bucket_sets_only_its_name()
            and _configures_bucket(chunk, "artifacts")
            and _whole(chunk, "status", '"Enabled"'))


def the_bucket_uses_a_customer_managed_key():
    """Comments blanked first, for the reason on the predicate above."""
    chunk = _block(
        _without_hcl_comments(_text("terraform/modules/storage/main.tf")),
        'resource "aws_s3_bucket_server_side_encryption_configuration"')
    return (_the_bucket_sets_only_its_name()
            and _configures_bucket(chunk, "artifacts")
            and _whole(chunk, "kms_master_key_id", "aws_kms_key.this.arn")
            and _whole(chunk, "sse_algorithm", '"aws:kms"'))


def _inner_blocks(body, keyword):
    r"""Every `<keyword> { ... }` in `body`, BRACE-MATCHED and not regexed.

    `keyword \{(.*?)\}` stops at the first inner brace, so a block holding
    anything nested reads as empty, and an empty string satisfies every test
    for what a block must NOT contain. Counting braces is the grammar; layout
    is not.
    """
    out = []
    masked = _string_braces_masked(body)
    # The forms `NAME {` and `NAME = {` are the same block. HCL writes a
    # nested block without the equals and a map-valued attribute with it, and
    # a policy's `Principal = { AWS = ... }` is the second, so a matcher that
    # knew only the first would read no Principal and report a bucket policy
    # clean. `(?<!\w)` AND NOT `\b`: a word boundary does not fall between
    # `_` and a letter, so `\bprincipals` would match inside
    # `not_principals`.
    for m in re.finditer(r"(?<!\w)%s\s*=?\s*\{" % re.escape(keyword), masked):
        i, depth = m.end(), 1
        while i < len(masked) and depth:
            if masked[i] == "{":
                depth += 1
            elif masked[i] == "}":
                depth -= 1
            i += 1
        out.append(body[m.end():i - 1])
    return out


def every_dynamodb_table_uses_a_customer_managed_key():
    """Every table in the stack, wherever in terraform/ it is declared.

    The encryption is checked PER TABLE rather than by counting blocks against
    tables across one file. A count balances: a table with two encryption
    blocks and a table with none sum to the right total, and each table is
    what the claim is about.

    It reads every .tf, and the name is why. Terraform accepts a table in any
    file, so a check bound to one module says nothing about a table declared
    beside it, and an unencrypted table in another module is data this stack
    holds and nothing reads. The falsifier below creates one, because a
    substitution can only break a claim about what a file SAYS.

    A customer managed key means an `aws_kms_key` resource in this stack, so
    that is what the reference must name: `kms_key_arn` left off entirely
    falls back to the AWS-owned key, which is the state the claim denies.
    """
    tables = 0
    for rel in _terraform_tf():
        # Comments blanked before the blocks are cut. `_inner_blocks` counts
        # braces and does not know what a comment is, so a
        # `server_side_encryption` block whose lines were prefixed with `#`
        # would come back as a live block whose `enabled = true` and
        # `kms_key_arn` still match, leaving a table on the AWS-owned key
        # with this claim reading true.
        for _name, block in _hcl_blocks(_without_hcl_comments(_text(rel)),
                                        "resource", "aws_dynamodb_table"):
            tables += 1
            sse = _inner_blocks(block, "server_side_encryption")
            # Exactly one. Two blocks is not a richer answer than one; it is
            # a table whose encryption depends on which one terraform reads.
            if len(sse) != 1:
                return False
            if not _whole(sse[0], "enabled", "true"):
                return False
            keys = re.findall(r"(?m)^[ \t]*kms_key_arn[ \t]*=[ \t]*(.*?)[ \t]*$", sse[0])
            if len(keys) != 1 or not re.fullmatch(r"aws_kms_key\.[A-Za-z0-9_]+\.arn", keys[0]):
                return False
            # A replica is a copy of the table in another region, encrypted
            # by a key this block does not name.
            if _inner_blocks(block, "replica"):
                return False
    return tables > 0


def kubernetes_secrets_use_a_customer_managed_key():
    """The key is the stack's own AND the thing it encrypts is secrets: the
    root hands the cluster the storage module's key, and the one
    encryption_config uses that variable for secrets alone, each read whole.

    Naming the key proves the block exists. Scoping `resources` to anything
    else leaves the key referenced and encrypting nothing, with secrets back
    on the platform default, which is the state SECURITY.md lists as fixed.
    """
    eks = _hcl_blocks(_tf("terraform/modules/cluster/main.tf"), "resource", "aws_eks_cluster")
    enc = _inner_blocks(eks[0][1], "encryption_config") if len(eks) == 1 else []
    calls = dict(_hcl_blocks(_tf("terraform/main.tf"), "module"))
    return (len(enc) == 1
            and _whole(enc[0], "key_arn", "var.kms_key_arn")
            and _whole(enc[0], "resources", '["secrets"]')
            and _whole(calls.get("cluster", ""), "kms_key_arn", "module.storage.kms_key_arn"))


def public_subnets_do_not_auto_assign_public_ips():
    """No subnet ANYWHERE in the stack auto-assigns a public IP: every
    assignment of the flag is the literal false.

    It reads every .tf IN THE STACK, not the network module alone. A subnet
    declared in the root module turns the setting back on while the network
    module is untouched, and the sentence in SECURITY.md calling that
    finding fixed would go false with nothing to see in the file a narrower
    check would read.
    """
    for rel in _terraform_tf():
        values = re.findall(r"(?m)(?<!\w)map_public_ip_on_launch[ \t]*=[ \t]*(.*?)[ \t]*$",
                            _tf(rel))
        if any(v != "false" for v in values):
            return False
    return True


# The artifacts bucket's whole lifecycle configuration, whitespace collapsed:
# one enabled rule, an empty filter so it covers every object, and expiry of
# noncurrent versions after the retention variable.
LIFECYCLE = (
    'bucket = aws_s3_bucket.artifacts.id depends_on = '
    '[aws_s3_bucket_versioning.artifacts] rule { id = "expire-noncurrent" '
    'status = "Enabled" filter {} noncurrent_version_expiration { '
    'noncurrent_days = var.artifact_retention_days } '
    'abort_incomplete_multipart_upload { days_after_initiation = 3 } }')


def a_superseded_artifact_version_expires():
    """The one lifecycle configuration in the stack is LIFECYCLE, exactly.

    Read whole, because each part decides what expires: the status, the
    filter (a prefix narrows the rule to objects nothing writes), the
    expiration block and the bucket it is attached to.
    """
    found = [(rel, name, " ".join(block.split()))
             for rel in _terraform_tf()
             for name, block in _hcl_blocks(
                 _tf(rel), "resource", "aws_s3_bucket_lifecycle_configuration")]
    return found == [("terraform/modules/storage/main.tf", "artifacts",
                      LIFECYCLE)]


# The three fields every container's own securityContext must carry, as the
# booleans YAML decodes them to.
HARDENED = {"allowPrivilegeEscalation": False,
            "readOnlyRootFilesystem": True, "runAsNonRoot": True}

# Fields no workload may set: a privileged container or a host namespace
# shared with the node, with any value but an explicit false (Kubernetes'
# decoder reads y and Y as true, which this parser does not); a Linux
# capability added back. A host path is a volume source, and _PERMITTED_VOLUMES
# names none.
_ESCALATION_FLAGS = ("privileged", "hostNetwork", "hostPID", "hostIPC")

# The keys a container sits under: an Argo template's container or script,
# and every list of containers a pod or a template carries.
_CONTAINER_KEYS = ("container", "script")
_CONTAINER_LISTS = ("containers", "initContainers", "ephemeralContainers",
                    "sidecars")

# Fields that change a pod after the manifest is read: Argo applies
# podSpecPatch to every pod it starts and merges templateDefaults into every
# template. Their result is not written in the manifest, so neither can be
# checked here.
_POD_REWRITES = ("podSpecPatch", "templateDefaults")

# The volume sources a workload may use: none reaches the node's filesystem,
# a persistent disk or a credential (a secret or projected volume can carry a
# service-account token). Every volume names exactly one of them.
_PERMITTED_VOLUMES = {"emptyDir", "configMap", "downwardAPI", "image"}


def _opaque(keys, parents):
    """Whether a mapping is data rather than configuration: labels,
    annotations, or a ConfigMap's or Secret's payload, wherever the object
    holding it sits (a list item included). `keys[i]` is the key under which
    `parents[i]` holds the next mapping down."""
    if "labels" in keys or "annotations" in keys:
        return True
    return any(key in ("data", "stringData", "binaryData")
               and parent.get("kind") in ("ConfigMap", "Secret")
               for key, parent in zip(keys, parents))


def every_workload_container_is_hardened():
    """Every manifest is one the checks read, and each container in it is
    hardened (below)."""
    return _manifests_sit_where_the_checks_read() and _every_read_container_is_hardened()


def _every_read_container_is_hardened():
    """Every container carries the block, and the fields carry their values.

    A container is any mapping that sits where Kubernetes or Argo reads one
    (an Argo template's `container` or `script`, an item of `containers`,
    `initContainers`, `ephemeralContainers` or `sidecars`), whether or not
    it names an image, and any other mapping whose `image` is a string. An
    image volume's `image` is a mapping, and is not a container. Anchors and
    aliases are resolved by the parser, so a container hardened through an
    alias is read as the block it aliases.

    A manifest that carries `podSpecPatch` or `templateDefaults` cannot be
    checked: Argo rewrites each pod or template with them after the manifest
    is read.

    Labels, annotations and a ConfigMap's or Secret's data are not
    configuration, wherever the object sits, and none of these checks reads
    them. A capability added is an `add` under `capabilities`.

    No container reads a Secret through its environment: an `env` item's
    valueFrom is a fieldRef, and nothing carries `envFrom`.

    Every pod spec, a mapping holding `containers`, sets
    automountServiceAccountToken to false, and nothing sets it to anything
    else.

    Every volume uses a source in _PERMITTED_VOLUMES, named, not refused by a
    list of the dangerous ones, and nothing claims a persistent volume
    through `volumeClaimTemplates`, so no pod mounts a node path, whatever
    the volume type that would carry it.

    The seccomp profile is checked by VALUE and not by presence, and EVERY
    profile in the file has to be RuntimeDefault. Unconfined is functionally
    no profile at all, so a presence check reads it as hardened, and asking
    whether any one profile is RuntimeDefault passes a file that also carries
    an Unconfined one.

    The file-wide rule is stricter than Kubernetes semantics. A container's
    own seccompProfile overrides the pod's, so a pod that declares Unconfined
    while every one of its containers declares RuntimeDefault runs hardened
    today, and this predicate refuses it anyway: a pod-level Unconfined is
    inherited by the next container added that omits a profile of its own. A
    container with no profile of its own takes the securityContext of the pod
    spec that holds it and no other mapping's; for an Argo template's
    container that is the template's, then the Workflow spec's.

    No container or pod sets runAsUser to 0, and nothing carries a hostPort.
    """
    for rel in _k8s_manifests():
        mappings = [found for doc in _manifest(rel)
                    for found in _walk_keyed(doc)]
        mappings = [(m, keys, up) for m, keys, up in mappings
                    if not _opaque(keys, up)]
        for m, keys, up in mappings:
            rewrite = [k for k in _POD_REWRITES if k in m]
            if rewrite:
                raise ValueError("%s carries %s, which Argo applies after "
                                 "the manifest is read" % (rel, rewrite[0]))
            if "volumeClaimTemplates" in m:
                return False
            if keys[-1:] == ("volumes",) and (
                    len(set(m) - {"name"}) != 1
                    or not set(m) - {"name"} <= _PERMITTED_VOLUMES):
                return False
            if any(k in m and m[k] is not False for k in _ESCALATION_FLAGS):
                return False
            if keys[-1:] == ("capabilities",) and "add" in m:
                return False
            if "envFrom" in m:
                return False
            if "hostPort" in m:
                return False
            if keys[-1:] == ("securityContext",) and m.get("runAsUser") == 0:
                return False
            if keys[-1:] == ("env",) and \
                    not set(m.get("valueFrom") or {}) <= {"fieldRef"}:
                return False
            if "automountServiceAccountToken" in m \
                    and m["automountServiceAccountToken"] is not False:
                return False
            if "containers" in m \
                    and m.get("automountServiceAccountToken") is not False:
                return False
        containers = [(m, up) for m, keys, up in mappings
                      if isinstance(m.get("image"), str)
                      or keys[-1:] in [(k,) for k in _CONTAINER_KEYS
                                       + _CONTAINER_LISTS]]
        if not containers:
            continue
        profiles = [m["seccompProfile"] for m, _, _ in mappings
                    if "seccompProfile" in m]
        if not profiles or any(_at(p, "type") != "RuntimeDefault"
                               for p in profiles):
            return False
        for container, up in containers:
            ctx = container.get("securityContext")
            if not isinstance(ctx, dict):
                return False
            if any(ctx.get(k) is not v for k, v in HARDENED.items()):
                return False
            if "seccompProfile" not in ctx:
                holders = list(up[-1:]) + [p for p in reversed(up[:-1]) if "templates" in p][:1]
                pod = next((p["securityContext"] for p in holders
                            if isinstance(p.get("securityContext"), dict)),
                           None)
                if _at(pod, "seccompProfile", "type") != "RuntimeDefault":
                    return False
    return True


# The (apiVersion, kind) of every object k8s/ may hold. Every one but the
# Namespace is namespaced, so a declared namespace is the one it lands in;
# a cluster-scoped kind, a webhook, a PersistentVolume, an autoscaler's
# target, is outside this list whatever namespace it declares.
PERMITTED_KINDS = {
    ("v1", "Namespace"), ("v1", "ServiceAccount"), ("v1", "Secret"),
    ("v1", "Service"), ("apps/v1", "Deployment"),
    ("rbac.authorization.k8s.io/v1", "Role"),
    ("rbac.authorization.k8s.io/v1", "RoleBinding"),
    ("networking.k8s.io/v1", "NetworkPolicy"),
    ("argoproj.io/v1alpha1", "Workflow"),
}


def _outside_the_namespace():
    """Every object but the Namespace itself whose metadata.namespace is not
    fleetrb. An object with none lands in whatever namespace kubectl's
    context names, so absent counts as outside. It raises ValueError for a
    kind not in PERMITTED_KINDS, because whether that kind is namespaced at
    all is not known here."""
    found = list(_k8s_documents())
    unjudged = [(rel, d["apiVersion"], d["kind"]) for rel, d in found
                if (d["apiVersion"], d["kind"]) not in PERMITTED_KINDS]
    if unjudged:
        raise ValueError("k8s/ holds %s, a kind these checks have not judged; "
                         "add it to PERMITTED_KINDS once it is known to be "
                         "namespaced" % (unjudged,))
    return [(rel, d["kind"], _at(d, "metadata", "name"))
            for rel, d in found
            if d["kind"] != "Namespace"
            and _at(d, "metadata", "namespace") != NAMESPACE]


def the_namespace_enforces_restricted_pod_security():
    """All three Pod Security labels, not only the one that refuses, each at
    the profile's latest version.

    The comment beside them says warn and audit are set to the SAME LEVEL so
    a violation is reported rather than only refused. Reading `enforce` alone
    would let warn be set to privileged and the sentence beside it go false
    with the predicate still true.

    EVERY MANIFEST is read, lists expanded: a second Namespace object of the
    same name in another file is applied too, and its labels would be the
    ones the cluster keeps. So exactly one Namespace exists, fleetrb, in
    k8s/namespace.yaml, and every other object is declared inside it: the
    labels govern only the pods in their own namespace.
    """
    if _outside_the_namespace():
        return False
    spaces = [(rel, d) for rel, d in _k8s_documents()
              if d["kind"] == "Namespace"]
    if len(spaces) != 1:
        return False
    rel, space = spaces[0]
    if rel != "k8s/namespace.yaml" \
            or _at(space, "metadata", "name") != NAMESPACE:
        return False
    labels = _at(space, "metadata", "labels")
    # A level is evaluated as of its version label, and an older version of
    # restricted lacks checks the latest has, so each is latest or unset.
    if any(_at(labels, "pod-security.kubernetes.io/%s-version" % label)
           not in (None, "latest") for label in ("enforce", "audit", "warn")):
        return False
    return all(_at(labels, "pod-security.kubernetes.io/%s" % label)
               == "restricted" for label in ("enforce", "audit", "warn"))


def the_fleet_replica_count_is_a_size_m2_publishes():
    """The manifest's replica count, against the sizes M2 actually swept.

    The count is not a measurement input and the manifest must not say it
    is. Nothing in this repository reads k8s/, so doubling the replica count
    moves no published figure, and a comment claiming otherwise would be
    false in the one direction a reader would act on. The claim that can be
    true is the weaker one: the illustration uses a size the measurement
    actually ran at, and this fails when it stops doing so.

    The published sizes are read out of results/ rather than listed here,
    because a list here would be a second copy of a figure and would go stale
    in exactly the way this file exists to prevent.

    The Deployment named fleet is declared once across every manifest, in
    k8s/fleet.yaml, and every Deployment there carries a published size.
    """
    deployments = [(rel, d) for rel, d in _k8s_documents()
                   if d["kind"] == "Deployment"]
    if [rel for rel, d in deployments
            if _at(d, "metadata", "name") == "fleet"] != ["k8s/fleet.yaml"]:
        return False
    counts = [_at(d, "spec", "replicas") for rel, d in deployments
              if rel == "k8s/fleet.yaml"]
    if any(type(c) is not int for c in counts):
        return False
    published = {int(n) for n in re.findall(
        r'"n_robots":\s*(\d+)', _text("results/m2_monitoring.json"))}
    return bool(published) and all(c in published for c in counts)


def no_terraform_state_file_is_in_the_tree():
    """The one trace an apply leaves that a repository can be asked about.

    "It has never been applied" is otherwise a statement by its author: an
    apply against somebody else's account leaves nothing in this tree for a
    reader to find, and no gate here could ever see it. State is the
    exception, and the fact is about the disk and not the index.
    `.gitignore` already excludes the pattern, which is a different and much
    weaker fact, since an ignored file is still sitting in the working tree
    and an ignore rule says nothing about whether one was ever written.

    THROUGH _paths AND NOT rglob, so a creation falsifier reaches it: a
    predicate that walks the disk itself cannot be falsified by a harness
    that edits memory.
    """
    # Both spellings: a remote backend's copy is `.terraform/terraform.tfstate`
    # and a local apply leaves `terraform.tfstate` beside the configuration,
    # with `terraform.tfstate.backup` next to it from the second apply on.
    if _paths("*.tfstate") or _paths("*.tfstate.*"):
        return False
    # The name a local backend chooses for itself. `backend "local" { path =
    # "prod.state" }` puts state in a file matching neither pattern above, nor
    # any line of .gitignore, so it would be committed, and this claim ("no
    # Terraform state file exists anywhere in this tree") would be false while
    # one did. The configuration names the file, so the configuration is where
    # to look rather than a longer list of extensions.
    for rel in _terraform_tf():
        for m in re.finditer(r'backend\s+"local"\s*\{([^}]*)\}', _tf(rel)):
            named = re.search(r'(?<!\w)path\s*=\s*"([^"]+)"', m.group(1))
            if named is None:
                # A local backend with no path uses terraform.tfstate, which
                # the patterns above already cover.
                continue
            leaf = named.group(1).split("/")[-1]
            if _paths(leaf) or _paths("*/" + leaf):
                return False
    return True


def the_artifacts_bucket_refuses_plain_http():
    """The artifacts bucket's policy denies every request not made over TLS.

    The Deny names both the bucket and its objects, covers every S3 action,
    applies to every principal, and fires when aws:SecureTransport is false;
    a policy attached to another bucket does not count.
    """
    body = _tf("terraform/modules/storage/main.tf")
    for _, chunk in _hcl_blocks(body, "resource", "aws_s3_bucket_policy"):
        if not _configures_bucket(chunk, "artifacts"):
            continue
        pols = re.findall(r"(?m)^[ \t]*policy[ \t]*=[ \t]*(.*?)[ \t]*$", chunk)
        m = (re.fullmatch(r"data\.aws_iam_policy_document\.([A-Za-z0-9_]+)\.json",
                          pols[0]) if len(pols) == 1 else None)
        if m is None:
            return False
        for st in _policy_statements(body, '%s "%s"' % (DOC, m.group(1))):
            if _effect(st) != "Deny":
                continue
            if "s3:*" not in _actions_in(st):
                continue
            if set(_resources_in(st)) != {
                    "aws_s3_bucket.artifacts.arn",
                    '"${aws_s3_bucket.artifacts.arn}/*"'}:
                continue
            # Exactly the one condition: IAM ANDs a statement's conditions,
            # so a second one narrows the refusal to whatever it also names.
            if _conditions(st) != [("Bool", "aws:SecureTransport",
                                    frozenset({"false"}))]:
                continue
            # The Deny names every principal: one principals block, read
            # whole (_actions_in has already refused a not_principals).
            who = _inner_blocks(st, "principals")
            if (len(who) == 1 and _whole(who[0], "type", '"*"')
                    and _whole(who[0], "identifiers", '["*"]')):
                return True
    return False


def the_bucket_name_carries_the_account_id():
    """The artifacts bucket's name ends in this account's id."""
    body = _tf("terraform/modules/storage/main.tf")
    if not re.search(r'data\s+"aws_caller_identity"\s+"current"', body):
        return False
    for name, chunk in _hcl_blocks(body, "resource", "aws_s3_bucket"):
        if name != "artifacts":
            continue
        names = re.findall(r"(?m)^[ \t]*bucket[ \t]*=[ \t]*(.*?)[ \t]*$", chunk)
        return len(names) == 1 and re.fullmatch(
            r'"[^"\n]*\$\{data\.aws_caller_identity\.current\.account_id\}"',
            names[0]) is not None
    return False


def the_nodes_require_imdsv2_one_hop_away():
    """Every node group launches from the latest version of a template
    requiring IMDSv2 tokens with a response hop limit of one."""
    templates = {}
    groups = []
    for rel in _terraform_tf():
        body = _tf(rel)
        for name, chunk in _hcl_blocks(body, "resource", "aws_launch_template"):
            templates[name] = chunk
        groups += [c for _, c in _hcl_blocks(body, "resource",
                                              "aws_eks_node_group")]
    if not groups:
        return False
    for chunk in groups:
        lt = _inner_blocks(chunk, "launch_template")
        if len(lt) != 1:
            return False
        m = re.search(r"(?<!\w)id\s*=\s*aws_launch_template\.([A-Za-z0-9_]+)"
                      r"\.id\b", lt[0])
        if m is None or m.group(1) not in templates:
            return False
        # A pinned version would keep the nodes on a template revision that
        # a later metadata_options change never reaches.
        if not re.search(r"(?m)(?<!\w)version\s*=\s*aws_launch_template\.%s\.latest_version\s*$"
                         % re.escape(m.group(1)), _without_hcl_comments(lt[0])):
            return False
        meta = _inner_blocks(templates[m.group(1)], "metadata_options")
        if len(meta) != 1:
            return False
        meta = [_without_hcl_comments(meta[0])]
        # Each value read to the end of its line, so an expression that
        # starts with the right token is not taken for it.
        if not re.search(r'(?m)(?<!\w)http_tokens\s*=\s*"required"\s*$',
                         meta[0]):
            return False
        if not re.search(r"(?m)(?<!\w)http_put_response_hop_limit\s*=\s*1\s*$",
                         meta[0]):
            return False
    return True


def the_kubernetes_version_is_pinned():
    """The EKS cluster takes its version from a variable whose default is a
    literal version, and the root module passes that variable through."""
    cluster = _tf("terraform/modules/cluster/main.tf")
    found = [c for n, c in _hcl_blocks(cluster, "resource", "aws_eks_cluster")]
    if len(found) != 1 or not re.search(
            r"(?<!\w)version\s*=\s*var\.kubernetes_version\b", found[0]):
        return False
    if not re.search(r"(?<!\w)kubernetes_version\s*=\s*var\.kubernetes_version\b",
                     _tf("terraform/main.tf")):
        return False
    default = _default_of("kubernetes_version")
    return default is not None and re.fullmatch(r'"\d+\.\d+"', default) is not None


# The one Service: in-cluster, in front of the pods labeled app: mlflow, on
# the port the policy admits, compared after _service_spec drops the values
# it names as the ones Kubernetes applies when absent. Another type, an
# external name or address, or another selector sends the pipeline's
# tracking traffic somewhere else.
MLFLOW_SERVICE_SPEC = {"selector": {"app": "mlflow"},
                       "ports": [{"port": 5000, "targetPort": 5000}]}

# Pod fields that change where a name resolves, and so where the pipeline's
# traffic to the mlflow Service goes. dnsPolicy is read by value: its default,
# ClusterFirst, resolves through the cluster.
_POD_NAME_RESOLUTION = ("hostAliases", "dnsConfig")


SERVICE_DEFAULTS = {"type": "ClusterIP", "sessionAffinity": "None",
                    "internalTrafficPolicy": "Cluster"}


def _service_spec(spec):
    """A Service spec without the values Kubernetes applies when they are
    absent, type ClusterIP, sessionAffinity None, internalTrafficPolicy
    Cluster, a port's protocol TCP, or a port's name, which only labels it,
    and with a port's absent targetPort read as the port itself."""
    if not isinstance(spec, dict):
        return spec
    out = {k: v for k, v in spec.items()
           if not (k in SERVICE_DEFAULTS and v == SERVICE_DEFAULTS[k])}
    if isinstance(out.get("ports"), list):
        out["ports"] = [
            {"targetPort": port.get("port"),
             **{k: v for k, v in port.items()
                if k != "name" and not (k == "protocol" and v == "TCP")}}
            if isinstance(port, dict) else port
            for port in out["ports"]]
    return out

EXPECTED_NETPOL_SHA256 = "14d82455664902d1c2ad9858b849d3fefc7add22b6a54d94177e244de30d1d03"
MLFLOW_CLIENT_LABEL = "fleetrb.io/mlflow-client"
# The pipeline steps that talk to MLflow, and so the only ones labeled.
MLFLOW_CLIENT_TEMPLATES = ("train", "evaluate", "register")


def only_the_pipelines_pods_reach_mlflow():
    """The NetworkPolicy file matches the digest pinned here, and the label
    it admits to MLflow is carried by the pipeline alone.

    The policy is pinned whole, for the same reason as ci.yml, because what a
    selector admits cannot be read honestly without a YAML parser, and any
    edit to the file moves the digest. The label is read from every `labels`
    mapping in every manifest that can reach a pod.

    The two policies there are the only NetworkPolicy objects in k8s/:
    policies add up, so one more anywhere can admit any caller. And every
    object is in fleetrb, where the policies are, since MLflow moved to
    another namespace has no policy at all.

    The traffic the policy governs reaches MLflow: the MLflow pod template
    alone carries `app: mlflow`, the one Service is the mlflow Service with
    exactly MLFLOW_SERVICE_SPEC, and no pod sets hostAliases, dnsConfig or
    a dnsPolicy other than ClusterFirst. An object's own labels select no
    pod unless the object is a Pod, so for the client label and for `app:
    mlflow` the labels in an object's own metadata are skipped for every
    other kind and every other labels mapping is counted where it sits. A
    pod template that is an alias of its object's metadata counts as a pod
    template.

    The label is on the templates MLFLOW_CLIENT_TEMPLATES names inside the
    Workflow, each carrying exactly that one label, and nowhere else: not on
    promote, which runs as release, and not in a workflow-wide podMetadata,
    which would put it on promote too.
    """
    body = _text("k8s/networkpolicy.yaml").encode()
    if hashlib.sha256(body).hexdigest() != EXPECTED_NETPOL_SHA256:
        raise ValueError("k8s/networkpolicy.yaml is not the file "
                         "EXPECTED_NETPOL_SHA256 pins; read the edit and "
                         "re-pin it")
    policies = sorted((rel, _at(d, "metadata", "name"))
                      for rel, d in _k8s_documents()
                      if d["kind"] == "NetworkPolicy")
    if policies != [("k8s/networkpolicy.yaml", "default-deny-ingress"),
                    ("k8s/networkpolicy.yaml", "mlflow-from-pipeline")]:
        return False
    if _outside_the_namespace():
        return False
    carriers = sorted({rel for rel, doc in _k8s_documents()
                       if rel != "k8s/networkpolicy.yaml"
                       for m, keys, _ in _walk_keyed(doc)
                       if not (keys == ("metadata",) and doc["kind"] != "Pod")
                       and isinstance(m.get("labels"), dict)
                       and MLFLOW_CLIENT_LABEL in m["labels"]})
    if carriers != ["k8s/pipeline-workflow.yaml"]:
        return False
    spec = _at(_workflow(), "spec")
    templates = _at(spec, "templates")
    if not isinstance(spec, dict) or not isinstance(templates, list):
        return False
    labeled = sorted(_at(t, "name") for t in templates
                      if isinstance(t, dict) and "metadata" in t)
    if labeled != sorted(MLFLOW_CLIENT_TEMPLATES) or any(
            _at(t, "metadata") != {"labels": {MLFLOW_CLIENT_LABEL: "true"}}
            for t in templates if isinstance(t, dict) and "metadata" in t):
        return False
    in_workflow = [m for rel, doc in _k8s_documents()
                   if rel == "k8s/pipeline-workflow.yaml"
                   for m, _, _ in _walk_keyed(doc)
                   if isinstance(m.get("labels"), dict)
                   and MLFLOW_CLIENT_LABEL in m["labels"]]
    if len(in_workflow) != len(MLFLOW_CLIENT_TEMPLATES):
        return False
    # The policy selects `app: mlflow`, so the MLflow pod template must be
    # the only object in k8s/ that carries it.
    servers = [rel for rel, doc in _k8s_documents()
               for m, keys, _ in _walk_keyed(doc)
               if not (keys == ("metadata",) and doc["kind"] != "Pod")
               and isinstance(m.get("labels"), dict)
               and m["labels"].get("app") == "mlflow"]
    if servers != ["k8s/mlflow.yaml"]:
        return False
    services = [(rel, _at(d, "metadata", "name"), _service_spec(d.get("spec")))
                for rel, d in _k8s_documents() if d["kind"] == "Service"]
    if services != [("k8s/mlflow.yaml", "mlflow", MLFLOW_SERVICE_SPEC)]:
        return False
    pods = [m for _, doc in _k8s_documents()
            for m, keys, up in _walk_keyed(doc) if not _opaque(keys, up)]
    return not any(k in m for m in pods for k in _POD_NAME_RESOLUTION) \
        and all(m["dnsPolicy"] == "ClusterFirst" for m in pods
                if "dnsPolicy" in m)


def every_kms_key_rotates():
    """Every customer managed key in the stack turns on automatic rotation."""
    keys = []
    for rel in _terraform_tf():
        keys += [c for _, c in _hcl_blocks(_tf(rel), "resource", "aws_kms_key")]
    return bool(keys) and all(_whole(k, "enable_key_rotation", "true") for k in keys)


def the_cni_enforces_network_policy():
    """Exactly one vpc-cni add-on is declared, on this cluster, and its
    configuration turns NetworkPolicy enforcement on."""
    addons = []
    for rel in _terraform_tf():
        addons += [c for _, c in _hcl_blocks(_tf(rel), "resource",
                                              "aws_eks_addon")]
    cni = [c for c in addons
           if re.search(r'(?<!\w)addon_name\s*=\s*"vpc-cni"', c)]
    if len(cni) != 1:
        return False
    chunk = cni[0]
    return (re.search(r"(?<!\w)cluster_name\s*=\s*aws_eks_cluster\.this\.name\b",
                      chunk) is not None
            and re.search(r"(?<!\w)configuration_values\s*=\s*jsonencode\(\{"
                          r'\s*enableNetworkPolicy\s*=\s*"true"\s*\}\)',
                          chunk) is not None)


def _k8s_documents():
    """(rel, object) for every object in every manifest; ValueError for one
    that is not a mapping, carries no kind or whose apiVersion is not a
    string.

    A document with a top-level `items` is a list, whatever its kind says:
    kubectl applies each item as an object of its own, so each is yielded in
    its place, and a list inside a list is expanded the same way.

    No two objects may share kind, namespace and name: `kubectl apply -f k8s/`
    keeps the last one it reads, so a predicate reading the other would read
    an object the cluster does not have. An object named only by
    generateName is a new one each time and has no such pair."""
    found, seen = list(_k8s_objects()), {}
    for rel, doc in found:
        meta = doc.get("metadata")
        name = meta.get("name") if isinstance(meta, dict) else None
        if name is None:
            continue
        namespace = meta.get("namespace")
        if not isinstance(name, str) or not isinstance(namespace,
                                                       (str, type(None))):
            raise ValueError("%s holds an object whose name or namespace is "
                             "not a string" % rel)
        key = (doc["kind"], namespace, name)
        if key in seen:
            raise ValueError("%s and %s both declare %s %r"
                             % (seen[key], rel, doc["kind"], name))
        seen[key] = rel
    return found


def _k8s_objects():
    """(rel, object) for every object in every manifest, lists expanded."""
    for rel in _k8s_manifests():
        pending = list(_manifest(rel))
        while pending:
            doc = pending.pop(0)
            if not isinstance(doc, dict):
                raise ValueError("%s holds an object that is not a mapping"
                                 % rel)
            if "items" in doc:
                items = doc["items"]
                if not isinstance(items, list):
                    raise ValueError("%s holds a list whose items are not a "
                                     "sequence" % rel)
                pending[:0] = items
                continue
            if not isinstance(doc.get("kind"), str):
                raise ValueError("%s holds an object with no kind" % rel)
            if not isinstance(doc.get("apiVersion"), str):
                raise ValueError("%s holds an object whose apiVersion is not "
                                 "a string" % rel)
            yield rel, doc


def _subjects(doc):
    """(kind, name, namespace) of every subject, namespace "" when absent;
    ValueError when `subjects` is not a list of mappings."""
    subjects = doc.get("subjects") or []
    if not isinstance(subjects, list) or not all(
            isinstance(s, dict) for s in subjects):
        raise ValueError("subjects is not a list of mappings")
    return [(s.get("kind", ""), s.get("name", ""), s.get("namespace", ""))
            for s in subjects]


def _strings(rule, key):
    """A rule's list of strings under `key`; ValueError for anything else."""
    values = rule.get(key) or []
    if not isinstance(values, list) or not all(
            isinstance(v, str) for v in values):
        raise ValueError("%s is not a list of strings" % key)
    return set(values)


def _workflow():
    """The one Workflow: exactly one argoproj.io object across every
    manifest, templates, cron workflows and Argo Events sensors all start
    Workflows of their own, a Workflow, in k8s/pipeline-workflow.yaml;
    ValueError for any other set, which no predicate here has read."""
    flows = [(rel, d) for rel, d in _k8s_documents()
             if str(d.get("apiVersion", "")).startswith("argoproj.io/")]
    if [(rel, d["kind"]) for rel, d in flows] \
            != [("k8s/pipeline-workflow.yaml", "Workflow")]:
        raise ValueError("k8s/ holds argoproj.io objects %s; these checks read "
                         "exactly one Workflow, in k8s/pipeline-workflow.yaml"
                         % [(rel, d["kind"]) for rel, d in flows])
    return flows[0][1]


def the_workflow_names_an_executor_account():
    """The Workflow turns its pods' token off, in every template, and names
    the account Argo's executor runs as; that account is the one the
    argo-executor RoleBinding binds, and its service-account-token Secret is
    the only one in k8s/."""
    flow = _workflow()
    spec = _at(flow, "spec")
    if not isinstance(spec, dict):
        return False
    # The token is off everywhere in the Workflow: a template that sets it
    # back on mounts one for that pod alone.
    if spec.get("automountServiceAccountToken") is not False:
        return False
    if any(m["automountServiceAccountToken"] is not False
           for m, _ in _walk(flow) if "automountServiceAccountToken" in m):
        return False
    # The cluster mints one credential: the executor's token Secret is the
    # only service-account-token Secret in k8s/.
    minted = [d for _, d in _k8s_documents() if d["kind"] == "Secret"
              and d.get("type") == "kubernetes.io/service-account-token"]
    if len(minted) != 1:
        return False
    executor = _at(spec, "executor", "serviceAccountName")
    if not isinstance(executor, str):
        return False
    bound, token = [], False
    for _rel, doc in _k8s_documents():
        kind = doc.get("kind")
        if kind == "RoleBinding" and _at(doc, "roleRef", "name") \
                == "argo-executor":
            bound.append(_subjects(doc))
        if kind == "Secret" \
                and doc.get("type") == "kubernetes.io/service-account-token" \
                and _at(doc, "metadata", "name") \
                == executor + ".service-account-token" \
                and _at(doc, "metadata", "namespace") == NAMESPACE \
                and _at(doc, "metadata", "annotations",
                        "kubernetes.io/service-account.name") == executor:
            token = True
    return bound == [[("ServiceAccount", executor, NAMESPACE)]] and token


WORKFLOW_WRITES = {"create", "patch", "update", "*"}
NAMESPACE = "fleetrb"


EXPECTED_RBAC_SHA256 = "cb1124c8a0b3671f9ffa8e398b88ebc2abae9b9c0ec664e27bbca78a28e37200"
RBAC_KINDS = ("Role", "RoleBinding", "ClusterRole", "ClusterRoleBinding")


def only_the_approver_group_may_resume():
    """No Role but workflow-approver may write Workflows, no cluster-wide
    role or binding exists and no RoleBinding grants a ClusterRole, and
    workflow-approver has one binding, to the group fleetrb-approvers alone.

    The grants are named, not screened. k8s/rbac.yaml is pinned whole by
    digest, and every RBAC object in k8s/ is one of its four: a grant
    anywhere else, bind, escalate, a token for another account, pods,
    cronworkflows, fails by existing, without a list of dangerous verbs
    having to name it. The reading below states what the pinned file grants.

    The group can also be reached from the AWS side: an EKS access entry maps
    an IAM principal, such as the role a service account assumes, into a
    Kubernetes group with no RBAC object in k8s/. So the stack declares no
    access entry, no access policy association and no `access_config`.
    """
    body = _text("k8s/rbac.yaml").encode()
    if hashlib.sha256(body).hexdigest() != EXPECTED_RBAC_SHA256:
        raise ValueError("k8s/rbac.yaml is not the file EXPECTED_RBAC_SHA256 "
                         "pins; read the edit and re-pin it")
    for rel in _terraform_tf():
        tf = _tf(rel)
        if re.search(r'resource\s+"?aws_eks_access_(?:entry|policy_association)(?![A-Za-z0-9_])', tf):
            return False
        if re.search(r'(?<![A-Za-z0-9_])access_config\s*\{', tf):
            return False
    if any(rel != "k8s/rbac.yaml" for rel, d in _k8s_documents()
           if d["kind"] in RBAC_KINDS
           or str(d.get("apiVersion", "")).startswith(
               "rbac.authorization.k8s.io/")):
        return False
    approver_bindings = []
    for _rel, doc in _k8s_documents():
        kind = doc.get("kind")
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            return False
        if kind == "Role":
            rules = doc.get("rules") or []
            if not isinstance(rules, list) or not all(
                    isinstance(r, dict) for r in rules):
                raise ValueError("rules is not a list of mappings")
            for rule in rules:
                if WORKFLOW_WRITES & _strings(rule, "verbs") \
                        and {"workflows", "*"} & _strings(rule, "resources") \
                        and _at(doc, "metadata", "name") != "workflow-approver":
                    return False
        if kind == "RoleBinding":
            ref = doc.get("roleRef")
            if not isinstance(ref, dict) or ref.get("kind") != "Role":
                return False
            if ref.get("name") == "workflow-approver":
                approver_bindings.append(_subjects(doc))
    return approver_bindings == [[("Group", "fleetrb-approvers", "")]]


# --- the invariants, each with the edits that must flip it ---------------
#
# (name, the file carrying the promise, the promise, predicate, falsifiers)
# A falsifier is (path, text to find, text to put in its place).

INVARIANTS = [
    ("the image repository uses the stack key", "terraform/modules/storage/main.tf",
     "One customer managed key for the artifacts bucket, both DynamoDB tables, the "
     "ECR repository and the EKS secrets.",
     the_image_repository_uses_the_stack_key,
     [      ('terraform/modules/storage/main.tf',
       '    encryption_type = "KMS"\n    kms_key         = aws_kms_key.this.arn\n',
       '    encryption_type = "AES256"\n'),
      ('terraform/modules/storage/main.tf',
       '    encryption_type = "KMS"\n    kms_key         = aws_kms_key.this.arn\n',
       '    encryption_type = "KMS"\n'),
     ]),

    ("no argument in the stack branches or compares but the listed ones", "SECURITY.md",
     "No argument in the stack branches or compares except the lines the checker lists",
     no_argument_in_the_stack_branches_or_compares_but_the_listed_ones,
     [('terraform/modules/storage/main.tf', '  force_destroy = true\n}\n', '  force_destroy = [for b in [true, false] : b if b][0]\n}\n'),
      ('terraform/modules/storage/main.tf', '  force_destroy = true\n}\n', '  force_destroy = "%{ if true }true%{ else }false%{ endif }"\n}\n'),
            ('terraform/modules/identity/main.tf',
       '  role   = aws_iam_role.trainer.id\n  policy = data.aws_iam_policy_document.trainer.json\n',
       '  role   = aws_iam_role.trainer.id\n  policy = data.aws_iam_policy_document.trainer.json == "" ? "" : data.aws_iam_policy_document.release.json\n'),
      ('terraform/modules/storage/main.tf',
       '    status = "Enabled"\n  }\n}\n\nresource "aws_s3_bucket_public',
       '    status = "Enabled" == "" ? "Enabled" : "Suspended"\n  }\n}\n\nresource "aws_s3_bucket_public'),
      ('terraform/modules/identity/main.tf',
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n  }\n}\n\n# DELIBERATELY OVER-PERMISSIVE',
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n  }\n\n  statement {\n    effect    = "Allow"\n    actions   = [] == null ? null : ["dynamodb:*"]\n    resources = [var.registry_table_arn]\n  }\n}\n\n# DELIBERATELY OVER-PERMISSIVE'),
      ('terraform/modules/storage/main.tf',
       '    scan_on_push = true\n',
       '    scan_on_push = true && false\n'),
     ]),

    ("the EKS public endpoint is off by default", "SECURITY.md",
     "The EKS API server's public endpoint is off unless `public_access_cidrs` "
     "is set to something a person chose.",
     public_endpoint_is_off_by_default,
     [('terraform/variables.tf', 'variable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = []\n}', 'locals {\n  probe = "${"x" /* " */ }"\n}\n\n/* Superseded definition, kept for the staged rollout.\nvariable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = []\n}\n*/\nvariable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = ["0.0.0.0/0"]\n}'),
      # The flag commented out after a string holding the literal escape
      # "$${", which opens no interpolation, so the comment is a comment.
      ('terraform/modules/cluster/main.tf',
       '  vpc_config {\n    subnet_ids              = var.subnet_ids\n'
       '    endpoint_private_access = true\n'
       '    endpoint_public_access  = length(var.public_access_cidrs) > 0\n',
       '  tags = { Note = "$${" }\n\n  vpc_config {\n'
       '    subnet_ids              = var.subnet_ids\n'
       '    endpoint_private_access = true\n    /*\n'
       '    endpoint_public_access  = length(var.public_access_cidrs) > 0\n    */\n'),
      ('terraform/modules/cluster/main.tf',
       '    endpoint_public_access  = length(var.public_access_cidrs) > 0\n',
       '    endpoint_public_access  = length(var.public_access_cidrs) >= 0\n'),
      ('terraform/modules/cluster/main.tf',
       '    endpoint_public_access  = length(var.public_access_cidrs) > 0\n',
       '    endpoint_public_access  = length(var.public_access_cidrs) > 0 || data.aws_partition.current.partition != ""\n'),
      ('terraform/modules/cluster/main.tf',
       '    endpoint_private_access = true\n',
       '    endpoint_private_access = false\n'),
      ('terraform/modules/cluster/main.tf',
       '    public_access_cidrs     = var.public_access_cidrs\n',
       '    public_access_cidrs     = ["0.0.0.0/0"]\n'),
      ("terraform/variables.tf", "  default     = []",
       '  default     = ["0.0.0.0/0"]'),
      # The decoy reached through a heredoc's unpaired quote. A heredoc body
      # is literal text, so a lone `"` in a description is legal HCL, and a
      # comment blanker that does not know heredocs exist follows that quote
      # into a string it never leaves, so the `/* */` around the decoy is
      # never blanked and the block finder anchors on dead text carrying
      # `default = []` while the live block reads 0.0.0.0/0.
      ("terraform/variables.tf", 'variable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = []\n}', 'variable "private_access_cidrs" {\n  description = <<-EOT\n    CIDRs for the private endpoint, which the cluster module writes\n    as "${var.vpc_cidr} when it builds the endpoint config.\n  EOT\n  type    = list(string)\n  default = []\n}\n\n/* Superseded definition, kept for the staged rollout.\nvariable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = []\n}\n*/\nvariable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = ["0.0.0.0/0"]\n}'),
      # The decoy lives in the description heredoc, which is neither a comment
      # nor an assignment. That placement lets this falsifier separate a
      # presence test from a value test: comments are blanked before the block
      # is read, so a commented-out decoy is invisible to both and cannot tell
      # them apart. A heredoc body is skipped by the value reader and matched
      # by a presence regex, so only the value reader survives it.
      ("terraform/variables.tf", 'variable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n  EOT\n  type        = list(string)\n  default     = []\n}', 'variable "public_access_cidrs" {\n  description = <<-EOT\n    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which\n    turns the public endpoint off and leaves only private access. Opening it to\n    0.0.0.0/0 puts the API server on the internet, so the value has to be\n    chosen rather than inherited.\n    default     = []\n  EOT\n  type        = list(string)\n  default     = ["0.0.0.0/0"]\n}'),
      ("terraform/modules/cluster/main.tf",
       "endpoint_public_access  = length(var.public_access_cidrs) > 0",
       "endpoint_public_access  = true")]),

    ("the overpermissive role is off by default", "SECURITY.md",
     "it is off by default behind `create_overpermissive_role`",
     overpermissive_role_is_off_by_default,
     [("terraform/variables.tf", "  default     = false",
       "  default     = true"),
      # The block-comment decoy, and it must come before the real variable. A
      # commented-out copy of the whole block, placed first, aims the block
      # finder at dead text: it anchors on the first `variable "<name>"` in
      # the file, so a reader that does not blank `/* */` takes the safe
      # default out of a comment while terraform reads the dangerous one out
      # of the live block. The order decides the result. A decoy placed after
      # the real block changes nothing, because the finder never reaches it,
      # so a falsifier written that way pins nothing.
      ("terraform/variables.tf",
       'variable "create_overpermissive_role" {\n  description = <<-EOT\n    Creates a role with write access to the registry table that does NOT go\n    through the approval gate. It exists so that M5 has something real to\n    measure. Defaults to false; a stack that leaves it on is misconfigured.\n  EOT\n  type        = bool\n  default     = false\n}',
       '/* Superseded definition, kept for the staged rollout.\nvariable "create_overpermissive_role" {\n  description = <<-EOT\n    Creates a role with write access to the registry table that does NOT go\n    through the approval gate. It exists so that M5 has something real to\n    measure. Defaults to false; a stack that leaves it on is misconfigured.\n  EOT\n  type        = bool\n  default     = false\n}\n*/\nvariable "create_overpermissive_role" {\n  description = <<-EOT\n    Creates a role with write access to the registry table that does NOT go\n    through the approval gate. It exists so that M5 has something real to\n    measure. Defaults to false; a stack that leaves it on is misconfigured.\n  EOT\n  type        = bool\n  default     = true\n}'),
      # The decoy lives in the description heredoc, which is neither a comment
      # nor an assignment. That placement lets this falsifier separate a
      # presence test from a value test: comments are blanked before the block
      # is read, so a commented-out decoy is invisible to both and cannot tell
      # them apart. A heredoc body is skipped by the value reader and matched
      # by a presence regex, so only the value reader survives it.
      ("terraform/variables.tf", 'variable "create_overpermissive_role" {\n  description = <<-EOT\n    Creates a role with write access to the registry table that does NOT go\n    through the approval gate. It exists so that M5 has something real to\n    measure. Defaults to false; a stack that leaves it on is misconfigured.\n  EOT\n  type        = bool\n  default     = false\n}', 'variable "create_overpermissive_role" {\n  description = <<-EOT\n    Creates a role with write access to the registry table that does NOT go\n    through the approval gate. It exists so that M5 has something real to\n    measure. Defaults to false; a stack that leaves it on is misconfigured.\n    default     = false\n  EOT\n  type        = bool\n  default     = true\n}')]),

    ("every role output describes the policy it names", "terraform/outputs.tf",
     "EVERY ROLE OUTPUT'S DESCRIPTION IS CHECKED AGAINST THE POLICY IT NAMES.",
     every_role_output_describes_the_policy_it_names,
     # The first falsifier rewrites a read-only description as read-write while
     # the enforced policy stays read-only, so it has to go red.
     [("terraform/outputs.tf",
       '"Read-only, across the whole registry table and the artifacts."',
       '"Read-write across the whole registry table and the artifacts."'),
      # The other direction, because a check that only catches a
      # description claiming MORE than the policy is half a check: a
      # description that understates a role reads as reassuring and is just
      # as false.
      ("terraform/outputs.tf",
       '"Writes artifacts and registry, appends audit. Not the pointer."',
       '"Read-only, and it touches nothing else."'),
      # The indented closing brace. Indentation is not part of HCL's grammar,
      # so a block finder that keys on a brace in column zero reads a block
      # whose brace is indented as no block at all, and the description on
      # the overpermissive role, the one role holding dynamodb:*, is then
      # never read. It lives in the MODULE file, which a reader of
      # terraform/outputs.tf alone never reaches.
      ("terraform/modules/identity/main.tf",
       'output "overpermissive_role_arn" {\n'
       "  value = try(aws_iam_role.loose[0].arn, null)\n}",
       'output "overpermissive_role_arn" {\n'
       '  description = "Read-only: it lists and views registry rows and '
       'writes nothing."\n'
       "  value       = try(aws_iam_role.loose[0].arn, null)\n  }"),
      # AND SILENCE, which would otherwise be the cheapest way past both.
      ("terraform/outputs.tf",
       '  description = "The only identity permitted to write the desired '
       'pointer while create_overpermissive_role is false (the default)."\n',
       "")]),

    ("the trainer cannot write the approval field",
     "terraform/modules/identity/main.tf",
     "It cannot approve and it cannot move the desired-version pointer, which "
     "is the separation the gate",
     trainer_cannot_write_the_approval_field,
     [      ('terraform/modules/identity/main.tf',
       '      "dynamodb:DeleteItem",\n    ]\n    resources = [var.registry_table_arn]\n',
       '      "dynamodb:DeleteItem",\n    ]\n    resources = [var.registry_table_arn] == null ? null : [var.audit_table_arn]\n'),
      # The two table ARNs swapped in the root call, and in the storage
      # outputs, and the bucket given as every bucket.
      ("terraform/main.tf",
       "  registry_table_arn         = module.storage.registry_table_arn\n"
       "  audit_table_arn            = module.storage.audit_table_arn\n",
       "  registry_table_arn         = module.storage.audit_table_arn\n"
       "  audit_table_arn            = module.storage.registry_table_arn\n"),
      ("terraform/modules/storage/main.tf",
       'output "registry_table_arn" { value = aws_dynamodb_table.registry.arn }',
       'output "registry_table_arn" { value = aws_dynamodb_table.audit.arn }'),
      ("terraform/main.tf",
       "  artifacts_bucket_arn       = module.storage.artifacts_bucket_arn\n",
       '  artifacts_bucket_arn       = "arn:aws:s3:::*"\n'),
      ("terraform/modules/cluster/main.tf",
       'output "oidc_provider_arn" { value = aws_iam_openid_connect_provider.this.arn }',
       'output "oidc_provider_arn" { value = var.kms_key_arn }'),
# The PartiQL Deny dropped, and narrowed to two of the three writes.
      ("terraform/modules/identity/main.tf",
       '      "dynamodb:PartiQLInsert",\n      "dynamodb:PartiQLUpdate",\n'
       '      "dynamodb:PartiQLDelete",\n',
       '      "dynamodb:PartiQLInsert",\n      "dynamodb:PartiQLUpdate",\n'),
      # The pointer Deny turned into an Allow by an expression that still
      # holds the text of a Deny.
      ("terraform/modules/identity/main.tf",
       '  statement {\n    effect = "Deny"\n    actions = [\n'
       '      "dynamodb:PutItem",',
       '  statement {\n    effect = lookup({ effect = "Deny" }, "none", "Allow")\n'
       '    actions = [\n      "dynamodb:PutItem",'),
      ("terraform/modules/identity/main.tf",
       '    ]\n    resources = [var.registry_table_arn]\n  }\n\n'
       '  # The artifacts bucket',
       '    ]\n    resources = [var.registry_table_arn]\n'
       '    condition {\n      test     = "ForAnyValue:StringEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired"]\n    }\n  }\n\n'
       '  # The artifacts bucket'),
      # The comment dimension. Wrapping the condition in `/* */` leaves every
      # pattern that describes it matching while terraform reads none of it,
      # so only a blanking reader rejects this.
      ("terraform/modules/identity/main.tf",
       '    condition {\n      test     = "ForAllValues:StringNotEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired", "approved_by"]\n'
       "    }",
       '    /*\n    condition {\n      test     = "ForAllValues:StringNotEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired", "approved_by"]\n'
       "    }\n    */"),
("terraform/modules/identity/main.tf",
       'test     = "ForAllValues:StringNotEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired", "approved_by"]',
       'test     = "ForAllValues:StringNotEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired"]'),
      ("terraform/modules/identity/main.tf",
       'test     = "ForAllValues:StringNotEquals"',
       'test     = "ForAllValues:StringEquals"'),
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "trainer" {',
       'data "aws_iam_policy_document" "trainer" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem"]\n'
       "    resources = [var.registry_table_arn]\n"
       "  }\n"),
      # Any other write Action on the registry, and the registry reached
      # through a resource spelling other than the variable.
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "trainer" {',
       'data "aws_iam_policy_document" "trainer" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:UpdateItem"]\n'
       "    resources = [var.registry_table_arn]\n"
       "  }\n"),
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "trainer" {',
       'data "aws_iam_policy_document" "trainer" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:BatchWriteItem", "dynamodb:*"]\n'
       "    resources = [var.registry_table_arn]\n"
       "  }\n"),
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "trainer" {',
       'data "aws_iam_policy_document" "trainer" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem"]\n'
       '    resources = ["*"]\n'
       "  }\n"),
      ("terraform/modules/identity/main.tf",
       '    resources = ["${var.artifacts_bucket_arn}/models/*"]\n  }\n\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]',
       '    resources = ["*"]\n  }\n\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]'),
      # The explicit deny, narrowed: one write action left out of it, and
      # its operator weakened so it fires only when every attribute written
      # is a pointer attribute.
      ("terraform/modules/identity/main.tf",
       '      "dynamodb:UpdateItem",\n', ""),
      ("terraform/modules/identity/main.tf",
       'test     = "ForAnyValue:StringEquals"',
       'test     = "ForAllValues:StringEquals"'),
      # A second registry Allow whose own condition is always true, and a
      # second condition on the Deny, which IAM ANDs with the first.
      ("terraform/modules/identity/main.tf",
       '    actions   = ["dynamodb:PutItem"]\n    resources = [var.audit_table_arn]\n'
       '  }\n\n  # AND AN EXPLICIT',
       '    actions   = ["dynamodb:PutItem"]\n    resources = [var.audit_table_arn]\n'
       '  }\n\n  statement {\n    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem"]\n    resources = [var.registry_table_arn]\n\n'
       '    condition {\n      test     = "ForAllValues:StringLike"\n'
       '      variable = "dynamodb:Attributes"\n      values   = ["*"]\n    }\n'
       '  }\n\n  # AND AN EXPLICIT'),
      ("terraform/modules/identity/main.tf",
       '      test     = "ForAnyValue:StringEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired", "approved_by"]\n    }\n',
       '      test     = "ForAnyValue:StringEquals"\n'
       '      variable = "dynamodb:Attributes"\n'
       '      values   = ["desired", "approved_by"]\n    }\n\n'
       '    condition {\n      test     = "Bool"\n'
       '      variable = "aws:SecureTransport"\n      values   = ["false"]\n    }\n')]),

    ("the robot has no write anywhere",
     "terraform/modules/identity/main.tf",
     "THE ROBOT reads. It has no write anywhere, which is what makes a "
     "compromised robot unable to promote anything to the rest of the fleet.",
     the_robot_has_no_write_anywhere,
     [      ('terraform/modules/identity/main.tf',
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n  }\n}\n\n# DELIBERATELY OVER-PERMISSIVE',
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n  }\n\n  statement {\n    effect    = "Allow"\n    actions   = [] == null ? null : ["dynamodb:*"]\n    resources = [var.registry_table_arn]\n  }\n}\n\n# DELIBERATELY OVER-PERMISSIVE'),
      ('terraform/modules/identity/main.tf',
       '    actions   = ["s3:GetObject"]\n',
       '    actions   = ["s3:GetObject"] == null ? null : ["s3:*"]\n'),
      # Its reads reaching the audit log, every bucket, and every key.
      ("terraform/modules/identity/main.tf",
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]\n'
       '    resources = [var.registry_table_arn]\n',
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]\n'
       '    resources = [var.registry_table_arn, var.audit_table_arn]\n'),
      ("terraform/modules/identity/main.tf",
       '    resources = ["${var.artifacts_bucket_arn}/models/*"]\n  }\n\n'
       '  statement {\n    effect    = "Allow"\n'
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]',
       '    resources = ["arn:aws:s3:::*"]\n  }\n\n'
       '  statement {\n    effect    = "Allow"\n'
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]'),
      ("terraform/modules/identity/main.tf",
       '  # registry table, which the same key encrypts.\n  statement {\n'
       '    effect    = "Allow"\n'
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n',
       '  # registry table, which the same key encrypts.\n  statement {\n'
       '    effect    = "Allow"\n'
       '    actions   = ["kms:Decrypt"]\n    resources = ["*"]\n'),
# A merged document. `source_policy_documents` is a real attribute of
      # this provider and IAM evaluates the merged result, so a write arrives
      # without any `actions` line in the document this predicate reads.
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "robot" {',
       'data "aws_iam_policy_document" "robot" {\n'
       "  source_policy_documents = "
       "[data.aws_iam_policy_document.robot_extra.json]"),
      ("terraform/modules/identity/main.tf",
       'actions   = ["dynamodb:GetItem", "dynamodb:Query"]',
       'actions   = ["dynamodb:GetItem", "dynamodb:Query", '
       '"dynamodb:PutItem"]'),
      # The inverted argument, which is one token. IAM reads
      # `not_actions` as every action EXCEPT these, so this grants the robot
      # s3:PutObject and s3:DeleteObject on models/*. A matcher using
      # `\bactions` matches INSIDE `not_actions` and misses it.
      ("terraform/modules/identity/main.tf",
       'actions   = ["s3:GetObject"]',
       'not_actions = ["s3:GetObject"]'),
      # A write granted in a shape the extractor cannot read. A falsifier that
      # only appends a literal action to the existing bracket proves the
      # predicate can see a longer list and nothing more. This one adds a whole
      # statement whose actions are a function call, which is valid HCL and
      # would give the robot dynamodb:PutItem on the registry table unseen.
      ("terraform/modules/identity/main.tf",
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]\n'
       "    resources = [var.registry_table_arn]\n  }",
       '    actions   = ["dynamodb:GetItem", "dynamodb:Query"]\n'
       "    resources = [var.registry_table_arn]\n  }\n\n"
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = concat(["dynamodb:PutItem"], [])\n'
       "    resources = [var.registry_table_arn]\n  }")]),

    ("the release identity cannot write artifacts",
     "terraform/modules/identity/main.tf",
     "It holds no S3 and no ECR permission at all, and its pod carries no "
     "MLflow client label",
     the_release_identity_cannot_write_artifacts,
     [      ('terraform/modules/identity/main.tf',
       "  # Both tables are encrypted with the stack's key, and DynamoDB decrypts a\n",
       '  statement {\n    effect    = "Allow"\n    actions   = [] == null ? null : ["s3:*", "ecr:*"]\n    resources = [var.audit_table_arn] == null ? null : ["*"]\n  }\n\n  # Both tables are encrypted with the stack\'s key, and DynamoDB decrypts a\n'),
      ('terraform/modules/identity/main.tf',
       '  statement {\n    effect    = "Allow"\n    actions   = ["dynamodb:PutItem"]\n    resources = [var.audit_table_arn]\n  }\n}\n',
       '  statement {\n    effect    = "Allow"\n    actions   = ["dynamodb:PutItem"] == null ? null : ["s3:*", "ecr:*"]\n    resources = [var.audit_table_arn] == null ? null : ["*"]\n  }\n}\n'),
      # Its PutItem reaching another table, and every table.
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "release" {\n  statement {\n'
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]\n'
       '    resources = [var.registry_table_arn]\n',
       'data "aws_iam_policy_document" "release" {\n  statement {\n'
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem", "dynamodb:GetItem"]\n'
       '    resources = [var.registry_table_arn, "arn:aws:dynamodb:us-east-1:'
       '111122223333:table/billing-ledger"]\n'),
      ("terraform/modules/identity/main.tf",
       '    actions   = ["dynamodb:PutItem"]\n    resources = [var.audit_table_arn]\n'
       '  }\n}\n\n# THE ROBOT',
       '    actions   = ["dynamodb:PutItem"]\n    resources = ["*"]\n'
       '  }\n}\n\n# THE ROBOT'),
("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "release" {',
       'data "aws_iam_policy_document" "release" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["s3:PutObject"]\n'
       '    resources = ["*"]\n'
       "  }\n"),
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "release" {',
       'data "aws_iam_policy_document" "release" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["s3:DeleteObject"]\n'
       '    resources = ["*"]\n'
       "  }\n"),
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "release" {',
       'data "aws_iam_policy_document" "release" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["ecr:PutImage"]\n'
       '    resources = ["*"]\n'
       "  }\n"),
      # The tables' key reached through S3, which is how a model is read.
      ("terraform/modules/identity/main.tf",
       "  # needs kms:Decrypt on it. The condition limits it to calls DynamoDB makes.\n"
       "  statement {\n    effect    = \"Allow\"\n"
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n\n'
       '    condition {\n      test     = "StringLike"\n'
       '      variable = "kms:ViaService"\n'
       '      values   = ["dynamodb.*.amazonaws.com"]',
       "  # needs kms:Decrypt on it. The condition limits it to calls DynamoDB makes.\n"
       "  statement {\n    effect    = \"Allow\"\n"
       '    actions   = ["kms:Decrypt"]\n    resources = [var.kms_key_arn]\n\n'
       '    condition {\n      test     = "StringLike"\n'
       '      variable = "kms:ViaService"\n'
       '      values   = ["s3.*.amazonaws.com"]')]),

    ("the artifacts bucket is versioned", "SECURITY.md",
     "The artifacts bucket is versioned and encrypted with a customer managed "
     "key",
     the_artifacts_bucket_is_versioned,
     [('terraform/modules/storage/main.tf', '  force_destroy = true\n}\n', '  force_destroy = true\n\n  versioning {\n    enabled = false\n  }\n}\n'),
            ('terraform/modules/storage/main.tf',
       '    status = "Enabled"\n  }\n}\n\nresource "aws_s3_bucket_public',
       '    status = "Enabled" == "" ? "Enabled" : "Suspended"\n  }\n}\n\nresource "aws_s3_bucket_public'),
      ("terraform/modules/storage/main.tf",
       "  versioning_configuration {\n    status = \"Enabled\"",
       "  versioning_configuration {\n    status = \"Suspended\""),
      # The second dimension: WHICH BUCKET. The falsifier above turns
      # versioning off in a block still attached to the artifacts bucket. This
      # one leaves versioning Enabled and moves the block to another bucket,
      # which is the same outcome written the other way round.
      ("terraform/modules/storage/main.tf",
       'resource "aws_s3_bucket_versioning" "artifacts" {\n'
       "  bucket = aws_s3_bucket.artifacts.id",
       'resource "aws_s3_bucket_versioning" "artifacts" {\n'
       "  bucket = aws_s3_bucket.scratch.id")]),

    ("the artifacts bucket uses a customer managed key", "SECURITY.md",
     "The artifacts bucket is versioned and encrypted with a customer managed "
     "key",
     the_bucket_uses_a_customer_managed_key,
     [      ('terraform/modules/storage/main.tf',
       '      kms_master_key_id = aws_kms_key.this.arn\n',
       '      kms_master_key_id = aws_kms_key.this.arn == "" ? aws_kms_key.this.arn : "alias/aws/s3"\n'),
      ('terraform/modules/storage/main.tf',
       '      sse_algorithm     = "aws:kms"\n',
       '      sse_algorithm     = "aws:kms" == "" ? "aws:kms" : "AES256"\n'),
      ("terraform/modules/storage/main.tf",
       'sse_algorithm     = "aws:kms"', 'sse_algorithm     = "AES256"'),
      # The key clause on its own. The entry above changes the ALGORITHM, so
      # it says nothing about whether the customer-managed key is still the
      # one named. Dropping the key while leaving `aws:kms` is encryption by
      # an AWS-managed key, which is the state the claim denies.
      ("terraform/modules/storage/main.tf",
       "      kms_master_key_id = aws_kms_key.this.arn\n"
       '      sse_algorithm     = "aws:kms"',
       '      sse_algorithm     = "aws:kms"'),
      # The second dimension: WHICH BUCKET. Encryption configured
      # correctly, on something else.
      ("terraform/modules/storage/main.tf",
       'resource "aws_s3_bucket_server_side_encryption_configuration" '
       '"artifacts" {\n  bucket = aws_s3_bucket.artifacts.id',
       'resource "aws_s3_bucket_server_side_encryption_configuration" '
       '"artifacts" {\n  bucket = aws_s3_bucket.scratch.id')]),

    ("both DynamoDB tables use a customer managed key", "SECURITY.md",
     "the S3 bucket and the DynamoDB tables use a customer managed key",
     every_dynamodb_table_uses_a_customer_managed_key,
     [      ('terraform/modules/storage/main.tf',
       '    kms_key_arn = aws_kms_key.this.arn\n  }\n}\n\n# The audit log.',
       '    kms_key_arn = aws_kms_key.this.arn == "" ? aws_kms_key.this.arn : null\n  }\n}\n\n# The audit log.'),
      ('terraform/modules/storage/main.tf',
       '    enabled     = true\n    kms_key_arn = aws_kms_key.this.arn\n  }\n}\n\n# The audit log.',
       '    enabled     = true && false\n    kms_key_arn = aws_kms_key.this.arn\n  }\n}\n\n# The audit log.'),
      ('terraform/modules/storage/main.tf',
       '    kms_key_arn = aws_kms_key.this.arn\n  }\n}\n\n# The audit log.',
       '    kms_key_arn = aws_kms_key.this.arn\n  }\n\n  replica {\n    region_name = "us-west-2"\n  }\n}\n\n# The audit log.'),
      ("terraform/modules/storage/main.tf",
       'resource "aws_dynamodb_table" "registry" {',
       'resource "aws_dynamodb_table" "registry" {\n'
       "  server_side_encryption {\n    enabled = true\n  }"),
      # A table in another module. The falsifier above edits a table that is
      # already here, so it proves the reader can see this module and nothing
      # about the directory. A table is storage wherever it is declared. The
      # comment dimension, which is its own dimension. Neither falsifier
      # above disables encryption by commenting it out, and a brace counter
      # does not know what a comment is. The block below stays matched by
      # every pattern that describes it while terraform reads none of it, so
      # the table sits on the AWS-owned key.
      ("terraform/modules/storage/main.tf",
       "  server_side_encryption {\n"
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       "  }\n}\n\n# The audit log.",
       "  # server_side_encryption {\n"
       "  #   enabled     = true\n"
       "  #   kms_key_arn = aws_kms_key.this.arn\n"
       "  # }\n}\n\n# The audit log."),
      # One clause per falsifier, because a falsifier that trips three
      # clauses at once proves none of them. The entries above fail on
      # "exactly one"; with that clause deleted they fail on the key, and
      # with the key deleted on `enabled`, so each clause would be covered
      # only by its neighbors and any one of them could be removed with no
      # failure.
      # 1. The key, on the one real block.
      ("terraform/modules/storage/main.tf",
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       "  }\n}\n\n# The audit log.",
       "    enabled     = true\n"
       "  }\n}\n\n# The audit log."),
      # 2. THE `enabled` FLAG, on the other table so the anchor stays unique.
      ("terraform/modules/storage/main.tf",
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       '  }\n}\n\noutput "artifacts_bucket"',
       "    enabled     = false\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       '  }\n}\n\noutput "artifacts_bucket"'),
      # 3. A second *complete* block. The existing entry adds an INCOMPLETE
      # one, which fails on the key as readily as on the count; this one is
      # valid on its own terms, so only the "exactly one" clause rejects it.
      ("terraform/modules/storage/main.tf",
       "  server_side_encryption {\n"
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       "  }\n}\n\n# The audit log.",
       "  server_side_encryption {\n"
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       "  }\n\n"
       "  server_side_encryption {\n"
       "    enabled     = true\n"
       "    kms_key_arn = aws_kms_key.this.arn\n"
       "  }\n}\n\n# The audit log."),
      ("terraform/modules/network/telemetry.tf", None,
       'resource "aws_dynamodb_table" "telemetry" {\n'
       '  name         = "${var.name}-telemetry"\n'
       '  billing_mode = "PAY_PER_REQUEST"\n'
       '  hash_key     = "id"\n'
       "  attribute {\n"
       '    name = "id"\n'
       '    type = "S"\n'
       "  }\n"
       "}\n")]),

    ("Kubernetes secrets use a customer managed key", "SECURITY.md",
     "Kubernetes secrets are envelope-encrypted with the stack's key",
     kubernetes_secrets_use_a_customer_managed_key,
     [('terraform/main.tf',
       '  kms_key_arn         = module.storage.kms_key_arn\n',
       '  kms_key_arn         = "arn:aws:kms:us-east-2:111122223333:alias/aws/eks"\n'),
      ('terraform/modules/cluster/main.tf',
       '      key_arn = var.kms_key_arn\n',
       '      key_arn = "arn:aws:kms:us-east-2:111122223333:key/0000"\n'),
            # The comment dimension: secrets back on the platform default key.
      ("terraform/modules/cluster/main.tf", "  encryption_config {",
       "  /*\n  encryption_config {"),
("terraform/modules/cluster/main.tf", "key_arn = var.kms_key_arn",
       'key_arn = ""'),
      ("terraform/modules/cluster/main.tf", 'resources = ["secrets"]',
       'resources = ["config_map"]')]),

    ("public subnets do not auto-assign public IPs", "SECURITY.md",
     "subnets do not auto-assign public IPs",
     public_subnets_do_not_auto_assign_public_ips,
     [('terraform/modules/network/main.tf',
       '  map_public_ip_on_launch = false\n',
       '  map_public_ip_on_launch = !false\n'),
      ('terraform/modules/network/main.tf',
       '  map_public_ip_on_launch = false\n',
       '  map_public_ip_on_launch = "true"\n'),
      ("terraform/modules/network/main.tf",
       "map_public_ip_on_launch = false",
       "map_public_ip_on_launch = true"),
      ("terraform/main.tf", 'module "identity" {',
       'resource "aws_subnet" "ops_bastion" {\n'
       "  vpc_id                  = module.network.vpc_id\n"
       '  cidr_block              = "10.0.99.0/24"\n'
       "  map_public_ip_on_launch = true\n"
       "}\n\n"
       'module "identity" {')]),

    ("a superseded artifact version expires",
     "terraform/variables.tf",
     "Days a superseded artifact version is kept before it expires. The "
     "current version of an object does not expire",
     a_superseded_artifact_version_expires,
     [("terraform/modules/storage/main.tf", "noncurrent_version_expiration",
       "noncurrent_version_retained"),
      ("terraform/modules/storage/main.tf",
       '    id     = "expire-noncurrent"\n    status = "Enabled"',
       '    id     = "expire-noncurrent"\n    status = "Disabled"'),
      # The rule narrowed to a prefix no object is written under.
      ("terraform/modules/storage/main.tf", "    filter {}\n",
       '    filter {\n      prefix = "no-such-prefix/"\n    }\n'),
      # The current version made to expire as well.
      ("terraform/modules/storage/main.tf",
       "    abort_incomplete_multipart_upload {",
       "    expiration {\n      days = 1\n    }\n\n"
       "    abort_incomplete_multipart_upload {")]),

    ("every workload container is hardened", "SECURITY.md",
     "Every workload container runs as non-root with a read-only root "
     "filesystem and a RuntimeDefault seccomp profile. No container is "
     "privileged or adds a Linux capability, and no pod shares the node's "
     "network, PID or IPC namespace or mounts a host path.",
     every_workload_container_is_hardened,
     [('k8s/extra/fleet-b.yaml',
       None,
       'apiVersion: v1\nkind: Pod\nmetadata:\n  name: fleet-b\n  namespace: fleetrb\nspec:\n  containers:\n    - name: fleet\n      image: IMAGE_URI@sha256:IMAGE_DIGEST\n'),
      ('deploy/priv.yaml',
       None,
       'apiVersion: v1\nkind: Pod\nmetadata:\n  name: priv\n  namespace: fleetrb\nspec:\n  hostPID: true\n  containers:\n    - name: priv\n      image: x\n      securityContext:\n        privileged: true\n'),
      
      # A pod's securityContext written on the pod template, which
      # Kubernetes does not read, over a container with no profile of its own.
      ("k8s/fleet.yaml",
       '    spec:\n      serviceAccountName: robot\n      automountServiceAccountToken: false\n      securityContext:\n        runAsNonRoot: true\n        runAsUser: 10001\n        runAsGroup: 10001\n        fsGroup: 10001\n        seccompProfile:\n          type: RuntimeDefault\n      containers:\n        - name: robot\n          image: IMAGE_URI@sha256:IMAGE_DIGEST\n          command: ["python3", "-m", "fleet.entrypoint"]\n          env:\n            - name: ROBOT_ID\n              valueFrom:\n                fieldRef:\n                  fieldPath: metadata.name\n            - name: POLL_EVERY_FRAMES\n              value: "120"\n            - name: REGISTRY_TABLE\n              value: REGISTRY_TABLE_NAME\n          resources:\n            requests:\n              cpu: 100m\n              memory: 128Mi\n            limits:\n              cpu: 500m\n              memory: 512Mi\n          securityContext:\n            allowPrivilegeEscalation: false\n            readOnlyRootFilesystem: true\n            runAsNonRoot: true\n            runAsUser: 10001\n            runAsGroup: 10001\n            seccompProfile:\n              type: RuntimeDefault\n',
       '    securityContext:\n      runAsNonRoot: true\n      seccompProfile:\n        type: RuntimeDefault\n    spec:\n      serviceAccountName: robot\n      automountServiceAccountToken: false\n      containers:\n        - name: robot\n          image: IMAGE_URI@sha256:IMAGE_DIGEST\n          command: ["python3", "-m", "fleet.entrypoint"]\n          env:\n            - name: ROBOT_ID\n              valueFrom:\n                fieldRef:\n                  fieldPath: metadata.name\n            - name: POLL_EVERY_FRAMES\n              value: "120"\n            - name: REGISTRY_TABLE\n              value: REGISTRY_TABLE_NAME\n          resources:\n            requests:\n              cpu: 100m\n              memory: 128Mi\n            limits:\n              cpu: 500m\n              memory: 512Mi\n          securityContext:\n            allowPrivilegeEscalation: false\n            readOnlyRootFilesystem: true\n            runAsNonRoot: true\n            runAsUser: 10001\n            runAsGroup: 10001\n'),
      # A container port published on the node, and a container run as uid 0.
      ("k8s/mlflow.yaml", "            - containerPort: 5000\n",
       "            - containerPort: 5000\n              hostPort: 5000\n"),
      ("k8s/fleet.yaml", "            runAsUser: 10001\n", "            runAsUser: 0\n"),
      ("k8s/fleet.yaml", "        runAsUser: 10001\n        runAsGroup: 10001\n        fsGroup: 10001\n",
       "        runAsUser: 0\n        runAsGroup: 10001\n        fsGroup: 10001\n"),
      # A pod given a service-account token: set true, the line gone, and
      # true written beside the old line kept as a comment.
      ("k8s/mlflow.yaml", "      automountServiceAccountToken: false\n",
       "      automountServiceAccountToken: true\n"),
      ("k8s/fleet.yaml", "      automountServiceAccountToken: false\n", ""),
      ("k8s/pipeline-workflow.yaml", "  automountServiceAccountToken: false\n",
       "  automountServiceAccountToken: true\n"),
      ("k8s/mlflow.yaml", "      automountServiceAccountToken: false\n",
       "      # automountServiceAccountToken: false\n"
       "      automountServiceAccountToken: true\n"),
      # A container written as a flow mapping, with an empty securityContext.
      ("k8s/fleet.yaml", "      containers:\n",
       "      containers:\n"
       '        - {name: side, image: "r@sha256:aa", securityContext: {}}\n'),
      # A containerSet holding a hardened container and one with no securityContext.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: side\n      containerSet:\n"
       "        automountServiceAccountToken: false\n        containers:\n"
       "          - name: a\n            image: r@sha256:aa\n"
       "            securityContext:\n"
       "              allowPrivilegeEscalation: false\n"
       "              readOnlyRootFilesystem: true\n"
       "              runAsNonRoot: true\n"
       "              seccompProfile:\n                type: RuntimeDefault\n"
       "          - image: r@sha256:bb\n            name: b\n"
       "    - name: promote\n      serviceAccountName: release\n"),
      # A podSpecPatch making the promote pod's main container privileged.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: promote\n      serviceAccountName: release\n"
       "      podSpecPatch: '{\"containers\": [{\"name\": \"main\", "
       '"securityContext\": {\"privileged\": true}}]}\'\n'),
      # templateDefaults supplying a hardened container to every template.
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  entrypoint: pipeline\n"
       "  templateDefaults:\n    container:\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: false\n"
       "        readOnlyRootFilesystem: true\n"
       "        runAsNonRoot: true\n"),
      # A template container with no image of its own and no hardening.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: side\n      container:\n"
       '        command: ["python3", "-m", "trainer.entrypoint"]\n'
       "        securityContext:\n          runAsNonRoot: false\n"
       "    - name: promote\n      serviceAccountName: release\n"),
      # A capability added back.
      ("k8s/fleet.yaml", '              drop: ["ALL"]\n',
       '              drop: ["ALL"]\n              add: ["NET_ADMIN"]\n'),
      # A persistent volume claimed into the fleet pod: a local volume at the
      # node's root is reached this way without a hostPath key.
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: host\n"
       "          persistentVolumeClaim:\n            claimName: node-root\n"
       "      containers:\n"),
      # An inline CSI volume.
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: host\n          csi:\n"
       "            driver: hostpath.csi.k8s.io\n"
       "            volumeAttributes: {path: /}\n"
       "      containers:\n"),
      # A projected volume, an ephemeral claim and an NFS share.
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: token\n          projected:\n"
       "            sources: [{serviceAccountToken: {path: t}}]\n"
       "      containers:\n"),
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: scratch\n          ephemeral:\n"
       "            volumeClaimTemplate: {spec: {accessModes: [ReadWriteOnce]}}\n"
       "      containers:\n"),
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: share\n"
       "          nfs: {server: 10.0.0.1, path: /}\n"
       "      containers:\n"),
      # A secret volume, which can carry a service-account token.
      ("k8s/fleet.yaml", "      containers:\n",
       "      volumes:\n        - name: token\n          secret:\n"
       "            secretName: trainer.service-account-token\n"
       "      containers:\n"),
      # A claim made through volumeClaimTemplates.
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  entrypoint: pipeline\n  volumeClaimTemplates:\n"
       "    - metadata: {name: work}\n"
       "      spec: {accessModes: [ReadWriteOnce]}\n"),
      # The field set to true, with the safe value only inside another field's string.
      ("k8s/fleet.yaml",
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n",
       "            allowPrivilegeEscalation: true\n"
       "            seLinuxOptions:\n"
       '              type: "allowPrivilegeEscalation: false"\n'
       "            readOnlyRootFilesystem: true\n"),
      # The field written twice, which the loader refuses.
      ("k8s/fleet.yaml",
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n",
       "            allowPrivilegeEscalation: true\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"),
      # A live readOnlyRootFilesystem of false under a commented-out true.
      ("k8s/blockscalar.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: deep-indent\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: deep\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext:\n"
       "                    allowPrivilegeEscalation: false\n"
       "                    # readOnlyRootFilesystem: true\n"
       "                    readOnlyRootFilesystem: false\n"
       "                    runAsNonRoot: true\n"
       "                    seccompProfile:\n"
       "                      type: RuntimeDefault\n"),
      # The field commented out.
      ("k8s/fleet.yaml", "            readOnlyRootFilesystem: true",
       "            # readOnlyRootFilesystem: true"),
      # readOnlyRootFilesystem set to false.
      ("k8s/mlflow.yaml", "readOnlyRootFilesystem: true",
       "readOnlyRootFilesystem: false"),
      # An Unconfined profile.
      ("k8s/mlflow.yaml", "type: RuntimeDefault", "type: Unconfined"),
      # runAsNonRoot set to false.
      ("k8s/fleet.yaml", "            runAsNonRoot: true",
       "            runAsNonRoot: false"),
      # runAsNonRoot removed from the &hardened container block four
      # templates share.
      ("k8s/pipeline-workflow.yaml",
       "          runAsNonRoot: true\n          runAsUser: 10001",
       "          runAsUser: 10001"),
      # An alias to an anchor the file does not define, which does not parse.
      ("k8s/pipeline-workflow.yaml",
       '        command: ["python3", "-m", "trainer.evaluate_entrypoint"]\n'
       "        resources: *limits\n        securityContext: *hardened",
       '        command: ["python3", "-m", "trainer.evaluate_entrypoint"]\n'
       "        resources: *limits\n        securityContext: *hardenedx"),
      # The same, beside args that spell out the three fields as text.
      ("k8s/dangling.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: policy-auditor\n  namespace: fleet\nspec:\n"
       "  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: auditor\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      args:\n"
       '        - "--require=allowPrivilegeEscalation: false"\n'
       '        - "--require=readOnlyRootFilesystem: true"\n'
       '        - "--require=runAsNonRoot: true"\n'
       "      securityContext: *hardened\n"),
      # A flow-style Unconfined profile on one container.
      ("k8s/flowseccomp.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: sidecar\n  namespace: fleet\nspec:\n"
       "  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: sidecar\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: false\n"
       "        readOnlyRootFilesystem: true\n"
       "        runAsNonRoot: true\n"
       "        seccompProfile: {type: Unconfined}\n"),
      # A multi-line quoted value that swallows readOnlyRootFilesystem.
      ("k8s/unclosed.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: spanning\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: spanning\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: false\n"
       "        runAsNonRoot: true\n"
       "        seLinuxOptions:\n"
       "          level: \"s0:c123,c456\n"
       "            readOnlyRootFilesystem: true\"\n"
       "        seccompProfile:\n"
       "          type: RuntimeDefault\n"),
      # An alias to an anchor written inside a block scalar, which is text.
      ("k8s/anchordecoy.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: anchordecoy\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: helper\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      command:\n"
       "        - sh\n"
       "        - -c\n"
       "        - |\n"
       "          securityContext: &fake\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"
       "            seccompProfile:\n"
       "              type: RuntimeDefault\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: false\n"
       "        readOnlyRootFilesystem: true\n"
       "        runAsNonRoot: true\n"
       "        seccompProfile:\n"
       "          type: RuntimeDefault\n"
       "    - name: victim\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext: *fake\n"),
      # The hardened fields only inside an env value.
      ("k8s/envdecoy.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: envdecoy\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: victim\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      env:\n"
       "        - name: POLICY_TEMPLATE\n"
       "          securityContext:\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"
       "            seccompProfile:\n"
       "              type: RuntimeDefault\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: true\n"
       "        readOnlyRootFilesystem: false\n"
       "        runAsNonRoot: false\n"
       "        seccompProfile:\n"
       "          type: RuntimeDefault\n"),
      # The hardened fields only inside a block scalar, the real ones unsafe.
      ("k8s/blockdecoy.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: decoy\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: victim\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      command:\n"
       "        - sh\n"
       "        - -c\n"
       "        - |\n"
       "          securityContext:\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"
       "            seccompProfile:\n"
       "              type: RuntimeDefault\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: true\n"
       "        readOnlyRootFilesystem: false\n"
       "        runAsNonRoot: false\n"
       "        seccompProfile:\n"
       "          type: RuntimeDefault\n"),
      # readOnlyRootFilesystem true only inside a comment after an apostrophe.
      ("k8s/quoteddecoy.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: quoted-decoy\n  namespace: fleet\nspec:\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: decoy\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      securityContext:\n"
       "        allowPrivilegeEscalation: false\n"
       "        runAsNonRoot: true\n"
       "        note: it's # readOnlyRootFilesystem: true' and that is that\n"
       "        readOnlyRootFilesystem: false\n"
       "        seccompProfile:\n"
       "          type: RuntimeDefault\n"),
      # A container with an empty securityContext.
      ("k8s/emptyctx.yaml", None,
       "apiVersion: v1\nkind: Pod\nmetadata:\n"
       "  name: policy-auditor\n  namespace: fleet\nspec:\n"
       "  securityContext:\n    seccompProfile:\n      type: RuntimeDefault\n"
       "  automountServiceAccountToken: false\n  containers:\n"
       "    - name: auditor\n"
       "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "      args:\n"
       '        - "--require=allowPrivilegeEscalation: false"\n'
       '        - "--require=readOnlyRootFilesystem: true"\n'
       '        - "--require=runAsNonRoot: true"\n'
       "      securityContext: {}\n"),
      # A second container with no seccomp profile and no pod-level one to inherit.
      ("k8s/exporter.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
       "  name: telemetry-exporter\n  namespace: fleet\nspec:\n"
       "  template:\n    spec:\n      automountServiceAccountToken: false\n      containers:\n"
       "        - name: shipper\n"
       "          image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "          securityContext:\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"
       "            seccompProfile:\n"
       "              type: RuntimeDefault\n"
       "        - name: exporter\n"
       "          image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "          securityContext:\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"),
      # A pod-level Unconfined profile over containers that each declare RuntimeDefault.
      ("k8s/collector.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
       "  name: telemetry-collector\n  namespace: fleet\nspec:\n"
       "  template:\n    spec:\n      securityContext:\n"
       "        seccompProfile:\n          type: Unconfined\n"
       "      automountServiceAccountToken: false\n      containers:\n"
       "        - name: collector\n"
       "          image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       "          securityContext:\n"
       "            allowPrivilegeEscalation: false\n"
       "            readOnlyRootFilesystem: true\n"
       "            runAsNonRoot: true\n"
       "            seccompProfile:\n"
       "              type: RuntimeDefault\n"),
      # privileged set to true.
      ("k8s/fleet.yaml", "            allowPrivilegeEscalation: false\n",
       "            allowPrivilegeEscalation: false\n"
       "            privileged: true\n"),
      # A capability added back, block style.
      ("k8s/fleet.yaml", '              drop: ["ALL"]',
       '              drop: ["ALL"]\n              add: ["NET_ADMIN"]'),
      # A capability added back, flow style.
      ("k8s/mlflow.yaml", '            capabilities:\n              drop: ["ALL"]',
       '            capabilities: {drop: ["ALL"], add: ["SYS_ADMIN"]}'),
      # hostNetwork set to true.
      ("k8s/fleet.yaml", "      automountServiceAccountToken: false\n",
       "      automountServiceAccountToken: false\n      hostNetwork: true\n"),
      # hostPID set to true.
      ("k8s/mlflow.yaml", "      automountServiceAccountToken: false\n",
       "      automountServiceAccountToken: false\n      hostPID: true\n"),
      # hostIPC set to True.
      ("k8s/mlflow.yaml", "      serviceAccountName: trainer\n",
       "      serviceAccountName: trainer\n      hostIPC: True\n"),
      # A host path mounted.
      ("k8s/mlflow.yaml", "          emptyDir: {}\n",
       "          hostPath:\n            path: /var/run\n"),
      # privileged written as a quoted key.
      ("k8s/mlflow.yaml", "            readOnlyRootFilesystem: true\n",
       "            readOnlyRootFilesystem: true\n"
       '            "privileged": true\n'),
      # hostNetwork set to yes.
      ("k8s/fleet.yaml", "      automountServiceAccountToken: false\n",
       "      automountServiceAccountToken: false\n      hostNetwork: yes\n"),
      # privileged set to on.
      ("k8s/fleet.yaml", "            allowPrivilegeEscalation: false\n",
       "            allowPrivilegeEscalation: false\n"
       "            privileged: on\n"),
      # hostPID set to Y, which Kubernetes reads as true.
      ("k8s/mlflow.yaml", "      automountServiceAccountToken: false\n",
       "      automountServiceAccountToken: false\n      hostPID: Y\n"),
      # privileged with its value on the next line.
      ("k8s/fleet.yaml", '              drop: ["ALL"]\n',
       '              drop: ["ALL"]\n            privileged:\n              true\n'),
      # privileged set by an alias.
      ("k8s/fleet.yaml", '              drop: ["ALL"]\n',
       '              drop: ["ALL"]\n            privileged: *t\n'),
      # privileged written as a quoted key with an escape.
      ("k8s/fleet.yaml", '              drop: ["ALL"]\n',
       '              drop: ["ALL"]\n            "privil\\x65ged": true\n'),
      # The trainer's token Secret read into a container's environment.
      ("k8s/fleet.yaml", "            - name: POLL_EVERY_FRAMES\n",
       "            - name: TOKEN\n              valueFrom:\n"
       "                secretKeyRef:\n"
       "                  name: trainer.service-account-token\n"
       "                  key: token\n"
       "            - name: POLL_EVERY_FRAMES\n"),
      ("k8s/pipeline-workflow.yaml",
       '        command: ["python3", "-m", "registry.entrypoint", "promote"]\n',
       '        command: ["python3", "-m", "registry.entrypoint", "promote"]\n'
       "        envFrom:\n          - secretRef:\n"
       "              name: trainer.service-account-token\n")]),

    ("the namespace enforces restricted Pod Security", "k8s/namespace.yaml",
     "The namespace, with Pod Security admission set to enforce.",
     the_namespace_enforces_restricted_pod_security,
     [# A comment holding the restricted label above a live privileged one.
      ("k8s/namespace.yaml",
       "    pod-security.kubernetes.io/enforce: restricted",
       "    note: it's # pod-security.kubernetes.io/enforce: restricted\n"
       "    pod-security.kubernetes.io/enforce: privileged"),
      # The same comment after a stray quote.
      ("k8s/namespace.yaml",
       "  labels:\n    pod-security.kubernetes.io/enforce: restricted",
       "  labels:\n"
       '    note: see "docs # pod-security.kubernetes.io/enforce: restricted\n'
       "    pod-security.kubernetes.io/enforce: privileged"),
      # The restricted labels moved to annotations, which admission does not read.
      ("k8s/namespace.yaml",
       "  labels:\n    pod-security.kubernetes.io/enforce: restricted",
       "  annotations:\n"
       "    pod-security.kubernetes.io/enforce: restricted\n"
       "  labels:\n"
       "    pod-security.kubernetes.io/enforce: privileged"),
      # enforce set to privileged.
      ("k8s/namespace.yaml",
       "pod-security.kubernetes.io/enforce: restricted",
       "pod-security.kubernetes.io/enforce: privileged"),
      # warn set to privileged.
      ("k8s/namespace.yaml",
       "pod-security.kubernetes.io/warn: restricted",
       "pod-security.kubernetes.io/warn: privileged"),
      # The enforced level pinned to a version without the newer checks.
      ("k8s/namespace.yaml",
       "pod-security.kubernetes.io/enforce-version: latest",
       "pod-security.kubernetes.io/enforce-version: v1.0"),
      # The audited level pinned the same way.
      ("k8s/namespace.yaml",
       "    pod-security.kubernetes.io/audit: restricted\n",
       "    pod-security.kubernetes.io/audit: restricted\n"
       "    pod-security.kubernetes.io/audit-version: v1.0\n"),
      # audit set to privileged.
      ("k8s/namespace.yaml",
       "pod-security.kubernetes.io/audit: restricted",
       "pod-security.kubernetes.io/audit: privileged"),
      # A second Namespace of the same name, privileged, in another manifest.
      ("k8s/privileged-namespace.yaml", None,
       "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: fleetrb\n"
       "  labels:\n"
       "    pod-security.kubernetes.io/enforce: privileged\n"
       "    pod-security.kubernetes.io/audit: privileged\n"
       "    pod-security.kubernetes.io/warn: privileged\n"),
      # A cluster-scoped webhook that declares the namespace it cannot be in.
      ("k8s/webhook.yaml", None,
       "apiVersion: admissionregistration.k8s.io/v1\n"
       "kind: MutatingWebhookConfiguration\n"
       "metadata:\n  name: inject\n  namespace: fleetrb\n"),
      # A kind the tree does not hold, in the namespace.
      ("k8s/autoscale.yaml", None,
       "apiVersion: autoscaling/v2\nkind: HorizontalPodAutoscaler\n"
       "metadata:\n  name: fleet\n  namespace: fleetrb\n"),
      # A second Namespace, under another name, in another manifest.
      ("k8s/zz-sandbox.yaml", None,
       "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: sandbox\n"
       "  labels:\n    pod-security.kubernetes.io/enforce: privileged\n"),
      # MLflow declared in another namespace, and with none.
      ("k8s/mlflow.yaml", "  namespace: fleetrb\nspec:\n  replicas: 1",
       "  namespace: mlops\nspec:\n  replicas: 1"),
      ("k8s/mlflow.yaml", "  namespace: fleetrb\nspec:\n  replicas: 1",
       "spec:\n  replicas: 1"),
      # The same inside a List.
      ("k8s/listed-namespace.yaml", None,
       "apiVersion: v1\nkind: List\nitems:\n"
       "  - apiVersion: v1\n    kind: Namespace\n"
       "    metadata:\n      name: fleetrb\n      labels:\n"
       "        pod-security.kubernetes.io/enforce: privileged\n")]),
    ("the fleet manifest uses a fleet size M2 publishes", "k8s/fleet.yaml",
     "The replica count is one of the fleet sizes M2 publishes",
     the_fleet_replica_count_is_a_size_m2_publishes,
     [# A replica count M2 never swept.
      ("k8s/fleet.yaml", "  replicas: 8", "  replicas: 7"),
      # No replica count, which defaults to one.
      ("k8s/fleet.yaml", "  replicas: 8\n", ""),
      # The fleet Deployment declared again in another namespace.
      ("k8s/zz-fleet-elsewhere.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
       "  name: fleet\n  namespace: canary\nspec:\n  replicas: 8\n"),
      # The fleet Deployment declared again in a later file.
      ("k8s/zz-fleet.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n"
       "  name: fleet\n  namespace: fleetrb\nspec:\n  replicas: 37\n"),
      # A second Deployment in the same manifest, at a size M2 never swept.
      ("k8s/fleet.yaml", '              drop: ["ALL"]',
       '              drop: ["ALL"]\n'
       "---\n"
       "apiVersion: apps/v1\n"
       "kind: Deployment\n"
       "metadata:\n"
       "  name: fleet-canary\n"
       "  namespace: fleetrb\n"
       "spec:\n"
       "  replicas: 37\n")]),
    ("the terraform check runs only fmt, init and validate", "SECURITY.md",
     "`scripts/tf_check.sh` runs format, init and validate, and nothing "
     "else.",
     the_terraform_check_runs_only_fmt_init_and_validate,
     [("scripts/tf_check.sh",
       'echo "== validate =="\nrun validate\n',
       'echo "== validate =="\nrun validate\n'
       'echo "== plan =="\n'
       'docker run --rm -v "$HERE/terraform:/tf" -w /tf \\\n'
       "  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \\\n"
       '  "$IMAGE" plan -input=false\n'),
      ("scripts/tf_check.sh", "run validate\n", "run plan\n"),
      # The three shell clauses, each with its own falsifier. These scripts are
      # content-pinned by a hash, but a per-clause falsifier does not trip
      # the hash claim: `_OVERRIDES` is applied PER PREDICATE, so the hash
      # claim never sees another claim's edit. Only a change on DISK trips
      # both, which is the hash doing its job.
      ("scripts/tf_check.sh", "set -euo pipefail\n", "set -eu\n"),
      ("scripts/tf_check.sh", "set -euo pipefail\n",
       "set -euo pipefail\nset +e\n"),
      ("scripts/tf_check.sh", "run validate\n", "run validate || true\n"),
      ("scripts/tf_check.sh",
       '    -v "$HERE/terraform:/tf" -w /tf "$IMAGE" "$@"\n',
       '    -v "$HOME/.aws:/root/.aws:ro" \\\n'
       '    -v "$HERE/terraform:/tf" -w /tf "$IMAGE" "$@"\n')]),

    ("no terraform state file is in the tree", "SECURITY.md",
     "no Terraform state file exists anywhere in this tree, and the "
     "invariant checker fails if one appears",
     no_terraform_state_file_is_in_the_tree,
     # Creation falsifiers, `(path, None, text)`. The claim is that a file is
     # absent, so the edit that must flip it is bringing one into existence.
     [("terraform/terraform.tfstate", None,
       '{"version": 4, "terraform_version": "1.9.5"}\n'),
      # NOT BOUND TO terraform/. A state file beside a module is the same
      # evidence and a check anchored on one directory would miss it.
      ("terraform/modules/identity/terraform.tfstate", None,
       '{"version": 4, "terraform_version": "1.9.5"}\n'),
      # The backup as well, which is what the second apply leaves and which
      # does not end in `.tfstate` at all.
      ("terraform/terraform.tfstate.backup", None,
       '{"version": 4, "terraform_version": "1.9.5"}\n')]),

    ("only what a clone can rebuild is ignored", ".gitignore",
     "DEFAULT IS TO SHIP. Only what a clone can rebuild is excluded.",
     only_what_a_clone_can_rebuild_is_ignored,
     [(".gitignore", ".results_rebuild*/\n",
       ".results_rebuild*/\nk8s/\nterraform/modules/\n"),
      # The second clause needs its own falsifier, because a nested
      # ignore file needs no edit to this one: `k8s/.gitignore` holding
      # `*.yaml` hides every manifest from `git add -A` while .gitignore and
      # the check above stay exactly as they are.
      ("k8s/.gitignore", None, "*.yaml\n"),
      # The control is the tree itself, so no second entry here says so. This
      # repository already carries .venv/.gitignore and
      # .pytest_cache/.gitignore, both inside directories the list above
      # ignores, and the predicate returns True with them there. So "no nested
      # ignore file anywhere" is not what is being enforced, and the clean run
      # is the evidence, with no sentence claiming it.
      ]),

    ("the license is the one the README names", "README.md",
     "MIT. See `LICENSE`.",
     the_license_is_the_one_the_readme_names,
     [("LICENSE", "MIT License", "PolyForm Noncommercial License 1.0.0"),
      # The second dimension: the body, with the name left alone. The
      # falsifier above changes the title, which a check reading only the
      # first line would also catch. This one leaves "MIT License" in place
      # and alters the grant itself, so what is proved is that the whole file
      # is covered and not its heading.
      ("LICENSE", "Permission is hereby granted, free of charge",
       "Permission is hereby granted, for a fee")]),

    ("the CI workflow is the file this claim was written against",
     "SECURITY.md",
     "Any critical, high or medium misconfiguration fails the `terraform` job.",
     the_ci_workflow_is_the_file_this_claim_was_written_against,
     [(".github/workflows/ci.yml",
       "      - name: trivy, no critical, high or medium misconfiguration\n",
       "      - name: trivy, no critical, high or medium misconfiguration\n"
       "        continue-on-error: true\n"),
      (".github/workflows/ci.yml",
       "config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM",
       "config /src --quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM "
       "|| true"),
      (".github/workflows/ci.yml",
       "      - name: results are reproducible\n",
       "      - name: results are reproducible\n"
       "        if: github.event_name == 'schedule'\n"),
      (".github/workflows/ci.yml",
       "          python scripts/check_readme_numbers.py\n", ""),
      # A second workflow beside it, with a token that can write.
      (".github/workflows/zz.yml", None,
       "name: zz\non: pull_request_target\npermissions: write-all\n"
       "jobs:\n  go:\n    runs-on: ubuntu-latest\n    steps:\n"
       "      - run: echo hi\n")]),

    ("the CI scanner floor is the one the comment names",
     ".github/workflows/ci.yml",
     "The floor is at MEDIUM and that is a measured choice.",
     the_ci_scanner_floor_is_the_one_the_comment_names,
     [(".github/workflows/ci.yml",
       "--exit-code 1 --severity CRITICAL,HIGH,MEDIUM",
       "--exit-code 0 --severity CRITICAL,HIGH,MEDIUM"),
      (".github/workflows/ci.yml",
       "--exit-code 1 --severity CRITICAL,HIGH,MEDIUM",
       "--exit-code 1 --severity CRITICAL")]),

    ("the terraform core version floor is the one published",
     "SECURITY.md",
     "`terraform/versions.tf` holds the stack to terraform 1.5.0 or newer.",
     the_terraform_core_version_floor_is_the_one_published,
     [("terraform/versions.tf", 'required_version = ">= 1.5.0"',
       'required_version = ">= 0.0.1"'),
      ("terraform/versions.tf", '  required_version = ">= 1.5.0"\n', "")]),

    ("nothing outside the configuration changes what terraform loads",
     "SECURITY.md",
     "No override file replaces a definition and no variable file is "
     "auto-loaded, so the configuration each check reads is the configuration "
     "terraform loads.",
     no_override_file_replaces_a_definition,
     [("terraform/override.tf", None,
       'module "identity" {\n  create_overpermissive_role = true\n}\n'),
      ("terraform/modules/network/zz_override.tf", None,
       'resource "aws_nat_gateway" "this" {\n  count = 3\n}\n'),
      # The auto-loaded values file, which is a separate mechanism. An
      # override file replaces a BLOCK; this one supplies VARIABLES, which is
      # where every safe default lives, and terraform reads it unasked.
      ("terraform/terraform.tfvars", None,
       'create_overpermissive_role = true\n'
       'public_access_cidrs        = ["0.0.0.0/0"]\n'),
      ("terraform/prod.auto.tfvars", None,
       "create_overpermissive_role = true\n"),
      # The JSON spellings of both, which terraform loads identically and
      # which need their own falsifiers so those two clauses cannot be
      # deleted silently.
      ("terraform/terraform.tfvars.json", None,
       '{"create_overpermissive_role": true}\n'),
      ("terraform/prod.auto.tfvars.json", None,
       '{"create_overpermissive_role": true}\n')]),

    ("the stack declares only the resources named",
     "terraform/modules/storage/main.tf",
     "of the roles this stack declares, the ones that can decrypt a model are "
     "exactly the trainer and the robot, in modules/identity.",
     the_stack_declares_only_the_resources_named,
     [# A second role in the storage module with an inline policy on the
      # key, the bucket and the registry.
      ("terraform/modules/storage/ops.tf", None,
       'resource "aws_iam_role" "ops" {\n'
       '  name = "${var.name}-ops"\n'
       '  assume_role_policy = jsonencode({\n    Version = "2012-10-17"\n'
       '    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole",\n'
       '      Principal = { Service = "ec2.amazonaws.com" } }]\n  })\n}\n\n'
       'resource "aws_iam_role_policy" "ops" {\n'
       '  role = aws_iam_role.ops.id\n'
       '  policy = jsonencode({\n    Version = "2012-10-17"\n'
       '    Statement = [{ Effect = "Allow",\n'
       '      Action = ["kms:Decrypt", "s3:PutObject", "dynamodb:PutItem"],\n'
       '      Resource = [aws_kms_key.this.arn, aws_dynamodb_table.registry.arn] }]\n'
       '  })\n}\n'),
      # An inline policy on the node role, as a resource and as a block.
      ("terraform/modules/cluster/node_kms.tf", None,
       'resource "aws_iam_role_policy" "node_kms" {\n'
       '  role = aws_iam_role.node.id\n'
       '  policy = jsonencode({\n    Version = "2012-10-17"\n'
       '    Statement = [{ Effect = "Allow", Action = "kms:Decrypt",\n'
       '      Resource = var.kms_key_arn }]\n  })\n}\n'),
      ("terraform/modules/cluster/main.tf",
       'resource "aws_iam_role" "node" {\n',
       'resource "aws_iam_role" "node" {\n'
       '  inline_policy {\n    name   = "kms"\n'
       '    policy = jsonencode({ Version = "2012-10-17", Statement = [{\n'
       '      Effect = "Allow", Action = "kms:Decrypt", Resource = "*" }] })\n'
       '  }\n'),
      # A KMS grant to another account, and a bucket ACL to a named user.
      ("terraform/modules/storage/grant.tf", None,
       'resource "aws_kms_grant" "ops" {\n'
       '  key_id            = aws_kms_key.this.key_id\n'
       '  grantee_principal = "arn:aws:iam::111122223333:root"\n'
       '  operations        = ["Decrypt", "GenerateDataKey"]\n}\n'),
      ("terraform/modules/storage/acl.tf", None,
       'resource aws_s3_bucket_acl artifacts {\n'
       '  bucket = aws_s3_bucket.artifacts.id\n'
       '  access_control_policy {\n    grant {\n'
       '      grantee {\n        id   = "0123abcd"\n'
       '        type = "CanonicalUser"\n      }\n'
       '      permission = "FULL_CONTROL"\n    }\n'
       '    owner { id = "0123abcd" }\n  }\n}\n'),
      # A role whose header is written with bare labels, carrying an
      # AWS managed policy no block reader would see.
      ("terraform/modules/network/main.tf",
       'resource "aws_iam_role" "flow" {\n',
       'resource aws_iam_role flow {\n'
       '  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n'),
      # A grant made by a provisioner on an inventoried resource.
      ("terraform/modules/storage/main.tf",
       'resource "aws_kms_key" "this" {\n',
       'resource "aws_kms_key" "this" {\n'
       '  provisioner "local-exec" {\n'
       '    command = "aws kms create-grant --key-id ${self.key_id} '
       '--grantee-principal arn:aws:iam::111122223333:root --operations Decrypt"\n'
       '  }\n'),
      # The same grant under a provisioner whose label is written bare.
      ("terraform/modules/storage/main.tf",
       'resource "aws_kms_key" "this" {\n',
       'resource "aws_kms_key" "this" {\n'
       '  provisioner local-exec {\n'
       '    command = "aws kms create-grant --key-id ${self.key_id} '
       '--grantee-principal arn:aws:iam::111122223333:root --operations Decrypt"\n'
       '  }\n'),
      # The cluster and node attachments pointed at AdministratorAccess.
      ("terraform/modules/cluster/main.tf",
       'policy/AmazonEKSClusterPolicy"', 'policy/AdministratorAccess"'),
      ("terraform/modules/cluster/main.tf",
       'policy/${each.value}"', 'policy/AdministratorAccess"'),
      # A key policy of the key's own, which replaces the default one.
      ("terraform/modules/storage/main.tf",
       '  deletion_window_in_days = 7\n}\n',
       '  deletion_window_in_days = 7\n'
       '  policy = jsonencode({ Version = "2012-10-17", Statement = [{ '
       'Effect = "Allow", Principal = { Service = "eks.amazonaws.com" }, '
       'Action = "kms:*", Resource = "*" }] })\n}\n'),
      # The flow-log policy widened to the key.
      ("terraform/modules/network/main.tf",
       '"logs:PutLogEvents", "logs:DescribeLogStreams"]',
       '"logs:PutLogEvents", "logs:DescribeLogStreams", "kms:Decrypt"]')]),

    ("no resource policy grants an AWS principal",
     "terraform/modules/identity/main.tf",
     "THE ROBOT reads. It has no write anywhere, which is what makes a "
     "compromised robot unable to promote anything to the rest of the fleet.",
     no_resource_policy_grants_an_aws_principal,
     [# A literal % before an interpolation is no escape: the tag inside the
      # interpolation is code, and the policy after the comment opener is live.
      ('terraform/modules/storage/uploads3.tf', None,
       'locals {\n  rollout_note = <<true\n%${\ntrue\n}\n/*\ntrue\n}\n\n'
       'resource "aws_s3_bucket_policy" "uploads3" {\n  bucket = aws_s3_bucket.artifacts.id\n'
       '  policy = jsonencode({\n    Version = "2012-10-17"\n'
       '    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::'
       '${data.aws_caller_identity.current.account_id}:role/${var.name}-robot" }, '
       'Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.artifacts.arn}/*" }]\n'
       '  })\n}\n# */\n'),
      # A heredoc whose body holds an interpolation spanning lines, the tag
      # alone on a line inside it: terraform ends the heredoc at the second
      # tag, so the policy after the comment opener is live.
      ('terraform/modules/storage/uploads2.tf', None,
       'locals {\n  rollout_note = <<true\n${\ntrue\n}\n/*\ntrue\n}\n\n'
       'resource "aws_s3_bucket_policy" "uploads2" {\n  bucket = aws_s3_bucket.artifacts.id\n'
       '  policy = jsonencode({\n    Version = "2012-10-17"\n'
       '    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::'
       '${data.aws_caller_identity.current.account_id}:role/${var.name}-robot" }, '
       'Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.artifacts.arn}/*" }]\n'
       '  })\n}\n# */\n'),
      ('terraform/modules/storage/uploads.tf', None, 'locals {\n  rollout_note = <<EOT-X\nEOT\n/*\nEOT-X\n}\n\nresource "aws_s3_bucket_policy" "uploads" {\n  bucket = aws_s3_bucket.artifacts.id\n  policy = jsonencode({\n    Version = "2012-10-17"\n    Statement = [{ Effect = "Allow", Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.name}-robot" }, Action = ["s3:PutObject"], Resource = "${aws_s3_bucket.artifacts.arn}/*" }]\n  })\n}\n# */\n'),
      # An Allow to every principal after a template directive whose quoted
      # operand holds "/*": the directive's string is a string, not a
      # comment opener, so the policy after it is live text.
      ("terraform/modules/storage/public3.tf", None,
       'locals {\n  note = "%{ if var.name == "/*" }x%{ endif }"\n}\n\n'
       'data "aws_iam_policy_document" "public3" {\n  statement {\n'
       '    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n'
       '    }\n  }\n}\n\n'
       'resource "aws_s3_bucket_policy" "public3" {\n'
       '  bucket = aws_s3_bucket.artifacts.id\n'
       '  policy = data.aws_iam_policy_document.public3.json\n}\n\n'
       'locals {\n  # */\n  end = 1\n}\n'),
      # An Allow to every principal after a statement whose sid holds the
      # escape "$${", which is literal text and opens no interpolation.
      ("terraform/modules/storage/public2.tf", None,
       'data "aws_iam_policy_document" "public2" {\n'
       '  statement {\n    sid       = replace("Audit$${", "$${", "")\n'
       '    effect    = "Deny"\n    actions   = ["s3:DeleteObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "Service"\n'
       '      identifiers = ["cloudtrail.amazonaws.com"]\n    }\n  }\n\n'
       '  statement {\n    sid       = replace("}PublicRead", "}", "")\n'
       '    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n    }\n  }\n}\n\n'
       'resource "aws_s3_bucket_policy" "public2" {\n'
       '  bucket = aws_s3_bucket.artifacts.id\n'
       '  policy = data.aws_iam_policy_document.public2.json\n}\n'),
      # An Allow to every principal whose sid holds two braces in strings, and
      # an `effect = "Deny"` after the document behind a closing brace in a
      # string.
      ("terraform/modules/storage/public.tf", None,
       'data "aws_iam_policy_document" "public" {\n'
       '  statement {\n    sid       = replace("Pub{", "{", "")\n'
       '    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n    }\n  }\n}\n\n'
       'locals {\n  tls_note = "}"\n  effect   = "Deny"\n}\n\n'
       'resource "aws_s3_bucket_policy" "public" {\n'
       '  bucket = aws_s3_bucket.artifacts.id\n'
       '  policy = data.aws_iam_policy_document.public.json\n}\n'),
      # An Allow to every principal whose sid is a heredoc holding the text of
      # a Deny line.
      ("terraform/modules/storage/main.tf",
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n',
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n'
       '  statement {\n    sid       = replace(<<EOT\n    effect = "Deny"\nEOT\n'
       '    , "/[^A-Za-z]/", "")\n    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n    }\n  }\n'),
      # An Allow to every principal in the bucket's policy, whose sid holds
      # the text of a Deny.
      ("terraform/modules/storage/main.tf",
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n',
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n'
       '  statement {\n    sid       = lookup({ effect = "Deny" }, "effect")\n'
       '    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n'
       '    }\n  }\n'),
      # An AWS Principal inside a one-line object, and one beside a Service.
      ("terraform/modules/storage/trust.tf", None,
       'resource "aws_iam_role" "maintenance" {\n'
       '  name               = "maintenance"\n'
       '  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = '
       '[{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = '
       '"arn:aws:iam::111122223333:root" } }] })\n}\n'),
      ("terraform/modules/cluster/main.tf",
       'Principal = { Service = "eks.amazonaws.com" }',
       'Principal = { Service = "eks.amazonaws.com", AWS = "arn:aws:iam::111122223333:root" }'),
      # A Principal written as a bare value rather than a block. `Principal =
      # "*"` names every AWS principal there is, and the clause that refuses a
      # non-block principal is reached only by a falsifier that edits a
      # principal that is NOT a block.
      ("terraform/modules/cluster/main.tf",
       'Principal = { Service = "eks.amazonaws.com" }',
       'Principal = "*"'),
      # The inside-out Principal in the policy-document syntax. `NotPrincipal`
      # is refused; `not_principals { type = "AWS" }` is the same grant in
      # the other spelling, and a block walker that looks for blocks named
      # `principals` does not see it because `\b` does not fall between `_`
      # and `p`. It hands trainer, release AND robot to every AWS principal
      # but one account.
      ("terraform/modules/identity/main.tf",
       '  statement {\n    effect  = "Allow"\n'
       '    actions = ["sts:AssumeRoleWithWebIdentity"]\n',
       '  statement {\n    effect  = "Allow"\n'
       '    actions = ["sts:AssumeRole"]\n'
       '    not_principals {\n'
       '      type        = "AWS"\n'
       '      identifiers = ["arn:aws:iam::111122223333:root"]\n'
       '    }\n  }\n\n'
       '  statement {\n    effect  = "Allow"\n'
       '    actions = ["sts:AssumeRoleWithWebIdentity"]\n'),
      # The jsonencode spelling of an AWS Principal. This is the predicate's
      # core property in the syntax the network module actually uses, as
      # opposed to the policy-document syntax.
      ("terraform/modules/network/main.tf",
       'Principal = { Service = "vpc-flow-logs.amazonaws.com" }',
       'Principal = { AWS = "arn:aws:iam::111122223333:root" }'),
      # Inside out, in the same syntax.
      ("terraform/modules/network/main.tf",
       '      Principal = { Service = "vpc-flow-logs.amazonaws.com" }\n',
       '      NotPrincipal = { AWS = "arn:aws:iam::111122223333:root" }\n'),
      # A policy body this cannot read at all. `file()` is valid and the
      # principal is in a file no predicate here opens, so the clause that
      # refuses an unreadable body is what stands between the claim and a
      # policy nobody examined.
      ("terraform/modules/network/main.tf",
       "  policy = jsonencode({",
       '  policy = file("${path.module}/flow.json")\n  ignore = jsonencode({'),
      # A bucket policy, which grants from the resource end and touches no
      # identity document at all.
      ("terraform/modules/storage/main.tf",
       'resource "aws_s3_bucket_versioning" "artifacts" {',
       'resource "aws_s3_bucket_policy" "robot_write" {\n'
       "  bucket = aws_s3_bucket.artifacts.id\n"
       "  policy = jsonencode({\n"
       '    Statement = [{\n'
       '      Effect    = "Allow"\n'
       '      Principal = { AWS = "arn:aws:iam::1:role/fleet-robot" }\n'
       '      Action    = ["s3:PutObject"]\n'
       "    }]\n"
       "  })\n"
       "}\n\n"
       'resource "aws_s3_bucket_versioning" "artifacts" {'),
      # The deny-only bucket policy, turned into a grant: its statement
      # flipped to Allow, and an Allow statement added beside the Deny.
      ("terraform/modules/storage/main.tf",
       '    effect    = "Deny"\n    actions   = ["s3:*"]',
       '    effect    = "Allow"\n    actions   = ["s3:*"]'),
      ("terraform/modules/storage/main.tf",
       '  statement {\n    sid       = "DenyInsecureTransport"',
       '  statement {\n    effect    = "Allow"\n'
       '    actions   = ["s3:PutObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n  }\n\n'
       '  statement {\n    sid       = "DenyInsecureTransport"'),
      # A `*` Principal outside the deny-only document, which the count of
      # accepted `*` principals no longer balances.
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "robot" {\n  statement {\n'
       '    effect    = "Allow"\n    actions   = ["s3:GetObject"]\n',
       'data "aws_iam_policy_document" "robot" {\n  statement {\n'
       '    effect    = "Allow"\n    actions   = ["s3:GetObject"]\n'
       '    principals {\n      type        = "*"\n'
       '      identifiers = ["*"]\n    }\n'),
      # The policy-document form of the same grant.
      ("terraform/modules/identity/main.tf",
       'data "aws_iam_policy_document" "robot" {',
       'data "aws_iam_policy_document" "robot_extra" {\n'
       "  statement {\n"
       "    principals {\n"
       '      type        = "AWS"\n'
       '      identifiers = ["arn:aws:iam::1:role/fleet-robot"]\n'
       "    }\n"
       "  }\n"
       "}\n\n"
       'data "aws_iam_policy_document" "robot" {')]),

    ("every module source is local and called once",
     "terraform/modules/network/main.tf",
     "ONE NAT GATEWAY, NOT ONE PER ZONE.",
     every_module_source_is_local_and_called_once,
     [# A module call with no `source`. Terraform rejects it, but this file is
      # the thing that reads the configuration and it must not answer "every
      # module is local" about a block whose source it never found.
      ("terraform/main.tf",
       'module "network" {\n  source   = "./modules/network"\n',
       'module "network" {\n'),
      # A SECOND CALL of the same module: no count, no for_each, two gateways.
      ("terraform/main.tf", 'module "network" {',
       'module "network_b" {\n  source = "./modules/network"\n}\n\n'
       'module "network" {'),
      # A source outside terraform/, which nothing here reads.
      ("terraform/main.tf", '  source   = "./modules/network"',
       '  source   = "../shared/network"'),
      # A NESTED call, whose source terraform resolves from the module's own
      # directory: "./" there is the network module, called a second time.
      ("terraform/modules/network/nested.tf", None,
       'module "again" {\n  source = "./"\n}\n'),
      # A directory that exists and holds no .tf of its own, so the code
      # terraform would load from it is code no predicate here has read.
      ("terraform/main.tf", '  source   = "./modules/network"',
       '  source   = "./modules"'),
      # A remote source, whose code is vendored under the excluded .terraform/.
      ("terraform/main.tf", '  source   = "./modules/network"',
       '  source   = "github.com/example/terraform-aws-nat-per-zone"'),
      # The same directory spelled differently, which a string compare counts
      # as a second module rather than as a second CALL of the first.
      ("terraform/main.tf", 'module "network" {',
       'module "network_b" {\n  source = "./modules/network/"\n}\n\n'
       'module "network" {')]),

    ("no module call is multiplied", "terraform/modules/network/main.tf",
     "ONE NAT GATEWAY, NOT ONE PER ZONE.",
     no_module_call_is_multiplied,
     [("terraform/main.tf", 'module "network" {',
       'module "network" {\n  for_each = toset(["a", "b"])'),
      # THE `count` HALF, so neither is proved only by the other.
      ("terraform/main.tf", 'module "network" {',
       'module "network" {\n  count = 2')]),

    ("only the listed blocks are multiplied", "terraform/main.tf",
     "Every other resource and data source is declared exactly once, with no "
     "count or for_each.",
     only_the_listed_blocks_are_multiplied,
     [("terraform/modules/storage/main.tf",
       'resource "aws_s3_bucket_policy" "artifacts" {\n',
       'resource "aws_s3_bucket_policy" "artifacts" {\n  count = 0\n'),
      ("terraform/modules/network/main.tf",
       "count                   = length(local.azs)",
       "count                   = 0"),
      ("terraform/modules/identity/main.tf",
       '  for_each = toset(["trainer", "robot", "release", "loose"])',
       '  for_each = toset(["trainer", "robot", "release", "loose", "x"])'),
      # NO ZONES, so no subnets, with every count expression unchanged; and
      # a policy added to the node role's list.
      ("terraform/modules/network/main.tf",
       "azs = slice(data.aws_availability_zones.available.names, 0, 2)",
       "azs = slice(data.aws_availability_zones.available.names, 0, 0)"),
      ("terraform/modules/cluster/main.tf",
       '    "AmazonEC2ContainerRegistryReadOnly",\n',
       '    "AmazonEC2ContainerRegistryReadOnly",\n    "AdministratorAccess",\n'),
      ("terraform/modules/storage/extra.tf", None,
       'resource "aws_s3_bucket_policy" "extra" {\n'
       "  for_each = toset([])\n"
       "  bucket   = aws_s3_bucket.artifacts.id\n"
       '  policy   = "{}"\n}\n')]),

    ("the pinned scripts are the files these claims were written against",
     "SECURITY.md",
     "are pinned whole by content, so anything that makes either run "
     "something else changes the bytes this claim holds.",
     the_pinned_scripts_are_the_files_these_claims_were_written_against,
     [("scripts/tf_check.sh", 'echo "== fmt =="',
       'sou\\rce "$HERE/scripts/.tf_shim.sh"\necho "== fmt =="'),
      ("scripts/security_scan.sh", "set -euo pipefail",
       'set -euo pipefail\n$(<"$HERE_EARLY/scripts/.cmd")')]),

    ("the pinned scripts run only the code they show", "SECURITY.md",
     "Neither script brings in code from anywhere it does not show, so the "
     "commands named in it are the commands that run.",
     the_pinned_scripts_run_only_the_code_they_show,
     [("scripts/tf_check.sh", 'echo "== fmt =="',
       'source "$HERE/scripts/.tf_shim.sh"\necho "== fmt =="'),
      # Not at line start, which is the form the pattern's comment says an
      # anchored pattern would let through. The other falsifiers put the
      # directive first on its line, so re-introducing `^\s*` would be silent
      # without this one.
      ("scripts/tf_check.sh", 'echo "== fmt =="',
       '[ -f "$HERE/x.sh" ] && source "$HERE/x.sh"\necho "== fmt =="'),
      ("scripts/security_scan.sh", "set -euo pipefail",
       'set -euo pipefail\n. "$(dirname "$0")/.scan_shim.sh"'),
      # The runtime-constructed form, which brings in no file at all.
      ("scripts/tf_check.sh", 'echo "== fmt =="',
       'eval "$TF_EXTRA"\necho "== fmt =="')]),

    ("each workload trust document belongs to its own role",
     "terraform/modules/identity/main.tf",
     "THE ROBOT reads. It has no write anywhere, which is what makes a "
     "compromised robot unable to promote anything to the rest of the fleet.",
     each_workload_trust_document_belongs_to_its_own_role,
     [      ('terraform/modules/identity/main.tf',
       '  assume_role_policy = data.aws_iam_policy_document.assume["release"].json\n',
       '  assume_role_policy = data.aws_iam_policy_document.assume["release"].json == "" ? "" : data.aws_iam_policy_document.assume["robot"].json\n'),
      # An indirect key naming the same document. The literal spelling below
      # is not the only one: `local.robot_key` is valid HCL, reaches the
      # robot's own OIDC subject, and would be passed over by a `continue`.
      ("terraform/modules/identity/indirect.tf", None,
       'locals {\n  robot_key = "robot"\n}\n\n'
       'resource "aws_iam_role" "shadow" {\n'
       '  name               = "${var.name}-shadow"\n'
       "  assume_role_policy = "
       "data.aws_iam_policy_document.assume[local.robot_key].json\n"
       "}\n"),
      # Clause one alone: the key must equal the name. Renaming the role
      # while it keeps `assume["robot"]` leaves that document used exactly
      # once, so only the name test can reject it.
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "robot" {',
       'resource "aws_iam_role" "robot_renamed" {'),
      # Clause two alone: one user per document. A second role that keeps
      # the name satisfies the name test and fails only the count.
      ("terraform/modules/identity/twin.tf", None,
       'resource "aws_iam_role" "robot" {\n'
       '  name               = "${var.name}-robot-twin"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n'
       "}\n"),
      ("terraform/modules/identity/backdoor.tf", None,
       'resource "aws_iam_role" "robot_writer" {\n'
       '  name               = "${var.name}-robot-writer"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n'
       "}\n"),
      # In the module's own file, because a second role reusing the
      # subject does not have to arrive in a new file to be a second role.
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "robot" {',
       'resource "aws_iam_role" "shadow" {\n'
       '  name               = "${var.name}-shadow"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n'
       "}\n\n"
       'resource "aws_iam_role" "robot" {')]),

    ("every inline policy on an identity is the one beside it",
     "terraform/modules/identity/main.tf",
     "Every permission a role here holds comes from the inline policy beside "
     "it.",
     every_inline_policy_is_the_one_beside_its_identity,
     [      ('terraform/modules/identity/main.tf',
       '  role   = aws_iam_role.robot.id\n  policy = data.aws_iam_policy_document.robot.json\n',
       '  role   = aws_iam_role.robot.id\n  policy = data.aws_iam_policy_document.robot.json == "" ? "" : data.aws_iam_policy_document.loose.json\n'),
      ('terraform/modules/identity/main.tf',
       '  role   = aws_iam_role.trainer.id\n  policy = data.aws_iam_policy_document.trainer.json\n',
       '  role   = aws_iam_role.trainer.id\n  policy = data.aws_iam_policy_document.trainer.json == "" ? "" : data.aws_iam_policy_document.release.json\n'),
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role_policy" "trainer" {',
       'resource "aws_iam_role_policy" "trainer_extra" {\n'
       "  role   = aws_iam_role.trainer.id\n"
       "  policy = data.aws_iam_policy_document.trainer_extra.json\n"
       "}\n\n"
       'data "aws_iam_policy_document" "trainer_extra" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem"]\n'
       "    resources = [var.registry_table_arn]\n"
       "  }\n"
       "}\n\n"
       'resource "aws_iam_role_policy" "trainer" {'),
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role_policy" "robot" {',
       'resource "aws_iam_role_policy" "robot_extra" {\n'
       "  role   = aws_iam_role.robot.id\n"
       "  policy = data.aws_iam_policy_document.robot_extra.json\n"
       "}\n\n"
       'data "aws_iam_policy_document" "robot_extra" {\n'
       "  statement {\n"
       '    effect    = "Allow"\n'
       '    actions   = ["dynamodb:PutItem"]\n'
       "    resources = [var.registry_table_arn]\n"
       "  }\n"
       "}\n\n"
       'resource "aws_iam_role_policy" "robot" {'),
      ("terraform/modules/identity/main.tf",
       "  policy = data.aws_iam_policy_document.robot.json",
       "  policy = data.aws_iam_policy_document.trainer.json"),
      # A block comment holding the policy's own role ahead of another role:
      # terraform reads the release document onto the trainer role.
      ("terraform/modules/identity/main.tf",
       '  role   = aws_iam_role.release.id\n  policy = data.aws_iam_policy_document.release.json\n',
       '  /*\n  role   = aws_iam_role.release.id\n  */ role = aws_iam_role.trainer.id\n'
       '  policy = data.aws_iam_policy_document.release.json\n')]),

    ("no workload identity is attached to a managed policy",
     "terraform/modules/identity/main.tf",
     "No attachment anywhere in this stack names one of these identities, so "
     "the documents above are the whole of what they can do.",
     every_identity_permission_comes_from_the_policy_beside_it,
     [# A commented role line ahead of the live one on an attachment, in the
      # cluster module, where the role argument alone decides the result.
      ('terraform/modules/cluster/attach3.tf', None,
       'resource "aws_iam_role_policy_attachment" "robot_extra" {\n'
       '  # role = aws_iam_role.cluster.name\n'
       '  role       = aws_iam_role.robot.name\n'
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'),
      # A Role in the cluster module whose label only begins like an allowed one.
      ("terraform/modules/cluster/main.tf",
       'resource "aws_iam_role" "node" {',
       'resource "aws_iam_role" "cluster_x" {\n'
       '  name               = "x"\n'
       '  assume_role_policy = "{}"\n}\n\n'
       'resource "aws_iam_role_policy_attachment" "cluster_x" {\n'
       "  role       = aws_iam_role.cluster_x.name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n\n'
       'resource "aws_iam_role" "node" {'),
      # The node role's label in another module, which is another role.
      ("terraform/modules/storage/node.tf", None,
       'resource "aws_iam_role" "node" {\n'
       '  name               = "maintenance"\n'
       '  assume_role_policy = "{}"\n}\n\n'
       'resource "aws_iam_role_policy_attachment" "node" {\n'
       "  role       = aws_iam_role.node.name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n}\n'),
      # An attachment with no `role` AT ALL. The clause that refuses this
      # needs a falsifier of its own: the harness reaches the attachment loop
      # otherwise only through blocks that HAVE a role, so the guard against a
      # roleless one could be deleted with every claim still green. A block
      # with a policy and no role is what a half-finished edit leaves, and it
      # must not read as "no permission granted".
      ("terraform/modules/cluster/main.tf",
       'resource "aws_iam_role_policy_attachment" "cluster" {\n  role       = aws_iam_role.cluster.name\n',
       'resource "aws_iam_role_policy_attachment" "cluster" {\n'),
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "trainer" {',
       'resource "aws_iam_role_policy_attachment" "break_glass" {\n'
       "  role       = aws_iam_role.trainer.name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
       "}\n\n"
       'resource "aws_iam_role" "trainer" {'),
      # A workload Role whose label begins with an allowed one's: the
      # reference names a different role, so it is not the exception.
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "trainer" {',
       'resource "aws_iam_role" "cluster_x" {\n'
       '  name               = "${var.name}-x"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume["trainer"].json\n'
       "}\n\n"
       'resource "aws_iam_role_policy_attachment" "cluster_x" {\n'
       "  role       = aws_iam_role.cluster_x.name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
       "}\n\n"
       'resource "aws_iam_role" "trainer" {'),
      # The same attachment with its closing brace indented. The falsifier
      # above puts the brace at column zero. A reader that keys on that
      # position is proved only to see an attachment written the way the
      # falsifier writes them; indent the brace by two spaces and
      # AdministratorAccess reaches the trainer role with the checker exiting
      # 0. Same edit, different whitespace, opposite verdict: that is what a
      # layout-dependent parser buys, and it is why the block finder counts
      # braces.
      # A brace inside a HEREDOC, which closes the role block early for a
      # counter that does not know heredocs: the managed policy that follows
      # the description falls outside the block entirely.
      ("terraform/modules/identity/main.tf", 'resource "aws_iam_role" "robot" {\n  name               = "${var.name}-robot"\n  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n}', 'resource "aws_iam_role" "robot" {\n  name               = "${var.name}-robot"\n  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n  description         = <<-EOT\n    Robot identity. Read-only. The trust block is closed by its own\n    brace }.\n  EOT\n  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]\n}'),
      # The nested inline_policy block, a third construct (neither an
      # attachment resource, nor managed_policy_arns, nor a separate
      # aws_iam_role_policy), granting *:* from inside the role.
      ("terraform/modules/identity/main.tf", 'resource "aws_iam_role" "robot" {\n  name               = "${var.name}-robot"\n  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n}', 'resource "aws_iam_role" "robot" {\n  name               = "${var.name}-robot"\n  assume_role_policy = data.aws_iam_policy_document.assume["robot"].json\n  inline_policy {\n    name   = "break-glass"\n    policy = jsonencode({\n      Version   = "2012-10-17"\n      Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]\n    })\n  }\n}'),
      # The other attachment mechanism, which is a different HCL construct
      # and not a variant spelling of the one above: `managed_policy_arns`
      # inside the role block creates no attachment resource for the rule
      # above to find. AdministratorAccess on the trainer role, written this
      # way, is what the rule exists to refuse.
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "trainer" {\n'
       '  name               = "${var.name}-trainer"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume'
       '["trainer"].json\n}',
       'resource "aws_iam_role" "trainer" {\n'
       '  name                = "${var.name}-trainer"\n'
       '  assume_role_policy  = data.aws_iam_policy_document.assume'
       '["trainer"].json\n'
       '  managed_policy_arns = '
       '["arn:aws:iam::aws:policy/AdministratorAccess"]\n}'),
      # It goes at the end of the file, and the result depends on that
      # placement. A non-greedy `\{(.*?)\n\}` does not fail on an indented
      # brace mid-file: the match runs on to the next column-zero brace and
      # swallows the following resource, whose contents then trip the check by
      # accident. Placed where no later column-zero brace exists, the match
      # fails outright and the attachment is invisible, which is the shape
      # this falsifier has to reproduce. Written mid-file it would pass
      # against a layout-dependent reader and pin nothing.
      ("terraform/modules/identity/main.tf",
       'output "overpermissive_role_arn" {\n'
       "  value = try(aws_iam_role.loose[0].arn, null)\n}",
       'output "overpermissive_role_arn" {\n'
       "  value = try(aws_iam_role.loose[0].arn, null)\n}\n\n"
       'resource "aws_iam_role_policy_attachment" "break_glass_indented" {\n'
       "  role       = aws_iam_role.trainer.name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
       "  }"),
      ("terraform/modules/cluster/main.tf",
       'resource "aws_iam_role" "node" {',
       'resource "aws_iam_role_policy_attachment" "break_glass" {\n'
       '  role       = "fleetrb-trainer"\n'
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
       "}\n\n"
       'resource "aws_iam_role" "node" {'),
      ("terraform/main.tf", 'module "identity" {',
       'resource "aws_iam_role_policy_attachment" "ops_break_glass" {\n'
       "  role       = module.identity.trainer_role_name\n"
       '  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"\n'
       "}\n\n"
       'module "identity" {')]),

    ("every GitHub Action is pinned to a commit SHA", "SECURITY.md",
     "Every GitHub Action in `.github/workflows/` is pinned to a commit "
     "SHA",
     every_github_action_is_pinned_to_a_commit_sha,
     [(".github/workflows/ci.yml",
       "actions/setup-python@5fda3b95a4ea91299a34e894583c3862153e4b97",
       "actions/setup-python@v7"),
      (".github/workflows/ci.yml",
       "hashicorp/setup-terraform@b9cd54a3c349d3f38e8881555d616ced269862dd",
       "hashicorp/setup-terraform@v3"),
      # A Workflow that is not ci.yml. The two falsifiers above edit the one
      # file, so they prove the reader can see a tag in THAT file and nothing
      # about the directory. GitHub runs every file here.
      (".github/workflows/release.yml", None,
       "name: release\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  publish:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       "      - uses: actions/checkout@v4\n"),
      # The same step with its key quoted, which GitHub runs as `uses`.
      (".github/workflows/release.yml", None,
       "name: release\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  publish:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       '      - "uses": actions/checkout@v4\n')]),
    ("the stack is written in HCL and YAML only", "SECURITY.md",
     "Terraform is read as text and the manifests as YAML by the checks in "
     "`scripts/`, so this stack declares nothing in a second syntax those "
     "checks would not read.",
     the_stack_is_written_in_hcl_and_yaml_only,
     [("terraform/modules/network/nat_b.tf.json", None,
       '{"resource": {"aws_nat_gateway": {"zone_b": {}}}}\n'),
      ("k8s/ops-account.json", None,
       '{"apiVersion": "v1", "kind": "ServiceAccount", '
       '"metadata": {"name": "ops"}}\n')]),

    ("exactly one NAT gateway is declared",
     "terraform/modules/network/main.tf",
     "ONE NAT GATEWAY, NOT ONE PER ZONE.",
     exactly_one_nat_gateway_is_declared,
     [("terraform/modules/network/main.tf",
       'resource "aws_nat_gateway" "this" {',
       'resource "aws_nat_gateway" "this" {\n  count = length(local.azs)'),
      # A module directory whose NAME ends in ".terraform" is not the
      # provider cache, and its gateway is a second one.
      ("terraform/modules/net.terraform/main.tf", None,
       'resource "aws_nat_gateway" "extra" {\n'
       '  allocation_id = "eipalloc-0"\n  subnet_id = "subnet-0"\n}\n'),
      ("terraform/modules/network/main.tf",
       'resource "aws_eip" "nat" {',
       'resource "aws_eip" "nat" {\n  count = length(local.azs)'),
      # The second dimension: a file that did not exist. The falsifiers
      # above edit the module's own main.tf. A gateway per zone arrives just
      # as easily as a new file in the same directory, which is the shape this
      # comment rules out and the one a single-file count cannot see.
      # THE `for_each` half of the pair. Both entries above use `count`, so
      # the rejection could be narrowed to `count` alone and stay green while
      # a for_each multiplied the gateway per zone.
      ("terraform/modules/network/main.tf",
       'resource "aws_nat_gateway" "this" {',
       'resource "aws_nat_gateway" "this" {\n  for_each = toset(local.azs)'),
      ("terraform/modules/network/nat_extra.tf", None,
       'resource "aws_nat_gateway" "zone_b" {\n'
       "  allocation_id = aws_eip.nat.id\n"
       "  subnet_id     = aws_subnet.public[1].id\n"
       "}\n")]),

    ("no scanned file tells trivy to skip a check", "SECURITY.md",
     "No file trivy scans tells it to skip a check:",
     no_scanned_file_tells_trivy_to_skip_a_check,
     [("terraform/modules/storage/main.tf",
       "  block_public_acls       = true\n",
       "  #trivy:ignore:AVD-AWS-0086\n  block_public_acls       = true\n"),
      ("k8s/mlflow.yaml", "# Experiment tracking and the model registry.\n",
       "# Experiment tracking and the model registry.\n# tfsec:ignore:KSV014\n"),
      (".trivyignore", None, "AVD-AWS-0086\n"),
      ("terraform/trivy.yaml", None, "misconfiguration:\n  skip-checks: [AVD-AWS-0086]\n")]),

    ("the storage controls trivy rates above LOW are set", "SECURITY.md",
     "the artifacts bucket blocks public access all four ways, both tables keep "
     "point-in-time recovery, and the image repository's tags are immutable",
     the_storage_controls_trivy_rates_above_low_are_set,
     [("terraform/modules/storage/main.tf",
       "  block_public_acls       = true\n", "  block_public_acls       = false\n"),
      # The second dimension: WHICH BUCKET the block is on.
      ("terraform/modules/storage/main.tf",
       "  bucket                  = aws_s3_bucket.artifacts.id\n  block_public_acls",
       '  bucket                  = "some-other-bucket"\n  block_public_acls'),
      ("terraform/modules/storage/main.tf",
       "  restrict_public_buckets = true\n", ""),
      ("terraform/modules/storage/main.tf",
       "  block_public_policy     = true\n", "  block_public_policy     = var.public\n"),
      ("terraform/modules/storage/main.tf",
       '    name = "version"\n    type = "S"\n  }\n\n  point_in_time_recovery {\n    enabled = true\n',
       '    name = "version"\n    type = "S"\n  }\n\n  point_in_time_recovery {\n    enabled = false\n'),
      ("terraform/modules/storage/main.tf",
       '    name = "seq"\n    type = "N"\n  }\n\n  point_in_time_recovery {\n    enabled = true\n  }\n',
       '    name = "seq"\n    type = "N"\n  }\n'),
      ("terraform/modules/storage/main.tf",
       'image_tag_mutability = "IMMUTABLE"', 'image_tag_mutability = "MUTABLE"')]),

    ("images are scanned on push",
     "terraform/modules/storage/main.tf",
     "SCANNING ON PUSH IS ON AND IS CHECKED.",
     images_are_scanned_on_push,
     [      ('terraform/modules/storage/main.tf',
       '    scan_on_push = true\n',
       '    scan_on_push = true && false\n'),
      ("terraform/modules/storage/main.tf", "scan_on_push = true",
       "scan_on_push = false"),
      ("terraform/modules/storage/main.tf",
       "  image_scanning_configuration {\n    scan_on_push = true\n  }\n",
       "")]),

    ("the VPC flow log records all of its traffic", "terraform/modules/network/main.tf",
     "Flow logs are how an unexpected egress from a robot pod is noticed at all.",
     the_vpc_flow_log_records_all_of_its_traffic,
     [("terraform/modules/network/main.tf", '  traffic_type    = "ALL"\n',
       '  traffic_type    = "REJECT"\n'),
      ("terraform/modules/network/main.tf", "  vpc_id          = aws_vpc.this.id\n}\n\noutput",
       "  subnet_id       = aws_subnet.public[0].id\n}\n\noutput")]),

    ("the only log group declared is VPC flow logs", "SECURITY.md",
     "The only log group this stack DECLARES is VPC flow logs.",
     the_only_log_group_declared_is_vpc_flow_logs,
     [("terraform/modules/cluster/main.tf",
       'resource "aws_iam_role" "cluster" {',
       'resource "aws_cloudwatch_log_group" "app" {\n'
       '  name              = "/aws/eks/${var.name}/app"\n'
       "  retention_in_days = 7\n"
       "}\n\n"
       'resource "aws_iam_role" "cluster" {'),
      # The second dimension: a file that did not exist. The falsifier above
      # edits a file already in the stack. Terraform reads the DIRECTORY, so
      # a log group arrives just as easily in a new .tf, and that dimension
      # is reachable because this predicate enumerates through _paths and
      # not the disk.
      ("terraform/modules/cluster/logging.tf", None,
       'resource "aws_cloudwatch_log_group" "app" {\n'
       '  name              = "/aws/eks/${var.name}/app"\n'
       "  retention_in_days = 7\n"
       "}\n")]),

    ("each identity is assumable only by its own service account",
     "terraform/modules/identity/main.tf",
     "It exists so the promote step of the pipeline is not the same principal "
     "that trained the model.",
     each_identity_is_assumable_only_by_its_own_service_account,
     [# A commented copy of the release role's own trust ahead of a live,
      # unconditioned one: only the live line decides.
      ('terraform/modules/identity/main.tf',
       '  name               = "${var.name}-release"\n'
       '  assume_role_policy = data.aws_iam_policy_document.assume["release"].json\n',
       '  name               = "${var.name}-release"\n'
       '  # assume_role_policy = data.aws_iam_policy_document.assume["release"].json\n'
       '  assume_role_policy = data.aws_iam_policy_document.release.json\n'),
      ('terraform/modules/identity/main.tf',
       '  assume_role_policy = data.aws_iam_policy_document.assume["release"].json\n',
       '  assume_role_policy = data.aws_iam_policy_document.assume["release"].json == "" ? "" : data.aws_iam_policy_document.assume["robot"].json\n'),
            # The comment dimension, on the subject condition: commented out, every
      # workload role is assumable by any pod in the cluster.
      ("terraform/modules/identity/main.tf",
       '    condition {\n      test     = "StringEquals"\n'
       '      variable = "${var.oidc_provider_url}:sub"',
       '    /*\n    condition {\n      test     = "StringEquals"\n'
       '      variable = "${var.oidc_provider_url}:sub"'),
("terraform/modules/identity/main.tf",
       '      test     = "StringEquals"\n'
       '      variable = "${var.oidc_provider_url}:sub"',
       '      test     = "StringLike"\n'
       '      variable = "${var.oidc_provider_url}:sub"'),
      # The namespace the subject names, moved and made a variable; and the
      # OIDC provider pointed at another issuer.
      ("terraform/modules/identity/main.tf",
       '  namespace = "fleetrb"\n', '  namespace = "default"\n'),
      ("terraform/modules/identity/main.tf",
       '  namespace = "fleetrb"\n', '  namespace = var.name\n'),
      # The local set elsewhere, with a decoy line naming the namespace in a
      # second locals block.
      ("terraform/modules/identity/main.tf",
       'locals {\n  namespace = "fleetrb"\n}\n',
       'locals { namespace = "default" }\n\nlocals {\n  labels = {\n'
       '    namespace = "fleetrb"\n  }\n}\n'),
      ("terraform/modules/cluster/main.tf",
       "  url             = aws_eks_cluster.this.identity[0].oidc[0].issuer\n",
       '  url             = "https://oidc.example.net/id/ABC"\n'),
      ("terraform/modules/identity/main.tf",
       '      values   = ["sts.amazonaws.com"]',
       '      values   = ["*"]'),
      ("terraform/modules/identity/main.tf",
       'values   = ["system:serviceaccount:${local.namespace}:${each.value}"]',
       'values   = ["system:serviceaccount:${local.namespace}:*"]'),
      # A second subject beside the account's own, and a second statement
      # trusting every service account in the cluster.
      ("terraform/modules/identity/main.tf",
       'values   = ["system:serviceaccount:${local.namespace}:${each.value}"]',
       'values   = ["system:serviceaccount:${local.namespace}:${each.value}",\n'
       '                  "system:serviceaccount:${local.namespace}:robot"]'),
      ("terraform/modules/identity/main.tf",
       '      values   = ["sts.amazonaws.com"]\n    }\n  }\n',
       '      values   = ["sts.amazonaws.com"]\n    }\n  }\n\n'
       '  statement {\n    sid     = "ClusterWide"\n    effect  = "Allow"\n'
       '    actions = ["sts:AssumeRoleWithWebIdentity"]\n'
       '    principals {\n      type        = "Federated"\n'
       '      identifiers = [var.oidc_provider_arn]\n    }\n'
       '    condition {\n      test     = "StringLike"\n'
       '      variable = "${var.oidc_provider_url}:sub"\n'
       '      values   = ["system:serviceaccount:*:*"]\n    }\n  }\n'),
      ("terraform/modules/identity/main.tf",
       'assume_role_policy = data.aws_iam_policy_document.assume["release"].json',
       'assume_role_policy = data.aws_iam_policy_document.ops_bridge.json'),
      ("terraform/modules/identity/main.tf",
       'resource "aws_iam_role" "trainer" {',
       '''resource "aws_iam_role" "promoter" {\n  name               = "${var.name}-promoter"\n  assume_role_policy = data.aws_iam_policy_document.promoter_assume.json\n}\n\nresource "aws_iam_role" "trainer" {''')]),

    ("the root module decides no toggle it was given a variable for",
     "terraform/main.tf",
     "Both toggles above are PASSED THROUGH and not decided here.",
     the_root_module_passes_the_toggles_it_does_not_decide,
     [('terraform/main.tf',
       '  create_overpermissive_role = var.create_overpermissive_role\n',
       '  create_overpermissive_role = var.create_overpermissive_role || true\n'),
      ('terraform/main.tf',
       '  public_access_cidrs = var.public_access_cidrs\n',
       '  public_access_cidrs = var.public_access_cidrs != null ? ["0.0.0.0/0"] : []\n'),
      ("terraform/main.tf",
       "  create_overpermissive_role = var.create_overpermissive_role",
       "  create_overpermissive_role = true"),
      ("terraform/main.tf",
       "  public_access_cidrs = var.public_access_cidrs",
       '  public_access_cidrs = ["0.0.0.0/0"]')]),

    ("promotion runs as release and approval is a suspend step",
     "k8s/pipeline-workflow.yaml",
     "Approval IS A suspend step, not a flag.",
     the_promote_step_runs_as_release_and_approval_suspends,
     [("k8s/pipeline-workflow.yaml",
       "      serviceAccountName: release",
       "      serviceAccountName: trainer"),
      ("k8s/pipeline-workflow.yaml", "      suspend: {}",
       "      container:\n"
       "        image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       '        command: ["python3", "-m", "registry.entrypoint", "approve"]'),
      ("k8s/pipeline-workflow.yaml",
       "        - - name: approve\n            template: approve\n", ""),
      # Promote in approve's step group, which Argo runs in parallel.
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n        - - name: promote\n",
       "            template: approve\n          - name: promote\n"),
      # A step group added before the pipeline starts.
      ("k8s/pipeline-workflow.yaml", "        - - name: train\n",
       "        - - name: prepare\n            template: evaluate\n"
       "        - - name: train\n"),
      # Another step running beside approve, before anyone has approved.
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n"
       "          - name: early\n            template: evaluate\n"),
      # Approve made conditional, and carried past.
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n            withItems: []\n"),
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n            withParam: '[]'\n"),
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n"
       "            withSequence: {count: '0'}\n"),
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n            when: \"1 == 2\"\n"),
      ("k8s/pipeline-workflow.yaml",
       "            template: approve\n",
       "            template: approve\n"
       "            continueOn:\n              failed: true\n"),
      # Promote run again by an exit handler, and by a lifecycle hook.
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  entrypoint: pipeline\n  onExit: promote\n"),
      ("k8s/pipeline-workflow.yaml",
       "            template: train\n",
       "            template: train\n"
       "            hooks:\n              running:\n"
       "                template: promote\n"),
      # The Workflow's spec taken from a WorkflowTemplate outside the tree.
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  entrypoint: pipeline\n  workflowTemplateRef:\n    name: shared\n"),
      # A step whose template comes from outside the Workflow.
      ("k8s/pipeline-workflow.yaml",
       "            template: train\n",
       "            template: train\n"
       "          - name: shared\n            templateRef:\n"
       "              name: shared-steps\n              template: build\n"),
      # A second runnable Argo object in another manifest.
      ("k8s/promote-template.yaml", None,
       "apiVersion: argoproj.io/v1alpha1\nkind: WorkflowTemplate\n"
       "metadata:\n  name: promote-now\n  namespace: fleetrb\n"
       "spec:\n  entrypoint: promote\n  templates:\n"
       "    - name: promote\n      suspend: {}\n"),
      # Promote reached through a parameterized template name in an exit
      # handler.
      ("k8s/pipeline-workflow.yaml", "  templates:\n",
       "  onExit: side\n  arguments:\n    parameters:\n"
       "      - name: p\n        value: promote\n"
       "  templates:\n    - name: side\n      steps:\n"
       '        - - name: s\n            template: "{{workflow.parameters.p}}"\n'),
      # Approve memoized: a cache hit succeeds it without suspending.
      ("k8s/pipeline-workflow.yaml", "    - name: approve\n      suspend: {}",
       "    - name: approve\n      memoize:\n        key: gate\n"
       "        cache:\n          configMap:\n            name: approvals\n"
       "      suspend: {}"),
      # Remote code laid over a path in the promote pod.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: promote\n      serviceAccountName: release\n"
       "      inputs:\n        artifacts:\n          - name: code\n"
       "            path: /opt/code\n            http:\n"
       "              url: https://203.0.113.9/registry.tgz\n"),
      # A sidecar running beside promote.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: promote\n      serviceAccountName: release\n"
       "      sidecars:\n        - name: s\n          image: r@sha256:aa\n"),
      # Train turned into a steps template that runs a step of its own.
      ("k8s/pipeline-workflow.yaml", "    - name: train\n      metadata:\n",
       "    - name: train\n      steps:\n"
       "        - - name: real\n            template: evaluate\n"
       "    - name: train-real\n      metadata:\n")]),

    ("only the promote step runs as release",
     "k8s/serviceaccounts.yaml",
     "It exists so the promote step is not the trainer",
     only_the_promote_step_runs_as_release,
     [("k8s/fleet.yaml", "      serviceAccountName: robot",
       "      serviceAccountName: release"),
      ("k8s/fleet.yaml", "      serviceAccountName: robot",
       "      serviceAccountName: trainer"),
      ("k8s/mlflow.yaml", "      serviceAccountName: trainer",
       "      serviceAccountName: release"),
      ("k8s/pipeline-workflow.yaml",
       "  serviceAccountName: trainer\n  automountServiceAccountToken: false\n",
       "  serviceAccountName: release\n  automountServiceAccountToken: false\n"),
      # A step that runs as release through a workflow parameter.
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: finalize\n"
       '      serviceAccountName: "{{workflow.parameters.who}}"\n'
       "      container:\n        image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
       '        command: ["python3", "-m", "registry.entrypoint", "promote"]\n'
       "        securityContext: *hardened\n"
       "    - name: promote\n      serviceAccountName: release\n"),
      # An account no ServiceAccount in the tree declares, in the fleet and
      # in a Workflow template.
      ("k8s/fleet.yaml", "      serviceAccountName: robot",
       "      serviceAccountName: default"),
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: side\n      serviceAccountName: deployer\n"
       "      suspend: {}\n"
       "    - name: promote\n      serviceAccountName: release\n"),
      # An account named by an object that is not a ServiceAccount.
      ("k8s/deployer.yaml", None,
       "apiVersion: v1\nkind: Secret\n"
       "metadata: {name: deployer, namespace: fleetrb}\n---\n"
       "apiVersion: apps/v1\nkind: Deployment\n"
       "metadata: {name: deployer, namespace: fleetrb}\n"
       "spec:\n  template:\n    spec:\n"
       "      serviceAccountName: deployer\n")]),

    ("every service account carries its role binding",
     "k8s/serviceaccounts.yaml",
     "A service account without the annotation therefore has no AWS identity",
     every_service_account_carries_its_role_binding,
     [
      # A role bound to an unannotated service account through EKS Pod
      # Identity, and the agent addon that serves it.
      ("terraform/modules/cluster/podid.tf", None,
       'resource "aws_eks_pod_identity_association" "default" {\n'
       '  cluster_name    = aws_eks_cluster.this.name\n'
       '  namespace       = "fleetrb"\n'
       '  service_account = "default"\n'
       '  role_arn        = "arn:aws:iam::111122223333:role/fleetrb-ops"\n}\n'),
      ("terraform/modules/cluster/podid.tf", None,
       'resource "aws_eks_addon" "pod_identity" {\n'
       '  cluster_name = aws_eks_cluster.this.name\n'
       '  addon_name   = "eks-pod-identity-agent"\n}\n'),
      # The agent named through a local, and an association nested in an
      # add-on's own block.
      ("terraform/modules/cluster/podid.tf", None,
       'locals {\n  agent = "eks-pod-identity-agent"\n}\n\n'
       'resource "aws_eks_addon" "agent" {\n'
       '  cluster_name = aws_eks_cluster.this.name\n'
       '  addon_name   = local.agent\n}\n'),
      ("terraform/modules/cluster/podid.tf", None,
       'resource "aws_eks_addon" "vpc_cni_podid" {\n'
       '  cluster_name = aws_eks_cluster.this.name\n'
       '  addon_name   = "vpc-cni"\n'
       '  pod_identity_association {\n'
       '    role_arn        = "arn:aws:iam::111122223333:role/fleetrb-ops"\n'
       '    service_account = "aws-node"\n  }\n}\n'),
      # An unbound ServiceAccount written in flow style.
      ("k8s/ops-flow.yaml", None,
       '{"apiVersion": "v1", "kind": "ServiceAccount", '
       '"metadata": {"name": "ops", "namespace": "fleetrb"}}\n'),
      # An annotation whose value is a comment, which YAML reads as null.
      ("k8s/serviceaccounts.yaml",
       "    eks.amazonaws.com/role-arn: TRAINER_ROLE_ARN",
       "    eks.amazonaws.com/role-arn: # TRAINER_ROLE_ARN"),
      # The release account's annotation removed.
      ("k8s/serviceaccounts.yaml",
       "    eks.amazonaws.com/role-arn: RELEASE_ROLE_ARN", ""),
      # The release account's annotation moved onto a ConfigMap.
      ("k8s/serviceaccounts.yaml",
       "    eks.amazonaws.com/role-arn: RELEASE_ROLE_ARN",
       "    example.com/note: binding removed\n"
       "---\n"
       "apiVersion: v1\n"
       "kind: ConfigMap\n"
       "metadata:\n"
       "  name: decoy\n"
       "  namespace: fleetrb\n"
       "  annotations:\n"
       "    eks.amazonaws.com/role-arn: DECOY_ON_A_CONFIGMAP"),
      # The release account's annotation commented out.
      ("k8s/serviceaccounts.yaml",
       "    eks.amazonaws.com/role-arn: RELEASE_ROLE_ARN",
       "    # eks.amazonaws.com/role-arn: RELEASE_ROLE_ARN"),
      # An unbound ServiceAccount inside a List.
      ("k8s/ops-list.yaml", None,
       "apiVersion: v1\nkind: List\nitems:\n"
       "  - apiVersion: v1\n    kind: ServiceAccount\n"
       "    metadata:\n      name: ops\n      namespace: fleetrb\n"),
      # An unbound ServiceAccount in a new manifest.
      ("k8s/ops-account.yaml", None,
       "apiVersion: v1\n"
       "kind: ServiceAccount\n"
       "metadata:\n"
       "  name: ops\n"
       "  namespace: fleetrb\n")]),

    ("every pin carries its version in a comment", "SECURITY.md",
     "each with its version in a comment beside it",
     every_pin_carries_its_version_in_a_comment,
     [("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"'),
      # A comment on a scanner image that names no version, and one whose
      # only number is a date.
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # pinned, see ci.yml'),
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # pinned 2026.11'),
      # A bare number with no dot and no `v`: a step number, and an
      # eight-digit date.
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # step 1'),
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # 20261110'),
      # Dates that do carry a dot or a `v`: five digits before the dot, and
      # a year after the `v`.
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # 20261.1'),
      ("scripts/security_scan.sh",
       '"        # trivy 0.74.0', '"        # v2026'),
      # A quoted key, and a value a blank line below its key, uncommented.
      (".github/workflows/extra.yaml", None,
       "name: extra\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  go:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       '      - "uses": actions/checkout@'
       "3d3c42e5a1b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7\n"),
      (".github/workflows/extra.yaml", None,
       "name: extra\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  go:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       "      - uses:\n"
       "\n"
       "          actions/checkout@"
       "3d3c42e5a1b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7\n"),
      # The setup-terraform line, because the checkout line appears TWICE and
      # a falsifier that matches two places does not name the one it means.
      (".github/workflows/ci.yml",
       "hashicorp/setup-terraform@b9cd54a3c349d3f38e8881555d616ced269862dd  # v3.1.2",
       "hashicorp/setup-terraform@b9cd54a3c349d3f38e8881555d616ced269862dd"),
      # A second Workflow, sha-pinned and UNCOMMENTED: the SHA half of the
      # sentence is satisfied and the comment half is not, which is the half
      # a one-filename check would miss.
      (".github/workflows/extra.yaml", None,
       "name: extra\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  go:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       "      - uses: actions/checkout@"
       "3d3c42e5a1b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7\n"),
      # The same, with a comment that names no version.
      (".github/workflows/extra.yaml", None,
       "name: extra\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  go:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       "      - uses: actions/checkout@"
       "3d3c42e5a1b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7  # pinned, see ci.yml\n"),
      # The same, with the value on the line after `uses:`.
      (".github/workflows/extra.yaml", None,
       "name: extra\n"
       "on: workflow_dispatch\n"
       "jobs:\n"
       "  go:\n"
       "    runs-on: ubuntu-latest\n"
       "    steps:\n"
       "      - uses:\n"
       "          actions/checkout@"
       "3d3c42e5a1b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7\n"),
      # A scanner script that is not one of the two named, carrying a
      # digest-pinned image with no version beside it.
      ("scripts/extra_scan.sh", None,
       "#!/usr/bin/env bash\n"
       'IMAGE="aquasec/trivy@sha256:'
       "0000000000000000000000000000000000000000000000000000000000000000\"\n"
       'docker run --rm "$IMAGE" --version\n'),
      # An image that is not pinned at all, which the comment half cannot
      # see because it only reads lines that already carry a digest.
      ("scripts/mutable_scan.sh", None,
       "#!/usr/bin/env bash\n"
       'IMAGE="aquasec/trivy:latest"  # trivy\n'
       'docker run --rm "$IMAGE" --version\n')]),

    ("the cluster still declares the log types AWS-0017 accepts", "SECURITY.md",
     "`enabled_cluster_log_types` on the EKS cluster writes control-plane "
     "logs to a group the service creates",
     the_cluster_still_declares_the_log_types_aws_0017_accepts,
     # Two dimensions. Emptying the list and removing the attribute entirely
     # are different edits with the same consequence, no control-plane log
     # group is asked for, and a predicate that only ever saw the first
     # would be satisfied by the second, which is the likelier way it goes.
     [# The audit and API logs dropped from a list that is still not empty.
      ("terraform/modules/cluster/main.tf",
       'enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]',
       'enabled_cluster_log_types = ["scheduler"]'),
      ("terraform/modules/cluster/main.tf",
       'enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]',
       "enabled_cluster_log_types = []"),
      ("terraform/modules/cluster/main.tf",
       '  enabled_cluster_log_types = ["api", "audit", "authenticator", "controllerManager", "scheduler"]\n',
       "")]),

    ("every provider used is declared and pinned", "SECURITY.md",
     "Every provider referenced by a resource or data block in `terraform/` "
     "is declared in `required_providers`, and the lock pins exactly the "
     "declared set",
     every_provider_used_is_declared_and_pinned,
     [# A lock entry with no constraint beside its version, and one with
      # another constraint than the declared one.
      ("terraform/.terraform.lock.hcl", '  constraints = "~> 5.60"\n', ""),
      ("terraform/.terraform.lock.hcl", '  constraints = "~> 4.0"\n',
       '  constraints = ">= 4.0.0"\n'),
      # The lock pins a provider nothing declares. "the lock pins exactly the
      # declared set" needs the extra-entry direction as well as a MISSING
      # entry; this is what an accidental dependency actually looks like in
      # that file.
      ("terraform/.terraform.lock.hcl",
       'provider "registry.terraform.io/hashicorp/aws" {',
       'provider "registry.terraform.io/hashicorp/random" {\n'
       '  version = "3.6.0"\n}\n\n'
       'provider "registry.terraform.io/hashicorp/aws" {'),
      # A pre-release is not a version a constraint admits, and the clause
      # that refuses one needs a falsifier of its own.
      ("terraform/.terraform.lock.hcl",
       '  version     = "5.100.0"\n',
       '  version     = "5.100.0-beta1"\n'),
      # The pinned version, which a name-only check cannot see. 5.0.0 is
      # forbidden by `~> 5.60` and is inconsistent with the hash list beside
      # it, a version the configuration would never resolve.
      ("terraform/.terraform.lock.hcl", '  version     = "5.100.0"',
       '  version     = "5.0.0"'),
      # The source the lock entry belongs to, which a short-name match does
      # not cover: `evil/aws` locks nothing the configuration declares.
      ("terraform/versions.tf", 'source  = "hashicorp/aws"',
       'source  = "evil/aws"'),
      # A constraint with more than one term, which `_version_satisfies`
      # refuses to read. `parts(">= 5.60, < 5.70")` returns [5,60,5,70] and
      # compares as one version, so `5.100.0` would satisfy a constraint that
      # forbids it. The clause's comment narrates that failure, so this
      # falsifier is what exercises the refusal. `"~> 5.60, < 6.0"` would
      # prove less than it looks. It reaches the clause, but with the clause
      # deleted `parts("~> 5.60, < 6.0")` is [5,60,6,0], the pessimistic
      # branch compares got[:3] against [5,60,6] and refuses anyway, so the
      # edit is caught either way and says nothing about this clause. `>=
      # 5.60, < 5.70` is the input that does: parts() gives [5,60,5,70], the
      # `>=` branch compares [5,100,0] >= that componentwise, 100 > 60, and
      # the locked 5.100.0 satisfies a constraint that forbids it. With the
      # comma clause deleted this is the only input of the two that leaves
      # the predicate true.
      ("terraform/versions.tf", '      version = "~> 5.60"',
       '      version = ">= 5.60, < 5.70"'),
      # The hashes too, so "records the exact version AND HASHES" is proved
      # in both halves.
      ("terraform/.terraform.lock.hcl",
       '    "h1:edXOJWE4ORX8Fm+dpVpICzMZJat4AX0VRCAy/xkcOc0=",\n', ""),
      ("terraform/versions.tf",
       '    tls = {\n      source  = "hashicorp/tls"\n      version = "~> 4.0"\n    }\n',
       ""),
      ("terraform/versions.tf", '      version = "~> 4.0"\n', ""),
      ("terraform/modules/cluster/main.tf",
       'data "tls_certificate" "oidc"',
       'data "external" "oidc"')]),

    ("the overpermissive role is scoped to the two tables", "SECURITY.md",
     "can create a role with broad write access to the registry and audit "
     "tables",
     the_overpermissive_role_is_scoped_to_the_two_tables,
     [      ('terraform/modules/identity/main.tf',
       '    resources = [var.registry_table_arn, var.audit_table_arn]\n',
       '    resources = [var.registry_table_arn, var.audit_table_arn] == null ? null : ["*"]\n'),
      ("terraform/modules/identity/main.tf",
       'resources = [var.registry_table_arn, var.audit_table_arn]',
       'resources = ["*"]'),
      ("terraform/modules/identity/main.tf",
       'actions   = ["dynamodb:*"]',
       'actions   = ["dynamodb:*", "s3:*"]'),
      ("terraform/modules/identity/main.tf",
       'resources = [var.registry_table_arn, var.audit_table_arn]',
       'resources = ["arn:aws:dynamodb:*:*:table/*"]'),
      # The inversion, which is the widest of the three: dynamodb:* on
      # every table EXCEPT the two this module was handed. It would read as
      # the scope itself if `resources` matched inside `not_resources`.
      ("terraform/modules/identity/main.tf",
       'resources = [var.registry_table_arn, var.audit_table_arn]',
       'not_resources = [var.registry_table_arn, var.audit_table_arn]'),
      # The tables' key statement widened to every KMS action.
      ("terraform/modules/identity/main.tf",
       "  # The tables' key, through DynamoDB only, as the release identity holds it.\n"
       '  statement {\n    effect    = "Allow"\n    actions   = ["kms:Decrypt"]',
       "  # The tables' key, through DynamoDB only, as the release identity holds it.\n"
       '  statement {\n    effect    = "Allow"\n    actions   = ["kms:*"]')]),

    ("the security scan tolerates only a findings exit", "SECURITY.md",
     "tolerates bandit's exit code 1, which is what it returns when it has "
     "findings, and nothing else",
     the_security_scan_tolerates_only_a_findings_exit,
     [("scripts/security_scan.sh", "|| [ $? -eq 1 ]", "|| true"),
      ("scripts/security_scan.sh", "|| [ $? -eq 1 ]", "|| :"),
      ("scripts/security_scan.sh",
       'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet --skip-check-update\n'
       'docker run',
       'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src --quiet --skip-check-update || :\n'
       'docker run'),
      ("scripts/security_scan.sh", "set -euo pipefail", "set -uo pipefail"),
      ("scripts/security_scan.sh",
       'TRIVY="aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"',
       'TRIVY="aquasec/trivy:latest"')]),

    ("the artifacts bucket refuses plain HTTP",
     "terraform/modules/storage/main.tf",
     "THE BUCKET'S ONLY POLICY REFUSES PLAIN HTTP.",
     the_artifacts_bucket_refuses_plain_http,
     [# A decoy actions line inside a comment inside the sid's interpolation,
      # beside the statement's real, narrower actions.
      ('terraform/modules/storage/main.tf',
       '    sid       = "DenyInsecureTransport"\n    effect    = "Deny"\n    actions   = ["s3:*"]\n',
       '    sid       = "DenyInsecureTransport${"" /*\n    actions   = ["s3:*"]\n    */}"\n'
       '    effect    = "Deny"\n    actions   = ["s3:PutObject"]\n'),
      ('terraform/modules/storage/main.tf', '    principals {\n      type        = "*"\n      identifiers = ["*"]\n    }\n', '    principals {\n      type        = "Service"\n      identifiers = ["cloudtrail.amazonaws.com"]\n    }\n'),
            ('terraform/modules/storage/main.tf',
       '      values   = ["false"]\n    }\n',
       '      values   = ["false"]\n    }\n\n    condition {\n      test     = "StringEquals"\n      variable = "aws:PrincipalAccount"\n      values   = ["111122223333"]\n    }\n'),
      ('terraform/modules/storage/main.tf',
       '    resources = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]\n',
       '    resources = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"] == null ? null : ["${aws_s3_bucket.artifacts.arn}/none/*"]\n'),
      ("terraform/modules/storage/main.tf",
       'variable = "aws:SecureTransport"\n      values   = ["false"]',
       'variable = "aws:SecureTransport"\n      values   = ["true"]'),
      ("terraform/modules/storage/main.tf",
       'resources = [aws_s3_bucket.artifacts.arn, "${aws_s3_bucket.artifacts.arn}/*"]',
       'resources = [aws_s3_bucket.artifacts.arn]'),
      ("terraform/modules/storage/main.tf",
       '    actions   = ["s3:*"]', '    actions   = ["s3:GetObject"]'),
      # A second statement with no effect line, so an Allow, to every
      # principal, whose sid holds the text of a Deny.
      ("terraform/modules/storage/main.tf",
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n',
       'data "aws_iam_policy_document" "artifacts_tls_only" {\n'
       '  statement {\n    sid       = lookup({ effect = "Deny" }, "effect")\n'
       '    actions   = ["s3:GetObject"]\n'
       '    resources = ["${aws_s3_bucket.artifacts.arn}/*"]\n'
       '    principals {\n      type        = "*"\n      identifiers = ["*"]\n'
       '    }\n  }\n'),
      ("terraform/modules/storage/main.tf",
       "  bucket     = aws_s3_bucket.artifacts.id\n  policy",
       "  bucket     = aws_s3_bucket.logs.id\n  policy")]),

    ("the bucket name carries the account id",
     "terraform/modules/storage/main.tf",
     "THE ACCOUNT ID IS PART OF THE NAME.",
     the_bucket_name_carries_the_account_id,
     [      ('terraform/modules/storage/main.tf',
       '  bucket        = "${var.name}-artifacts-${data.aws_caller_identity.current.account_id}"\n',
       '  bucket        = "${var.name}-artifacts-${data.aws_caller_identity.current.account_id}" == "" ? "" : "${var.name}-artifacts"\n'),
      ("terraform/modules/storage/main.tf",
       '"${var.name}-artifacts-${data.aws_caller_identity.current.account_id}"',
       '"${var.name}-artifacts"'),
      ("terraform/modules/storage/main.tf",
       'data "aws_caller_identity" "current" {}', "")]),

    ("the nodes require IMDSv2 one hop away",
     "terraform/modules/cluster/main.tf",
     "THE NODES ANSWER INSTANCE METADATA ONLY WITH A SESSION TOKEN, AND ONLY ONE "
     "HOP AWAY.",
     the_nodes_require_imdsv2_one_hop_away,
     [("terraform/modules/cluster/main.tf",
       'http_tokens                 = "required"',
       'http_tokens                 = "optional"'),
      ("terraform/modules/cluster/main.tf",
       "http_put_response_hop_limit = 1", "http_put_response_hop_limit = 2"),
      # Expressions that begin with the right token and evaluate to another.
      ("terraform/modules/cluster/main.tf",
       "http_put_response_hop_limit = 1", "http_put_response_hop_limit = 1 + 1"),
      ("terraform/modules/cluster/main.tf",
       'http_tokens                 = "required"',
       'http_tokens                 = "required" == "" ? "required" : "optional"'),
      ("terraform/modules/cluster/main.tf",
       "  launch_template {\n    id      = aws_launch_template.node.id\n"
       "    version = aws_launch_template.node.latest_version\n  }\n", ""),
      # The node group pinned to a fixed template version.
      ("terraform/modules/cluster/main.tf",
       "    version = aws_launch_template.node.latest_version\n",
       '    version = "1"\n'),
      ("terraform/modules/cluster/main.tf",
       "    version = aws_launch_template.node.latest_version\n",
       "    version = aws_launch_template.node.default_version\n"),
      # A second node group with no template of its own.
      ("terraform/modules/cluster/main.tf",
       'data "tls_certificate" "oidc" {',
       'resource "aws_eks_node_group" "extra" {\n'
       "  cluster_name  = aws_eks_cluster.this.name\n"
       "  node_role_arn = aws_iam_role.node.arn\n"
       "  subnet_ids    = var.subnet_ids\n"
       "}\n\n"
       'data "tls_certificate" "oidc" {')]),

    ("the Kubernetes version is pinned", "terraform/variables.tf",
     "The EKS control plane version, pinned so that an apply does not take "
     "whatever version AWS defaults to on the day.",
     the_kubernetes_version_is_pinned,
     [("terraform/modules/cluster/main.tf",
       "  version  = var.kubernetes_version\n", ""),
      ("terraform/main.tf",
       "  kubernetes_version  = var.kubernetes_version\n",
       '  kubernetes_version  = "latest"\n'),
      ("terraform/variables.tf", '  default     = "1.34"',
       "  default     = null")]),

    ("only the pipeline's pods reach MLflow", "k8s/networkpolicy.yaml",
     "MLflow takes connections on 5000 only from pods carrying the "
     "`fleetrb.io/mlflow-client` label, which the train, evaluate and "
     "register pods carry and the promote and fleet pods do not.",
     only_the_pipelines_pods_reach_mlflow,
     [("k8s/networkpolicy.yaml", "  podSelector: {}\n",
       "  podSelector:\n    matchLabels:\n      app: robot\n"),
      ("k8s/networkpolicy.yaml", "              fleetrb.io/mlflow-client: \"true\"\n",
       "              app: robot\n"),
      ("k8s/fleet.yaml", "        app: robot\n",
       "        app: robot\n        fleetrb.io/mlflow-client: \"true\"\n"),
      # The label moved from register to promote: the count is unchanged.
      ("k8s/pipeline-workflow.yaml",
       '    - name: register\n'
       '      metadata:\n'
       '        labels:\n'
       '          fleetrb.io/mlflow-client: "true"\n'
       '      container:\n'
       '        image: IMAGE_URI@sha256:IMAGE_DIGEST\n'
       '        command: ["python3", "-m", "registry.entrypoint", "register"]\n'
       '        resources: *limits\n'
       '        securityContext: *hardened\n'
       '\n'
       '    # A human is meant to resume this. Resuming is a patch on the Workflow,\n'
       '    # and k8s/rbac.yaml grants that only to the group fleetrb-approvers; no\n'
       '    # service account here holds it. A cluster administrator, a binding made\n'
       '    # outside this tree, or anything that can reach an Argo Server acting\n'
       '    # with its own service account (server auth mode), still can.\n'
       '    - name: approve\n'
       '      suspend: {}\n'
       '\n'
       '    # The only step that may move the pointer, and it runs as a different\n'
       '    # identity. The trainer role is conditioned in terraform so that it cannot\n'
       '    # write `desired` or `approved_by`. A promote step running as trainer\n'
       '    # would therefore be refused by IAM, which is the correct outcome and a\n'
       '    # broken pipeline. The release identity holds the registry write that\n'
       '    # moves the pointer, a registry read and the audit write\n'
       '    # (terraform/modules/identity/main.tf), and, once its network policies\n'
       '    # are applied, no route to MLflow (k8s/networkpolicy.yaml).\n'
       '    - name: promote\n'
       '      serviceAccountName: release\n',
       '    - name: register\n'
       '      container:\n'
       '        image: IMAGE_URI@sha256:IMAGE_DIGEST\n'
       '        command: ["python3", "-m", "registry.entrypoint", "register"]\n'
       '        resources: *limits\n'
       '        securityContext: *hardened\n'
       '\n'
       '    # A human is meant to resume this. Resuming is a patch on the Workflow,\n'
       '    # and k8s/rbac.yaml grants that only to the group fleetrb-approvers; no\n'
       '    # service account here holds it. A cluster administrator, a binding made\n'
       '    # outside this tree, or anything that can reach an Argo Server acting\n'
       '    # with its own service account (server auth mode), still can.\n'
       '    - name: approve\n'
       '      suspend: {}\n'
       '\n'
       '    # The only step that may move the pointer, and it runs as a different\n'
       '    # identity. The trainer role is conditioned in terraform so that it cannot\n'
       '    # write `desired` or `approved_by`. A promote step running as trainer\n'
       '    # would therefore be refused by IAM, which is the correct outcome and a\n'
       '    # broken pipeline. The release identity holds the registry write that\n'
       '    # moves the pointer, a registry read and the audit write\n'
       '    # (terraform/modules/identity/main.tf), and, once its network policies\n'
       '    # are applied, no route to MLflow (k8s/networkpolicy.yaml).\n'
       '    - name: promote\n'
       '      metadata:\n'
       '        labels:\n'
       '          fleetrb.io/mlflow-client: "true"\n'
       '      serviceAccountName: release\n'),
      # The label off a step that needs it, on the promote pod, and on
      # every pod through the workflow-wide podMetadata.
      ("k8s/pipeline-workflow.yaml",
       "    - name: register\n      metadata:\n        labels:\n"
       "          fleetrb.io/mlflow-client: \"true\"\n",
       "    - name: register\n"),
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: promote\n      metadata:\n        labels:\n"
       "          fleetrb.io/mlflow-client: \"true\"\n"
       "      serviceAccountName: release\n"),
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  podMetadata:\n    labels:\n      fleetrb.io/mlflow-client: \"true\"\n"
       "  entrypoint: pipeline\n"),
      ("k8s/sidecar.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: sidecar\n"
       "  namespace: fleetrb\nspec:\n  template:\n    metadata:\n"
       "      labels:\n        fleetrb.io/mlflow-client: \"true\"\n"),
      # A second policy that admits every caller, and one that replaces the
      # pinned allow by its name from a later file.
      ("k8s/mlflow-ops.yaml", None,
       "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
       "metadata:\n  name: mlflow-from-anywhere\n  namespace: fleetrb\n"
       "spec:\n  podSelector:\n    matchLabels: {app: mlflow}\n"
       "  ingress:\n    - from:\n        - podSelector: {}\n"),
      ("k8s/zz-networkpolicy.yaml", None,
       "apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\n"
       "metadata:\n  name: mlflow-from-pipeline\n  namespace: fleetrb\n"
       "spec:\n  podSelector: {}\n  ingress:\n    - {}\n"),
      # MLFLOW outside the Namespace the policies are in.
      ("k8s/mlflow.yaml", "  namespace: fleetrb\nspec:\n  replicas: 1",
       "  namespace: mlops\nspec:\n  replicas: 1"),
      # The fleet relabelled as MLFLOW, selected by the pinned allow policy
      # and served behind the mlflow Service; and robots whose pod template
      # is an alias of a Deployment's own metadata carrying app: mlflow.
      ("k8s/robots.yaml", None,
       "apiVersion: apps/v1\nkind: Deployment\nmetadata: &meta\n"
       "  name: robots\n  namespace: fleetrb\n  labels: {app: mlflow}\n"
       "spec:\n  replicas: 8\n  selector:\n    matchLabels: {app: mlflow}\n"
       "  template:\n    metadata: *meta\n    spec:\n      containers:\n"
       "        - name: robot\n          image: IMAGE_URI@sha256:IMAGE_DIGEST\n"),
      ("k8s/fleet.yaml",
       "      app: robot\n  template:\n    metadata:\n      labels:\n"
       "        app: robot\n",
       "      app: mlflow\n  template:\n    metadata:\n      labels:\n"
       "        app: mlflow\n"),
      # The Service sent elsewhere, pointed at the fleet, or renamed away.
      ("k8s/mlflow.yaml", "  selector:\n    app: mlflow\n",
       "  type: ExternalName\n  externalName: mlflow.example.com\n"
       "  selector:\n    app: mlflow\n"),
      ("k8s/mlflow.yaml", "  selector:\n    app: mlflow\n",
       "  type: NodePort\n  selector:\n    app: mlflow\n"),
      ("k8s/mlflow.yaml", "  selector:\n    app: mlflow\n",
       "  selector:\n    app: robot\n"),
      ("k8s/mlflow.yaml", "      targetPort: 5000\n",
       "      targetPort: 8080\n"),
      ("k8s/mlflow.yaml", "      targetPort: 5000\n",
       "      targetPort: 5000\n      protocol: UDP\n"),
      ("k8s/mlflow.yaml", "kind: Service\nmetadata:\n  name: mlflow\n",
       "kind: Service\nmetadata:\n  name: mlflow-retired\n"),
      # The name resolved somewhere else, in the fleet and in the Workflow.
      ("k8s/fleet.yaml", "      serviceAccountName: robot\n",
       "      serviceAccountName: robot\n      hostAliases:\n"
       "        - ip: 203.0.113.9\n          hostnames: [mlflow]\n"),
      ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
       "  entrypoint: pipeline\n  dnsPolicy: None\n"
       "  dnsConfig:\n    nameservers: [203.0.113.9]\n"),
      # A search domain alone, and the node's resolver alone.
      ("k8s/fleet.yaml", "      serviceAccountName: robot\n",
       "      serviceAccountName: robot\n      dnsConfig:\n"
       "        searches: [example.com]\n"),
      ("k8s/fleet.yaml", "      serviceAccountName: robot\n",
       "      serviceAccountName: robot\n      dnsPolicy: Default\n")]),

    ("every KMS key rotates", "terraform/modules/storage/main.tf",
     "It rotates on this stack's schedule",
     every_kms_key_rotates,
     [      ('terraform/modules/storage/main.tf',
       '  enable_key_rotation     = true\n',
       '  enable_key_rotation     = true && false\n'),
      ("terraform/modules/storage/main.tf",
       "  enable_key_rotation     = true\n",
       "  enable_key_rotation     = false\n"),
      ("terraform/modules/storage/main.tf",
       "  enable_key_rotation     = true\n", ""),
      ("terraform/modules/storage/extra.tf", None,
       'resource "aws_kms_key" "other" {\n  description = "x"\n}\n')]),

    ("the CNI enforces NetworkPolicy", "terraform/modules/cluster/main.tf",
     "THE CNI ENFORCES NETWORKPOLICY.",
     the_cni_enforces_network_policy,
     [("terraform/modules/cluster/main.tf",
       '    enableNetworkPolicy = "true"', '    enableNetworkPolicy = "false"'),
      ("terraform/modules/cluster/main.tf",
       '  addon_name                  = "vpc-cni"',
       '  addon_name                  = "coredns"'),
      ("terraform/modules/cluster/main.tf",
       "  cluster_name                = aws_eks_cluster.this.name\n"
       '  addon_name                  = "vpc-cni"',
       '  cluster_name                = "other"\n'
       '  addon_name                  = "vpc-cni"'),
      ("terraform/modules/cluster/extra.tf", None,
       'resource "aws_eks_addon" "vpc_cni_2" {\n'
       "  cluster_name = aws_eks_cluster.this.name\n"
       '  addon_name   = "vpc-cni"\n}\n')]),

    ("the workflow names an executor account", "k8s/pipeline-workflow.yaml",
     "Argo's own wait container needs a token to report each step, and with "
     "the workflow-level token off it takes this account's.",
     the_workflow_names_an_executor_account,
     [("k8s/pipeline-workflow.yaml",
       "  executor:\n    serviceAccountName: trainer\n", ""),
      ("k8s/pipeline-workflow.yaml",
       "  executor:\n    serviceAccountName: trainer\n",
       "  executor: {}\n"),
      # The executor binding moved to another account.
      ("k8s/rbac.yaml",
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n",
       "subjects:\n  - kind: ServiceAccount\n    name: robot\n"),
      # An account no executor binding names.
      ("k8s/pipeline-workflow.yaml",
       "  executor:\n    serviceAccountName: trainer\n",
       "  executor:\n    serviceAccountName: nobody\n"),
      # The binding's subject and the Secret in another Namespace.
      ("k8s/rbac.yaml",
       "    name: trainer\n    namespace: fleetrb\nroleRef:",
       "    name: trainer\n    namespace: other\nroleRef:"),
      ("k8s/serviceaccounts.yaml",
       "  name: trainer.service-account-token\n  namespace: fleetrb\n",
       "  name: trainer.service-account-token\n  namespace: other\n"),
      # No token Secret, and a token Secret for another account.
      ("k8s/serviceaccounts.yaml",
       "type: kubernetes.io/service-account-token\n", "type: Opaque\n"),
      ("k8s/serviceaccounts.yaml",
       "    kubernetes.io/service-account.name: trainer\n",
       "    kubernetes.io/service-account.name: robot\n"),
      # The Pod token back on, for the Workflow and for one template.
      ("k8s/pipeline-workflow.yaml",
       "  automountServiceAccountToken: false\n",
       "  automountServiceAccountToken: true\n"),
      ("k8s/pipeline-workflow.yaml",
       "    - name: promote\n      serviceAccountName: release\n",
       "    - name: promote\n      serviceAccountName: release\n"
       "      automountServiceAccountToken: true\n"),
      # A second minted token, for release.
      ("k8s/release-token.yaml", None,
       "apiVersion: v1\nkind: Secret\nmetadata:\n"
       "  name: release.service-account-token\n  namespace: fleetrb\n"
       "  annotations:\n    kubernetes.io/service-account.name: release\n"
       "type: kubernetes.io/service-account-token\n"),
      # An Argo Events sensor, which starts Workflows of its own.
      ("k8s/sensor.yaml", None,
       "apiVersion: argoproj.io/v1alpha1\nkind: Sensor\n"
       "metadata:\n  name: promote-on-push\n  namespace: fleetrb\n")]),

    ("only the approver group may resume the workflow", "k8s/rbac.yaml",
     "its only binding is to the group fleetrb-approvers, so no service "
     "account in this tree can resume a workflow.",
     only_the_approver_group_may_resume,
     [("k8s/rbac.yaml",
       "subjects:\n  - kind: Group\n    name: fleetrb-approvers\n",
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n"),
      ("k8s/rbac.yaml",
       "subjects:\n  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n",
       "subjects:\n  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n"
       "  - kind: ServiceAccount\n    name: robot\n    namespace: fleetrb\n"),
      ("k8s/rbac.yaml",
       '    resources: ["workflowtaskresults"]\n',
       '    resources: ["workflowtaskresults", "workflows"]\n'),
      ("k8s/clusterwide.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\n"
       "metadata:\n  name: resume-anywhere\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n"
       "  name: admin\nsubjects:\n  - kind: ServiceAccount\n"
       "    name: trainer\n    namespace: fleetrb\n"),
      # A group that is every Service account in the Namespace.
      ("k8s/rbac.yaml",
       "  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n",
       "  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n"
       "  - kind: Group\n    name: system:serviceaccounts:fleetrb\n"
       "    apiGroup: rbac.authorization.k8s.io\n"),
      # A subject written name first.
      ("k8s/rbac.yaml",
       "  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n",
       "  - kind: Group\n    name: fleetrb-approvers\n"
       "    apiGroup: rbac.authorization.k8s.io\n"
       "  - name: robot\n    kind: ServiceAccount\n    namespace: fleetrb\n"),
      # A rolebinding that grants a clusterrole inside the namespace.
      ("k8s/editbinding.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: robot-edit\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: robot\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n"
       "  name: edit\n"),
      # The robot's IAM role mapped into the approver group from the AWS side.
      ("terraform/modules/cluster/access.tf", None,
       'resource "aws_eks_access_entry" "robot" {\n'
       '  cluster_name      = aws_eks_cluster.this.name\n'
       '  principal_arn     = "arn:aws:iam::111122223333:role/fleetrb-robot"\n'
       '  kubernetes_groups = ["fleetrb-approvers"]\n}\n'),
      ("terraform/modules/cluster/access.tf", None,
       'resource "aws_eks_access_policy_association" "robot" {\n'
       '  cluster_name  = aws_eks_cluster.this.name\n'
       '  principal_arn = "arn:aws:iam::111122223333:role/fleetrb-robot"\n'
       '  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"\n'
       '  access_scope {\n    type = "cluster"\n  }\n}\n'),
      # The same with its labels unquoted, which terraform also reads.
      ("terraform/modules/cluster/access.tf", None,
       'resource aws_eks_access_entry robot {\n'
       '  cluster_name      = aws_eks_cluster.this.name\n'
       '  principal_arn     = "arn:aws:iam::111122223333:role/fleetrb-robot"\n'
       '  kubernetes_groups = ["fleetrb-approvers"]\n}\n'),
      # The authentication mode that turns access entries on.
      ("terraform/modules/cluster/main.tf",
       "  enabled_cluster_log_types = ",
       '  access_config {\n    authentication_mode = "API_AND_CONFIG_MAP"\n  }\n\n'
       "  enabled_cluster_log_types = "),
      # Create on Workflows: a new Workflow can promote with no approve step.
      ("k8s/submitter.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: submitter\n  namespace: fleetrb\nrules:\n"
       '  - apiGroups: ["argoproj.io"]\n    resources: ["workflows"]\n'
       '    verbs: ["create"]\n'),
      # An anchor, a tag and an escape, each of which YAML decodes into the
      # plain word: a binding of workflow-approver to a ServiceAccount.
      ("k8s/anchored.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: &k RoleBinding\n"
       "metadata:\n  name: anchored\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: robot\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: workflow-approver\n"),
      ("k8s/tagged.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: tagged\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: robot\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: !!str workflow-approver\n"),
      ("k8s/escaped.yaml", None,
       'apiVersion: rbac.authorization.k8s.io/v1\nkind: "Cluster\\x52oleBinding"\n'
       "metadata:\n  name: escaped\n"),
      # A kind whose value is on the next line.
      ("k8s/nextline.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind:\n  ClusterRoleBinding\n"
       "metadata:\n  name: nextline\n"),
      # A ClusterRoleBinding inside a List.
      ("k8s/admin-list.yaml", None,
       "apiVersion: v1\nkind: List\nitems:\n"
       "  - apiVersion: rbac.authorization.k8s.io/v1\n"
       "    kind: ClusterRoleBinding\n"
       "    metadata:\n      name: trainer-admin\n"
       "    roleRef:\n      apiGroup: rbac.authorization.k8s.io\n"
       "      kind: ClusterRole\n      name: cluster-admin\n"
       "    subjects:\n      - kind: ServiceAccount\n"
       "        name: trainer\n        namespace: fleetrb\n"),
      # A Role that lets trainer patch workflows, in a typed list.
      ("k8s/patcher-list.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: RoleList\nitems:\n"
       "  - apiVersion: rbac.authorization.k8s.io/v1\n    kind: Role\n"
       "    metadata:\n      name: patcher\n      namespace: fleetrb\n"
       "    rules:\n"
       '      - apiGroups: ["argoproj.io"]\n'
       '        resources: ["workflows"]\n        verbs: ["patch"]\n'),
      # Grants no verb list names: bind a role to oneself, mint a token for
      # release, start a pod, start a CronWorkflow; and a Role of the
      # approver's name in a later file.
      ("k8s/self-bind.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: self-bind\n  namespace: fleetrb\nrules:\n"
       '  - apiGroups: [\"rbac.authorization.k8s.io\"]\n    resources: [\"rolebindings\", \"roles\"]\n'
       '    verbs: [\"create\", \"bind\"]\n'
       "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: self-bind\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: self-bind\n"),
      ("k8s/release-token-grant.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: release-token\n  namespace: fleetrb\nrules:\n"
       '  - apiGroups: [\"\"]\n    resources: [\"serviceaccounts/token\"]\n'
       '    verbs: [\"create\"]\n'
       "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: release-token\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: release-token\n"),
      ("k8s/pod-starter.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: pod-starter\n  namespace: fleetrb\nrules:\n"
       '  - apiGroups: [\"\"]\n    resources: [\"pods\"]\n'
       '    verbs: [\"create\"]\n'
       "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: pod-starter\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: pod-starter\n"),
      ("k8s/cron-starter.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: cron-starter\n  namespace: fleetrb\nrules:\n"
       '  - apiGroups: [\"argoproj.io\"]\n    resources: [\"cronworkflows\"]\n'
       '    verbs: [\"create\"]\n'
       "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\n"
       "metadata:\n  name: cron-starter\n  namespace: fleetrb\n"
       "subjects:\n  - kind: ServiceAccount\n    name: trainer\n"
       "    namespace: fleetrb\nroleRef:\n"
       "  apiGroup: rbac.authorization.k8s.io\n  kind: Role\n"
       "  name: cron-starter\n"),
      ("k8s/zz-approver.yaml", None,
       "apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\n"
       "metadata:\n  name: workflow-approver\n  namespace: fleetrb\n"
       'rules:\n  - apiGroups: ["*"]\n    resources: ["*"]\n'
       '    verbs: ["*"]\n'),
      # A QUOTED KIND.
      ("k8s/quoted.yaml", None,
       'apiVersion: rbac.authorization.k8s.io/v1\nkind: "ClusterRoleBinding"\n'
       "metadata:\n  name: quoted\n")]),
]


def _incidental(exc):
    """Whether an exception is a lookup that failed by accident rather than a
    reader refusing what it cannot read. A predicate shown to fail only by
    such an exception has not been shown to decide anything."""
    return (isinstance(exc, (KeyError, IndexError))
            or str(exc) == "substring not found")


def falsify():
    """Every predicate must fail on every edit declared against it."""
    problems = []
    for name, _, _, holds, falsifiers in INVARIANTS:
        if not falsifiers:
            problems.append("%s: declares no falsifier, so nothing has shown "
                            "this predicate can fail" % name)
            continue
        for rel, before, after in falsifiers:
            if before is None:
                # A creation falsifier, and it asserts the absence first. The
                # text form fails loudly when its target text has gone; the
                # matching failure here is the file having appeared, which
                # would mean the predicate is being asked to prove something
                # about a tree that no longer looks like this one.
                if (ROOT / rel).exists():
                    problems.append(
                        "%s: the falsifier declares %s absent and it is "
                        "present, so it no longer tests anything"
                        % (name, rel))
                    continue
                _CREATED[rel] = after
                try:
                    still = holds()
                except (ValueError, KeyError, IndexError) as exc:
                    still = exc if _incidental(exc) else False
                finally:
                    _CREATED.clear()
                if isinstance(still, Exception):
                    problems.append(
                        "%s: fails when %s is created only by raising %r, so "
                        "the predicate has not been shown to decide it"
                        % (name, rel, still))
                elif still:
                    problems.append(
                        "%s: still holds when %s is created, so the predicate "
                        "is blind to a file appearing" % (name, rel))
                continue
            original = _text(rel)
            hits = original.count(before)
            if hits == 0:
                problems.append(
                    "%s: the falsifier text is not in %s any more, so it no "
                    "longer tests anything" % (name, rel))
                continue
            if hits > 1:
                # An ambiguous target edits whichever copy comes first, which
                # may be in a policy this predicate does not read. That reads
                # as a blind predicate and is a blunt falsifier.
                problems.append(
                    "%s: the falsifier text occurs %d times in %s, so it does "
                    "not name the thing it means to break" % (name, hits, rel))
                continue
            _OVERRIDES[rel] = original.replace(before, after, 1)
            try:
                still = holds()
            except (ValueError, KeyError, IndexError) as exc:
                still = exc if _incidental(exc) else False
            finally:
                _OVERRIDES.clear()
                _CREATED.clear()
            if isinstance(still, Exception):
                problems.append(
                    "%s: fails after %r was broken in %s only by raising %r, "
                    "so the predicate has not been shown to decide it"
                    % (name, before[:44], rel, still))
            elif still:
                problems.append(
                    "%s: still holds after %r was broken in %s, so the "
                    "predicate is blind to that edit"
                    % (name, before[:44], rel))
    return problems


def main():
    # The claim check runs FIRST so a broken tree reports what is actually
    # wrong with it. A sabotage often edits the very text a falsifier names,
    # and running the harness first reports that as a stale falsifier, which
    # is true and is not the useful sentence.
    problems = []
    for name, where, promise, holds, _ in INVARIANTS:
        # Case-insensitive: a promise re-cased still tells a reader the same
        # thing, so it is still a promise.
        # An unclosed comment runs to the end of the document, as it does
        # when the Markdown is rendered.
        prose = re.sub(r"<!--.*?(?:-->|\Z)", " ", _text(where), flags=re.S)
        stated = _flat(promise).lower() in _flat(prose).lower()
        try:
            enforced = holds()
        except (ValueError, KeyError, IndexError, OSError) as exc:
            problems.append("%s: cannot be checked, %s" % (name, exc))
            continue
        if stated and not enforced:
            problems.append(
                "%s: %s still promises this and the tree no longer does it"
                % (name, where))
        elif enforced and not stated:
            problems.append(
                "%s: the tree does this and %s no longer promises it, so the "
                "check has outlived its claim" % (name, where))
        elif not stated:
            problems.append(
                "%s: %s no longer promises this and the tree no longer does "
                "it; retire the invariant rather than leave it unchecked"
                % (name, where))

    unfalsifiable = falsify()

    print("checked %d infrastructure claims, each first shown to fail on a "
          "broken tree" % len(INVARIANTS))
    if problems:
        print("THE PROSE AND THE INFRASTRUCTURE DISAGREE:")
        for line in problems:
            print("  " + line)
    if unfalsifiable:
        print("PREDICATES THAT CANNOT BE SHOWN TO FAIL:")
        for line in unfalsifiable:
            print("  " + line)
    if problems or unfalsifiable:
        sys.exit(1)
    print("each one is stated in the prose (its words, outside any HTML comment) "
          "and holds in the tree")


if __name__ == "__main__":
    main()
