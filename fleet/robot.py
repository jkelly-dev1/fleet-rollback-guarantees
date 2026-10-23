"""The fleet, on a simulated clock measured in frames.

Everything runs on a clock the code advances explicitly, the way
connector-sync-guarantees does it. No sleeps, no wall time, no flakiness, and
the reported numbers are properties of the fleet rather than of the machine
that ran the test.

The unit is frames, not seconds. Seconds are a property of this rig.
Frames processed on a bad model are a property of the deployment, and they
are what matters to anyone standing near the robot.
"""
from generator.scenes import PERSON, episode
from trainer.model import ABSTAIN, predict

WINDOW = 25          # frames per telemetry window
POLL_EVERY = 120     # frames between registry polls, per robot


class Robot:
    def __init__(self, robot_id, seed, poll_every=POLL_EVERY,
                 person_drift=0.0):
        self.id = robot_id
        # `person_drift` defaults to off and takes the original code path when
        # it is. It exists so M2 can ask what its false-alarm column is worth
        # on a fleet whose person rate moves, which is what a
        # mean-minus-k-sigma monitor is most likely to fire on and what this
        # simulator otherwise holds perfectly still.
        self.episode = episode(seed, n_frames=100000 // 100,
                               objects_per_frame=6,
                               person_drift=person_drift)
        self.poll_every = poll_every
        # Phase offset so the fleet does not poll in lockstep, which is what
        # makes convergence a distribution rather than a single instant.
        self.phase = (robot_id * 37) % poll_every
        self.version = None
        self.weights = None
        self.frame_no = 0

    def maybe_poll(self, clock, registry, loader, target=None):
        """Poll on this robot's own phase and take whatever it is pointed at.

        `target` exists for M6 and defaults to the registry's one pointer. A
        staged rollout is a deployment where different robots are pointed at
        different versions at the same time, and this registry has a single
        `desired`, which is itself one of M5's findings about it. Rather than
        give the registry a second pointer it does not have, the caller may
        supply the function that answers "what should THIS robot be running",
        and the default answers exactly as before.
        """
        if (clock + self.phase) % self.poll_every != 0:
            return False
        wanted = registry.desired if target is None else target(self, registry)
        if wanted != self.version:
            self.version = wanted
            self.weights = loader(self.version)
            return True
        return False

    def step(self, abstain_below=0.0):
        """Process one frame. Returns per-frame counts."""
        f = self.episode[self.frame_no % len(self.episode)]
        self.frame_no += 1
        truth = sum(1 for _, lab in f if lab == PERSON)
        found = 0
        hit = 0
        conf_sum = 0.0
        abstained = 0
        for feats, lab in f:
            pred, conf = predict(self.weights, feats, abstain_below)
            conf_sum += conf
            if pred == ABSTAIN:
                abstained += 1
            elif pred == PERSON:
                found += 1
                if lab == PERSON:
                    hit += 1
        return {"persons_true": truth, "persons_found": found,
                "persons_hit": hit,
                "objects": len(f), "conf_sum": conf_sum,
                "abstained": abstained}


class Fleet:
    def __init__(self, n_robots, seed=900, poll_every=POLL_EVERY,
                 person_drift=0.0, watch_ids=None):
        self.person_drift = person_drift
        # Which robots the telemetry is aggregated from, which is not always
        # all of them. A canary is watched on its own signal, that is what
        # makes it a canary rather than a slower rollout, so M6 needs a fleet
        # whose monitor sees a subset while the FRAME COUNTS still cover
        # everyone, because the cost of a regression is what the whole fleet
        # ran, not what the watcher saw. `frames_on` is unaffected by this.
        self.watch_ids = None if watch_ids is None else set(watch_ids)
        self.robots = [Robot(i, seed + i, poll_every, person_drift)
                       for i in range(n_robots)]
        self.clock = 0
        self.telemetry = []        # one row per window
        self._acc = self._blank()

    def _blank(self):
        return {"persons_true": 0, "persons_found": 0, "persons_hit": 0,
                "objects": 0,
                "conf_sum": 0.0, "abstained": 0, "frames": 0,
                "frames_by_version": {}}

    def tick(self, registry, loader, abstain_below=0.0, target=None):
        """Advance the whole fleet one frame.

        Two populations, and they are not the same one. The telemetry a
        monitor reads is aggregated over `watch_ids`, all robots unless a
        caller narrowed it, because a canary is watched on its own signal. The
        frame counts are over every robot, because what a bad model cost is
        what the fleet ran, not what the watcher happened to be looking at.
        Collapsing the two would make a canary look free.
        """
        for r in self.robots:
            r.maybe_poll(self.clock, registry, loader, target)
            if r.weights is None:
                continue
            got = r.step(abstain_below)
            # The cost, always over the whole fleet.
            v = r.version
            self._acc["frames_by_version"][v] = \
                self._acc["frames_by_version"].get(v, 0) + 1
            if self.watch_ids is not None and r.id not in self.watch_ids:
                continue
            # THE SIGNAL, over the watched subset.
            for k in ("persons_true", "persons_found", "persons_hit",
                      "objects", "conf_sum", "abstained"):
                self._acc[k] += got[k]
            self._acc["frames"] += 1
        self.clock += 1
        if self.clock % WINDOW == 0:
            row = dict(self._acc)
            row["clock"] = self.clock
            # What a monitor can actually see. The model reports how many
            # people it found and the fleet knows how many objects it looked
            # at. Neither needs a label, so this statistic exists on a real
            # fleet.
            row["person_rate"] = (row["persons_found"] / row["objects"]
                                  if row["objects"] else 0.0)
            # What a monitor would see if it could read the ground truth,
            # which is recall. Recorded so M2 can measure what the labels
            # would be worth, and never read by the monitor itself.
            #
            # The numerator is hits and not finds. A person prediction on
            # a pallet is a find and is not a hit, so finds over persons_true
            # is (TP + FP) / P, which is not recall and is not bounded by 1.
            row["person_rate_oracle"] = (
                row["persons_hit"] / row["persons_true"]
                if row["persons_true"] else 0.0)
            row["mean_conf"] = (row["conf_sum"] / row["objects"]
                                if row["objects"] else 0.0)
            self.telemetry.append(row)
            self._acc = self._blank()

    def frames_on(self, version):
        return sum(w["frames_by_version"].get(version, 0)
                   for w in self.telemetry)

    def converged(self, version):
        return all(r.version == version for r in self.robots)
