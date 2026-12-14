"""M2. The monitor that has to notice, and the false alarms it raises to do it.

The statistic is people reported per object looked at, per window. Not
accuracy, and NOT RECALL: the model does not see labels in production, so a
monitor cannot divide by the number of people who were really there. What it
can do is watch the rate at which people are reported and compare it against
the rate this same fleet reported before the deploy.

The telemetry also carries `person_rate_oracle`, which IS recall and is
computed from the simulator's ground truth. This class never reads it. It is
there so M2 can measure what a monitor would gain from labels it cannot have.
The README carries the answer as a measured number rather than a word, so
that a sentence here cannot go stale.

Catch rate and false alarm rate are reported together. A monitor that fires on
every deploy detects every regression and is switched off in a week, so its
catch rate alone is not a result.
"""
import statistics


class RateMonitor:
    def __init__(self, k_sigma=3.0, consecutive=2, min_baseline=8,
                 field="person_rate"):
        self.k = k_sigma
        self.consecutive = consecutive
        self.min_baseline = min_baseline
        # Which telemetry field to watch. The default is the one a real fleet
        # can produce; M2 passes the oracle field to measure the difference.
        self.field = field
        self.baseline = None
        self._run = 0

    def fit(self, windows):
        rates = [w[self.field] for w in windows]
        if len(rates) < self.min_baseline:
            raise ValueError("baseline needs >= %d windows" % self.min_baseline)
        self.baseline = (statistics.fmean(rates), statistics.stdev(rates))
        return self.baseline

    def threshold(self):
        if self.baseline is None:
            raise ValueError("fit the monitor before observing a window")
        mu, sd = self.baseline
        return mu - self.k * sd

    def observe(self, window):
        """Returns True on each window that ends a run of at least
        `consecutive` windows below the threshold, so on the window where the
        alert fires and on each one after it while the run lasts."""
        if window[self.field] < self.threshold():
            self._run += 1
        else:
            self._run = 0
        return self._run >= self.consecutive
