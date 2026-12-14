"""A simulated network between the control plane and the regions, on the
frame clock the fleet already runs on.

Every link has a one-way latency in frames and a loss probability drawn from
one seeded generator, so a run is a function of its seed and replays exactly.
Faults are injected explicitly by the caller at the moment they start: a
partition drops every message that is sent or due on that link while it is
down, and a delay adds frames to messages sent during a stretch. Nothing here
sleeps or reads a wall clock.

A message is delivered at the start of the frame it is due, before the fleet
ticks that frame. A zero-latency link therefore delivers in the same frame it
was sent, which is what makes the single-store fleet a special case of this
one rather than a different system. Sent while a frame is being delivered, a
message such as an acknowledgement is delivered at the start of the next
frame.
"""
import random

CONTROL = "control"


class Network:
    def __init__(self, seed, latency=None, loss=0.0):
        """`latency` maps a region to its one-way frames; absent means 0."""
        self.rng = random.Random(seed)
        self.latency = dict(latency or {})
        self.loss = loss
        self.partitions = []      # (region, start, end), end exclusive
        self.delays = []          # (region, start, end, extra frames)
        self.queue = {}           # due frame -> [(dst, src, payload)]
        self.sent = 0
        self.dropped = 0

    def partition(self, region, start, end):
        self.partitions.append((region, start, end))

    def delay(self, region, start, end, extra):
        self.delays.append((region, start, end, extra))

    def down(self, region, clock):
        return any(r == region and start <= clock < end
                   for r, start, end in self.partitions)

    def send(self, clock, src, dst, payload):
        """Queue one message. The link is named by its region end."""
        region = dst if src == CONTROL else src
        self.sent += 1
        # The loss draw is taken for every message, lost or not, so the k-th
        # message sent meets the same draw whatever else is faulty. A fault
        # that changes how many messages are sent (a resend) moves the draws
        # of every message after it.
        lost = self.rng.random() < self.loss
        if lost or self.down(region, clock):
            self.dropped += 1
            return False
        due = clock + self.latency.get(region, 0)
        due += sum(extra for r, start, end, extra in self.delays
                   if r == region and start <= clock < end)
        self.queue.setdefault(due, []).append((dst, src, payload))
        return True

    def deliver(self, clock):
        """Every message due at or before `clock`, in send order per frame.

        A message whose link is down when it falls due is lost in flight.
        """
        out = []
        for due in sorted(d for d in self.queue if d <= clock):
            for dst, src, payload in self.queue.pop(due):
                region = dst if src == CONTROL else src
                if self.down(region, due):
                    self.dropped += 1
                    continue
                out.append((dst, src, payload))
        return out
