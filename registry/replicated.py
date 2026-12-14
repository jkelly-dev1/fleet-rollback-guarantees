"""The registry's `desired` pointer, replicated to regions over a network.

The control plane keeps the one Registry, so the gate, the approvals and the
audit chain are unchanged and still run in one place. What is replicated is
the answer a robot polls for. Each region holds a replica of (seq, desired),
and a robot reads its own region's replica instead of the control plane.

Every change the control plane makes carries the next sequence number. A
replica acknowledges each message it receives with the sequence it now
holds, and the control plane resends its current state to any region whose
latest acknowledgement is not current, every `retry_every` frames, so a
lost message is repaired and a partitioned region catches up when the link
returns.

An ordered replica applies a message only when its sequence is higher than
the one it holds, so a stale message that arrives late is ignored. An
arrival-order replica (`ordered=False`) applies whatever arrives last. It is
here so M7 can measure what the sequence number is worth, the way M5 keeps
the paths that go around the gate.
"""
from fleet.network import CONTROL

RETRY_EVERY = 30      # frames between resends to a region that is behind


class Replica:
    def __init__(self, region, seq, desired, ordered=True):
        self.region = region
        self.seq = seq
        self.desired = desired
        self.ordered = ordered
        self.history = [(0, seq, desired)]    # (clock, seq, desired) applied

    def receive(self, clock, seq, desired):
        if self.ordered and seq <= self.seq:
            return False
        self.seq = seq
        self.desired = desired
        self.history.append((clock, seq, desired))
        return True


class ReplicatedRegistry:
    def __init__(self, registry, network, regions, retry_every=RETRY_EVERY,
                 ordered=True):
        """Replicas start in step with the registry as it stands."""
        self.reg = registry
        self.net = network
        self.regions = list(regions)
        self.retry_every = retry_every
        self.seq = 0
        self.replicas = {r: Replica(r, 0, registry.desired, ordered)
                         for r in self.regions}
        self.acked = {r: 0 for r in self.regions}
        self.last_sent = {r: 0 for r in self.regions}

    def region_of(self, robot):
        return self.regions[robot.id % len(self.regions)]

    def desired_for(self, robot):
        return self.replicas[self.region_of(robot)].desired

    # -- changes, through the registry and then out to the regions ---------
    def promote(self, clock, version):
        self.reg.promote(clock, version)
        self._publish(clock)

    def rollback(self, clock, version, reason):
        self.reg.rollback(clock, version, reason)
        self._publish(clock)

    def _publish(self, clock):
        self.seq += 1
        for r in self.regions:
            self._send(clock, r)

    def _send(self, clock, region):
        self.net.send(clock, CONTROL, region, (self.seq, self.reg.desired))
        self.last_sent[region] = clock

    # -- one frame of the network ------------------------------------------
    def step(self, clock):
        """Deliver what is due, acknowledge it, and resend where behind."""
        for dst, src, payload in self.net.deliver(clock):
            if dst == CONTROL:
                self.acked[src] = payload
                continue
            rep = self.replicas[dst]
            rep.receive(clock, *payload)
            self.net.send(clock, dst, CONTROL, rep.seq)
        for r in self.regions:
            if self.acked[r] != self.seq and \
                    clock - self.last_sent[r] >= self.retry_every:
                self._send(clock, r)
