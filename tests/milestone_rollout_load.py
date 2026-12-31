"""Bounded parallel HTTPS traffic and handler-entry reconciliation for rollout."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import dataclass
from hashlib import sha256
from http.client import HTTPException, HTTPSConnection
from math import ceil
import re
from threading import Barrier
import time
from uuid import uuid4


@dataclass(frozen=True)
class Sample:
    token: str
    outcome: str
    replica: bytes | None
    latency_ms: float
    finished: float


class RolloutLoad:
    workers = 4
    interval = .25
    payload = bytes(range(256)) * 256

    def __init__(self, public, trusted, executor):
        self.public = public
        self.trusted = trusted
        self.executor = executor
        self.phases = {}
        self.proof = [str(len(self.payload)).encode(), sha256(self.payload).hexdigest().encode()]

    @classmethod
    def open(cls, stack, public, trusted):
        executor = stack.enter_context(ThreadPoolExecutor(max_workers=cls.workers))
        return cls(public, trusted, executor)

    def request(self, barrier):
        token = uuid4().hex
        barrier.wait(timeout=5)
        started = time.monotonic()
        replica = None
        try:
            with closing(HTTPSConnection(self.public, context=self.trusted, timeout=5)) as connection:
                connection.request("POST", "/upload", self.payload, {"X-Demo-Upload-Probe": token})
                with connection.getresponse() as response:
                    outcome = str(response.status)
                    receipt = response.read(4096).split()
                    if response.status == 200:
                        assert len(receipt) == 3 and receipt[0] in (b"demo-1", b"demo-2") and receipt[1:] == self.proof, "invalid load upload receipt"
                        replica = receipt[0]
        except (OSError, HTTPException) as error:
            outcome = type(error).__name__
        finished = time.monotonic()
        return Sample(token, outcome, replica, 1000 * (finished - started), finished)

    def batch(self, phase):
        started = time.monotonic()
        barrier = Barrier(self.workers)
        jobs = [self.executor.submit(self.request, barrier) for _ in range(self.workers)]
        samples = [job.result() for job in jobs]
        self.phases.setdefault(phase, []).extend(samples)
        time.sleep(max(0, started + self.interval - time.monotonic()))
        return samples

    def steady(self, phase, instances, seconds=3):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            self.batch(phase)
        samples = self.phases[phase]
        assert {sample.replica for sample in samples if sample.replica is not None} == instances, f"unexpected routing in {phase}"

    def report(self, logs, *, require_success=True):
        expected = {sample.token: sample for samples in self.phases.values() for sample in samples}
        assert len(expected) == sum(map(len, self.phases.values())), "duplicate client tokens"
        entries = {token: [] for token in expected}
        for index, path in enumerate(logs, 1):
            replica = f"demo-{index}".encode()
            for token in re.findall(r"demo upload ([0-9a-f]{32}) entered\b", path.read_text(encoding="utf-8")):
                if token in entries:
                    entries[token].append(replica)

        for phase, samples in self.phases.items():
            outcomes = Counter(sample.outcome for sample in samples)
            replicas = Counter(sample.replica.decode() for sample in samples if sample.replica)
            latencies = sorted(sample.latency_ms for sample in samples)

            def quantile(q):
                return latencies[ceil(q * len(latencies)) - 1]

            print(f"LOAD {phase} n={len(samples)} errors={len(samples)-outcomes['200']} "
                  f"outcomes={dict(sorted(outcomes.items()))} replicas={dict(sorted(replicas.items()))} "
                  f"p50_ms={quantile(.50):.2f} p95_ms={quantile(.95):.2f} "
                  f"p99_ms={quantile(.99):.2f} max_ms={latencies[-1]:.2f}", flush=True)

        duplicates = sum(len(replicas) > 1 for replicas in entries.values())
        mismatches = sum(sample.replica is not None and entries[token] != [sample.replica]
                         for token, sample in expected.items())
        delivered = sum(bool(replicas) for replicas in entries.values())
        print(f"LOAD audit requests={len(expected)} delivered={delivered} duplicates={duplicates} "
              f"receipt_mismatches={mismatches}", flush=True)
        assert duplicates == 0 and mismatches == 0, "duplicate dispatch or successful receipt without exactly one matching handler entry"
        errors = sum(sample.outcome != "200" for sample in expected.values())
        if require_success:
            assert errors == 0, f"rollout returned {errors} failed requests under the configured load"
