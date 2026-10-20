"""测量既有校验、规则拒绝与新增会话路径的本地开销，不代表生产负载。"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import platform
import statistics
import time
import tracemalloc

from demo import Denied, Executor, Grant, Request, parse_event
from heartbeat import FlowVerifier, LifecycleExecutor, ModulePlan
from sessions import AdminSessions


def measure(operation, iterations, repeats):
    def sample(call):
        wall, cpu = time.perf_counter(), time.process_time()
        for _ in range(iterations):
            call()
        return ((time.perf_counter() - wall) * 1e6 / iterations,
                (time.process_time() - cpu) * 1e6 / iterations)

    baseline, actual = [], []
    for _ in range(repeats):
        baseline.append(sample(lambda: None))
        actual.append(sample(operation))
    tracemalloc.start()
    for _ in range(iterations):
        operation()
    retained, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    median_wall = statistics.median(item[0] for item in actual)
    median_cpu = statistics.median(item[1] for item in actual)
    baseline_wall = statistics.median(item[0] for item in baseline)
    baseline_cpu = statistics.median(item[1] for item in baseline)
    return dict(wall_us=median_wall, cpu_us=median_cpu,
                baseline_wall_us=baseline_wall, baseline_cpu_us=baseline_cpu,
                delta_wall_us=median_wall - baseline_wall,
                delta_cpu_us=median_cpu - baseline_cpu,
                traced_retained_bytes=retained, traced_peak_bytes=peak)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=10000)
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    if args.iterations <= 0 or args.repeats <= 0:
        parser.error("迭代次数与轮数必须为正数")
    now = datetime.now(timezone.utc)
    lifecycle = LifecycleExecutor(frozenset({"stream", "peer"}), {}, lambda: now,
                                  lambda notice: None)
    verifier = FlowVerifier({
        "stream": ModulePlan((lambda: True, lambda: True)),
        "peer": ModulePlan((lambda: True,), every_cycles=10),
    }, lifecycle)
    sessions = AdminSessions()
    token = sessions.open("sole-admin")

    def session_use():
        sessions.use(token, "background.heartbeat")
        sessions.expire()

    event = parse_event(dict(event_id="evt-1", event_type="auth.failure_burst",
                             sensor="detector-main", target="login-main",
                             source_ip="198.51.100.23", count=1, window_seconds=60,
                             observed_at=now.isoformat()), "detector-main")
    grant = Grant("auto-rate", 1, "security-agent", "edge-main", "edge.rate_limit.apply",
                  frozenset({"login-main"}), frozenset({event.event_type}),
                  frozenset({"login-tight-5m"}), now, now + timedelta(minutes=30), 5)
    executor = Executor("edge-main", grant.targets, {(grant.subject, grant.action): grant},
                        {event.event_id: event}, lambda record: None, lambda: now)
    request = Request("req-1", event.event_id, grant.action, "login-main", "login-tight-5m")

    def normal_rule():
        try:
            executor.execute("security-agent", request)
        except Denied as error:
            if str(error) != "event_condition":
                raise
        else:
            raise AssertionError("低计数不应触发防御变更")

    results = {name: measure(operation, args.iterations, args.repeats)
               for name, operation in (("cyclic_check", verifier.cycle),
                                       ("session_check_and_sweep", session_use),
                                       ("normal_rule_no_change", normal_rule))}
    print(json.dumps(dict(python=platform.python_version(), platform=platform.platform(),
                          processor=platform.processor(), iterations=args.iterations,
                          repeats=args.repeats, ai_calls=0, network_calls=0,
                          results=results), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
