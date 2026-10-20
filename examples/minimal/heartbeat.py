"""循环流程校验与沙箱生命周期的串行内存模型，不操作真实网络。"""

from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import Enum
from threading import Event
from typing import Callable

from demo import Denied, Grant


class Phase(str, Enum):
    NORMAL = "normal"
    ISOLATED = "isolated"
    HARDENING = "hardening"
    OBSERVING = "observing"
    MANUAL = "manual"


@dataclass(frozen=True)
class ModulePlan:
    probes: tuple[Callable[[], bool], ...]
    related: frozenset[str] = frozenset()
    every_cycles: int = 1


@dataclass(frozen=True)
class CheckResult:
    round_id: int
    passed: bool
    checked_at: datetime
    reason_code: str = "constraint_failed"


@dataclass(frozen=True)
class Notice:
    code: str
    module: str
    incident: int
    round_id: int


@dataclass(frozen=True)
class Snapshot:
    phase: Phase
    channels_open: bool
    defense_enabled: bool
    incident: int


@dataclass
class _Module:
    phase: Phase = Phase.NORMAL
    channels_open: bool = True
    defense_enabled: bool = False
    incident: int = 0
    failed_round: int = 0
    quick_round: int | None = None
    restored_once: bool = False
    trigger: str | None = None


class LifecycleExecutor:
    """独立执行层拥有状态；Agent 不能提交健康结论或修改通道标志。"""

    ACTIONS = frozenset({"defense.strengthen", "module.check.quick", "sandbox.restore.observe"})

    def __init__(
        self,
        modules: frozenset[str],
        grants: dict[tuple[str, str], Grant],
        clock: Callable[[], datetime],
        deliver_translated: Callable[[Notice], None],
    ):
        self._modules = {name: _Module() for name in modules}
        self._grants = grants
        self._clock = clock
        self._deliver = deliver_translated
        self._attempts: dict[str, int] = {}
        self._checks: dict[str, CheckResult] = {}
        self._verifier: FlowVerifier | None = None
        self.history: list[Notice] = []
        self._delivered = 0
        self._operator_delivered = 0

    def snapshot(self, module: str) -> Snapshot:
        state = self._modules[module]
        return Snapshot(state.phase, state.channels_open, state.defense_enabled, state.incident)

    def business_channel(self, source: str, target: str) -> bool:
        return self._modules[source].channels_open and self._modules[target].channels_open

    def _notice(self, code: str, module: str, round_id: int) -> None:
        notice = Notice(code, module, self._modules[module].incident, round_id)
        self.history.append(notice)

    def deliver_pending(self) -> None:
        # 沿用独立事件交付职责；交付失败保留游标，不阻塞校验循环。
        while self._delivered < len(self.history):
            self._deliver(self.history[self._delivered])
            self._delivered += 1

    def deliver_operator_alerts(self, notify: Callable[[Notice], None]) -> None:
        # 固定人工告警通道单独消费记录，不等待 Agent 接收或解释。
        while self._operator_delivered < len(self.history):
            notice = self.history[self._operator_delivered]
            if notice.code == "sandbox.manual_required":
                notify(notice)
            self._operator_delivered += 1

    def _accept_check(self, module: str, result: CheckResult) -> None:
        previous = self._checks.get(module)
        if previous is not None and result.round_id <= previous.round_id:
            raise ValueError("检查轮次不能回退或重放")
        self._checks[module] = result
        if result.passed:
            return
        state = self._modules[module]
        # 先撤销业务通道；记录、转译交付和 AI 均不能挡住隔离。
        state.channels_open = False
        state.failed_round = result.round_id
        state.quick_round = None
        if state.phase == Phase.MANUAL:
            return
        if state.restored_once:
            state.phase = Phase.MANUAL
            self._notice("sandbox.manual_required", module, result.round_id)
        elif state.phase == Phase.NORMAL:
            state.incident += 1
            state.phase = Phase.ISOLATED
            code = "sandbox.check_unavailable" if result.reason_code == "check_unavailable" else "sandbox.flow_failed"
            state.trigger = code
            self._notice(code, module, result.round_id)

    def _authorize(self, subject: str, action: str, module: str) -> Grant:
        if action not in self.ACTIONS:
            raise Denied("unknown_action")
        grant = self._grants.get((subject, action))
        if grant is None:
            raise Denied("no_grant")
        now = self._clock()
        if (grant.subject, grant.executor, grant.action) != (subject, "lifecycle", action):
            raise Denied("grant_scope")
        if module not in grant.targets or module not in self._modules:
            raise Denied("target_scope")
        if not grant.not_before <= now < grant.expires_at:
            raise Denied("outside_validity")
        if self._modules[module].trigger not in grant.event_types:
            raise Denied("event_scope")
        if "observe-strong" not in grant.profiles:
            raise Denied("profile_scope")
        used = self._attempts.get(grant.grant_id, 0)
        if used >= grant.max_attempts:
            raise Denied("budget_exhausted")
        return grant

    def _consume(self, grant: Grant) -> None:
        self._attempts[grant.grant_id] = self._attempts.get(grant.grant_id, 0) + 1

    def strengthen(self, subject: str, module: str) -> None:
        grant = self._authorize(subject, "defense.strengthen", module)
        state = self._modules[module]
        if state.phase not in {Phase.ISOLATED, Phase.HARDENING}:
            raise Denied("not_isolated")
        self._consume(grant)
        # 只启用预置加强档位，不接收脚本或任意防御参数。
        state.defense_enabled = True
        state.phase = Phase.HARDENING

    def quick_check(self, subject: str, module: str) -> None:
        grant = self._authorize(subject, "module.check.quick", module)
        state = self._modules[module]
        if state.phase != Phase.HARDENING or not state.defense_enabled:
            raise Denied("defense_required")
        verifier = self._verifier
        if verifier is None:
            raise Denied("no_verifier")
        self._consume(grant)
        group = verifier.group(module)
        round_id = verifier.check(group)
        # 只能采用隔离后由可信校验器产生的结果，不接受 Agent 自报布尔值。
        state.quick_round = round_id
        self._notice("sandbox.checks_ready", module, round_id)

    def restore(self, subject: str, module: str) -> None:
        grant = self._authorize(subject, "sandbox.restore.observe", module)
        state = self._modules[module]
        if state.phase == Phase.MANUAL or state.restored_once:
            raise Denied("manual_required")
        if state.phase != Phase.HARDENING or not state.defense_enabled:
            raise Denied("defense_required")
        verifier = self._verifier
        if verifier is None or state.quick_round is None:
            raise Denied("quick_checks_required")
        checks = {target: self._checks.get(target) for target in verifier.group(module)}
        if any(check is None or not check.passed or check.round_id < state.quick_round
               for check in checks.values()):
            raise Denied("checks_failed")
        for target, check in sorted(checks.items()):
            if check.round_id <= state.failed_round:
                raise Denied("old_evidence")
            if not timedelta(0) <= self._clock() - check.checked_at <= timedelta(seconds=30):
                raise Denied("stale_evidence")
            if target != module and self._modules[target].phase != Phase.NORMAL:
                raise Denied("related_module_unavailable")
        # 恢复只打开业务服务，保持加强防御和本次恢复观察标志。
        self._consume(grant)
        state.restored_once = True
        state.phase = Phase.OBSERVING
        state.channels_open = True
        self._notice("sandbox.observing", module, state.quick_round)


class FlowVerifier:
    """预置探针在模块之外运行；被测模块没有提交通过结果的接口。"""

    def __init__(self, plans: dict[str, ModulePlan], executor: LifecycleExecutor):
        if executor._verifier is not None:
            raise ValueError("可信校验器已绑定，业务调用不能替换")
        if set(plans) != set(executor._modules):
            raise ValueError("校验计划必须覆盖已登记模块")
        if any(not plan.probes or not plan.related <= plans.keys() for plan in plans.values()):
            raise ValueError("校验路径不能为空，关联模块必须预先登记")
        if any(type(plan.every_cycles) is not int or plan.every_cycles <= 0 for plan in plans.values()):
            raise ValueError("校验频率必须是正整数周期")
        self._plans = dict(plans)
        self.executor = executor
        self._round = 0
        self._cycle = 0
        self.check_errors: dict[str, Exception] = {}
        executor._verifier = self

    def group(self, module: str) -> frozenset[str]:
        return frozenset({module}) | self._plans[module].related

    def check(self, modules: frozenset[str]) -> int:
        self._round += 1
        for module in sorted(modules):
            try:
                passed = True
                for probe in self._plans[module].probes:
                    observed = probe()
                    if type(observed) is not bool:
                        raise ValueError("探针必须产生明确的布尔判定")
                    if not observed:
                        passed = False
                        break
            except Exception as error:
                # 明确保留原错误与不可用结果，不伪装成功，也不停止其他模块校验。
                self.check_errors[module] = error
                self.executor._accept_check(module, CheckResult(
                    self._round, False, self.executor._clock(), "check_unavailable",
                ))
                continue
            self.check_errors.pop(module, None)
            self.executor._accept_check(module, CheckResult(
                self._round, passed, self.executor._clock(),
            ))
        return self._round

    def cycle(self) -> int:
        self._cycle += 1
        due = frozenset(name for name, plan in self._plans.items()
                        if (self._cycle - 1) % plan.every_cycles == 0)
        return self.check(due)

    def run(self, stop: Event, interval_seconds: float = 1.0) -> None:
        if interval_seconds <= 0:
            raise ValueError("校验间隔必须为正数")
        while not stop.is_set():
            self.cycle()
            stop.wait(interval_seconds)


def main() -> None:
    from datetime import timezone

    now = datetime.now(timezone.utc)
    grants = {
        ("security-agent", action): Grant(
            action, 1, "security-agent", "lifecycle", action, frozenset({"stream"}),
            frozenset({"sandbox.flow_failed"}), frozenset({"observe-strong"}),
            now, now + timedelta(minutes=10), 5,
        )
        for action in LifecycleExecutor.ACTIONS
    }
    delivered: list[Notice] = []
    executor = LifecycleExecutor(frozenset({"stream", "internal"}), grants, lambda: now, delivered.append)
    observed = {"stream": False, "internal": True}
    security_constraint = {"stream": True}
    verifier = FlowVerifier({
        "stream": ModulePlan((lambda: observed["stream"], lambda: security_constraint["stream"]),
                             frozenset({"internal"})),
        "internal": ModulePlan((lambda: observed["internal"],), every_cycles=10),
    }, executor)
    verifier.cycle()
    print("Agent 尚未参与：", executor.snapshot("stream"))
    executor.deliver_pending()
    executor.strengthen("security-agent", "stream")
    observed["stream"] = True
    executor.quick_check("security-agent", "stream")
    executor.restore("security-agent", "stream")
    print("首次恢复，保留加强防御：", executor.snapshot("stream"))
    observed["stream"] = False
    verifier.cycle()
    executor.deliver_pending()
    print("再次异常，转人工：", executor.snapshot("stream"))
    print("其他模块：", executor.snapshot("internal"))
    print("模拟转译后事件：", [notice.code for notice in delivered])
    operator_alerts: list[Notice] = []
    executor.deliver_operator_alerts(operator_alerts.append)
    print("模拟人工警报：", [notice.code for notice in operator_alerts])


if __name__ == "__main__":
    main()
