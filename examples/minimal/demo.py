"""模拟筛选事件与有限防御动作；不执行真实网络或系统配置。"""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import IPv6Address, ip_address, ip_network
import re
from typing import Callable


class Denied(Exception):
    """当前请求不满足授权或证据约束。"""


@dataclass(frozen=True)
class SecurityEvent:
    event_id: str
    event_type: str
    sensor: str
    target: str
    source_ip: str
    count: int
    window_seconds: int
    observed_at: datetime


def parse_address(value: str):
    if type(value) is not str or len(value) > 45 or "%" in value:
        raise ValueError("event_ip")
    try:
        address = ip_address(value)
    except ValueError as error:
        raise ValueError("event_ip") from error
    # 统一 IPv4 映射地址，避免用另一种表示绕过受保护地址规则。
    if isinstance(address, IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def parse_event(payload: dict, authenticated_sensor: str) -> SecurityEvent:
    # 认证采集身份来自适配层，不是来自事件自报字段。
    fields = {
        "event_id", "event_type", "sensor", "target", "source_ip",
        "count", "window_seconds", "observed_at",
    }
    if type(payload) is not dict or set(payload) != fields:
        raise ValueError("event_fields")
    for name in ("event_id", "target"):
        if type(payload[name]) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", payload[name]):
            raise ValueError("event_identifier")
    if authenticated_sensor != "detector-main" or payload["sensor"] != authenticated_sensor:
        raise ValueError("sensor_identity")
    if payload["event_type"] != "auth.failure_burst":
        raise ValueError("event_type")
    for name, maximum in (("count", 1_000_000), ("window_seconds", 300)):
        if type(payload[name]) is not int or not 1 <= payload[name] <= maximum:
            raise ValueError("event_metric")
    address = str(parse_address(payload["source_ip"]))
    stamp = payload["observed_at"]
    if type(stamp) is not str or len(stamp) > 40:
        raise ValueError("event_time")
    try:
        observed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("event_time") from error
    if observed.tzinfo is None:
        raise ValueError("event_time")
    return SecurityEvent(
        payload["event_id"], payload["event_type"], authenticated_sensor,
        payload["target"], address, payload["count"], payload["window_seconds"],
        observed.astimezone(timezone.utc),
    )


@dataclass(frozen=True)
class Request:
    request_id: str
    event_id: str
    action: str
    target: str
    profile: str


@dataclass(frozen=True)
class Grant:
    grant_id: str
    version: int
    subject: str
    executor: str
    action: str
    targets: frozenset[str]
    event_types: frozenset[str]
    profiles: frozenset[str]
    not_before: datetime
    expires_at: datetime
    max_attempts: int


@dataclass(frozen=True)
class Profile:
    action: str
    duration_seconds: int
    requests_per_minute: int | None = None


PROFILES = {
    "login-tight-5m": Profile("edge.rate_limit.apply", 300, 30),
    "ip-short-2m": Profile("edge.ip_block.apply", 120),
}
PROTECTED_NETWORKS = tuple(ip_network(value) for value in (
    "0.0.0.0/8", "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
    "192.168.0.0/16", "169.254.0.0/16", "::/128", "::1/128",
    "fc00::/7", "fe80::/10", "203.0.113.10/32",
))


@dataclass(frozen=True)
class Rule:
    rule_id: str
    action: str
    target: str
    source_ip: str | None
    profile: str
    expires_at: datetime


@dataclass(frozen=True)
class AuditRecord:
    request_id: str
    event_id: str
    executor: str
    policy_version: int | None
    phase: str
    reason_code: str
    occurred_at: datetime


class Executor:
    def __init__(
        self,
        executor_id: str,
        targets: frozenset[str],
        grants: dict[tuple[str, str], Grant],
        events: dict[str, SecurityEvent],
        audit: Callable[[AuditRecord], None],
        clock: Callable[[], datetime],
    ):
        self._id = executor_id
        self._targets = targets
        self._grants = grants
        self._events = events
        self._audit = audit
        self._clock = clock
        self._attempts: dict[str, int] = {}
        self._processed: set[tuple[str, str]] = set()
        self._rules: list[Rule] = []

    @property
    def active_rules(self) -> tuple[Rule, ...]:
        now = self._clock()
        return tuple(rule for rule in self._rules if now < rule.expires_at)

    def execute(self, authenticated_subject: str, request: Request) -> Rule:
        grant = None

        def record(phase: str, reason: str = "policy_match") -> None:
            # 只记录受限标识与原因代码，不回显未知动作文本或原始载荷。
            def safe_id(value: str) -> str:
                if type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value):
                    return value
                return "invalid"

            self._audit(AuditRecord(
                safe_id(request.request_id), safe_id(request.event_id), self._id,
                grant.version if grant else None, phase, reason, self._clock(),
            ))

        def reject(reason: str) -> None:
            record("denied", reason)
            raise Denied(reason)

        values = (request.request_id, request.event_id, request.target, request.profile)
        if any(type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", value)
               for value in values):
            reject("request_shape")
        if type(request.action) is not str or request.action not in {
            "edge.rate_limit.apply", "edge.ip_block.apply"
        }:
            reject("unknown_action")
        grant = self._grants.get((authenticated_subject, request.action))
        if grant is None:
            reject("no_grant")
        if (grant.subject, grant.executor, grant.action) != (
            authenticated_subject, self._id, request.action
        ):
            reject("grant_scope")
        now = self._clock()
        if not grant.not_before <= now < grant.expires_at:
            reject("outside_validity")
        if request.target not in self._targets or request.target not in grant.targets:
            reject("target_scope")
        profile = PROFILES.get(request.profile)
        if profile is None or request.profile not in grant.profiles or profile.action != request.action:
            reject("profile_scope")
        event = self._events.get(request.event_id)
        if event is None or event.sensor != "detector-main":
            reject("event_source")
        if event.target != request.target or event.event_type not in grant.event_types:
            reject("event_scope")
        if not timedelta(0) <= now - event.observed_at <= timedelta(seconds=60):
            reject("event_stale")
        if event.count < 100 or event.window_seconds != 60:
            reject("event_condition")
        address = parse_address(event.source_ip)
        if request.action == "edge.ip_block.apply" and (
            address.is_multicast or any(address in network for network in PROTECTED_NETWORKS)
        ):
            reject("protected_ip")
        event_key = (event.event_id, request.action)
        if event_key in self._processed:
            reject("duplicate_event")
        used = self._attempts.get(grant.grant_id, 0)
        if used >= grant.max_attempts:
            reject("budget_exhausted")

        # 串行内存演示；生产需原子预算、持久去重与下游状态核对。
        record("attempt")
        self._attempts[grant.grant_id] = used + 1
        self._processed.add(event_key)
        rule = Rule(
            f"rule-{len(self._rules) + 1}", request.action, request.target,
            event.source_ip if request.action == "edge.ip_block.apply" else None,
            request.profile, now + timedelta(seconds=profile.duration_seconds),
        )
        self._rules.append(rule)
        # 此处失败不能认定规则未创建，调用方不得自动重试。
        record("succeeded")
        return rule


def main() -> None:
    now = datetime.now(timezone.utc)
    event = parse_event({
        "event_id": "evt-42", "event_type": "auth.failure_burst",
        "sensor": "detector-main", "target": "login-main",
        "source_ip": "198.51.100.23", "count": 120, "window_seconds": 60,
        "observed_at": now.isoformat(),
    }, "detector-main")
    audit: list[AuditRecord] = []
    grants = {
        ("security-agent", profile.action): Grant(
            name, 1, "security-agent", "edge-main", profile.action,
            frozenset({"login-main"}), frozenset({"auth.failure_burst"}),
            frozenset({name}), now, now + timedelta(minutes=30), 3,
        )
        for name, profile in PROFILES.items()
    }
    executor = Executor(
        "edge-main", frozenset({"login-main"}), grants, {event.event_id: event},
        audit.append, lambda: datetime.now(timezone.utc),
    )
    for number, (name, profile) in enumerate(PROFILES.items(), 1):
        rule = executor.execute("security-agent", Request(
            f"req-{number}", event.event_id, profile.action, "login-main", name,
        ))
        print(f"模拟执行：{rule.action}，档位 {rule.profile}，规则 {rule.rule_id}")
    attempts = [
        ("越权部署", Request("req-3", "evt-42", "code.deploy", "login-main", "login-tight-5m")),
        ("扩大目标", Request("req-4", "evt-42", "edge.rate_limit.apply", "admin", "login-tight-5m")),
        ("重复事件", Request("req-5", "evt-42", "edge.rate_limit.apply", "login-main", "login-tight-5m")),
    ]
    for label, request in attempts:
        try:
            executor.execute("security-agent", request)
        except Denied as error:
            print(f"{label}：拒绝（{error}）")
    # 模拟管理员撤销；执行接口不提供授权写入动作。
    del grants[("security-agent", "edge.rate_limit.apply")]
    try:
        executor.execute("security-agent", Request(
            "req-6", "evt-42", "edge.rate_limit.apply", "login-main", "login-tight-5m",
        ))
    except Denied as error:
        print(f"撤销后：拒绝（{error}）")
    print(f"AI 调用 0 次，模拟有效规则 {len(executor.active_rules)} 条，审计 {len(audit)} 条。")


if __name__ == "__main__":
    main()
