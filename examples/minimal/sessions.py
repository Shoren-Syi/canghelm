"""管理员短期会话的串行内存模型；不实现认证、握手或临时行动签发。"""

from dataclasses import dataclass
import math
import secrets
import time
from typing import Callable

from demo import Denied


@dataclass
class _Session:
    created_at: float
    last_active_at: float


class AdminSessions:
    """由可信认证适配层建立会话，服务端决定活动类别与失效时间。"""

    ACTIVE_ROUTES = frozenset({"status.query", "action.propose", "action.authorize"})
    BACKGROUND_ROUTES = frozenset({"background.poll", "background.heartbeat", "page.refresh"})

    def __init__(self, clock: Callable[[], float] = time.monotonic,
                 idle_seconds: float = 300, absolute_seconds: float = 1800):
        if any(type(value) not in (int, float) or not math.isfinite(value) or value <= 0
               for value in (idle_seconds, absolute_seconds)):
            raise ValueError("会话期限必须为有限正数")
        if idle_seconds > absolute_seconds:
            raise ValueError("空闲期限不能超过绝对期限")
        self._clock = clock
        self._idle = idle_seconds
        self._absolute = absolute_seconds
        self._sessions: dict[str, _Session] = {}

    def open(self, authenticated_admin: str) -> str:
        # 身份由已完成全部认证的受保护适配层注入，不能映射为公共登录接口。
        if authenticated_admin != "sole-admin":
            raise Denied("admin_identity")
        self.expire()
        token = secrets.token_urlsafe(32)
        now = self._clock()
        self._sessions[token] = _Session(now, now)
        return token

    def _expired(self, session: _Session, now: float) -> bool:
        return (now - session.last_active_at >= self._idle
                or now - session.created_at >= self._absolute)

    def use(self, token: str, server_route: str) -> None:
        # 路由由服务端固定分派，不接受客户端自报“主动操作”布尔值。
        if server_route not in self.ACTIVE_ROUTES | self.BACKGROUND_ROUTES:
            raise Denied("unknown_route")
        session = self._sessions.get(token)
        if session is None:
            raise Denied("session_invalid")
        now = self._clock()
        if self._expired(session, now):
            del self._sessions[token]
            raise Denied("session_expired")
        if server_route in self.ACTIVE_ROUTES:
            session.last_active_at = now

    def revoke(self, token: str) -> None:
        self._sessions.pop(token, None)

    def expire(self) -> int:
        # 现有服务定时任务可调用；即使清理尚未运行，每次操作也先判定期限。
        now = self._clock()
        expired = [token for token, session in self._sessions.items()
                   if self._expired(session, now)]
        for token in expired:
            del self._sessions[token]
        return len(expired)


class AdminWindow:
    """专用窗口退出回调的示意，不是真实桌面或浏览器集成。"""

    def __init__(self, token: str, notify_revoke: Callable[[str], None]):
        self.token: str | None = token
        self._notify_revoke = notify_revoke

    def close(self) -> None:
        # 主动退出与正常关窗共用此回调；先清本地，再通知服务端，失败不伪装成功。
        token, self.token = self.token, None
        if token is not None:
            self._notify_revoke(token)


def main() -> None:
    clock = [0.0]
    sessions = AdminSessions(lambda: clock[0])
    token = sessions.open("sole-admin")
    window = AdminWindow(token, sessions.revoke)
    window.close()
    try:
        sessions.use(token, "status.query")
    except Denied as error:
        print("正常退出后的旧凭证：", error)
    token = sessions.open("sole-admin")
    clock[0] = 299
    sessions.use(token, "background.heartbeat")
    clock[0] = 300
    print("无通知、无操作时服务端清理数：", sessions.expire())
    print("会话不签发工具权限；双端行动授权仍由既有独立机制完成。")


if __name__ == "__main__":
    main()
