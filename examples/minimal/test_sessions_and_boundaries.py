"""验证会话失效及原执行层的横向权限边界，不模拟真实主机入侵。"""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
import unittest

from demo import Denied, Executor, Grant, Request, parse_event
from heartbeat import FlowVerifier, LifecycleExecutor, ModulePlan, Phase
from sessions import AdminSessions, AdminWindow


class SessionTests(unittest.TestCase):
    def setUp(self):
        self.now = 0.0
        self.sessions = AdminSessions(lambda: self.now)
        self.token = self.sessions.open("sole-admin")

    def test_non_admin_cannot_establish_session(self):
        for subject in ("sandbox", "security-agent", "bucket", "defense"):
            with self.subTest(subject=subject), self.assertRaisesRegex(Denied, "admin_identity"):
                self.sessions.open(subject)

    def test_logout_and_normal_window_close_revoke_on_server(self):
        for event in ("主动退出", "正常关窗"):
            token = self.sessions.open("sole-admin")
            window = AdminWindow(token, self.sessions.revoke)
            with self.subTest(event=event):
                window.close()
                self.assertIsNone(window.token)
                with self.assertRaisesRegex(Denied, "session_invalid"):
                    self.sessions.use(token, "status.query")
                window.close()

    def test_failed_exit_notice_clears_client_but_not_server_until_timeout(self):
        def offline(token):
            raise OSError("退出通知未送达")

        window = AdminWindow(self.token, offline)
        with self.assertRaisesRegex(OSError, "退出通知未送达"):
            window.close()
        self.assertIsNone(window.token)
        self.sessions.use(self.token, "background.poll")
        self.now = 300
        self.assertEqual(self.sessions.expire(), 1)
        with self.assertRaisesRegex(Denied, "session_invalid"):
            self.sessions.use(self.token, "action.authorize")

    def test_crash_without_callback_expires_without_any_request(self):
        self.now = 300
        self.assertEqual(self.sessions.expire(), 1)
        self.assertEqual(self.sessions.expire(), 0)

    def test_background_activity_does_not_extend_idle_timeout(self):
        for second in (100, 200, 299):
            self.now = second
            for route in AdminSessions.BACKGROUND_ROUTES:
                self.sessions.use(self.token, route)
        self.now = 300
        with self.assertRaisesRegex(Denied, "session_expired"):
            self.sessions.use(self.token, "action.authorize")

    def test_active_operation_extends_idle_but_never_absolute_lifetime(self):
        for second in range(200, 1800, 200):
            self.now = second
            self.sessions.use(self.token, "status.query")
        self.now = 1800
        with self.assertRaisesRegex(Denied, "session_expired"):
            self.sessions.use(self.token, "action.authorize")

    def test_new_authentication_is_required_after_expiry(self):
        self.now = 300
        with self.assertRaises(Denied):
            self.sessions.use(self.token, "status.query")
        fresh = self.sessions.open("sole-admin")
        self.assertNotEqual(fresh, self.token)
        self.sessions.use(fresh, "status.query")
        with self.assertRaises(Denied):
            self.sessions.use(self.token, "status.query")

    def test_unknown_activity_cannot_keep_session_alive(self):
        self.now = 299
        with self.assertRaisesRegex(Denied, "unknown_route"):
            self.sessions.use(self.token, "client-says-active")
        self.now = 300
        with self.assertRaises(Denied):
            self.sessions.use(self.token, "status.query")

    def test_revocation_affects_only_selected_session(self):
        other = self.sessions.open("sole-admin")
        self.sessions.revoke(self.token)
        self.sessions.use(other, "status.query")
        with self.assertRaises(Denied):
            self.sessions.use(self.token, "status.query")

    def test_timeouts_are_configurable_and_validated(self):
        for idle, absolute in [(0, 10), (-1, 10), (True, 10), (10, 5),
                               (float("nan"), 10), (1, float("inf"))]:
            with self.subTest(idle=idle, absolute=absolute), self.assertRaises(ValueError):
                AdminSessions(lambda: self.now, idle, absolute)
        sessions = AdminSessions(lambda: self.now, 10, 20)
        token = sessions.open("sole-admin")
        self.now = 10
        with self.assertRaises(Denied):
            sessions.use(token, "status.query")


class ModuleBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 10, 20, tzinfo=timezone.utc)
        self.payload = dict(event_id="evt-1", event_type="auth.failure_burst",
                            sensor="detector-main", target="public-stream",
                            source_ip="198.51.100.23", count=120, window_seconds=60,
                            observed_at=self.now.isoformat())
        event = parse_event(self.payload, "detector-main")
        self.grant = Grant("sandbox-local", 1, "sandbox", "edge-main", "edge.rate_limit.apply",
                           frozenset({"public-stream"}), frozenset({"auth.failure_burst"}),
                           frozenset({"login-tight-5m"}), self.now,
                           self.now + timedelta(minutes=10), 2)
        self.grants = {("sandbox", self.grant.action): self.grant}
        self.executor = Executor("edge-main", frozenset({"public-stream", "core"}),
                                 self.grants, {event.event_id: event}, lambda record: None,
                                 lambda: self.now)
        self.request = Request("req-1", event.event_id, self.grant.action,
                               "public-stream", "login-tight-5m")

    def test_compromised_sandbox_keeps_only_explicit_local_tool_scope(self):
        self.executor.execute("sandbox", self.request)
        with self.assertRaisesRegex(Denied, "target_scope"):
            self.executor.execute("sandbox", replace(self.request, target="core"))
        for action in ("admin.grant", "core.data.read", "code.deploy"):
            with self.subTest(action=action), self.assertRaisesRegex(Denied, "unknown_action"):
                self.executor.execute("sandbox", replace(self.request, action=action))
        self.assertEqual(len(self.executor.active_rules), 1)

    def test_internal_identity_has_no_inherited_grant(self):
        for subject in ("internal-peer", "security-agent", "bucket", "sole-admin"):
            with self.subTest(subject=subject), self.assertRaisesRegex(Denied, "no_grant"):
                self.executor.execute(subject, self.request)
        self.assertEqual(self.executor.active_rules, ())

    def test_login_session_cannot_replace_independent_action_grant(self):
        sessions = AdminSessions(lambda: 0)
        token = sessions.open("sole-admin")
        sessions.use(token, "action.authorize")
        before = dict(self.grants)
        for subject in ("sole-admin", token):
            with self.subTest(subject=subject), self.assertRaisesRegex(Denied, "no_grant"):
                self.executor.execute(subject, self.request)
        self.assertEqual(self.grants, before)
        self.assertEqual(self.executor.active_rules, ())

    def test_invalid_requests_and_forged_events_do_not_drive_isolation(self):
        isolated = LifecycleExecutor(frozenset({"stream", "peer"}), {}, lambda: self.now,
                                     lambda notice: None)
        verifier = FlowVerifier({name: ModulePlan((lambda: True,))
                                 for name in ("stream", "peer")}, isolated)
        for _ in range(100):
            for payload, identity in (({**self.payload, "http_body": "bad"}, "detector-main"),
                                      (self.payload, "sandbox")):
                with self.assertRaises(ValueError):
                    parse_event(payload, identity)
            verifier.cycle()
        self.assertEqual(isolated.history, [])
        for module in ("stream", "peer"):
            self.assertEqual(isolated.snapshot(module).phase, Phase.NORMAL)
        # 必要隔离不降级：同一可信校验路径失败，仍立即隔离指定模块。
        failed = LifecycleExecutor(frozenset({"stream", "peer"}), {}, lambda: self.now,
                                   lambda notice: None)
        FlowVerifier({"stream": ModulePlan((lambda: False,)),
                      "peer": ModulePlan((lambda: True,))}, failed).cycle()
        self.assertEqual(failed.snapshot("stream").phase, Phase.ISOLATED)
        self.assertEqual(failed.snapshot("peer").phase, Phase.NORMAL)


if __name__ == "__main__":
    unittest.main()
