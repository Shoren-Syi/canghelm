"""验证独立即时隔离、有限调度、首次恢复和再次异常人工锁定。"""

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from threading import Event
import unittest

from demo import Denied, Grant
from heartbeat import FlowVerifier, LifecycleExecutor, ModulePlan, Phase


class HeartbeatTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 10, 20, tzinfo=timezone.utc)
        self.signals = {"stream": True, "peer": True, "other": True}
        self.inbox = []
        self.grants = {
            ("security-agent", action): Grant(
                action, 1, "security-agent", "lifecycle", action,
                frozenset({"stream"}), frozenset({"sandbox.flow_failed"}),
                frozenset({"observe-strong"}), self.now,
                self.now + timedelta(minutes=10), 10,
            )
            for action in LifecycleExecutor.ACTIONS
        }
        self.executor = LifecycleExecutor(
            frozenset(self.signals), self.grants, lambda: self.now, self.inbox.append,
        )
        self.plans = {
            "stream": ModulePlan((lambda: self.signals["stream"],), frozenset({"peer"})),
            "peer": ModulePlan((lambda: self.signals["peer"],)),
            "other": ModulePlan((lambda: self.signals["other"],)),
        }
        self.verifier = FlowVerifier(self.plans, self.executor)

    def isolate(self):
        self.signals["stream"] = False
        self.verifier.cycle()
        self.executor.deliver_pending()

    def prepare_recovery(self):
        self.isolate()
        self.executor.strengthen("security-agent", "stream")
        self.signals["stream"] = True
        self.executor.quick_check("security-agent", "stream")

    def recover(self):
        self.prepare_recovery()
        self.executor.restore("security-agent", "stream")
        self.executor.deliver_pending()

    def test_valid_failure_isolates_without_any_agent_call(self):
        self.isolate()
        state = self.executor.snapshot("stream")
        self.assertEqual(state.phase, Phase.ISOLATED)
        self.assertFalse(state.channels_open)
        self.assertFalse(self.executor.business_channel("peer", "stream"))
        self.assertFalse(self.executor.business_channel("stream", "peer"))
        self.assertEqual(self.inbox[-1].code, "sandbox.flow_failed")

    def test_isolation_happens_before_event_delivery(self):
        delivered = []

        def inspect(notice):
            self.assertFalse(target.snapshot("stream").channels_open)
            delivered.append(notice)

        target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, inspect)
        verifier = FlowVerifier({"stream": ModulePlan((lambda: False,))}, target)
        verifier.cycle()
        self.assertEqual(delivered, [])
        target.deliver_pending()
        self.assertEqual(len(delivered), 1)

    def test_delivery_failure_does_not_prevent_isolation(self):
        def fail(notice):
            raise OSError("转译交付不可用")

        target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, fail)
        verifier = FlowVerifier({"stream": ModulePlan((lambda: False,))}, target)
        verifier.cycle()
        with self.assertRaisesRegex(OSError, "转译交付不可用"):
            target.deliver_pending()
        verifier.cycle()
        self.assertFalse(target.snapshot("stream").channels_open)
        self.assertEqual(len(target.history), 1)
        self.assertEqual(target._delivered, 0)

    def test_other_healthy_modules_remain_connected(self):
        self.isolate()
        self.assertTrue(self.executor.business_channel("peer", "other"))
        self.assertEqual(self.executor.snapshot("other").phase, Phase.NORMAL)

    def test_first_restore_retains_strengthened_defense(self):
        self.recover()
        state = self.executor.snapshot("stream")
        self.assertEqual(state.phase, Phase.OBSERVING)
        self.assertTrue(state.channels_open)
        self.assertTrue(state.defense_enabled)
        self.assertEqual(state.incident, 1)

    def test_recurrence_is_immediate_manual_lock(self):
        self.recover()
        self.signals["stream"] = False
        self.verifier.cycle()
        self.executor.deliver_pending()
        state = self.executor.snapshot("stream")
        self.assertEqual(state.phase, Phase.MANUAL)
        self.assertFalse(state.channels_open)
        self.assertTrue(state.defense_enabled)
        self.assertEqual(self.inbox[-1].code, "sandbox.manual_required")

    def test_good_results_do_not_clear_manual_lock(self):
        self.recover()
        self.signals["stream"] = False
        self.verifier.cycle()
        self.signals["stream"] = True
        self.verifier.cycle()
        with self.assertRaisesRegex(Denied, "manual_required"):
            self.executor.restore("security-agent", "stream")
        self.assertEqual(self.executor.snapshot("stream").phase, Phase.MANUAL)

    def test_operator_alert_does_not_wait_for_agent_delivery(self):
        self.recover()
        self.signals["stream"] = False
        self.verifier.cycle()
        alerts = []
        self.executor.deliver_operator_alerts(alerts.append)
        self.executor.deliver_operator_alerts(alerts.append)
        self.assertEqual([notice.code for notice in alerts], ["sandbox.manual_required"])
        self.assertEqual(self.inbox[-1].code, "sandbox.observing")

    def test_operator_delivery_failure_keeps_pending_alert(self):
        self.recover()
        self.signals["stream"] = False
        self.verifier.cycle()

        def fail(notice):
            raise OSError("人工告警不可用")

        with self.assertRaisesRegex(OSError, "人工告警不可用"):
            self.executor.deliver_operator_alerts(fail)
        alerts = []
        self.executor.deliver_operator_alerts(alerts.append)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(self.executor.snapshot("stream").phase, Phase.MANUAL)

    def test_good_rounds_do_not_remove_observation_or_defense(self):
        self.recover()
        for _ in range(3):
            self.verifier.cycle()
        self.assertEqual(self.executor.snapshot("stream").phase, Phase.OBSERVING)
        self.assertTrue(self.executor.snapshot("stream").defense_enabled)

    def test_restore_requires_defense(self):
        self.isolate()
        self.signals["stream"] = True
        with self.assertRaisesRegex(Denied, "defense_required"):
            self.executor.restore("security-agent", "stream")

    def test_preincident_pass_is_not_recovery_evidence(self):
        self.verifier.cycle()
        self.isolate()
        self.executor.strengthen("security-agent", "stream")
        with self.assertRaisesRegex(Denied, "quick_checks_required"):
            self.executor.restore("security-agent", "stream")

    def test_current_failed_checks_cannot_restore(self):
        self.isolate()
        self.executor.strengthen("security-agent", "stream")
        self.executor.quick_check("security-agent", "stream")
        with self.assertRaisesRegex(Denied, "checks_failed"):
            self.executor.restore("security-agent", "stream")

    def test_related_failure_isolates_peer_and_blocks_restore(self):
        self.prepare_recovery()
        self.signals["peer"] = False
        self.verifier.cycle()
        with self.assertRaisesRegex(Denied, "checks_failed"):
            self.executor.restore("security-agent", "stream")
        self.assertFalse(self.executor.snapshot("peer").channels_open)

    def test_stale_recovery_evidence_is_denied(self):
        self.prepare_recovery()
        self.now += timedelta(seconds=31)
        with self.assertRaisesRegex(Denied, "stale_evidence"):
            self.executor.restore("security-agent", "stream")

    def test_expired_or_revoked_authority_cannot_restore(self):
        self.prepare_recovery()
        key = ("security-agent", "sandbox.restore.observe")
        original = self.grants[key]
        self.grants[key] = replace(original, expires_at=self.now)
        with self.assertRaisesRegex(Denied, "outside_validity"):
            self.executor.restore("security-agent", "stream")
        del self.grants[key]
        with self.assertRaisesRegex(Denied, "no_grant"):
            self.executor.restore("security-agent", "stream")
        self.assertFalse(self.executor.snapshot("stream").channels_open)

    def test_ungranted_agent_cannot_strengthen(self):
        self.isolate()
        with self.assertRaisesRegex(Denied, "no_grant"):
            self.executor.strengthen("attacker", "stream")

    def test_wrong_target_and_grant_scope_are_denied(self):
        self.isolate()
        with self.assertRaisesRegex(Denied, "target_scope"):
            self.executor.strengthen("security-agent", "peer")
        key = ("security-agent", "defense.strengthen")
        self.grants[key] = replace(self.grants[key], executor="other")
        with self.assertRaisesRegex(Denied, "grant_scope"):
            self.executor.strengthen("security-agent", "stream")

    def test_quick_checks_only_visit_preconfigured_related_group(self):
        self.isolate()
        self.executor.strengthen("security-agent", "stream")
        self.signals["stream"] = True
        previous = self.executor._checks["other"].round_id
        self.executor.quick_check("security-agent", "stream")
        self.assertEqual(self.executor._checks["other"].round_id, previous)
        self.assertGreater(self.executor._checks["peer"].round_id, previous)

    def test_agent_cannot_replace_prebound_verifier(self):
        with self.assertRaisesRegex(ValueError, "已绑定"):
            FlowVerifier(self.plans, self.executor)

    def test_probe_failure_isolates_and_reports_original_error_without_stopping_cycles(self):
        def broken():
            raise TimeoutError("外部校验超时")

        target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, self.inbox.append)
        verifier = FlowVerifier({"stream": ModulePlan((broken,))}, target)
        verifier.cycle()
        verifier.cycle()
        target.deliver_pending()
        self.assertFalse(target.snapshot("stream").channels_open)
        self.assertEqual(self.inbox[-1].code, "sandbox.check_unavailable")
        self.assertIsInstance(verifier.check_errors["stream"], TimeoutError)
        self.assertEqual(str(verifier.check_errors["stream"]), "外部校验超时")

    def test_security_constraint_failure_is_not_hidden_by_working_route(self):
        target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, self.inbox.append)
        verifier = FlowVerifier({"stream": ModulePlan((lambda: True, lambda: False))}, target)
        verifier.cycle()
        self.assertFalse(target.snapshot("stream").channels_open)

    def test_later_failure_invalidates_quick_check_evidence(self):
        self.prepare_recovery()
        self.signals["stream"] = False
        self.verifier.cycle()
        self.signals["stream"] = True
        self.verifier.cycle()
        with self.assertRaisesRegex(Denied, "quick_checks_required"):
            self.executor.restore("security-agent", "stream")

    def test_repeated_failed_rounds_do_not_create_recovery_loop_or_alert_storm(self):
        self.isolate()
        for _ in range(3):
            self.verifier.cycle()
        self.assertEqual(len(self.inbox), 1)
        self.assertEqual(self.executor.snapshot("stream").phase, Phase.ISOLATED)

    def test_loop_runs_multiple_rounds_without_agent(self):
        stop = Event()
        count = 0

        def probe():
            nonlocal count
            count += 1
            if count == 2:
                stop.set()
            return count != 2

        target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, self.inbox.append)
        verifier = FlowVerifier({"stream": ModulePlan((probe,))}, target)
        verifier.run(stop, interval_seconds=0.001)
        self.assertEqual(count, 2)
        self.assertFalse(target.snapshot("stream").channels_open)

    def test_plan_requires_nonempty_paths_and_known_related_modules(self):
        for plan in [ModulePlan(()), ModulePlan((lambda: True,), frozenset({"unknown"}))]:
            target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, self.inbox.append)
            with self.assertRaisesRegex(ValueError, "不能为空"):
                FlowVerifier({"stream": plan}, target)

    def test_internal_modules_can_use_lower_frequency(self):
        calls = {"stream": 0, "peer": 0}

        def probe(name):
            calls[name] += 1
            return True

        target = LifecycleExecutor(frozenset(calls), {}, lambda: self.now, self.inbox.append)
        verifier = FlowVerifier({
            "stream": ModulePlan((lambda: probe("stream"),)),
            "peer": ModulePlan((lambda: probe("peer"),), every_cycles=10),
        }, target)
        for _ in range(5):
            verifier.cycle()
        self.assertEqual(calls, {"stream": 5, "peer": 1})

    def test_invalid_frequency_is_rejected(self):
        for frequency in [0, -1, True]:
            target = LifecycleExecutor(frozenset({"stream"}), {}, lambda: self.now, self.inbox.append)
            with self.assertRaisesRegex(ValueError, "正整数"):
                FlowVerifier({"stream": ModulePlan((lambda: True,), every_cycles=frequency)}, target)


if __name__ == "__main__":
    unittest.main()
