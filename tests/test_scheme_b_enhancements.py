"""方案 B 配套 3 项增强单测：#1 主理跨锚点内部回执合批、#2 临时盯办 expires_at + /盯、#3 外部动作 unknown 对账态。"""
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path
from unittest import mock

from dudu_core.loop import Kernel
from dudu_core.paths import BEIJING, atomic_json, read_json
from dudu_core.routines import RoutineError, parse_expires_at
from dudu_core.runner import build_prompt
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until, write_executable


def _bj_epoch(year, month, day, hour, minute, second=5):
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=BEIJING).timestamp()


class TestSchemeBEnhancements(IsolatedDuduTestCase):
    def _read_store(self):
        return json.loads(self.lark_store.read_text(encoding="utf-8"))

    def test_1_lead_cross_anchor_internal_receipt_batching_and_routing(self):
        """#1：主理可跨锚点合并纯内部回执，支持 [LETTER_REPLY] 分段回原话题与无引用私聊汇总，严禁混批群聊/语音/routine。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            lead = kernel.roles.get_lead()["name"]

            # 1) 两封不同 reply_to 的私聊纯内部回执成功合批，且提示包含 [LETTER_REPLY] 与无引用汇总指引
            m1 = kernel.mailbox.enqueue(lead, "汇总A已完成", sender="system", kind="task_summary", reply_chat_id="oc_dm_test", reply_to="om_t1", reply_in_thread=True)
            m2 = kernel.mailbox.enqueue(lead, "交付B已完成", sender="system", kind="result", reply_chat_id="oc_dm_test", reply_to="om_t2", reply_in_thread=True)
            bat = kernel.mailbox.claim_next_batch(lead, run_id="r-l1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
            self.assertEqual(sorted([bat["id"], *bat["batched_letter_ids"]]), sorted([m1["id"], m2["id"]]))
            prompt = build_prompt({"name": lead, "lead": True}, bat, (Path("/tmp/R.md"), Path("/tmp/M.md"), Path("/tmp/H.md")))
            self.assertIn("[LETTER_REPLY:<信件编号>]", prompt)
            self.assertIn("无引用私聊", prompt)

            # 分段回传：一条回 om_t1，一条 [NO_REPLY] 静默
            seg = f"[LETTER_REPLY:{m1['id']}]\nA回原话题\n[/LETTER_REPLY]\n[LETTER_REPLY:{m2['id']}]\n[NO_REPLY]\n[/LETTER_REPLY]"
            kernel._deliver_outcome({"ok": True, "kind": "letter", "role": lead, "lead": True, "letter": bat, "text": seg})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            st = self._read_store()
            replies = st.get("replied_messages") or []
            self.assertTrue(any(r.get("reply_to") == "om_t1" and "A回原话题" in json.dumps(r, ensure_ascii=False) for r in replies))
            self.assertFalse(any(r.get("reply_to") == "om_t2" for r in replies))
            kernel.mailbox.complete(lead, bat["id"], "done")

            # 1b) 主理分段回传遗漏某封信件 → 对遗漏信件发中性兜底通知，不静默丢信
            o1 = kernel.mailbox.enqueue(lead, "遗漏项1", sender="system", kind="task_summary", reply_chat_id="oc_dm_test", reply_to="om_o1", reply_in_thread=True)
            o2 = kernel.mailbox.enqueue(lead, "遗漏项2", sender="system", kind="result", reply_chat_id="oc_dm_test", reply_to="om_o2", reply_in_thread=True)
            bat_omit = kernel.mailbox.claim_next_batch(lead, run_id="r-omit", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
            seg_omit = f"[LETTER_REPLY:{o1['id']}]\n[NO_REPLY]\n[/LETTER_REPLY]"
            kernel._deliver_outcome({"ok": True, "kind": "letter", "role": lead, "lead": True, "letter": bat_omit, "text": seg_omit})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertTrue(any(r.get("reply_to") == "om_o2" and "未单独包含" in json.dumps(r, ensure_ascii=False) for r in (self._read_store().get("replied_messages") or [])))
            kernel.mailbox.complete(lead, bat_omit["id"], "done")

            # 2) 未分段综合汇总 → 发无引用私聊消息（不误引用 om_u1 或 om_u2）
            u1 = kernel.mailbox.enqueue(lead, "任务U1完成", sender="system", kind="task_summary", reply_chat_id="oc_dm_test", reply_to="om_u1", reply_in_thread=True)
            u2 = kernel.mailbox.enqueue(lead, "作业U2完成", sender="system", kind="job_result", reply_chat_id="oc_dm_test", reply_to="om_u2", reply_in_thread=True)
            bat2 = kernel.mailbox.claim_next_batch(lead, run_id="r-l2", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
            self.assertEqual(sorted([bat2["id"], *bat2["batched_letter_ids"]]), sorted([u1["id"], u2["id"]]))
            sent_before = len(self._read_store().get("sent_messages") or [])
            replies_before = len(self._read_store().get("replied_messages") or [])
            kernel._deliver_outcome({"ok": True, "kind": "letter", "role": lead, "lead": True, "letter": bat2, "text": "U1和U2均已汇总完成"})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            st2 = self._read_store()
            self.assertEqual(len(st2.get("replied_messages") or []), replies_before)
            self.assertGreater(len(st2.get("sent_messages") or []), sent_before)
            self.assertIn("U1和U2均已汇总完成", json.dumps(st2["sent_messages"][-1], ensure_ascii=False))
            kernel.mailbox.complete(lead, bat2["id"], "done")

            # 3) 保护反例：is_team 隔离、多群话题不跨锚点合批、voice channel_tag 隔离、routine 不与 task_summary 混批
            t_team = kernel.mailbox.enqueue(lead, "群话题回执", sender="system", kind="result", is_team=True, reply_chat_id="oc_team", reply_to="om_tm")
            t_team2 = kernel.mailbox.enqueue(lead, "另一群话题回执", sender="system", kind="result", is_team=True, reply_chat_id="oc_team2", reply_to="om_tm2")
            t_priv = kernel.mailbox.enqueue(lead, "私聊回执", sender="system", kind="result", is_team=False, reply_chat_id="oc_dm_test", reply_to="om_pv")
            t_voice = kernel.mailbox.enqueue(lead, "语音回执", sender="system", kind="result", is_team=False, reply_chat_id="oc_dm_test", reply_to="om_vc", channel_tag="voice")
            t_rt = kernel.mailbox.enqueue(lead, "例行巡检", sender="routine", kind="routine", reply_chat_id="oc_dm_test", reply_to="om_rt")
            c1 = kernel.mailbox.claim_next_batch(lead, run_id="r-iso1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
            self.assertNotIn("batched_letters", c1)
            self.assertIn(c1["id"], {t_team["id"], t_team2["id"], t_priv["id"], t_voice["id"], t_rt["id"]})
            kernel.mailbox.complete(lead, c1["id"], "done")
            while (nxt := kernel.mailbox.claim_next_batch(lead, run_id="r-iso-x", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)):
                self.assertNotIn("batched_letters", nxt)
                kernel.mailbox.complete(lead, nxt["id"], "done")

    def test_2_routine_expires_at_and_watch_dm_command(self):
        """#2：parse_expires_at 校验、到期自动停用+仅通知 1 次、/盯 查停删与群聊 DM-only 拦截。"""
        self.assertEqual(parse_expires_at("2026-12-26"), _bj_epoch(2026, 12, 26, 23, 59, 59))
        self.assertEqual(parse_expires_at("2026-12-26 18:30"), _bj_epoch(2026, 12, 26, 18, 30, 0))
        self.assertEqual(parse_expires_at("2026-12-26T10:00:00Z"), dt.datetime(2026, 12, 26, 10, 0, 0, tzinfo=dt.timezone.utc).timestamp())
        self.assertEqual(parse_expires_at("2026-12-26T10:00:00.5Z"), dt.datetime(2026, 12, 26, 10, 0, 0, 500000, tzinfo=dt.timezone.utc).timestamp())
        self.assertEqual(parse_expires_at("2026-12-26 18:30Z"), dt.datetime(2026, 12, 26, 18, 30, 0, tzinfo=dt.timezone.utc).timestamp())
        self.assertEqual(parse_expires_at(1798000000), 1798000000.0)
        for bad in (True, False, 0, -5, float("nan"), float("inf"), 1e20, 999999999999, "9999-12-31T23:59:59Z", "", "not-a-date", "2026-13-45"):
            with self.assertRaises(RoutineError):
                parse_expires_at(bad)

        wall = FakeClock(_bj_epoch(2026, 12, 24, 10, 0, 5))
        exp_ts = _bj_epoch(2026, 12, 24, 10, 30, 0)
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=wall) as kernel:
            lead = kernel.roles.get_lead()["name"]
            kernel.routines.upsert_row({
                "id": "watch-deploy", "to": lead, "enabled": True,
                "schedule": {"every_minutes": 5}, "task": "盯着灰度服务到 10:30",
                "wake": "always", "expires_at": "2026-12-24 10:30", "expire_notify": True,
            }, enable=True)
            kernel.routines.upsert_row({
                "id": "daily-check", "to": lead, "enabled": True,
                "schedule": {"at": ["09:00"]}, "task": "常驻每日巡检", "wake": "always",
            }, enable=True)

            # 到期前正常唤醒
            self.assertEqual(kernel.routines.step(now=wall(), force=True), 1)
            self.assertEqual(len(kernel.mailbox.list_letters(lead)), 1)

            # 群聊发 /盯 被 DM-only 拦截
            cfg = json.loads(self.config_path.read_text(encoding="utf-8"))
            cfg.setdefault("feishu", {})["team_chat_id"] = "oc_team_test"
            self.write_config(cfg)
            kernel.route_inbound({"message_id": "om_team_w", "chat_id": "oc_team_test", "sender_id": "ou_owner_test", "text": "/盯", "is_team": True})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertIn("仅限私聊", json.dumps(self._read_store().get("replied_messages") or [], ensure_ascii=False))

            # 私聊 /盯 只显示临时盯办，/盯 全部 显示两项
            kernel.route_inbound({"message_id": "om_dm_w1", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test", "text": "/盯", "is_team": False})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            msg_w1 = json.dumps(self._read_store()["sent_messages"][-1], ensure_ascii=False)
            self.assertIn("watch-deploy", msg_w1)
            self.assertNotIn("daily-check", msg_w1)

            kernel.route_inbound({"message_id": "om_dm_w2", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test", "text": "/盯 全部", "is_team": False})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            msg_w2 = json.dumps(self._read_store()["sent_messages"][-1], ensure_ascii=False)
            self.assertIn("watch-deploy", msg_w2)
            self.assertIn("daily-check", msg_w2)

            # 推进到到期时刻 → 自动置 enabled=False、phase=expired、不触发任务、仅入箱 1 封到期通知
            wall.set(exp_ts + 10)
            self.assertEqual(kernel.routines.step(now=wall(), force=True), 0)
            self.assertEqual(kernel.routines.step(now=wall() + 300, force=True), 0)
            rows = {r["id"]: r for r in kernel.routines.list_routines()[0]}
            self.assertFalse(rows["watch-deploy"]["enabled"])
            st_rt = read_json(kernel.routines.state_path, {})["routines"]["watch-deploy"]
            self.assertEqual(st_rt["phase"], "expired")
            expired_msgs = [m for m in kernel.mailbox.list_letters(lead) if "临时盯办到期" in (m.get("text") or "")]
            self.assertEqual(len(expired_msgs), 1)

            # /盯 停 all 必须拒绝（防误停全部常驻例行）
            kernel.route_inbound({"message_id": "om_dm_wall", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test", "text": "/盯 停 all", "is_team": False})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertTrue({r["id"]: r for r in kernel.routines.list_routines()[0]}["daily-check"]["enabled"])
            self.assertIn("不支持 `all`", json.dumps(self._read_store()["sent_messages"][-1], ensure_ascii=False))

            # /盯 停 与 /盯 删
            kernel.route_inbound({"message_id": "om_dm_w3", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test", "text": "/盯 停 daily-check", "is_team": False})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertFalse({r["id"]: r for r in kernel.routines.list_routines()[0]}["daily-check"]["enabled"])
            kernel.route_inbound({"message_id": "om_dm_w4", "chat_id": "oc_dm_test", "sender_id": "ou_owner_test", "text": "/盯 删 watch-deploy", "is_team": False})
            self.assertTrue(kernel.feishu.wait_outbox(timeout=3.0))
            self.assertNotIn("watch-deploy", {r["id"]: r for r in kernel.routines.list_routines()[0]})

    def test_3_outward_unknown_timeout_restart_and_job_reconcile(self):
        """#3：超时→unknown、重启中断→unknown+对账提醒+结案、对外后台作业无退出码→unknown（非对外仍 exited）。"""
        script = self.root / "outward_dummy.py"
        write_executable(script, "print('ok')")

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            kernel.roles.add_role("研发部", backend="codex", duty="研发。")
            kernel.tools.add_tool("remote-op", command=[sys.executable, str(script)], outward=True, params=["--id"], description="远程批")
            auth = {"role": "研发部", "is_owner": False, "task_id": "t-u1", "run_id": "r-u1", "letter_id": "l-u1", "project": ""}

            # 1) 对外工具执行超时 → 标 unknown，发「结果不明｜需先对账」，拒绝二次 decide 重跑
            p1 = kernel._ipc_tool_plan({"name": "remote-op", "args": ["--id", "1"]}, auth)
            aid1 = p1["approval"]["id"]
            real_run = subprocess.run

            def _timeout_only_script(cmd, *a, **kw):
                if isinstance(cmd, (list, tuple)) and any(str(script) in str(x) for x in cmd):
                    raise subprocess.TimeoutExpired(cmd, 1)
                return real_run(cmd, *a, **kw)

            with mock.patch("dudu_core.tools_reg.subprocess.run", side_effect=_timeout_only_script):
                kernel._handle_outward_decision(aid1, approve=True, reply_key="k-to")
                self.assertTrue(wait_until(
                    lambda: (kernel.tools.get_approval(aid1) or {}).get("status") == "unknown"
                    and "结果不明" in json.dumps(kernel.mailbox.list_letters("研发部"), ensure_ascii=False),
                    timeout=5.0,
                ))
            _, changed = kernel.tools.decide_approval(aid1, approve=True)
            self.assertFalse(changed)
            self.assertIn("待对账外部动作（unknown）：1 条", kernel.format_status())

            # 2) 对外后台托管作业经 jobs.step() 硬超时中止 → unknown + 联动审批单 unknown
            sleep_script = self.root / "outward_sleep.py"
            write_executable(sleep_script, "import time; time.sleep(30)")
            kernel.tools.add_tool("remote-sleep", command=[sys.executable, str(sleep_script)], outward=True, description="慢批")
            p_ht = kernel._ipc_tool_plan({"name": "remote-sleep", "args": []}, auth)
            aid_ht = p_ht["approval"]["id"]
            apr_ht = kernel.tools.get_approval(aid_ht)
            apr_ht["job_spec"] = {"title": "对外硬超时长批", "timeout_seconds": 1}
            job_ht = kernel.jobs.submit_from_approval(apr_ht)
            kernel.tools.mark_approval_launched(aid_ht, job_id=job_ht["id"])
            self.assertTrue(wait_until(lambda: (kernel.jobs.get(job_ht["id"]) or {}).get("status") == "running", timeout=3.0))
            j_live = kernel.jobs.get(job_ht["id"])
            kernel.jobs.step(now=float(j_live["started_at"]) + 5.0)
            self.assertEqual(kernel.jobs.get(job_ht["id"])["status"], "unknown")
            self.assertEqual(kernel.tools.get_approval(aid_ht)["status"], "unknown")

            # 2b) 对外后台托管作业脱离期间退出且无业务退出码 → unknown + 联动审批单 unknown；终态审批单不被 mark_approval_unknown 覆写
            p2 = kernel._ipc_tool_plan({"name": "remote-op", "args": ["--id", "2"]}, auth)
            aid2 = p2["approval"]["id"]
            apr2 = kernel.tools.get_approval(aid2)
            apr2["job_spec"] = {"title": "对外长批"}
            job_out = kernel.jobs.submit_from_approval(apr2)
            kernel.tools.mark_approval_launched(aid2, job_id=job_out["id"])
            fin_out = kernel.jobs._finalize_job_exit(job_out["id"], returncode=None)
            self.assertEqual(fin_out["status"], "unknown")
            self.assertEqual(kernel.tools.get_approval(aid2)["status"], "unknown")
            self.assertIn("外部动作结果不明", json.dumps(kernel.mailbox.list_letters("研发部"), ensure_ascii=False))
            _, ok_a2 = kernel.tools.resolve_unknown_approval(aid2, resolution="done", note="已核对")
            self.assertTrue(ok_a2)
            kernel.tools.mark_approval_unknown(aid2, reason="晚到的重复回调", job_id="j-late")
            self.assertEqual(kernel.tools.get_approval(aid2)["status"], "done")

            # 非对外普通作业脱离退出仍保持 exited（向后兼容）
            job_int = kernel.jobs.submit(owner_role="研发部", command=[sys.executable, str(script)], title="内部作业")
            fin_int = kernel.jobs._finalize_job_exit(job_int["id"], returncode=None)
            self.assertEqual(fin_int["status"], "exited")

            # 3) 模拟 executing 状态遇服务重启 → 启动恢复标 unknown 并发私聊+信箱提醒，resolve_unknown_approval 可结案
            p3 = kernel._ipc_tool_plan({"name": "remote-op", "args": ["--id", "3"]}, auth)
            aid3 = p3["approval"]["id"]
            pending_data = read_json(kernel.tools.pending_path, {})
            pending_data[aid3]["status"] = "executing"
            atomic_json(kernel.tools.pending_path, pending_data)

        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel2:
            self.assertTrue(any(a["id"] == aid3 for a in kernel2.reconciled_unknown_approvals))
            self.assertEqual(kernel2.tools.get_approval(aid3)["status"], "unknown")
            self.assertTrue(kernel2.feishu.wait_outbox(timeout=3.0))
            self.assertIn(aid3, json.dumps(self._read_store().get("sent_messages") or [], ensure_ascii=False))
            rec_done, ok_res = kernel2.tools.resolve_unknown_approval(aid3, resolution="done", note="已人工核对仅生效一次")
            self.assertTrue(ok_res)
            self.assertEqual(rec_done["status"], "done")
            _, ok_res2 = kernel2.tools.resolve_unknown_approval(aid3, resolution="failed", note="重复")
            self.assertFalse(ok_res2)

            # 4) 默认 reconcile_interrupted_approvals() 不误标合法 approved；带 active_job_aprs 转为 launched 而非 unknown
            p4 = kernel2._ipc_tool_plan({"name": "remote-op", "args": ["--id", "4"]}, auth)
            aid4 = p4["approval"]["id"]
            kernel2.tools.decide_approval(aid4, approve=True)
            self.assertEqual(kernel2.tools.reconcile_interrupted_approvals(), [])
            self.assertEqual(kernel2.tools.get_approval(aid4)["status"], "approved")
            self.assertEqual(kernel2.tools.reconcile_interrupted_approvals(include_approved=True, active_job_aprs={aid4: "j-live-4"}), [])
            self.assertEqual(kernel2.tools.get_approval(aid4)["status"], "launched")
            self.assertEqual(kernel2.tools.get_approval(aid4)["job_id"], "j-live-4")
