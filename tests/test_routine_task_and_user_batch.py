"""例行 dispatch="task" 并行模式、排队同私聊连续 user 消息合读与 Gemini neon 默认档位单测。"""
import datetime as dt
import json
import sys
from pathlib import Path
from unittest import mock

from dudu_core.backends import agy as agy_backend
from dudu_core.config import DEFAULT_CONFIG
from dudu_core.loop import Kernel
from dudu_core.mailbox import Mailbox
from dudu_core.routines import BEIJING, RoutineError, format_command_echo, validate_config_data, validate_row
from dudu_core.runner import build_prompt
from dudu_core.tasks import resolve_task_spec
from tests.helpers import FakeClock, IsolatedDuduTestCase, wait_until


def _bj_ts(year, month, day, hour, minute, second=5):
    return dt.datetime(year, month, day, hour, minute, second, tzinfo=BEIJING).timestamp()


class TestRoutineTaskAndUserBatch(IsolatedDuduTestCase):
    def test_gemini_default_neon_low_medium_and_explicit_carbon(self):
        """验证 Gemini 默认 low/medium 映射为 neon，显式指定 carbon 仍被保留。"""
        self.assertEqual(agy_backend.resolve_model("gemini", effort="low"), "gemini-4-neon-low")
        self.assertEqual(agy_backend.resolve_model("gemini", effort="medium"), "gemini-4-neon-medium")
        self.assertEqual(agy_backend.resolve_model("gemini", effort="high"), "gemini-4-neon-high")
        self.assertEqual(agy_backend.resolve_model("gemini", effort="xhigh"), "gemini-4-neon-xhigh")
        light_gm = DEFAULT_CONFIG["tasks"]["tiers"]["light"]["gemini"]
        self.assertEqual((light_gm["model"], light_gm["effort"]), ("gemini-4-neon-medium", "medium"))
        sp_carbon = resolve_task_spec("gemini", model="gemini-4-carbon-medium", cfg=DEFAULT_CONFIG)
        self.assertEqual((sp_carbon["model"], sp_carbon["effort"]), ("gemini-4-carbon-medium", "medium"))

    def test_routine_dispatch_task_validation(self):
        """校验 dispatch='task' 与任务专属字段的参数边界。"""
        base = {
            "id": "r-val",
            "to": "主理",
            "enabled": True,
            "schedule": {"every_minutes": 10},
            "task": "巡检状态变化",
        }
        # 默认 dispatch="letter" 拒绝 task 专属字段
        for fk, fv in (
            ("backend", "gemini"),
            ("tier", "light"),
            ("model", "gemini-4-neon-medium"),
            ("effort", "medium"),
            ("repo", str(self.root)),
            ("read_dirs", [str(self.root)]),
        ):
            with self.assertRaises(RoutineError, msg=f"letter should reject {fk}"):
                validate_row({**base, fk: fv})

        # 非法 dispatch / backend / tier / effort / repo / read_dirs
        for bad in (
            {"dispatch": "bogus"},
            {"dispatch": "task", "backend": "unknown"},
            {"dispatch": "task", "tier": "ultra"},
            {"dispatch": "task", "effort": "invalid"},
            {"dispatch": "task", "repo": "rel/path"},
            {"dispatch": "task", "repo": "~nonexistentuser99999/repo"},
            {"dispatch": "task", "read_dirs": ["rel/path"]},
            {"dispatch": "task", "read_dirs": [f"{self.root}\n"]},
        ):
            with self.assertRaises(RoutineError, msg=f"should reject {bad!r}"):
                validate_row({**base, **bad})

        # 合法 dispatch="task"
        ok_row = validate_row({
            **base, "dispatch": "task", "backend": "gemini", "tier": "light",
            "project": "demo-proj", "title": "状态巡检", "read_dirs": [str(self.root)],
        })
        self.assertEqual(ok_row["dispatch"], "task")
        self.assertEqual(ok_row["tier"], "light")
        self.assertEqual(ok_row["read_dirs"], [str(self.root)])

    def test_routine_dispatch_task_command_anti_overlap_and_breaker(self):
        """命令型例行 dispatch='task'：无 stdout 不派任务；有 stdout 直起并行任务不占主理信箱；防重叠、防重、熔断生效。"""
        clk = FakeClock(_bj_ts(2026, 12, 24, 13, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=clk) as kernel:
            lead = kernel.roles.get_lead()["name"]
            # 1) 空输出不派任务
            kernel.routines.upsert_row({
                "id": "r-cmd-empty",
                "to": lead,
                "enabled": True,
                "dispatch": "task",
                "tier": "light",
                "wake": "output",
                "schedule": {"every_minutes": 1},
                "command": [sys.executable, "-c", "pass"],
                "task": "空输出测试",
            }, enable=True)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(kernel.tasks.list_tasks(), [])
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 0)

            # 2) 有输出直起独立并行任务（不进主理串行信箱）
            kernel.routines.upsert_row({
                "id": "r-cmd-task",
                "to": lead,
                "enabled": True,
                "dispatch": "task",
                "tier": "light",
                "wake": "output",
                "output_backoff_seconds": [1, 1],
                "max_wakes_per_hour": 2,
                "schedule": {"every_minutes": 1},
                "command": [sys.executable, "-c", "print('STATE_CHANGED=1')"],
                "backend": "gemini",
                "task": "查证状态变化并处理",
            }, enable=True)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-cmd-task")) == 1, timeout=5.0))
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 0)
            t1 = kernel.tasks.list_tasks(routine_id="r-cmd-task")[0]
            self.assertEqual(t1["effective_tier"], "light")
            self.assertTrue(t1["silent_no_reply"])
            self.assertIn("STATE_CHANGED=1", t1["text"])
            self.assertIn("dudu task finish", t1["text"])
            self.assertEqual(t1["model"], "gemini-4-neon-medium")

            # 3) 防重叠：上一任务仍 queued 时再次命中，不重复创建任务
            clk.advance(120)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-cmd-task")), 1)

            # 4) 结束 t1 后触发第 2 次（允许），再结束 t2 后触发第 3 次（达小时上限 2 -> 熔断告警）
            kernel.tasks.complete(t1["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(120)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-cmd-task")) == 2, timeout=5.0))
            t2 = [x for x in kernel.tasks.list_tasks(routine_id="r-cmd-task") if x["id"] != t1["id"]][0]
            kernel.tasks.complete(t2["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(120)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-cmd-task")), 2)
            _, st_rt = kernel.routines.list_routines()
            self.assertIn("熔断", st_rt["r-cmd-task"]["result"])

            # 5) 核验 list_text 展示并行任务标签
            self.assertIn("并行任务(light)", kernel.routines.list_text())

    def test_routine_dispatch_task_commandless_and_flush_silent_closure(self):
        """无命令例行 dispatch='task' 透传 mutex/gate；[NO_REPLY] 静默归档并清目录，异常/失败与混合批只上报需汇报项。"""
        clk = FakeClock(_bj_ts(2026, 12, 24, 14, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=clk) as kernel:
            lead = kernel.roles.get_lead()["name"]
            kernel.routines.upsert_row({
                "id": "r-nocommand",
                "to": lead,
                "enabled": True,
                "dispatch": "task",
                "tier": "light",
                "mutex_groups": ["disk_heavy"],
                "mutex_mode": "shared",
                "schedule": {"every_minutes": 10},
                "task": "无命令例行巡检",
            }, enable=True)
            self.assertEqual(kernel.routines.step(now=clk()), 1)
            tasks = kernel.tasks.list_tasks(routine_id="r-nocommand")
            self.assertEqual(len(tasks), 1)
            self.assertEqual(tasks[0]["mutex_groups"], ["disk_heavy"])
            self.assertEqual(tasks[0]["mutex_mode"], "shared")
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 0)

            # 1) 显式调用收尾信封（ok / needs_lead=false / needs_owner=false）静默记账：不入箱、不叫醒主理、清 scratch_dir
            sd1 = Path(tasks[0]["scratch_dir"])
            self.assertTrue(sd1.is_dir())
            kernel.tasks.set_envelope(tasks[0]["id"], {"status": "ok", "needs_lead": False, "needs_owner": False, "summary": "巡检无异常"})
            kernel.tasks.complete(tasks[0]["id"], "无异常")
            kernel.flush_task_batches(force=True)
            self.assertFalse(sd1.exists())
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 0)

            # 2) 未调用 dudu task finish 就结束（即使正文是 [NO_REPLY]），默认 needs_lead=true 交主理复核
            t_meta_nr = kernel.tasks.create(
                owner_role=lead, backend="gemini", text="巡检未收尾", tier="light",
                routine_id="r-meta-nr", silent_no_reply=True,
            )
            sd_meta = Path(t_meta_nr["scratch_dir"])
            kernel.tasks.complete(t_meta_nr["id"], "[META:纯告知|例行巡检]\n[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            self.assertFalse(sd_meta.exists())
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 1)
            l_fb = kernel.mailbox.claim_next(lead, "r-chk-fb")
            kernel.mailbox.complete(lead, l_fb["id"], "ok")

            # 3) 失败任务不得静默吞掉，必须上报主理
            t_fail = kernel.tasks.create(
                owner_role=lead, backend="gemini", text="巡检失败", tier="light",
                routine_id="r-fail", silent_no_reply=True,
            )
            kernel.tasks.fail(t_fail["id"], "工具调用超时")
            kernel.flush_task_batches(force=True)
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 1)
            l_fail = kernel.mailbox.claim_next(lead, "r-chk-fail")
            self.assertIn("工具调用超时", l_fail["text"])
            kernel.mailbox.complete(lead, l_fail["id"], "ok")

            # 4) 混合批（同 coalesce 窗口一条静默 [NO_REPLY] + 一条有实质异常）：仅上报实质异常，两条都清 scratch_dir
            t_mix_nr = kernel.tasks.create(
                owner_role=lead, backend="gemini", text="静默项", tier="light",
                routine_id="r-mix-1", silent_no_reply=True,
            )
            t_mix_rep = kernel.tasks.create(
                owner_role=lead, backend="gemini", text="异常项", tier="light",
                routine_id="r-mix-2", silent_no_reply=True,
            )
            sd_mix1, sd_mix2 = Path(t_mix_nr["scratch_dir"]), Path(t_mix_rep["scratch_dir"])
            kernel.tasks.set_envelope(t_mix_nr["id"], {"status": "ok", "needs_lead": False, "needs_owner": False, "summary": "静默无异常"})
            kernel.tasks.complete(t_mix_nr["id"], "静默完成")
            kernel.tasks.set_envelope(t_mix_rep["id"], {"status": "ok", "needs_lead": False, "needs_owner": True, "summary": "发现 1 个异常单待确认"})
            kernel.tasks.complete(t_mix_rep["id"], "[META:需决策|例行告警]\n发现 1 个异常单待确认")
            kernel.flush_task_batches(force=True)
            self.assertFalse(sd_mix1.exists())
            self.assertFalse(sd_mix2.exists())
            self.assertEqual(len(kernel.mailbox.list_letters(lead, statuses=("queued",))), 1)
            l_mix = kernel.mailbox.claim_next(lead, "r-chk-mix")
            self.assertIn("发现 1 个异常单待确认", l_mix["text"])
            self.assertNotIn(t_mix_nr["id"], l_mix["text"])

    def test_user_dm_batching_zero_delay_and_unified_delivery(self):
        """验证首条 user 消息 0 秒直跑、排队同私聊连续 user 消息合读与统一回复，以及群聊/话题/语音/内部信隔离。"""
        clk = FakeClock(1000.0)
        mb = Mailbox(self.state_dir, clock=clk)
        # 1) 首条 user 消息 peek_batch_wait 必为 None（0 秒立即开跑，不防抖）
        u1 = mb.enqueue("主理", "第一条", sender="user", reply_chat_id="oc_dm_1", reply_to="om_1", reply_in_thread=False, source_message_id="om_1")
        self.assertIsNone(mb.peek_batch_wait("主理", lead_name="主理", now=clk(), coalesce_seconds=15, max_letters=6))

        # 2) 同私聊积压 3 条 user 消息（含附件）按时间顺序合批
        clk.advance(2)
        u2 = mb.enqueue(
            "主理", "第二条补充图片", sender="user", reply_chat_id="oc_dm_1", reply_to="om_2",
            reply_in_thread=False, source_message_id="om_2",
            attachments=[{"type": "image", "key": "img_1", "name": "shot.png"}],
        )
        clk.advance(2)
        u3 = mb.enqueue("主理", "第三条补充约束", sender="user", reply_chat_id="oc_dm_1", reply_to="om_3", reply_in_thread=False, source_message_id="om_3")
        # 混入不同 chat_id、群话题、语音、普通群、内部信（均不得并入）
        clk.advance(1)
        u_other_dm = mb.enqueue("主理", "另一私聊", sender="user", reply_chat_id="oc_dm_2", reply_to="om_4", reply_in_thread=False)
        clk.advance(1)
        u_team = mb.enqueue("主理", "群话题", sender="user", reply_chat_id="oc_team_1", reply_to="om_5", reply_in_thread=True, is_team=True)
        clk.advance(1)
        u_voice = mb.enqueue("主理", "语音消息", sender="user", reply_chat_id="oc_dm_1", reply_to="om_6", reply_in_thread=False, channel_tag="语音")
        clk.advance(1)
        int_lt = mb.enqueue("主理", "内部汇总", sender="system", kind="task_summary")

        bat = mb.claim_next_batch("主理", run_id="r-u-bat", max_letters=6, max_chars=15000, lead_name="主理", is_lead=True, relaxed_internal=True)
        self.assertTrue(bat.get("user_dm_batch"))
        self.assertEqual([x["id"] for x in bat["batched_letters"]], [u1["id"], u2["id"], u3["id"]])
        self.assertEqual(bat["batched_letters"][1]["attachments"][0]["name"], "shot.png")
        self.assertEqual(bat["batched_letters"][1]["source_message_id"], "om_2")

        # 3) build_prompt 渲染连续私聊合读与附件
        role_dir = self.root / "lead_role"
        role_dir.mkdir(parents=True, exist_ok=True)
        for fn in ("ROLE.md", "MEMORY.md", "HANDOFF.md"):
            (role_dir / fn).write_text(f"# {fn}\n", encoding="utf-8")
        pr = build_prompt(
            {"name": "主理", "lead": True, "backend": "gemini"},
            bat,
            (role_dir / "ROLE.md", role_dir / "MEMORY.md", role_dir / "HANDOFF.md"),
        )
        self.assertIn("【本轮合并处理 3 条连续私聊消息】", pr)
        self.assertIn("无需拆成多段", pr)
        self.assertIn("shot.png", pr)
        self.assertIn("om_2", pr)
        self.assertNotIn("另一私聊", pr)
        self.assertNotIn("群话题", pr)
        self.assertNotIn("语音消息", pr)
        self.assertNotIn("内部汇总", pr)
        mb.complete("主理", bat["id"], "done")

        # 4) 验证 max_chars 截断按序停止，不跳过超长项乱序合批
        c1 = mb.enqueue("限长部", "A" * 10, sender="user", reply_chat_id="oc_dm_lim", reply_to="om_l1", reply_in_thread=False)
        clk.advance(1)
        c2 = mb.enqueue("限长部", "B" * 30, sender="user", reply_chat_id="oc_dm_lim", reply_to="om_l2", reply_in_thread=False)
        clk.advance(1)
        c3 = mb.enqueue("限长部", "C" * 5, sender="user", reply_chat_id="oc_dm_lim", reply_to="om_l3", reply_in_thread=False)
        bat_lim = mb.claim_next_batch("限长部", run_id="r-u-lim", max_letters=6, max_chars=25, lead_name="主理", is_lead=False, relaxed_internal=True)
        self.assertEqual(bat_lim["id"], c1["id"])
        self.assertFalse(bat_lim.get("user_dm_batch"))
        self.assertNotIn("batched_letters", bat_lim)
        # 确认其余隔离消息仍在队列中未被吞掉
        queued_left = {x["id"] for x in mb.list_letters("主理", statuses=("queued",))}
        for kept in (u_other_dm, u_team, u_voice, int_lt):
            self.assertIn(kept["id"], queued_left)
        lim_left = {x["id"] for x in mb.list_letters("限长部", statuses=("queued",))}
        self.assertEqual(lim_left, {c2["id"], c3["id"]})

        # 5) 跨私聊严格保序：dm1 + dm2 + dm1 不越过 dm2 乱序合批
        o1 = mb.enqueue("序部", "dm1第一条", sender="user", reply_chat_id="oc_o1", reply_to="om_o1", reply_in_thread=False)
        clk.advance(1)
        o2 = mb.enqueue("序部", "dm2插队", sender="user", reply_chat_id="oc_o2", reply_to="om_o2", reply_in_thread=False)
        clk.advance(1)
        o3 = mb.enqueue("序部", "dm1第三条", sender="user", reply_chat_id="oc_o1", reply_to="om_o3", reply_in_thread=False)
        b_ord = mb.claim_next_batch("序部", run_id="r-ord-1", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False, relaxed_internal=True)
        self.assertEqual(b_ord["id"], o1["id"])
        self.assertFalse(b_ord.get("user_dm_batch"))
        self.assertEqual({x["id"] for x in mb.list_letters("序部", statuses=("queued",))}, {o2["id"], o3["id"]})

        # 6) mark_stalled_requeue 清理 user_dm_batch 残留标志
        m1 = mb.enqueue("恢复部", "r1", sender="user", reply_chat_id="oc_r1", reply_to="om_r1", reply_in_thread=False)
        m2 = mb.enqueue("恢复部", "r2", sender="user", reply_chat_id="oc_r1", reply_to="om_r2", reply_in_thread=False)
        br = mb.claim_next_batch("恢复部", run_id="r-rec-1", max_letters=6, max_chars=15000, lead_name="主理", is_lead=False, relaxed_internal=True)
        self.assertTrue(br.get("user_dm_batch"))
        mb.mark_stalled_requeue("恢复部", br["id"])
        re_m1 = mb.get_letter("恢复部", m1["id"])
        self.assertNotIn("user_dm_batch", re_m1)
        self.assertEqual(re_m1["status"], "queued")

    def test_user_dm_batch_delivery_lead_and_dept_unified_and_no_reply_guard(self):
        """验证连续私聊合批在主理与部门均发一条无引用统一 DM 回复，且 [NO_REPLY] 仍兜底回复用户。"""
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False) as kernel:
            lead = kernel.roles.get_lead()["name"]
            kernel.roles.add_role("分析部", backend="gemini", duty="分析")
            sent_md, sent_reply_md = [], []
            with mock.patch.object(kernel.feishu, "send_md", side_effect=lambda k, t: sent_md.append((k, t))), \
                 mock.patch.object(kernel.feishu, "send_reply_md", side_effect=lambda k, c, m, t, **kw: sent_reply_md.append((k, c, m, t))):
                # 1) 主理统一回复（无引用 send_md，零串话题误报）
                kernel.mailbox.enqueue(lead, "第一问", sender="user", reply_chat_id="oc_dm_x", reply_to="om_x1", reply_in_thread=False)
                kernel.mailbox.enqueue(lead, "补充二", sender="user", reply_chat_id="oc_dm_x", reply_to="om_x2", reply_in_thread=False)
                b_lead = kernel.mailbox.claim_next_batch(lead, run_id="r-dl-1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
                kernel._deliver_outcome({"ok": True, "kind": "letter", "role": lead, "lead": True, "letter": b_lead, "text": "[META:已交付|综合答复]\n两条已合并处理。"})
                self.assertEqual(len(sent_md), 1)
                self.assertEqual(len(sent_reply_md), 0)
                self.assertIn("两条已合并处理。", sent_md[0][1])
                kernel.mailbox.complete(lead, b_lead["id"], "done")

                # 2) 部门统一回复（也不触发多归属告警）
                kernel.mailbox.enqueue("分析部", "部门一", sender="user", reply_chat_id="oc_dm_d", reply_to="om_d1", reply_in_thread=False)
                kernel.mailbox.enqueue("分析部", "部门二", sender="user", reply_chat_id="oc_dm_d", reply_to="om_d2", reply_in_thread=False)
                b_dept = kernel.mailbox.claim_next_batch("分析部", run_id="r-dd-1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=False, relaxed_internal=True)
                kernel._deliver_outcome({"ok": True, "kind": "letter", "role": "分析部", "lead": False, "letter": b_dept, "text": "[META:已交付|分析结果]\n部门合并答复。"})
                self.assertEqual(len(sent_md), 2)
                self.assertIn("部门合并答复。", sent_md[1][1])

                # 3) 用户合批误输出 [NO_REPLY] 仍兜底回复
                kernel.mailbox.enqueue(lead, "问1", sender="user", reply_chat_id="oc_dm_n", reply_to="om_n1", reply_in_thread=False)
                kernel.mailbox.enqueue(lead, "问2", sender="user", reply_chat_id="oc_dm_n", reply_to="om_n2", reply_in_thread=False)
                b_nr = kernel.mailbox.claim_next_batch(lead, run_id="r-dn-1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
                kernel._deliver_outcome({"ok": True, "kind": "letter", "role": lead, "lead": True, "letter": b_nr, "text": "[NO_REPLY]"})
                self.assertEqual(len(sent_md), 3)
                self.assertIn("已收到并处理完毕。", sent_md[2][1])

    def test_review_regressions_media_readonly_change_digest_commit_and_explicit_model(self):
        """回归验证：次条附件挂 media_dir、只读角色禁 dispatch=task、wake=change 重叠不吞摘要、commit/需决策 不静默、显式 model 不强标 light。"""
        from dudu_core.media import media_dir

        clk = FakeClock(_bj_ts(2026, 12, 24, 15, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=clk) as kernel:
            lead = kernel.roles.get_lead()["name"]
            kernel.roles.add_role("只读部", backend="deepseek", duty="只读", read_only=True)

            # 1) 只读角色拒绝 dispatch="task"（配置写入期 + 运行期双拦）
            ro_row = {
                "id": "r-ro-task", "to": "只读部", "enabled": True, "dispatch": "task",
                "schedule": {"every_minutes": 10}, "task": "只读不应起并行写任务",
            }
            with self.assertRaises(RoutineError):
                kernel.routines.upsert_row(ro_row, enable=True)
            ok_ro, note_ro = kernel.routines._dispatch_routine_task(ro_row, {}, "100")
            self.assertFalse(ok_ro)
            self.assertIn("只读", note_ro)

            # 2) validate_row 拦截非法 (backend, effort) 组合
            with self.assertRaises(RoutineError):
                validate_row({
                    "id": "r-bad-eff", "to": lead, "enabled": True, "dispatch": "task",
                    "backend": "claude", "effort": "xhigh", "schedule": {"every_minutes": 10}, "task": "bad",
                })

            # 3) 显式 model 未填 tier 时不强制标 light
            exp_row = {
                "id": "r-exp-model", "to": lead, "enabled": True, "dispatch": "task",
                "backend": "gemini", "model": "gemini-4-neon-high",
                "schedule": {"every_minutes": 10}, "task": "高配核查",
            }
            kernel.routines.upsert_row(exp_row, enable=True)
            kernel.routines.step(now=clk())
            t_exp = kernel.tasks.list_tasks(routine_id="r-exp-model")[0]
            self.assertEqual(t_exp["effective_tier"], "")
            self.assertEqual(t_exp["model"], "gemini-4-neon-high")
            kernel.tasks.complete(t_exp["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)

            # 4) wake="change" 重叠跳过时不推进 output_digest，t1 结束后 V2 仍能唤醒
            state_file = self.root / "chg_state.txt"
            state_file.write_text("V1", encoding="utf-8")
            kernel.routines.upsert_row({
                "id": "r-chg", "to": lead, "enabled": True, "dispatch": "task", "tier": "light",
                "backend": "gemini", "wake": "change", "schedule": {"every_minutes": 1},
                "command": [sys.executable, "-c", f"from pathlib import Path; print(Path({json.dumps(str(state_file))}).read_text())"],
                "task": "变更处理",
            }, enable=True)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-chg")) == 1, timeout=5.0))
            t_v1 = kernel.tasks.list_tasks(routine_id="r-chg")[0]
            state_file.write_text("V2", encoding="utf-8")
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-chg")), 1)
            # 结束 V1 任务后，V2 摘要仍未消费，下轮应立即派发第 2 个任务
            kernel.tasks.complete(t_v1["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-chg")) == 2, timeout=5.0))
            self.assertIn("V2", [x for x in kernel.tasks.list_tasks(routine_id="r-chg") if x["id"] != t_v1["id"]][0]["text"])

            # 5) 即使信封标 ok/needs_owner=false，一旦带 needs_lead=true 或未调用收尾命令就不得静默吞掉
            t_dec = kernel.tasks.create(owner_role=lead, backend="gemini", text="需拍板", tier="light", routine_id="r-dec", silent_no_reply=True)
            kernel.tasks.set_envelope(t_dec["id"], {"status": "ok", "needs_lead": False, "needs_owner": True, "summary": "需拍板"})
            kernel.tasks.complete(t_dec["id"], "[META:需决策|例行]\n[NO_REPLY]")
            t_cmt = kernel.tasks.create(owner_role=lead, backend="gemini", text="有提交", tier="light", routine_id="r-cmt", silent_no_reply=True)
            kernel.tasks.complete(t_cmt["id"], "[NO_REPLY]", git_info={"commit": "abc1234", "commits": ["abc1234"], "diff_stat": "1 file changed"})
            kernel.flush_task_batches(force=True)
            q_msgs = kernel.mailbox.list_letters(lead, statuses=("queued",))
            self.assertTrue(any(t_dec["id"] in m["text"] or "需拍板" in m["text"] for m in q_msgs))
            self.assertTrue(any(t_cmt["id"] in m["text"] or "abc1234" in m["text"] for m in q_msgs))

            # 6) 合批首条无图、次条带 local_path 附件时，run_letter 须把 media_dir(self.base) 加入 add_dirs
            mdir = media_dir(self.state_dir)
            mdir.mkdir(parents=True, exist_ok=True)
            img_p = mdir / "ut_shot.png"
            img_p.write_bytes(b"png")
            kernel.mailbox.enqueue(lead, "纯文本首条", sender="user", reply_chat_id="oc_m1", reply_to="om_m1", reply_in_thread=False)
            kernel.mailbox.enqueue(
                lead, "次条带截图", sender="user", reply_chat_id="oc_m1", reply_to="om_m2", reply_in_thread=False,
                attachments=[{"type": "image", "local_path": str(img_p), "download_ok": True}],
            )
            bm = kernel.mailbox.claim_next_batch(lead, run_id="r-med-1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=True, relaxed_internal=True)
            seen_add_dirs = []
            def _fake_invoke(*a, **kw):
                seen_add_dirs.extend(kw.get("add_dirs") or ())
                return {"ok": True, "text": "收到图片", "session": "s-m1", "model": "claude-opus-5-5-high", "usage": {}, "error_kind": None, "error_reason": None, "returncode": 0}
            with mock.patch.object(kernel.runner, "_invoke_backend", side_effect=_fake_invoke):
                res_m = kernel.runner.run_letter(lead, bm)
            self.assertTrue(res_m["ok"])
            self.assertIn(mdir, seen_add_dirs)

    def test_round2_review_regressions(self):
        """回归验证：失败重叠不吞告警、待审批不静默、空chat_id隔离、project禁..、启用期只读拦截、回显与附件限长。"""
        clk = FakeClock(_bj_ts(2026, 12, 24, 16, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=clk) as kernel:
            lead = kernel.roles.get_lead()["name"]
            # (a) wake="change" 命令失败在任务重叠被跳过时，不得吞掉下次相同失败告警
            fail_row = {
                "id": "r-fail-ov", "to": lead, "enabled": True, "dispatch": "task", "tier": "light",
                "backend": "gemini", "wake": "change", "schedule": {"every_minutes": 1},
                "command": [sys.executable, "-c", "import sys; sys.stderr.write('boom'); sys.exit(2)"],
                "task": "失败排查",
            }
            kernel.routines.upsert_row(fail_row, enable=True)
            t_hold = kernel.tasks.create(owner_role=lead, backend="gemini", text="占位运行中", tier="light", routine_id="r-fail-ov", silent_no_reply=True)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            # 第一次失败因重叠未唤醒，此时仅占位任务存在
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-fail-ov")), 1)
            kernel.tasks.complete(t_hold["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            # 占位结束后再次出现完全相同的失败，仍须唤醒并派发第 2 个任务
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-fail-ov")) == 2, timeout=5.0))
            # 第三次相同失败（且无重叠），已唤醒过同摘要 -> 不再重复派发
            t_fail2 = [x for x in kernel.tasks.list_tasks(routine_id="r-fail-ov") if x["id"] != t_hold["id"]][0]
            kernel.tasks.complete(t_fail2["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-fail-ov")), 2)

            # (b) [META:待审批|...]\n[NO_REPLY] 不得被静默吞掉
            t_apr = kernel.tasks.create(owner_role=lead, backend="gemini", text="待审批项", tier="light", routine_id="r-apr", silent_no_reply=True)
            kernel.tasks.complete(t_apr["id"], "[META:待审批|例行]\n[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            q_apr = kernel.mailbox.list_letters(lead, statuses=("queued",))
            self.assertTrue(any(t_apr["id"] in m["text"] or "待审批项" in m["text"] for m in q_apr))

            # (c) 空 reply_chat_id 的 user 消息不合批；fallback 路径在空/混 chat_id 下不误判为 user_dm_batch
            e1 = kernel.mailbox.enqueue("空聊部", "e1", sender="user", reply_chat_id="", reply_to="", reply_in_thread=False)
            kernel.mailbox.enqueue("空聊部", "e2", sender="user", reply_chat_id="", reply_to="", reply_in_thread=False)
            be = kernel.mailbox.claim_next_batch("空聊部", run_id="r-emp-1", max_letters=6, max_chars=15000, lead_name=lead, is_lead=False, relaxed_internal=True)
            self.assertEqual(be["id"], e1["id"])
            self.assertFalse(be.get("user_dm_batch"))
            self.assertNotIn("batched_letters", be)
            self.assertEqual(len(kernel.mailbox.list_letters("空聊部", statuses=("queued",))), 1)
            kernel.mailbox.complete("空聊部", be["id"], "done")

            rdir_tmp = self.root / "fb_role"
            rdir_tmp.mkdir(parents=True, exist_ok=True)
            for fn in ("ROLE.md", "MEMORY.md", "HANDOFF.md"):
                (rdir_tmp / fn).write_text(f"# {fn}\n", encoding="utf-8")
            fake_mixed_lt = {
                "id": "m-fb-1", "from": "user", "text": "x", "reply_chat_id": "", "reply_to": "",
                "batched_letters": [
                    {"id": "m-fb-1", "from": "user", "text": "one", "reply_chat_id": "", "reply_to": "om_e1"},
                    {"id": "m-fb-2", "from": "user", "text": "two", "reply_chat_id": "", "reply_to": "om_e2"},
                ],
            }
            pr_fb = build_prompt({"name": lead, "lead": True, "backend": "gemini"}, fake_mixed_lt, (rdir_tmp / "ROLE.md", rdir_tmp / "MEMORY.md", rdir_tmp / "HANDOFF.md"))
            self.assertNotIn("连续私聊消息", pr_fb)
            sent_md_fb, sent_rep_fb = [], []
            with mock.patch.object(kernel.feishu, "send_md", side_effect=lambda k, t: sent_md_fb.append((k, t))), \
                 mock.patch.object(kernel.feishu, "send_reply_md", side_effect=lambda k, c, m, t, **kw: sent_rep_fb.append((k, c, m, t))):
                kernel._deliver_outcome({
                    "ok": True, "kind": "letter", "role": lead, "lead": True, "letter": fake_mixed_lt,
                    "text": "[LETTER_REPLY:m-fb-1]答一[/LETTER_REPLY]\n[LETTER_REPLY:m-fb-2]答二[/LETTER_REPLY]",
                })
            self.assertEqual(len(sent_md_fb), 0)
            self.assertEqual(len(sent_rep_fb), 2)

            # (d) project 含 ".." 被 validate_row 拒绝
            with self.assertRaises(RoutineError):
                validate_row({
                    "id": "r-bad-proj", "to": lead, "enabled": True, "project": "../escape",
                    "schedule": {"every_minutes": 10}, "task": "bad",
                })

            # (e) 角色后改为只读后，set_enabled(..., True) 须拒绝启用 dispatch="task"
            kernel.roles.add_role("可变部", backend="deepseek", duty="可变", read_only=False)
            kernel.routines.upsert_row({
                "id": "r-toggle-ro", "to": "可变部", "enabled": False, "dispatch": "task",
                "schedule": {"every_minutes": 10}, "task": "待停启检查",
            }, enable=False)
            kernel.roles.set_role("可变部", read_only=True)
            with self.assertRaises(RoutineError):
                kernel.routines.set_enabled("r-toggle-ro", True)

            # (f) format_command_echo 完整回显 task 字段；list_text/format_watches 对显式 model 不强标 (light)
            echo_row = validate_row({
                "id": "r-echo-1", "to": lead, "enabled": False, "dispatch": "task", "tier": "light",
                "backend": "gemini", "model": "gemini-4-neon-medium", "repo": "/tmp/demo-repo",
                "read_dirs": ["/tmp/demo-read"], "schedule": {"every_minutes": 15},
                "command": [sys.executable, "-c", "print(1)"], "task": "回显校验",
            })
            echo_txt = "\n".join(format_command_echo("install", [echo_row]))
            for kw in ('"dispatch": "task"', '"tier": "light"', '"backend": "gemini"', '"model": "gemini-4-neon-medium"', '"repo": "/tmp/demo-repo"', '"read_dirs"'):
                self.assertIn(kw, echo_txt)

            kernel.routines.upsert_row({
                "id": "r-exp-lbl", "to": lead, "enabled": False, "dispatch": "task",
                "backend": "gemini", "model": "gemini-4-neon-high",
                "schedule": {"every_minutes": 10}, "task": "显式模型标签",
            }, enable=False)
            lt_txt = kernel.routines.list_text()
            fw_txt = kernel.routines.format_watches(include_all=True)
            exp_line_lt = next(ln for ln in lt_txt.splitlines() if "r-exp-lbl" in ln)
            exp_line_fw = next(ln for ln in fw_txt.splitlines() if "r-exp-lbl" in ln)
            self.assertIn("｜并行任务｜", exp_line_lt)
            self.assertNotIn("并行任务(light)", exp_line_lt)
            self.assertIn("｜并行任务｜", exp_line_fw)
            self.assertNotIn("并行任务(light)", exp_line_fw)

            # (g) user_dm_batch 的 max_chars 计入附件 JSON 长度
            mb2 = Mailbox(self.state_dir, clock=clk)
            a1 = mb2.enqueue("附长部", "短一", sender="user", reply_chat_id="oc_att", reply_to="om_a1", reply_in_thread=False)
            a2 = mb2.enqueue(
                "附长部", "短二", sender="user", reply_chat_id="oc_att", reply_to="om_a2", reply_in_thread=False,
                attachments=[{"type": "image", "key": "img_" + "x" * 60, "name": "big.png"}],
            )
            ba = mb2.claim_next_batch("附长部", run_id="r-att-lim", max_letters=6, max_chars=40, lead_name=lead, is_lead=False, relaxed_internal=True)
            self.assertEqual(ba["id"], a1["id"])
            self.assertFalse(ba.get("user_dm_batch"))
            self.assertEqual([x["id"] for x in mb2.list_letters("附长部", statuses=("queued",))], [a2["id"]])

    def test_round3_recovery_and_implicit_backend_effort_compat(self):
        """回归验证：wake=change 恢复通知在同摘要重叠跳过时不丢失；省略 backend 时按角色底座校验 effort；kind=social 不走私聊合批兜底。"""
        clk = FakeClock(_bj_ts(2026, 12, 24, 17, 0, 5))
        with Kernel(self.state_dir, config_override=self.config_path, enable_feishu_listener=False, enable_ipc=False, wall_clock=clk) as kernel:
            lead = kernel.roles.get_lead()["name"]
            # 1) wake="change" 同摘要恢复在任务重叠跳过时不丢告警
            rc_file = self.root / "rec_rc.txt"
            rc_file.write_text("0", encoding="utf-8")
            rec_cmd = [sys.executable, "-c", f"import sys; from pathlib import Path; print('OK'); sys.exit(int(Path({json.dumps(str(rc_file))}).read_text().strip()))"]
            kernel.routines.upsert_row({
                "id": "r-rec-ov", "to": lead, "enabled": True, "dispatch": "task", "tier": "light",
                "backend": "gemini", "wake": "change", "schedule": {"every_minutes": 1},
                "command": rec_cmd, "task": "恢复检查",
            }, enable=True)
            # 周期 1：exit 0，输出 OK（建立基准摘要，首次 change 派发或直接先完成）
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            t0_list = kernel.tasks.list_tasks(routine_id="r-rec-ov")
            if t0_list:
                kernel.tasks.complete(t0_list[0]["id"], "[NO_REPLY]")
                kernel.flush_task_batches(force=True)
            base_count = len(t0_list)
            # 周期 2：exit 1，输出仍为 OK -> failing=True，派发排查任务 t_fail
            rc_file.write_text("1", encoding="utf-8")
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-rec-ov")) == base_count + 1, timeout=5.0))
            t_fail = [x for x in kernel.tasks.list_tasks(routine_id="r-rec-ov") if x["status"] in ("queued", "running")][0]
            # 周期 3：exit 0，输出仍为 OK（同基准摘要），但 t_fail 仍在运行 -> 重叠跳过，failing 须保留
            rc_file.write_text("0", encoding="utf-8")
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-rec-ov")), base_count + 1)
            # 结束 t_fail 后，周期 4 仍为 exit 0 + OK -> 仍须唤醒恢复任务
            kernel.tasks.complete(t_fail["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: len(kernel.tasks.list_tasks(routine_id="r-rec-ov")) == base_count + 2, timeout=5.0))
            # 结束恢复任务后，周期 5 再次 exit 0 + OK -> 不再重复唤醒
            t_rec = [x for x in kernel.tasks.list_tasks(routine_id="r-rec-ov") if x["status"] in ("queued", "running")][0]
            kernel.tasks.complete(t_rec["id"], "[NO_REPLY]")
            kernel.flush_task_batches(force=True)
            clk.advance(60)
            kernel.routines.step(now=clk())
            self.assertTrue(wait_until(lambda: not kernel.routines.has_active_commands(), timeout=5.0))
            self.assertEqual(len(kernel.tasks.list_tasks(routine_id="r-rec-ov")), base_count + 2)

            # 2) 省略 backend 时，按角色底座校验 effort 兼容性（validate_config_data / upsert_row / set_enabled）
            kernel.roles.add_role("深求部", backend="deepseek", duty="核验")
            bad_eff_row = {
                "id": "r-imp-eff", "to": "深求部", "enabled": False, "dispatch": "task",
                "effort": "xhigh", "schedule": {"every_minutes": 10}, "task": "不兼容档位",
            }
            with self.assertRaises(RoutineError):
                validate_config_data([bad_eff_row], roles=kernel.roles)
            with self.assertRaises(RoutineError):
                kernel.routines.upsert_row(bad_eff_row, enable=False)
            kernel.roles.add_role("换座部", backend="codex", duty="可换底座")
            kernel.routines.upsert_row({
                "id": "r-imp-sw", "to": "换座部", "enabled": False, "dispatch": "task",
                "effort": "xhigh", "schedule": {"every_minutes": 10}, "task": "换底座前合法",
            }, enable=False)
            kernel.roles.set_role("换座部", backend="deepseek")
            with self.assertRaises(RoutineError):
                kernel.routines.set_enabled("r-imp-sw", True)

            # 3) kind="social" 即使缺 is_social 标志也不得走 user_dm_batch 兜底
            rdir_s = self.root / "soc_role"
            rdir_s.mkdir(parents=True, exist_ok=True)
            for fn in ("ROLE.md", "MEMORY.md", "HANDOFF.md"):
                (rdir_s / fn).write_text(f"# {fn}\n", encoding="utf-8")
            fake_soc = {
                "id": "m-s1", "from": "user", "text": "a", "reply_chat_id": "oc_dm_s", "reply_to": "om_s1",
                "batched_letters": [
                    {"id": "m-s1", "from": "user", "kind": "social", "text": "a", "reply_chat_id": "oc_dm_s", "reply_to": "om_s1"},
                    {"id": "m-s2", "from": "user", "kind": "social", "text": "b", "reply_chat_id": "oc_dm_s", "reply_to": "om_s2"},
                ],
            }
            pr_soc = build_prompt({"name": lead, "lead": True, "backend": "gemini"}, fake_soc, (rdir_s / "ROLE.md", rdir_s / "MEMORY.md", rdir_s / "HANDOFF.md"))
            self.assertNotIn("连续私聊消息", pr_soc)
            sent_md_s, sent_rep_s = [], []
            with mock.patch.object(kernel.feishu, "send_md", side_effect=lambda k, t: sent_md_s.append((k, t))), \
                 mock.patch.object(kernel.feishu, "send_reply_md", side_effect=lambda k, c, m, t, **kw: sent_rep_s.append((k, c, m, t))):
                kernel._deliver_outcome({
                    "ok": True, "kind": "letter", "role": lead, "lead": True, "letter": fake_soc,
                    "text": "[LETTER_REPLY:m-s1]s1[/LETTER_REPLY]\n[LETTER_REPLY:m-s2]s2[/LETTER_REPLY]",
                })
            self.assertEqual(len(sent_md_s), 0)
            self.assertEqual(len(sent_rep_s), 2)
