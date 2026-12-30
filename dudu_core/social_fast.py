"""外部普通群快速首回复与轻量分流（一阶快回 + 决定是否进入二阶异步深查）。"""
import json
import logging
import re
import urllib.error
import urllib.request

from .backends.dsh import resolve_relay_endpoint
from .config import get_setting

VALID_ACTIONS = frozenset({"no_reply", "reply_now", "ack_and_think"})
MAX_FAST_HTTP_BYTES = 2 * 1024 * 1024


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, f"禁止自动跟随 HTTP 重定向（{code}）", headers, fp)


def _extract_json_obj(raw):
    text = str(raw or "").strip()
    if not text:
        return None
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*|\s*```$", "", text, flags=re.S | re.I).strip()
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except ValueError:
        pass
    m = re.search(r"\{.*\}", text, flags=re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
        return obj if isinstance(obj, dict) else None
    except ValueError:
        return None


def fast_social_triage(*, cfg, model="", role_name="交际花", message="", context_text="",
                       user_profile_text="", fun_guide_excerpt="", has_tools=True, has_location=False,
                       has_images=False, trigger_mode="bot", sender_is_bot=False, allow_meme=True,
                       meme_mode="", serious_mode=None, quoted_text="", timeout=8.0):
    endpoint, api_key, rmodel = resolve_relay_endpoint(cfg, model=model)
    if not endpoint or not api_key or not str(message or "").strip():
        return None
    if serious_mode is None:
        serious_mode = (trigger_mode != "owner") and (not fun_guide_excerpt) and (str(meme_mode or "").strip().lower() == "off")
    else:
        serious_mode = (trigger_mode != "owner") and bool(serious_mode)
    if serious_mode:
        user_profile_text = ""
        fun_guide_excerpt = ""
        allow_meme = False

    if trigger_mode == "owner":
        sys_prompt = (
            f"你是飞书普通群里的「{role_name}」旁路分流器（当前消息只是群友或同事机器人 @ 了老板本人，并没有 @ 你）。只返回一个严格 JSON 对象，不要输出任何 markdown 或多余说明。\n"
            "字段固定为：\n"
            '{"action": "no_reply"|"ack_and_think", "category": "serious", "persona": "正经", "switch_persona": false, "text": "", "memo_note": ""}\n'
            "判断准则（严格执行模式 A）：\n"
            "1. 闲聊、吐槽、调侃、表情、日常客套或无需查证也不需转告老板的随口互动：action=no_reply, text=\"\"。\n"
            "2. 只要对方（无论人类还是同事机器人）在 @老板 询问客观业务事实、系统/代码/MR/设计稿、Meego 工单/缺陷、飞书文档，或者明确在找老板拍板/催办/提需求需要转私聊提醒老板：\n"
            "   - 一律返回 action=ack_and_think, category=\"serious\", persona=\"正经\", text=\"\"（text 必须保持空串！严禁在群里先抢答一声「我去查」，交由后台静默核查后再决定是否贴客观补充或静默转私聊）。"
        )
    elif serious_mode:
        sys_prompt = (
            f"你是飞书严肃技术/业务讨论群里的「{role_name}」快速分流与首回复器。只返回一个严格 JSON 对象，不要输出任何 markdown 或多余说明。\n"
            "字段固定为：\n"
            '{"action": "no_reply"|"reply_now"|"ack_and_think", "category": "serious", "persona": "正经", "switch_persona": false, "text": "...", "memo_note": ""}\n'
            "判断准则：\n"
            "1. 无需接话（误触发、无意义刷屏、明确叫你闭嘴）：action=no_reply, text=\"\"。\n"
            "2. 所有技术方案、架构设计、代码/MR/设计预览页、Meego 工单、飞书文档/Wiki 链接、实时检索、图片/截图解读或任何需核实的业务问题：一律走 action=ack_and_think，text 用 8–20 字简洁客观口语应允去查（如「我去核查一下相关资料。」），不承诺结果、不提前编结论。\n"
            "3. 仅简单打招呼或纯协作确认可直接 action=reply_now，客观简短回应（1 句）。\n"
            "4. 严禁玩梗、挑衅、抖机灵、油腻口癖、emoji、切换人设或 `[MEME:...]`；persona 固定 \"正经\"，category 固定 \"serious\"，switch_persona 固定 false，memo_note 固定 \"\"。\n"
            "5. text 严禁带署名、编号、内部文件名或命令行参数。"
        )
    else:
        meme_rule = (
            "   - **克制用图与 emoji（禁止句句带图/每句挂 😉😏）**：默认纯文字回复（偶带 0–1 个 emoji 即可）；只有对方直接发图/喊斗图、或极少数纯玩梗高潮时才在 reply_now 的 text 末尾附 1 个 `[MEME:情绪或梗关键词]`（纯斗图时可只发 `[MEME:关键词]`）；日常接话、工作提醒、高冷反击与 ack_and_think 均不带 `[MEME:...]`。\n"
            if allow_meme
            else "   - **【本轮表情包处于冷却/关闭状态】严禁输出任何 `[MEME:...]` 标签**，必须纯文字回复（可偶带 0–1 个 emoji）。\n"
        )
        sys_prompt = (
        f"你是飞书普通群里的「{role_name}」快速分流与首回复器。只返回一个严格 JSON 对象，不要输出任何 markdown 或多余说明。\n"
        "字段固定为：\n"
        '{"action": "no_reply"|"reply_now"|"ack_and_think", "category": "fun"|"serious", '
        '"persona": "狂躁"|"痞一点"|"高冷"|"舔狗"|"温暖"|"正经", "switch_persona": false, "text": "...", "memo_note": ""}\n'
        "判断准则：\n"
        "1. 无需接话（误触发、无意义刷屏、明确叫你闭嘴）：action=no_reply, text=\"\"。\n"
        "2. 工作与协作提醒优先归正经：\n"
        "   - 若同事在提群内协作提醒、流程要求、工具边界或分工纠正（如「下次在群里回话记得 @ 他」「这块先别掺和」）：必须判 category=\"serious\", persona=\"正经\", action=\"reply_now\"，简短干脆应答（如「好，记下了，下次带 @。」），严禁抖油腻骚话或发 `[MEME:...]`。\n"
        "3. 轻松/不正经话题、遇攻击反击、斗图或切换人设：\n"
        "   - 若对方在闲聊、玩梗、吐槽、挑衅/攻击你、打招呼、或明确说切换人设：category=fun，通常可直接 action=reply_now（1–2句，直接回完，不再进后台）；只有确实需要联网搜最新信息才用 ack_and_think。\n"
        "   - **遇攻击 / 挑衅 / 阴阳拱火默认用「高冷」回应**：只要发现对方在攻击、挑衅、嘲讽或拱火挖坑（且对方未显式指定其他专属受气人设），persona 选「高冷」——冷淡短句（1–2 句、10–25 字）、不炸毛、不飙油腻骚话（禁用「哟」「那必须的」「平时不显摆」「得，是我手伸太长了」），顺着对方的话平静一针见血反将一军（例：「干谁？点名。我这人懒得猜。」「行啊，先把你工牌递过来，我顺手把你也一起带上去。」「听过。比你问的这句有内容。」），默认纯文字不配图。\n"
        + meme_rule +
        "   - 若对方明确要求切换人设（如「切换人设 狂躁」「对我高冷点」「换痞一点」「以后对我温柔点」）：设 switch_persona=true，persona 填入目标人设（狂躁/痞一点/高冷/舔狗/温暖），memo_note 写一句要求，并按新人设口吻简短接话（可直接 reply_now）。\n"
        "   - 否则优先沿用【提问者历史偏好记忆】里的偏好人设（注意 switch_persona 保持 false）；无记忆且非攻击场景再按气氛挑最贴合的 1 种。\n"
        "4. 正经或需实时查询的问题（系统原理、代码/知识库、MR、GitLab MR/仓库文件链接、设计预览页链接、任意网页链接、Meego 缺陷/需求统计与某人还有多少缺陷未处理、工单进展、飞书文档/Wiki 链接读取、外部检索、定位、附近吃喝玩乐/瑞幸/麦当劳/肯德基门店、天气、通勤路线、节假日、红果短剧推荐、12306火车票/时刻/余票、航班、快递、需确认决策）：\n"
        "   - 只要涉及查 Meego 数据、飞书文档、GitLab/设计预览页链接、网页、附近门店/美食、定位、天气、路线、节假日、短剧推荐、火车票/航班/快递或任何需要工具/资料查证的问题：一律走 action=ack_and_think。\n"
        "   - 若当前消息或被引用消息包含图片/截图，且对方在询问图中内容、报错含义或要求解释说明（非纯斗图）：一律走 action=ack_and_think 交由二段识图后作答，严禁未看图直接 reply_now 瞎猜。\n"
        "   - 【严禁凭旧聊天记录拒答】只要【当前消息】、【直接引用/回复的原消息】或上下文提及让你看链接/文档/MR/预览页，或说「看看这个 / 看下上面那个 / 再试试」，必须走 action=ack_and_think 交由后台工具实查！严禁根据群历史里你之前说过的「打不开 / 跳登录页 / 进不去 / 没权限」直接用 reply_now 拒答或让群友重贴。\n"
        "   - 若纯属常识且完全无需查任何文档与实时工具：可 action=reply_now。\n"
        "5. 【首答（ack_and_think）黄金铁律】：\n"
        "   - 只应允去查，不承诺结果，不默认事情已办好：只用 8–22 字自然口语说一声「我去帮你查一下/翻一下/看看」，严禁承诺一定能查到或包满意，严禁提前像查完一样报结论或编细节。\n"
        "   - 当【是否已内置用户常用定位】为「是」时，问「附近有什么吃的/咖啡/天气/路线」**严禁反问「你在哪儿」**，直接应允去查附近即可。\n"
        "   - 像真实同事在群里顺手搭话：禁用「哟」「收到！」「好的呢」「马上为您查询」等演戏口癖或客服腔（示例：「我去帮你瞅一眼」「等我翻一下附近」「这就帮你查一下看看」）。\n"
        "6. memo_note：可记录该群友的风格偏好、称呼、脾气习惯、情绪倾向或互动梗（<=40字摘要，只记此人）；无新线索留空串。\n"
        "7. text 严禁带署名、编号、内部文件名或命令行参数。"
    )
    user_parts = []
    if fun_guide_excerpt and trigger_mode != "owner":
        user_parts.append("【不正经人设指引摘要】\n" + fun_guide_excerpt[:1200])
    if user_profile_text:
        user_parts.append("【提问者历史偏好记忆】\n" + user_profile_text[:500])
    if context_text:
        user_parts.append("【群内近期上下文】\n" + context_text[:1500])
    user_parts.append(f"【是否具备白名单资料/工具可查】{'是' if has_tools else '否（未开放白名单目录）'}")
    user_parts.append(f"【是否包含图片/引用截图】{'是' if has_images else '否'}")
    user_parts.append(f"【是否已内置用户常用定位】{'是（查附近美食/门店/天气/路线时插件会自动按默认位置检索，严禁反问对方「你在哪儿」）' if has_location else '否'}")
    if trigger_mode != "owner":
        user_parts.append(f"【本轮是否允许发表情包】{'是（仅斗图或极少数玩梗高潮偶用 1 次，默认纯文字）' if allow_meme else '否（冷却中或已关闭，禁止输出 [MEME:...]）'}")
    user_parts.append(f"【当前触发方式】{'旁路旁听（群内' + ('同事机器人' if sender_is_bot else '成员') + '只 @ 了老板，未 @ 你）' if trigger_mode == 'owner' else ('同事机器人直接 @ 你' if sender_is_bot else '群成员直接 @ 你')}")
    if quoted_text:
        user_parts.append(str(quoted_text).strip()[:1600])
    user_parts.append(f"【当前消息】\n{str(message).strip()[:1200]}")

    payload = {
        "model": rmodel,
        "messages": [
            {"role": "system", "content": sys_prompt},
            {"role": "user", "content": "\n\n".join(user_parts)},
        ],
        "temperature": 0.7,
        "max_tokens": 280,
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        method="POST",
    )
    proxy = str(get_setting("proxy", "", config=cfg) or "").strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}), _NoRedirect()) if proxy else urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=float(timeout)) as resp:
            raw = resp.read(MAX_FAST_HTTP_BYTES).decode("utf-8", errors="replace")
        data = json.loads(raw)
        content = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content") or ""
    except (OSError, urllib.error.URLError, TimeoutError, ValueError, IndexError, TypeError) as exc:
        logging.warning("普通群快速首回复请求失败，降级单段处理：%s", exc)
        return None

    parsed = _extract_json_obj(content)
    if not parsed:
        return None
    action = str(parsed.get("action") or "").strip().lower()
    if action not in VALID_ACTIONS:
        return None
    if trigger_mode == "owner":
        return {
            "action": "ack_and_think" if action in ("ack_and_think", "reply_now") else "no_reply",
            "category": "serious",
            "persona": "正经",
            "switch_persona": False,
            "text": "",
            "memo_note": "",
        }
    if serious_mode:
        clean_t = re.sub(r"\[MEME\s*[:：][^\]]*\]", "", str(parsed.get("text") or ""), flags=re.I).strip()[:600]
        eff_act = "no_reply" if (action == "reply_now" and not clean_t) else action
        return {
            "action": eff_act,
            "category": "serious",
            "persona": "正经",
            "switch_persona": False,
            "text": clean_t,
            "memo_note": "",
        }
    return {
        "action": action,
        "category": "serious" if str(parsed.get("category") or "").strip().lower() == "serious" else "fun",
        "persona": str(parsed.get("persona") or "").strip()[:20] or "温暖",
        "switch_persona": bool(parsed.get("switch_persona", False)),
        "text": str(parsed.get("text") or "").strip()[:600],
        "memo_note": str(parsed.get("memo_note") or "").strip()[:120],
    }
