"""评分：四个维度权重 40 / 35 / 15 / 10，每项按档扣分，未判定的项不给分。

**只读 merged['numbers'] 与块的 available 标记**，一次数据库都不查。
理由与 metrics_stability 同源：分数是这份报表最会被追问的一个数，只要它从库里
另数一遍，就会出现"看板 8 台、报表 7 台、分数按 6 台算"这种排版上完全看不出来的
分裂。评分读到的每个数都必须已经有唯一归属，缺键直接 KeyError。

四个维度刻意互不重叠，避免同一件事扣两次：
  运维成效 40 —— 活干完没有、及时不及时（待办积压、复核时滞、容量兜底）
  安全防护 35 —— 病毒防护面（采集覆盖、采集健康、确认恶意、样本留存）
  稳定性  15 —— 业务故障率、链路可用率、探测执行质量
  数据可信度 10 —— "有没有资格被打分"本身

2026-12 口径变更（report.VERSION 随之 +1）：防火墙管理模块下线，"安全防护"维度
原来的防火墙防护面 / 策略卫生 / 对外暴露面三项（共 28 分）失去数据来源，改为考核
病毒防护面。v1 与 v2 的分数不可直接比较，环比只比 numbers 里的同口径指标。

为什么用减分制而不是加分制：加分制会让"没数据"悄悄变成"没扣分=满分"，
而内网里最危险的一份报表恰恰是"什么都没采到，所以各项满分"。这里用两条硬规则堵住：
  1. 分母为 0 / 值为 None 的考核项**既不给分也不扣分**——它进 unjudged 清单，
     对应的那份权重**不计入总分**。总分因此是"已判定项的得分"，不是"100 减扣分"。
     一条证据都没采到的月份，总分只会剩几分，而不是 94 分挂个"优秀"。
  2. 结果同时给出 `coverage_pct`（已判定权重 / 100）。分数只覆盖已判定项，
     PDF 与页面都必须把这句话印在分数旁边——否则"58 分"会被读成"只剩 42 分空间"，
     而真实原因可能是采集根本没跑。

    （曾经在这里还有一条"每个 available=False 的块扣 2 分可信度"的规则，已删：
     规则 1 已经让缺证据的那部分权重给不出来了，再扣一次是同一件事罚两遍，
     四个维度互不重叠的纪律会被自己破坏。缺失块本身仍然出现在
     missing_blocks / unjudged / coverage_pct 与建议 A22 里，只是不再重复扣分。）

阈值常量刻意**不进**系统管理的可编辑白名单（sysmanage EDITABLE）：
一份呈给领导的分数，其含义完全由这套阈值决定。把阈值做成网页表单里的数字，
等于让分数可以在没有代码评审的情况下被调出来——那不是配置，是改口径。
要改阈值就改本文件，走代码变更流程。
"""
from . import agg

WEIGHTS = {'ops_effect': 40, 'security': 35, 'stability': 15, 'credibility': 10}
DIM_LABELS = {'ops_effect': '运维成效', 'security': '安全防护',
              'stability': '稳定性', 'credibility': '数据可信度'}
DIM_ORDER = ('ops_effect', 'security', 'stability', 'credibility')
# 等级档：(总分下限, 等级名)，由高到低取第一个命中的
GRADES = ((90, '优秀'), (75, '良好'), (60, '一般'), (0, '需重点整改'))


def _pct(num, den):
    return agg.rate(num, den)


def _band(value, bands, worst):
    """分档扣分。bands 形如 ((取值下限, 扣分), ...)，**按下限从高到低**写，
    第一个 `value >= 下限` 的档生效；低于所有下限 → worst。

    "值越大越好"还是"值越大越坏"不靠两个函数区分，而是直接写进 bands 里的扣分：
    可用率 99.5 以上扣 0、跌破 95 扣 worst；积压占比 10% 以上扣 3、跌破 10% 扣 0。
    这样每个档位都在同一张表上自证，不必再翻辅助函数才知道方向。
    value 为 None 一律返回 None = 无法判定（调用方必须显式处理，不许当 0 用）。
    """
    if value is None:
        return None
    for floor, penalty in bands:
        if value >= floor:
            return penalty
    return worst


def _under(value, bands, worst):
    """值越小越差但阈值是"上限"（存储剩余 GB）。bands 升序，第一个 value < 上限 生效。"""
    if value is None:
        return None
    for ceiling, penalty in bands:
        if value < ceiling:
            return penalty
    return worst


# ----------------------------------------------------------------------- 运维成效 40
def e_backlog(n, ctx=None):
    """申请类待办积压占比。驳回不计入待办——那是把关成功，不是活没干完。"""
    accepted = sum(n[k] for k in ('resize_accepted', 'auth_accepted', 'domain_new'))
    backlog = n['resize_backlog']
    pct = _pct(backlog, accepted)
    if not accepted:
        # 本期一件都没受理，但期末却有积压：那些是往期滚下来的，照样要罚
        return (0 if not backlog else 12), \
            '本期无申请受理，期末待办 %d 件' % backlog
    return _band(pct, ((50, 12), (30, 8), (10, 4)), 0), \
        '期末待办 %d 件 / 本期受理 %d 件（%s%%）' % (backlog, accepted, pct)


def e_review_timely(n, ctx=None):
    """病毒检出的人工复核及时率。分母是"已复核"，未复核的部分由 e_review_wait 单独罚。"""
    if not n['av_total']:
        return 0, '本期无检出记录，复核及时率不适用（视为无待办）'
    if not n['av_reviewed']:
        return 10, '本期检出 %d 条，一条都没有复核' % n['av_total']
    pct = _pct(n['av_timely'], n['av_reviewed'])
    return _band(pct, ((90, 0), (70, 3), (50, 6)), 10), \
        '按期处置 %d / 已复核 %d / 本期检出 %d（及时率 %s%%）' % (
            n['av_timely'], n['av_reviewed'], n['av_total'], pct)


def e_review_wait(n, ctx=None):
    """最长未复核等待天数——及时率会被"复核得少"骗过去，最长等待不会。"""
    if not n['av_unreviewed']:
        return 0, '本期没有待复核检出'
    days = n['av_oldest_pending_days']
    limit = int(agg.cfg().get('DISPOSE_TIMELY_DAYS', 7))
    return _band(days, ((limit * 7, 8), (limit * 3, 6), (limit, 4)), 0), \
        '待复核 %d 条，最长已等待 %s 天（及时标准 %d 天）' % (
            n['av_unreviewed'], days, limit)


def e_capacity(n, ctx=None):
    """数据存储剩余空间兜底：区间内观测到的最小值（Min，不是期末值）。"""
    free = n['resize_free_min']
    if free is None:
        return None, '本期没有扩容任务，未观测到数据存储余量'
    return _under(free, ((50, 10), (100, 7), (200, 4)), 0), \
        '区间内数据存储最低剩余 %s GB（建议长期保持在 200 GB 以上）' % free


# ------------------------------------------------------------------------- 安全防护 35
# 2026-12 起本维度只考核病毒防护面（防火墙数据已无来源），四项互不重叠：
#   覆盖     —— 有多少主机在监控之内。没覆盖的机器，"无感染"不成立。
#   健康     —— 被监控的机器采集是否真的在跑，决定检出数据可不可信。
#   确认恶意 —— 防护被突破的事实。与环境相关、不全是运维的功过，但必须计分。
#   样本     —— 确认恶意的样本还在不在，决定事后追溯与同源排查有没有依据。
# 复核及时率 / 最长未复核等待归"运维成效"维度，这里不重复考核。
def s_coverage(n, ctx=None):
    """采集覆盖率不足扣的是"安全态势有盲区"，与"检出了多少病毒"是两件事。"""
    if n['host_enabled'] <= 0:
        return None, '没有纳入管理的主机，覆盖率无从计算'
    pct = n['av_cover']
    return _band(pct, ((95, 0), (80, 3), (60, 6)), 10), \
        '病毒检测采集覆盖 %d / %d 台（%s%%），未覆盖主机的"无感染"不成立' % (
            n['av_tracked'], n['host_enabled'], pct)


def s_collect_health(n, ctx=None):
    """最近一次采集失败的主机占比：它们贡献的"无检出"不可信。"""
    if not n['avc_tracked']:
        return None, '没有任何主机建立病毒采集水位，采集健康无从计算'
    pct = _pct(n['avc_failed'], n['avc_tracked'])
    return _band(pct, ((30, 8), (10, 4), (1, 2)), 0), \
        '%d / %d 台主机最近一次采集失败/不可达/解析失败（%s%%）' % (
            n['avc_failed'], n['avc_tracked'], pct)


def s_confirmed(n, ctx=None):
    """本期确认恶意的样本条数，按条数分档。本期无检出按 0 条计（覆盖与健康另有两项把关）。"""
    confirmed = n['av_confirmed']
    penalty = 9 if confirmed >= 10 else 6 if confirmed >= 3 else 2 if confirmed >= 1 else 0
    return penalty, '本期确认恶意样本 %d 条（检出 %d 条，其中 %d 条仍待复核）' % (
        confirmed, n['av_total'], n['av_unreviewed'])


def s_no_sample(n, ctx=None):
    """确认恶意却拿不到样本的占比：没有样本就无法做同源分析与取证。"""
    confirmed = n['av_confirmed']
    if not confirmed:
        return 0, '本期无确认恶意样本，样本留存不适用'
    lost = n['av_confirmed_unavailable']
    pct = _pct(lost, confirmed)
    return _band(pct, ((50, 8), (20, 4), (1, 1)), 0), \
        '确认恶意 %d 条中 %d 条原文件不可得（%s%%）' % (confirmed, lost, pct)


# ---------------------------------------------------------------------------- 稳定性 15
def t_fault_rate(n, ctx=None):
    if n['fault_attempts'] <= 0:
        return None, '本期没有已定结局的业务动作，故障率无法判定'
    return _band(n['fault_rate'], ((10, 7), (5, 4), (2, 2)), 0), \
        '业务层故障 %d 次 / 已定结局动作 %d 次（%s%%），通道层另计 %d 次不重复扣' % (
            n['fault_business'], n['fault_attempts'], n['fault_rate'], n['fault_channel'])


def t_availability(n, ctx=None):
    if n['probe_runs'] <= 0 or n['availability'] is None:
        return None, '区间内无探活轮次或无有效判定，链路可用率无法计算'
    return _band(n['availability'], ((99.5, 0), (99, 1), (95, 3)), 5), \
        '链路可用率 %s%%（分母=在线+离线，不含无法判定 %d 次）' % (
            n['availability'], n['unknown_results'])


def t_probe_quality(n, ctx=None):
    if n['probe_runs'] <= 0:
        return None, '区间内没有探活轮次，探测执行质量无法判定'
    pct = _pct(n['probe_runs_faulty'], n['probe_runs'])
    return _band(pct, ((10, 3), (2, 1)), 0), \
        '%d / %d 轮探测整轮失败或部分失败（%s%%）' % (
            n['probe_runs_faulty'], n['probe_runs'], pct)


# --------------------------------------------------------------------- 数据可信度 10
# 刻意**没有**"缺块就扣分"这一项：未判定的项本来就拿不到分（见模块开头规则 1），
# 再扣一次是同一件事罚两遍，四个维度互不重叠的纪律会被自己破坏。
# 缺失块仍然出现在 missing_blocks / unjudged / coverage_pct 与建议 A22 里。
# 这里只考核"采到了、但证据本身打折"的三种情况。
def c_retention(n, ctx=None):
    penalty = 4 if n['exec_beyond_retention'] else 0
    return penalty, ('区间起点早于执行留痕保留期，本表命令量只是残存部分'
                     if penalty else '执行留痕未超保留期')


def c_unparsed(n, ctx=None):
    return (3 if n['job_unparsed'] else 0), \
        '%d 个批量任务的逐台结果未能解析，台次统计偏低' % n['job_unparsed']


def c_unknown_probe(n, ctx=None):
    # 探活明细在无轮次分支里是 None（不是 0），所以下面用 or 0 而不是直接相加
    up = n['up_results'] or 0
    down = n['down_results'] or 0
    unk = n['unknown_results'] or 0
    pct = _pct(unk, up + down + unk)
    if pct is None:
        return None, '本期无探测结果，未知占比无法判定'
    return (3 if pct > 20 else 0), '探测结果中"无法判定"占 %s%%' % pct


RULES = {
    # 每行第四项是该考核项**依赖的数据块**：其中任何一块本期"无可判定数据"
    # （available=False，由 metrics_* 判定），这一项就直接进 unjudged，
    # 不再让规则自己猜"0 到底是没事发生，还是什么都没采到"。
    # 这个区分很重要：只有一张空表时，"积压 0 件、故障 0 次、覆盖率 100%"
    # 三句话听起来完全一样，但对领导的含义相反。块的 available 是唯一能分辨它们的信息。
    'ops_effect': ((e_backlog, 12, '申请待办积压',
                   ('disk_resize', 'access', 'domain')),
                  (e_review_timely, 10, '检出复核及时率', ('detections',)),
                  (e_review_wait, 8, '最长未复核等待', ('detections',)),
                  (e_capacity, 10, '存储容量兜底', ('disk_resize',))),
    'security': ((s_coverage, 10, '病毒采集覆盖', ('coverage', 'collect')),
                 (s_collect_health, 8, '病毒采集健康', ('collect',)),
                 (s_confirmed, 9, '确认恶意样本', ('detections',)),
                 (s_no_sample, 8, '确认恶意样本留存', ('detections',))),
    'stability': ((t_fault_rate, 7, '业务动作故障率', ('faults',)),
                  (t_availability, 5, '链路可用率', ('availability',)),
                  (t_probe_quality, 3, '探测执行质量', ('availability',))),
    'credibility': ((c_retention, 4, '留痕保留期', ('exec',)),
                    (c_unparsed, 3, '结果解析失败', ('execution',)),
                    (c_unknown_probe, 3, '探测未知占比', ('availability',))),
}


def build(merged):
    """由 agg.merge 的结果算评分。一次数据库都不查，返回结构里没有库里的原文。

    总分 = 已判定项的权重之和 − 扣分。全部判定时等于"100 减扣分"；
    有项判不了时总分自然低于 100，因为判不了的那部分权重**不给分**——
    这就是"没数据不等于满分"的实现，不需要再为缺失块单开一条扣分规则。
    """
    n = merged['numbers']
    unavailable = {b['key'] for b in merged['blocks'] if not b['available']}
    missing = [b['title'] for b in merged['blocks'] if not b['available']]
    title_of = {b['key']: b['title'] for b in merged['blocks']}
    ctx = {'missing_blocks': missing, 'unavailable': unavailable}
    dims, unjudged = [], []
    total_penalty = 0.0
    judged_max = unjudged_max = 0
    for key in DIM_ORDER:
        dim_penalty = 0.0
        dim_judged = dim_unjudged = 0
        items = []
        for fn, weight, label, deps in RULES[key]:
            blind = [d for d in deps if d in unavailable]
            if blind:
                penalty = None
                # 报表上写块标题而不是内部 key，领导与值班人都能看懂是哪一路数据断了
                basis = '依赖的数据块本期无可判定数据：%s' % '、'.join(
                    title_of.get(d, d) for d in blind)
            else:
                penalty, basis = fn(n, ctx)
            if penalty is None:
                unjudged.append({'dim': DIM_LABELS[key], 'label': label, 'reason': basis})
                unjudged_max += weight
                dim_unjudged += weight
                items.append({'key': label, 'max': weight, 'penalty': None,
                              'basis': basis, 'judged': False})
                continue
            penalty = min(penalty, weight)
            dim_penalty += penalty
            judged_max += weight
            dim_judged += weight
            items.append({'key': label, 'max': weight, 'penalty': penalty,
                          'basis': basis, 'judged': True})
        dim_penalty = min(dim_penalty, dim_judged)
        total_penalty += dim_penalty
        dims.append({'key': key, 'label': DIM_LABELS[key], 'max': WEIGHTS[key],
                     'judged_max': dim_judged, 'unjudged_max': dim_unjudged,
                     'penalty': round(dim_penalty, 1),
                     'score': round(dim_judged - dim_penalty, 1), 'items': items})
    total = round(max(0.0, judged_max - total_penalty), 1)
    coverage = _pct(judged_max, judged_max + unjudged_max)
    # 判定覆盖不足六成时，"良好/优秀"这类评价词是不成立的：那时的低分说明的是
    # 采集断了，不是系统差了。与其让领导读反，不如直接不评级、把原因写在脸上。
    grade = ('证据不足，暂不评级' if not judged_max or coverage < 60
             else next(lb for floor, lb in GRADES if total >= floor))
    return {
        'total': total, 'grade': grade, 'penalty': round(total_penalty, 1),
        'judged_max': judged_max, 'unjudged_max': unjudged_max,
        # 分数只覆盖已判定的权重。未判定的部分**不代表没有问题**，只代表没采到证据。
        'coverage_pct': coverage,
        'dims': dims, 'unjudged': unjudged, 'missing_blocks': missing,
        'headline': '综合得分 %s / %s（判定覆盖 %s%%）· %s · 未判定项 %d 个不代表没有问题'
                    % (total, judged_max, coverage, grade, len(unjudged)),
    }
