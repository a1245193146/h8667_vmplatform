"""下一步建议：纯规则模板，不调大模型。

为什么不用大模型（这是本模块最重要的一条决定）：
建议会印在交给领导的 PDF 上，还会被当成"平台自己的判断"执行。大模型在隔离内网
里拿到的是同一批聚合数，但它无法保证不编造主机名、不承诺平台根本没有的能力
（"已自动回收过期规则"这种话一旦生成，就没人会去核对）。而这份报表需要的所有
判据都是**已知的数**——覆盖率、过期规则数、故障率——阈值 + 模板文案足够把它们
说清楚，且每条建议都能反查到具体数字。大模型在这套体系里保留原来的定位：
故障排查页面上一个需人工点击、结果标注"参考意见"的按钮（opsanalysis/views），
不进报表、不进 PDF。

每条建议必须带 `basis`：它由哪几个数触发。没有出处的建议在这份报表里不配存在。
文案里只出现我们自己写的词与数字，绝不拼数据库字段（IP、主机名、威胁名都不进
建议正文——那些在各模块自己的 TOP 榜里呈现，受 report.ALLOW_DETAIL_IPS 开关管）。
"""
from firewall.serializers import EXPIRING_DAYS

from . import agg

SEV_RANK = {'高': 3, '中': 2, '低': 1}
# 建议文案刻意写得像"动作 + 判据"，不写"系统已自动做了什么"
CAPACITY_LOW_GB = 200
STREAK_ALERT_RUNS = 3
UNKNOWN_ALERT_PCT = 20


def _a(id_, sev, dim, title, action, basis):
    return {'id': id_, 'sev': sev, 'rank': SEV_RANK[sev], 'dim': dim,
            'title': title, 'action': action, 'basis': basis}


# --------------------------------------------------------------------------- 安全类
def r_unprotected(n, ctx=None):
    if n['fw_host_enabled'] and n['fw_unprotected']:
        return [_a('A01', '高', '安全防护', '补齐主机防火墙防护面',
                   '对未处于全部开启状态的主机分批开启域防火墙（先办公网、再业务网），'
                   '开启前先确认已有放行规则，避免把自己关在门外。',
                   '%d / %d 台纳入管理主机未全部开启' % (
                       n['fw_unprotected'], n['fw_host_enabled']))]
    return []


def r_av_cover(n, ctx=None):
    if n['host_enabled'] and n['av_tracked'] < n['host_enabled']:
        return [_a('A02', '高', '安全防护', '扩大病毒检测采集覆盖面',
                   '把未纳入采集的主机加入采集清单并核对 Defender 服务是否在用；'
                   '在覆盖补齐之前，"本期未检出"只对已采集的主机成立。',
                   '采集覆盖 %d / %d 台（%s%%）' % (
                       n['av_tracked'], n['host_enabled'], n['av_cover']))]
    return []


def r_avc_failed(n, ctx=None):
    if n['avc_failed']:
        return [_a('A03', '中', '安全防护', '处理病毒采集失败的主机',
                   '逐台核查 WinRM/网络连通与事件日志服务，必要时把长期不可达的主机'
                   '从采集清单移入"待修"清单，避免用一条均值掩盖住。',
                   '%d 台采集失败/不可达/解析失败，其中 %d 台从未采集成功' % (
                       n['avc_failed'], n['avc_never']))]
    return []


def r_overdue_rules(n, ctx=None):
    if n['rule_overdue']:
        return [_a('A04', '高', '安全防护', '回收已过期仍生效的临时规则',
                   '临时规则的到期时间是申请时约定的，过期还生效说明回收任务没跑到'
                   '或人工改过；先核对 AUTO-ITOPS 前缀条目再删除，非本系统创建的规则'
                   '一律不动。',
                   '%d 条已过期仍为生效中（存量 %d 条）' % (
                       n['rule_overdue'], n['rule_total']))]
    return []


def r_expiring_rules(n, ctx=None):
    if n['rule_expiring']:
        return [_a('A05', '中', '安全防护', '在到期前确认临期规则是否续用',
                   '逐条与申请人确认是否仍需要；需要续用的走变更，不需要的等到期自动回收，'
                   '不要临时改成"永久"。',
                   '按区间结束时点判定，%d 天内到期的规则 %d 条（到期窗口口径同防火墙看板）' % (
                       EXPIRING_DAYS, n['rule_expiring']))]
    return []


def r_sensitive_out(n, ctx=None):
    if n['comm_sensitive']:
        return [_a('A06', '高', '安全防护', '收口敏感端口的对外通信',
                   '对 3389/445/135/22 一类端口的跨网段外联逐条确认业务归属；'
                   '确认非必要的，按最小化原则改为本机白名单或加跳板。',
                   '%d 条对外通信关系命中敏感端口清单' % n['comm_sensitive'])]
    return []


def r_unreviewed(n, ctx=None):
    if n['av_unreviewed']:
        sev = '高' if n['av_confirmed'] else '中'
        return [_a('A07', sev, '安全防护', '复核待处置的病毒检出',
                   '未复核的检出无法区分真恶意与误报，也不进入处置台账；'
                   '优先处理告警级别高、且位于业务主机上的条目。',
                   '%d 条未复核，最早一条已等待 %s 天' % (
                       n['av_unreviewed'], n['av_oldest_pending_days']))]
    return []


def r_confirmed(n, ctx=None):
    if n['av_confirmed']:
        return [_a('A08', '高', '安全防护', '对已确认恶意样本做同源排查',
                   '确认恶意的样本要回溯同网段、同应用的其他主机，并核对隔离是否留存成功；'
                   '只处理单台不算闭环。',
                   '本期确认恶意 %d 条，隔离不可用 %d 条' % (
                       n['av_confirmed'], n['av_unavailable']))]
    return []


def r_restore_audit(n, ctx=None):
    if n['av_restored']:
        return [_a('A09', '中', '安全防护', '逐条核查"恢复隔离样本"操作',
                   '恢复动作会把已判恶意的文件放回业务目录，属高风险人工判断；'
                   '核对操作留痕里的申请人、理由与后续处置。',
                   '本期 %d 次恢复隔离样本' % n['av_restored'])]
    return []


# --------------------------------------------------------------------------- 稳定性类
def r_fault_rate(n, ctx=None):
    if n['fault_rate'] is None or n['fault_rate'] < 5:
        return []
    top = max((n['fault_f2'], '磁盘扩容'), (n['fault_f3'], '域名配置'),
              (n['fault_f4'], '自助申请'), (n['fault_f5'], '批量命令'),
              (n['fault_f6'], '策略下发'), (n['fault_f7'], '运维分析'),
              (n['fault_f8'], '安全操作'))
    return [_a('A10', '高' if n['fault_rate'] >= 10 else '中', '稳定性',
               '压降业务动作故障率',
               '先按 F 系列定位占比最高的一族，取该族最近一次失败任务的留痕看错误原文；'
               '同一族连续重复失败要改流程而不是改重试次数。',
               '业务层故障 %d 次 / 已定结局动作 %d 次（%s%%），最多的一族是%s %d 次' % (
                   n['fault_business'], n['fault_attempts'], n['fault_rate'],
                   top[1], top[0]))]


def r_channel(n, ctx=None):
    if n['fault_channel']:
        return [_a('A11', '中', '稳定性', '排查下发通道（Ansible 控制机）稳定性',
                   '通道层故障会让同一次事故在业务表里表现为多种状态，先修通道再看业务；'
                   '核对控制机负载、SSH 超时与网络抖动。',
                   '本期 Ansible 下发失败/超时 %d 次（不计入业务故障合计）'
                   % n['fault_channel'])]
    return []


def r_exec_timeout(n, ctx=None):
    if n['exec_timeout']:
        return [_a('A12', '中', '稳定性', '核实超时的控制机命令',
                   '超时不等于失败——命令可能已在目标机执行完。逐条确认目标机当前状态，'
                   '再决定是否重试；重复超时要调单条命令的超时而不是整体批量大小。',
                   '%d 条命令超时、%d 条本地异常（单进程 worker 串行执行）' % (
                       n['exec_timeout'], n['exec_error']))]
    return []


def r_availability(n, ctx=None):
    out = []
    if n['availability'] is not None and n['availability'] < 99:
        out.append(_a('A13', '高', '稳定性', '处理链路离线目标',
                      '按链路看板的连续离线轮数排序，先处理连续离线最久的那个目标；'
                      '确认是被探测服务的真实故障，还是探测端口/防火墙放行的口径问题。',
                      '链路可用率 %s%%，离线探测 %d 次 / 有效判定 %d 次' % (
                          n['availability'], n['down_results'],
                          n['up_results'] + n['down_results'])))
    if n['down_streak_rounds'] is not None and n['down_streak_rounds'] >= STREAK_ALERT_RUNS:
        out.append(_a('A14', '高', '稳定性', '跟进连续离线最久的节点',
                      '连续多轮离线说明不是偶发抖动；查该服务进程/端口是否在'
                      '（探活周期见系统管理的探活周期配置）。',
                      '最长连续离线 %d 轮' % n['down_streak_rounds']))
    return out


def r_probe_stalled(n, ctx=None):
    out = []
    if n['probe_stalled']:
        if not n['probe_runs']:
            out.append(_a('A15', '高', '稳定性', '让链路探活先跑起来',
                          '区间内一轮探活都没记录，就没有任何"存活"证据可用。'
                          '依次确认链路看板是否启用、Celery beat 是否在跑、'
                          '控制机 SSH 是否可达，再回来看可用率。',
                          '区间内探活轮次 0'))
        else:
            out.append(_a('A15', '高', '稳定性', '恢复链路探活',
                          '探活停摆时看板上的存活状态是残留值，不能作为"系统正常"的依据；'
                          '依次检查 Celery beat 是否在跑、worker 是否被长任务独占、'
                          '控制机 SSH 是否可达。',
                          '区间内共 %d 轮，但末轮之后已超过新鲜度阈值（判定停摆）'
                          % n['probe_runs']))
    if n['probe_runs'] and n['probe_runs_faulty']:
        out.append(_a('A16', '中', '稳定性', '减少整轮失败的探测批次',
                      '整轮失败意味着这批目标一个结论都没拿到；核对单轮目标数是否超出'
                      '链路看板配置的每轮上限，以及每目标连接超时是否过短。',
                      '%d / %d 轮整轮失败或部分失败' % (
                          n['probe_runs_faulty'], n['probe_runs'])))
    if n['unknown_results'] and (n['up_results'] + n['down_results'] + n['unknown_results']):
        pct = agg.rate(n['unknown_results'],
                       n['up_results'] + n['down_results'] + n['unknown_results'])
        if pct is not None and pct > UNKNOWN_ALERT_PCT:
            out.append(_a('A17', '中', '稳定性', '降低探测"无法判定"比例',
                          'unknown 既不算在线也不算离线，占比高说明探测结论本身不可用；'
                          '看超出每轮上限未探测的目标数与探测批次是否被中止。',
                          '无法判定 %d 次，占探测总量 %s%%' % (n['unknown_results'], pct)))
    return out


# --------------------------------------------------------------------------- 成效类
def r_backlog(n, ctx=None):
    backlog = n['resize_backlog'] + n['fwr_pending']
    out = []
    if backlog:
        out.append(_a('A18', '中', '运维成效', '清掉待办积压',
                      '待审批/待执行的申请停在队列里不会自己消失；'
                      '确认是等人还是等系统，系统侧卡住要看对应任务是否根本没被派发。',
                      '期末待办 %d 件（磁盘扩容 %d 件、策略申请 %d 件）' % (
                          backlog, n['resize_backlog'], n['fwr_pending'])))
    if n['rule_pending']:
        out.append(_a('A19', '中', '运维成效', '部署待下发的防火墙规则',
                      '规则表里的"待部署"是存量：申请已批但没落到主机防火墙，'
                      '等于放行还没生效。',
                      '待部署规则 %d 条 / 存量 %d 条' % (n['rule_pending'], n['rule_total'])))
    return out


def r_capacity(n, ctx=None):
    free = n['resize_free_min']
    if free is not None and free < CAPACITY_LOW_GB:
        return [_a('A20', '高' if free < 100 else '中', '运维成效', '提前扩容数据存储',
                   '剩余空间低于安全线时，扩容请求会因为放不下一台虚机的盘而直接失败——'
                   '等到业务方报障再扩就已经晚了。',
                   '区间内观测到的最低剩余 %s GB（建议线 %d GB）' % (free, CAPACITY_LOW_GB))]
    return []


def r_timeliness(n, ctx=None):
    if n['av_total'] and not n['av_reviewed']:
        return [_a('A21', '高', '运维成效', '本期检出全部未复核，先建复核值班',
                   '一条都没复核意味着检出只停在页面上，既没进处置台账也无法区分误报；'
                   '把复核动作固定到每天的值班清单里，而不是攒到月末。',
                   '本期检出 %d 条，已复核 0 条' % n['av_total'])]
    if n['av_reviewed']:
        pct = agg.rate(n['av_timely'], n['av_reviewed'])
        if pct is not None and pct < 90:
            return [_a('A21', '中', '运维成效', '提高检出处置的及时率',
                       '把复核动作固定到每天的值班清单里，而不是攒到月末；'
                       '及时率口径是"检出后 N 天内完成处置"，N 可在系统管理调整。',
                       '按期处置 %d / 已复核 %d（及时率 %s%%）' % (
                           n['av_timely'], n['av_reviewed'], pct))]
    return []


# ----------------------------------------------------------------------- 可信度/工具类
def r_credibility(n, ctx=None):
    out = []
    missing = (ctx or {}).get('missing_blocks') or []
    if missing:
        out.append(_a('A22', '中', '数据可信度', '补齐缺失的数据源再评一次',
                      '这些块本期没有可判定的数据，评分与结论都只覆盖了可判定的部分。'
                      '先确认采集任务是否启用、执行是否在跑、区间是否超出留痕保留期。',
                      '无法判定的块：%s' % '、'.join(missing)))
    if n['exec_beyond_retention']:
        out.append(_a('A23', '中', '数据可信度', '按保留期安排报表区间',
                      '报表区间早于执行留痕保留期时，命令量只是残存部分，不是"少干了活"。'
                      '要么按月出报表，要么在系统管理里延长保留期（注意库容量）。',
                      '区间起点已超出执行留痕保留期'))
    if n['job_unparsed']:
        out.append(_a('A24', '低', '数据可信度', '修订批量任务结果的解析口径',
                      '解析不出逐台结果时，成功/失败台次会偏低；'
                      '这类任务应保留原始输出并以原始输出为准。',
                      '%d 个批量任务未能解析逐台结果' % n['job_unparsed']))
    if n['llm_disabled']:
        out.append(_a('A25', '低', '数据可信度', '确认大模型辅助功能是否需要启用',
                      '有人点了"辅助分析"但功能处于关闭状态。要用就在系统管理启用并配好'
                      '内网模型地址；不用就把页面按钮说明改成"未启用"，别让人白点。'
                      '其输出始终只是参考意见，不进本报表。',
                      '%d 次请求因未启用而落空' % n['llm_disabled']))
    if n['svc_candidate'] > n['svc_confirmed']:
        out.append(_a('A26', '低', '数据可信度', '确认自动发现出来的服务',
                      '待确认条目多于已确认条目时，链路的业务归属关系可信度有限，'
                      '看板上的"某服务依赖某主机"只能作为线索。',
                      '服务登记：待确认 %d 条 / 已确认 %d 条' % (
                          n['svc_candidate'], n['svc_confirmed'])))
    return out


def r_changes(n, ctx=None):
    if n['change_major']:
        return [_a('A27', '低', '运维成效', '复核重大变更的窗口与回退',
                   '重大变更数量本身不是问题，没有登记回退方案才是。'
                   '变更记录不含执行结果字段，需人工核对是否已回写。',
                   '本期登记重大变更 %d 条 / 变更合计 %d 条' % (
                       n['change_major'], n['change_total']))]
    return []


BUILDERS = (r_unprotected, r_av_cover, r_avc_failed, r_overdue_rules, r_expiring_rules,
            r_sensitive_out, r_unreviewed, r_confirmed, r_restore_audit, r_fault_rate,
            r_channel, r_exec_timeout, r_availability, r_probe_stalled, r_backlog,
            r_capacity, r_timeliness, r_changes, r_credibility)


def build(merged, score=None):
    """按严重度排序、按 report.ADVICE_MAX 截断。

    返回 {'items', 'dropped', 'generated'}。dropped 必须显式回报：
    建议被截断却不说明，读者会以为"就这些"，那比少给一条更糟。
    """
    n = merged['numbers']
    items = []
    for fn in BUILDERS:
        items += fn(n, score)
    if not items:
        items = [_a('A00', '低', '综合', '本期未发现需要立即处置的指标异常',
                    '保持现有采集与巡检节奏；下一期重点看趋势是否变差，'
                    '而不是只看这一期的绝对值。', '各考核项均在阈值内')]
    if score and score.get('total') is not None and score['total'] < 60:
        items.insert(0, _a('A99', '高', '综合', '综合得分低于 60，建议先做数据面整改',
                           '分数低有两种原因：确实有故障，或关键数据没采到。'
                           '先按"无法判定项"清单排除后者，再谈前者的整改顺序。',
                           '综合得分 %s（判定覆盖 %s%%）' % (
                               score['total'], score.get('coverage_pct'))))
    items.sort(key=lambda a: (-a['rank'], a['id']))
    limit = int(agg.cfg().get('ADVICE_MAX', 12))
    return {'items': items[:limit], 'dropped': max(0, len(items) - limit),
            'generated': len(items), 'limit': limit}
