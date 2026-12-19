"""稳定性指标：故障次数口径（F 系列）、探活可用率、执行留痕的保留期诚实性。

**本文件不重新数任何一遍业务数**。F2~F8 全部取自 metrics_ops / metrics_security
已经算好的 numbers（`build(r, prior)` 显式接收）。理由很直接："本期故障几次"是
这份报表最会被追问的一个数，如果两处代码各算各的，一旦结果不同，PDF 里就会
同时出现两个"故障数"，而从排版上根本看不出来。所以 prior 缺键时直接抛 KeyError，
宁可生成失败也不猜一个。

F1 单列、不进业务故障合计：Ansible 下发故障是**通道层**故障，域名配置失败、
策略下发失败往往同时也是一次 Ansible 失败，两组相加等于把同一次事故数两遍。

探活可用率读 linkboard.ProbeRun 的聚合列而不是逐目标明细：ProbeResult 按
RESULT_KEEP_DAYS 清理，ProbeRun 的聚合数不清，季度/年度曲线才不会断档
（settings.py 里 lb-purge-results 那条注释就是为这件事写的）。
"""
from django.conf import settings
from django.utils import timezone
from django.db.models import Count

from linkboard.models import ProbeResult, ProbeRun
from linkboard.services.probe import interval_min
from sysmanage.models import ExecLog

from . import agg

# ExecLog 的三种非成功结局分列：timeout 意味着"不知道命令在机器上干了什么"，
# 处置动作与一条明确的 failed 完全不同（sysmanage/models.py:32-37）。
EXEC_FAILED = ('failed',)
EXEC_TIMEOUT = ('timeout',)
EXEC_ERROR = ('error',)
# 一轮探测的整轮失败：partial 也算，因为它意味着有目标没拿到结论。
PROBE_RUN_FAULTY = ('failed', 'partial')
# 连续离线轮数的计算上限：只在本期出现过离线的节点上算，且最多回看这么多轮。
STREAK_MAX_RUNS = 200
STREAK_MAX_NODES = 30


# --------------------------------------------------------------------------- F 系列
def faults(r, prior):
    """把各块的失败数收敛成一张 F 系列表——"故障次数"这一栏的来历。

    每一项都要能回答三件事：从哪张表、哪个状态、按哪个时间字段。
    `fault_business` 只加**业务层**：每条失败行都属于唯一一张表，互不重叠可相加。
    分母不用"全部任务数"，而用各业务族"成功+失败"的和——把待执行、被驳回的行
    算进分母会人为摊薄故障率，让报表好看。
    """
    need = ('resize_failed', 'resize_success', 'domain_failed', 'domain_success',
            'auth_failed', 'auth_success', 'trust_failed', 'trust_success',
            'job_failed', 'job_partial', 'job_total', 'job_aborted',
            'fwr_deployed', 'fwr_deploy_failed', 'rule_deploy_failed',
            'analysis_failed', 'analysis_success', 'llm_failed', 'audit_failed',
            'ansible_failed')
    missing = [k for k in need if k not in prior]
    if missing:
        raise KeyError('F 系列缺少前置指标：%s（metrics_stability 必须在 '
                       'metrics_ops / metrics_security 之后构建）' % ', '.join(missing))

    rows = [
        ('F1', 'Ansible 下发失败/超时', prior['ansible_failed'],
         'status∈(failed,timeout)，按 created_at；与防火墙看板同口径', '通道层'),
        ('F2', '磁盘扩容执行失败', prior['resize_failed'],
         'DiskResizeTask.status=failed，按 create_time', '业务层'),
        ('F3', '域名配置执行失败', prior['domain_failed'],
         'DomainTask.status=failed，按 finish_time', '业务层'),
        ('F4', '自助申请执行失败', prior['auth_failed'] + prior['trust_failed'],
         'ServerAuthTask + TrustSiteTask，按 finish_time', '业务层'),
        ('F5', '批量命令整批失败', prior['job_failed'],
         'ServerOpsJob.status=failed', '业务层'),
        ('F5b', '批量命令部分成功', prior['job_partial'],
         '逐台看确有失败，但不算整批故障', '旁证'),
        ('F6', '防火墙策略下发失败', prior['fwr_deploy_failed'],
         'FirewallRuleRequest.status=deploy_failed，按 created_at', '业务层'),
        ('F7', '运维分析任务失败', prior['analysis_failed'],
         'AnalysisTask.status=failed，按 created_at', '业务层'),
        ('F8', '安全操作失败', prior['audit_failed'],
         '两个审计表 result=failed 之和，按 created_at', '业务层'),
        ('F9', '大模型辅助分析失败', prior['llm_failed'],
         '无执行能力，只影响一份参考意见', '旁证'),
    ]
    business = sum(v for _c, _n, v, _d, layer in rows if layer == '业务层')
    # 分母只加**已定结局**的动作：每个分子所属的族都得在分母里有自己的成功位，
    # 否则"1 次失败 + 0 次成功"会把这一族的故障率抬成 100%；反过来把待执行、
    # 被驳回、人工中止也算进分母，又会把同一个数摊薄。两个方向都是在把数字做出两种形状。
    attempts = (prior['resize_success'] + prior['resize_failed']
                + prior['domain_success'] + prior['domain_failed']
                + prior['auth_success'] + prior['auth_failed']
                + prior['trust_success'] + prior['trust_failed']
                + (prior['job_total'] - prior['job_aborted'])
                + prior['fwr_deployed'] + prior['fwr_deploy_failed']
                + prior['analysis_success'] + prior['analysis_failed'])
    gaps = ['F1 为底层下发通道故障，F3/F6 等业务失败往往同时也是一次 F1，'
            '两组数不可相加；"本期故障次数"只取业务层合计 %d 次。' % business,
            '被驳回的申请、人工中止的批量任务（aborted）均不计入故障：'
            '那是把关和止损，不是事故。']
    # 同一批下发失败在两张表里本就该不同（申请是事件、规则是存量），
    # 但差得离谱说明规则状态被同步任务改写过，值得提醒人工核对。
    if prior['rule_deploy_failed'] != prior['fwr_deploy_failed']:
        gaps.append('规则表现存"下发失败"%d 条与本期申请表"下发失败"%d 条不一致：'
                    '前者是期末存量，后者是按申请时间的本期事件；故障数以申请表为准。'
                    % (prior['rule_deploy_failed'], prior['fwr_deploy_failed']))
    items = [agg.item('fault_business', '本期故障次数（业务层）', business, '次',
                      'F2+F3+F4+F5+F6+F7+F8，各族互不重叠')]
    items += [agg.item('fault_%s' % code.lower(), name, value, '次', detail)
              for code, name, value, detail, layer in rows]
    items += [
        agg.item('fault_rate', '业务动作故障率', agg.rate(business, attempts), '%',
                 '分母=本期已定结局的业务动作 %d 次'
                 '（含部分成功，不含待执行/驳回/人工中止）' % attempts),
        agg.item('fault_per_month', '月均故障',
                 round(business / (r.days / 30.4), 2) if r.days else None, '次'),
    ]
    numbers = {'fault_business': business, 'fault_channel': prior['ansible_failed'],
               'fault_attempts': attempts, 'fault_rate': agg.rate(business, attempts)}
    for code, _n, value, _d, _l in rows:
        numbers['fault_' + code.lower()] = value
    return agg.block('faults', '故障口径（F 系列）', items, numbers,
                     gaps=gaps, available=attempts > 0)


# --------------------------------------------------------------------------- 探活可用率
def longest_down_streak(run_ids):
    """某个节点连续离线的最长轮数。返回 (轮数或 None, 参与计算的节点数)。

    只遍历"本期出现过离线"的节点：全量遍历 200 轮 × 256 目标在单进程 worker 上是
    五万次循环，而真正需要盯的节点通常只有几个。离线节点多于上限时返回 None
    并让调用方写明"未计算"——宁可少给一个次要指标，也不把探活本身拖垮。
    """
    run_ids = sorted(run_ids)[-STREAK_MAX_RUNS:]
    if not run_ids:
        return None, 0
    pos = {rid: i for i, rid in enumerate(run_ids)}
    nodes = list(ProbeResult.objects.filter(run_id__in=run_ids, state='down')
                 .values_list('node_key', flat=True).distinct()[:STREAK_MAX_NODES + 1])
    if len(nodes) > STREAK_MAX_NODES:
        return None, len(nodes)
    rows = (ProbeResult.objects.filter(run_id__in=run_ids, node_key__in=nodes)
            .order_by('node_key', 'run_id')
            .values_list('node_key', 'run_id', 'state'))
    best = 0
    cur_node, cur_len, prev_idx = None, 0, None
    for node_key, run_id, state in rows.iterator():
        idx = pos[run_id]
        if node_key != cur_node:
            cur_node, cur_len = node_key, 0
            prev_idx = None
        if state != 'down':
            cur_len, prev_idx = 0, idx
            continue
        # 只有"相邻两轮"才算连续：中间缺轮（那一轮这个目标没被探测）不能接上。
        cur_len = cur_len + 1 if prev_idx == idx - 1 else 1
        prev_idx, best = idx, max(best, cur_len)
    return best, len(nodes)


def availability(r):
    """链路探活的可用率，以及"探测本身还在不在跑"。

    三条纪律：
      1. **可用率分母不含 unknown。** unknown 是"不知道"，既不是在线也不是宕机。
         放进分母会压低可用率，放进分子更是把"探测失败"冒充"服务在线"。
      2. **探测停了就必须说探测停了。** 最后一轮距今超过
         LINKBOARD_CONFIG['STALE_FACTOR'] × 探活周期（库内覆盖值优先）分钟时，
         页面残留的状态已经不作数：本块 available=False，评分按"无法判定"处理，
         绝不按"全都在线"处理。阈值与链路看板共用同一个配置，不另开一个旋钮。
      3. unknown 在任何位置都显示为"无法判定"，不折算成正常。
    """
    runs = list(ProbeRun.objects.filter(**r.time_filter('run_at'))
                .order_by('-id').values('id', 'run_at', 'duration_ms', 'status',
                                        'targets_total', 'up_count', 'down_count',
                                        'unknown_count'))
    n = len(runs)
    if not n:
        return agg.block(
            'availability', '链路可用率',
            [agg.item('probe_runs', '探活轮次', 0, '轮'),
             agg.item('availability', '可用率', None, '%', '无探测数据，无法判定')],
            # 键集合与有轮次那条分支**完全一致**：评分/建议读的是合并后的 numbers，
            # 它无从知道本块走了哪个分支。少给一个键就是等着 KeyError。
            {'probe_runs': 0, 'up_results': None, 'down_results': None,
             'unknown_results': None, 'availability': None, 'probe_stalled': True,
             'probe_runs_faulty': 0, 'probe_lag_min': None, 'probe_dur_max_ms': None,
             'down_streak_rounds': None},
            gaps=['区间内没有任何探活轮次记录，可用率无法判定。可能原因依次是：'
                  '链路看板未启用、Celery beat 未运行、控制机 SSH 不通。'
                  '本项不按"全部在线"处理。'],
            available=False)
    lb = getattr(settings, 'LINKBOARD_CONFIG', {}) or {}
    # 周期读 linkboard.services.probe.interval_min()：它会先看库内覆盖值。
    # 报表不能只按 settings 常量算阈值——库里把节奏改成 30 分钟时，
    # 按 5×3=15 分钟判"探测已停"会把每一期历史报表都误判成停摆，
    # 而看板同一时刻却显示正常。同一件事只能有一个归属者算。
    interval = interval_min()
    stale_factor = int(lb.get('STALE_FACTOR', 3))
    up = sum(x['up_count'] for x in runs)
    down = sum(x['down_count'] for x in runs)
    unknown = sum(x['unknown_count'] for x in runs)
    faulty = sum(1 for x in runs if x['status'] in PROBE_RUN_FAULTY)
    dur = [x['duration_ms'] for x in runs]
    last = max(x['run_at'] for x in runs)
    # 判定"探测还在不在跑"的参照时刻取**区间末尾与当前时刻里更早的那个**，
    # 不能只用 timezone.now()：月报一般在次月 1 号生成，那时最近一轮探活自然已经
    # 过去几十天。若按当前时刻做减法，每一份历史报表都会被误判成"探测已停"，
    # 可用率整块 available=False，评分永远丢掉这一维——等于把回溯报表判死。
    # 区间覆盖到今天时 ref 仍是 now，实时页面上的"探测停了"照样能立刻反映。
    ref = min(timezone.now(), r.end_dt)
    lag_min = max(0, int((ref - last).total_seconds() // 60))
    stalled = lag_min > interval * stale_factor
    streak, streak_nodes = longest_down_streak([x['id'] for x in runs])
    gaps = []
    if stalled:
        gaps.append('区间内最后一轮探活距区间末尾已 %d 分钟，超过 %d×%d 分钟的阈值：'
                    '本期后半段探测已停止（beat 或控制机 SSH 故障），那段时间的存活状态'
                    '是残留值，不作数。本块可用率不计入评分。'
                    % (lag_min, stale_factor, interval))
    if unknown:
        gaps.append('%d 次无法判定（占探测总量 %s%%）：不计入在线也不计入离线，'
                    '页面显示为"无法判定"而非正常。'
                    % (unknown, agg.rate(unknown, up + down + unknown)))
    if faulty:
        gaps.append('%d 轮探测整轮失败或部分失败，这些轮次的目标结论不可用。' % faulty)
    if streak is None and streak_nodes:
        gaps.append('本期出现离线的节点多于 %d 个，连续离线轮数未计算'
                    '（避免拖垮探测任务）。' % STREAK_MAX_NODES)
    elif streak:
        gaps.append('最长连续离线 %d 轮，约合 %d 分钟。'
                    % (streak, streak * interval))
    items = [
        agg.item('probe_runs', '探活轮次', n, '轮'),
        agg.item('probe_up', '在线探测次数', up, '次'),
        agg.item('probe_down', '离线探测次数', down, '次'),
        agg.item('probe_unknown', '无法判定', unknown, '次', '不计入可用率分母'),
        agg.item('availability', '可用率', agg.rate(up, up + down), '%',
                 '分母=在线+离线=%d 次（不含无法判定）' % (up + down)),
        agg.item('probe_run_rate', '整轮成功率', agg.rate(n - faulty, n), '%',
                 '分母=探活轮次'),
        agg.item('probe_lag', '末轮距区间末尾', lag_min, '分钟',
                 '阈值 %d 分钟；区间未结束时按当前时刻计' % (interval * stale_factor)),
        agg.item('probe_dur_avg', '单轮平均耗时', round(sum(dur) / n, 1), '毫秒',
                 '单进程 worker 被占用的时间'),
        agg.item('probe_dur_max', '单轮最长耗时', max(dur), '毫秒'),
    ]
    recent = [{'label': timezone.localtime(x['run_at']).strftime('%m-%d %H:%M'),
               'values': {'up': x['up_count'], 'down': x['down_count'],
                          'unknown': x['unknown_count']}}
              for x in reversed(runs)][-40:]
    return agg.block(
        'availability', '链路可用率', items,
        {'probe_runs': n, 'up_results': up, 'down_results': down,
         'unknown_results': unknown, 'availability': agg.rate(up, up + down),
         'probe_runs_faulty': faulty, 'probe_lag_min': lag_min,
         'probe_stalled': stalled, 'probe_dur_max_ms': max(dur),
         'down_streak_rounds': streak},
        series={'recent': {'unit': '次', 'buckets': recent,
                           'value_labels': {'up': '在线', 'down': '离线',
                                            'unknown': '无法判定'}}},
        gaps=gaps, available=not stalled)


# --------------------------------------------------------------------------- 执行留痕
def exec_channel(r):
    """控制机执行留痕：本期跑了多少条命令，失败/超时/异常各多少。

    **保留期决定这些数能不能信**：sysmanage 的清理任务把探活类留痕只保留
    SYS_EXECLOG_PROBE_KEEP_DAYS（默认 7 天），其余保留 90 天。季度报表若直接对
    ExecLog 求和，会得到一个"看起来很小"的执行量——那不是平台少干了活，是数据
    已被清理。区间起点早于保留期时 available=False 并明说。
    """
    keep = int(getattr(settings, 'SYS_EXECLOG_KEEP_DAYS', 90))
    probe_keep = int(getattr(settings, 'SYS_EXECLOG_PROBE_KEEP_DAYS', 7))
    back = r.days_before_start()
    qs = ExecLog.objects.filter(**r.time_filter('created_at'))
    total = qs.count()
    failed = qs.filter(status__in=EXEC_FAILED).count()
    timeout = qs.filter(status__in=EXEC_TIMEOUT).count()
    error = qs.filter(status__in=EXEC_ERROR).count()
    probe_rows = qs.filter(kind='probe').count()
    gaps = ['kind=probe 的留痕状态只表示"探测命令本身跑通了"，不代表目标在线：'
            'opsanalysis/services/sync.py:277-280 会把有 rc 的探活行统一写成 success。'
            '目标存活以链路看板的探活明细为准。']
    if back > keep:
        gaps.append('区间起点距今 %d 天，而执行留痕保留期 %d 天：本块数字只覆盖还没'
                    '被清理的那部分，不代表本期真实执行量。' % (back, keep))
    if back > probe_keep:
        gaps.append('探活类留痕只保留 %d 天，早于该窗口的已被清理，此处探活命令数'
                    '必然偏低。' % probe_keep)
    modules = [[str(row['module']), row['n']] for row in
               qs.values('module').annotate(n=Count('id')).order_by('-n')[:30]]
    items = [
        agg.item('exec_total', '控制机命令数', total, '条'),
        agg.item('exec_failed', '失败', failed, '条'),
        agg.item('exec_timeout', '超时', timeout, '条',
                 '超时=不知道命令干了什么，与明确失败不同'),
        agg.item('exec_error', '异常', error, '条', '本地异常，多半没送到控制机'),
        agg.item('exec_ok_rate', '命令成功率',
                 agg.rate(total - failed - timeout - error, total), '%',
                 '分母=区间内留痕总数'),
        agg.item('exec_probe', '探活类命令', probe_rows, '条', '量大，保留期短'),
    ]
    return agg.block('exec', '控制机执行留痕', items,
                     {'exec_total': total, 'exec_failed': failed,
                      'exec_timeout': timeout, 'exec_error': error,
                      'exec_probe': probe_rows,
                      'exec_ok_rate': agg.rate(total - failed - timeout - error, total),
                      'exec_beyond_retention': back > keep},
                     top={'modules': modules}, gaps=gaps,
                     available=total > 0 and back <= keep)


BUILDERS = (faults, availability, exec_channel)


def build(r, prior):
    """稳定性块。prior 必须是 metrics_ops 与 metrics_security 合并后的 numbers。"""
    return agg.run_builders([lambda x: faults(x, prior),
                             availability, exec_channel], r)
