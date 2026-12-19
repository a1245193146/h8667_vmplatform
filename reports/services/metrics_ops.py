"""运维成效类指标：这段时间平台受理并交付了多少工作、变更了多少东西。

字段名逐条核对过的数据源（本文件要同时读 7 个 app，是最容易写错列名的地方）：

  resize.DiskResizeTask      create_time(:116) status(:104) approval_status(:75)
                             add_size(:66) datastore_free_gb(:61)
  resize.DomainTask          create_time(:206) finish_time(:210) domain unique(:146)
  resize.ServerAuthTask      create_time(:285) finish_time(:289)
  resize.TrustSiteTask       create_time(:362) finish_time(:366)
  resize.ChangeRecord        implement_time(:463) level(:433) change_type(:410)
  firewall.FirewallRuleRequest created_at(:117) status(:108)
  firewall.AnsibleTaskRecord   created_at(:137) status(:133)
  serverops.ServerOpsJob       created_at(:85) tier(:44) ok_count/failed_count/...
  opsanalysis.AnalysisTask     created_at(:161) kind(:140) status(:153)
  opsanalysis.LlmAnalysisRecord created_at(:265) status(:241)
  分母：firewall.FirewallHost、opsanalysis.ServiceRegistry、antivirus.AvCollectState

**不 import domain.models.DomainTask**：那是 domain app 的死表，平台现行入口是
resize.DomainTask。把死表算进来，报表会凭空多出一批用户在页面上根本看不到的
历史任务，"报表和页面数字不一样"是最难解释的报表事故。

三条贯穿全文件的口径纪律：

  1. **驳回不是故障。** approval_status='rejected' / status='rejected' 是审批
     把人挡在门外，是成效不是事故，只进"受理量"和"驳回数"，绝不进故障列。
  2. **partial / aborted / failed 不合并。** serverops 的"部分成功"和"全部失败"
     在页面上是两种颜色，报表里也必须分开（serverops/models.py:31-33），
     合并成一个"失败数"等于把 3/60 台失败说成整批失败。
  3. **只放数字和自己写的文案。** 见 agg.item()：KPI 结构装不下字符串，
     所以 result / output / stdout / 路径这些混着凭据的自由文本进不来。

每个 block 的形状固定为 {key,title,items,series,top,gaps,available,numbers}。
score.py 与 advice.py **只读 numbers**（单一事实来源），items 只是给人看的格子，
series/top 只画给图表，三者改了都不会影响评分。
"""
from django.db.models import Min, Sum

from antivirus.models import AvCollectState
from firewall.models import (AnsibleTaskRecord, FirewallHost,
                             FirewallRuleRequest)
from opsanalysis.models import AnalysisTask, LlmAnalysisRecord, ServiceRegistry
from resize.models import (CHANGE_TYPE_CHOICES, LEVEL_CHOICES,
                           ChangeRecord, DiskResizeTask, DomainTask,
                           ServerAuthTask, TrustSiteTask)
from serverops.models import ServerOpsJob

from . import agg

# Ansible 下发任务的故障口径，与 firewall/serializers.py:143 逐字一致
# （timeout 也算故障：它意味着我们不知道命令在机器上干了什么）。
# 看板用 `status__in=('failed','timeout')` 出"失败"这一个数，报表若自己另算一套，
# 领导手上那份 PDF 和日常看板就会对不上。metrics_stability 的 F1 直接复用本常量。
ANSIBLE_FAULTS = ('failed', 'timeout')
ANSIBLE_RUNNING = ('pending', 'running')

# 扩容任务里"已受理但还没跑完"的四种状态（resize/models.py:12-19）
RESIZE_UNFINISHED = ('pending_approval', 'approved', 'pending', 'running')

RESIZE_STATUS_LABELS = dict(DiskResizeTask.STATUS_CHOICES)
RESIZE_LEVEL_LABELS = dict(LEVEL_CHOICES)
CHANGE_TYPE_LABELS = dict(CHANGE_TYPE_CHOICES)
JOB_TIER_LABELS = dict(ServerOpsJob.TIERS)
ANALYSIS_KIND_LABELS = dict(AnalysisTask._meta.get_field('kind').choices)


def _top_enum(qs, field, labels):
    """枚举字段的 TOP 榜：只认我们自己定义的 choices，认不出的值剔除并回报。

    为什么要剔除而不是原样显示：choices 字段在数据库层并不强制，历史脏值/别的
    系统写进来的值都可能出现在这里。报表是往外送数据的通道，宁可少一项，
    也不能把一个来路不明的字符串印进 PDF。
    """
    raw = agg.top_counts(qs, field)
    out, unknown = [], 0
    for code, n in raw:
        if code in labels:
            out.append([labels[code], n])
        else:
            unknown += n
    return out, unknown


# --------------------------------------------------------------------------- 磁盘扩容
def disk_resize(r):
    """磁盘扩容：本期受理多少、真正交付多少 GB、审批把关情况。"""
    qs = DiskResizeTask.objects.filter(**r.time_filter('create_time'))
    st = agg.counts_by(qs, 'status')
    ap = agg.counts_by(qs, 'approval_status')
    accepted = agg.total(st)
    success = st.get('success', 0)
    failed = st.get('failed', 0)
    rejected = ap.get('rejected', 0)
    backlog = agg.total(st, RESIZE_UNFINISHED)
    auto = ap.get('auto_approved', 0)
    delivered_gb = int(qs.filter(status='success')
                       .aggregate(v=Sum('add_size'))['v'] or 0)
    # 申请时的存储余量最小值：这是"当初扩容是因为快满了"的旁证，也是
    # 下一次容量规划的输入。无申请行时为 None，绝不能显示成 0GB。
    free_min = qs.aggregate(v=Min('datastore_free_gb'))['v']
    done = success + failed
    gaps = []
    if backlog:
        gaps.append('另有 %d 件在本期受理但尚未执行完毕（待审批/待执行/执行中），'
                    '不计入本期成功率分母，只说明截止生成时点的积压。' % backlog)
    if rejected:
        gaps.append('驳回 %d 件是审批把关的结果，属成效不属故障，未计入任何失败指标。'
                    % rejected)
    if free_min is None and accepted:
        gaps.append('本期申请均未记录存储剩余量（历史数据缺该字段），'
                    '存储压力一项无法判定。')
    buckets, notes = agg.series_from_datetime(
        r, qs, 'create_time', group_field='status')
    gaps += notes
    items = [
        agg.item('resize_accepted', '扩容申请受理', accepted, '件'),
        agg.item('resize_success', '扩容成功', success, '件'),
        agg.item('resize_failed', '扩容执行失败', failed, '件'),
        agg.item('resize_rejected', '审批驳回', rejected, '件',
                 '不计入故障'),
        agg.item('resize_rate', '执行成功率', agg.rate(success, done), '%',
                 '分母=成功+失败=%d 件（不含待执行/驳回）' % done),
        agg.item('resize_auto', '自动审批占比', agg.rate(auto, accepted), '%',
                 '阈值以下免人工（resize/models.py:7 AUTO_APPROVE_MAX_ADD_GB）'),
        agg.item('resize_gb', '累计交付容量', delivered_gb, 'GB',
                 '仅统计执行成功的任务'),
        agg.item('resize_free_min', '申请时最小存储余量', free_min, 'GB',
                 '本期所有申请里观测到的最小 datastore_free_gb'),
    ]
    return agg.block(
        'disk_resize', '磁盘扩容', items,
        {'resize_accepted': accepted, 'resize_success': success,
         'resize_failed': failed, 'resize_rejected': rejected,
         'resize_backlog': backlog, 'resize_auto': auto,
         'resize_delivered_gb': delivered_gb, 'resize_free_min': free_min},
        series={'daily': {'unit': '件', 'buckets': buckets,
                          'value_labels': RESIZE_STATUS_LABELS}},
        gaps=gaps, available=accepted > 0)


# --------------------------------------------------------------------------- 域名配置
def domain_config(r):
    """域名/反向代理配置：受理量按申请时间，执行结果按完成时间。

    必须分两套时间轴：`domain` 字段 unique=True(resize/models.py:146)，同一域名
    重跑只 update、create_time 永远不变。若执行结果也按 create_time 统计，
    本期"改了 3 个域名"会显示成 0，而实际 3 次重跑都失败了——故障被藏起来。
    """
    new = DomainTask.objects.filter(**r.time_filter('create_time'))
    done = DomainTask.objects.filter(**r.time_filter('finish_time'))
    ap = agg.counts_by(new, 'approval_status')
    st = agg.counts_by(done, 'status')
    accepted = agg.total(ap)
    success = st.get('success', 0)
    failed = st.get('failed', 0)
    rejected = ap.get('rejected', 0)
    gaps = ['执行结果按完成时间统计：本期完成的配置可能是往期受理的；'
            '同一域名重复提交只更新一行（domain 唯一约束），受理量会低估改动次数。']
    buckets, notes = agg.series_from_datetime(r, done, 'finish_time',
                                              group_field='status')
    gaps += notes
    items = [
        agg.item('domain_new', '域名配置受理', accepted, '件'),
        agg.item('domain_done', '本期完成配置', success + failed, '件'),
        agg.item('domain_success', '配置成功', success, '件'),
        agg.item('domain_failed', '配置失败', failed, '件'),
        agg.item('domain_rate', '配置成功率', agg.rate(success, success + failed),
                 '%', '分母=本期完成数（成功+失败）'),
        agg.item('domain_rejected', '审批驳回', rejected, '件', '不计入故障'),
    ]
    return agg.block(
        'domain', '域名与反向代理配置', items,
        {'domain_new': accepted, 'domain_success': success,
         'domain_failed': failed, 'domain_rejected': rejected},
        series={'daily': {'unit': '件', 'buckets': buckets,
                          'value_labels': dict(DomainTask.STATUS_CHOICES)}},
        gaps=gaps, available=(accepted + success + failed) > 0)


# --------------------------------------------------------------------------- 免审批的自助变更
def access_requests(r):
    """服务器授权登录 / 受信任站点：提交即自动执行，无人工审批环节。

    两个模型的状态机里没有 rejected（ServerAuthTask/TrustSiteTask 的
    approval_status 只有 auto_approved），所以这块只有受理与执行两类数。
    """
    gaps = []
    items = []
    numbers = {}
    for model, slug, title in ((ServerAuthTask, 'auth', '服务器授权登录'),
                                (TrustSiteTask, 'trust', '受信任站点')):
        new = model.objects.filter(**r.time_filter('create_time'))
        done = model.objects.filter(**r.time_filter('finish_time'))
        accepted = new.count()
        st = agg.counts_by(done, 'status')
        success, failed = st.get('success', 0), st.get('failed', 0)
        numbers['%s_accepted' % slug] = accepted
        numbers['%s_success' % slug] = success
        numbers['%s_failed' % slug] = failed
        items += [
            agg.item('%s_accepted' % slug, '%s受理' % title, accepted, '件'),
            agg.item('%s_success' % slug, '%s成功' % title, success, '件'),
            agg.item('%s_failed' % slug, '%s失败' % title, failed, '件',
                     '按完成时间统计'),
        ]
    if numbers['auth_failed'] + numbers['trust_failed']:
        gaps.append('免审批自助类任务的失败同样计入稳定性故障口径（F 系列），'
                    '本块只呈现数量，不重复扣分。')
    return agg.block('access', '自助申请类变更', items, numbers,
               gaps=gaps,
               available=(numbers['auth_accepted'] + numbers['trust_accepted']
                          + numbers['auth_success'] + numbers['trust_success']) > 0)


# --------------------------------------------------------------------------- 变更管理
def changes(r):
    """变更登记：做了多少变更、重大变更占比、变更类型分布。

    ChangeRecord 是**登记表不是任务表**——它没有任何失败状态
    （approval_status 恒为 approved，resize/models.py:444-451），
    所以变更条数一律不进故障/失败类指标，只作为"这段时间动了多少东西"的
    风险暴露面。把变更数当故障数，是给领导看一份自己编出来的事故台账。
    """
    qs = ChangeRecord.objects.filter(**r.time_filter('implement_time'))
    lv = agg.counts_by(qs, 'level')
    total_n = agg.total(lv)
    major = lv.get('major', 0)
    top, unknown = _top_enum(qs, 'change_type', CHANGE_TYPE_LABELS)
    gaps = ['变更记录为人工登记，无执行结果字段，不纳入故障统计；'
            '其数量只用于说明本期环境改动面与风险暴露面。']
    if unknown:
        gaps.append('有 %d 条变更的类型值不在系统枚举内，已从分布榜剔除。' % unknown)
    if agg.cfg().get('ALLOW_APPLICANT_NAMES', False):
        top_names = agg.top_counts(qs, 'applicant')
    else:
        top_names = []
        gaps.append('按默认策略，报表不呈现操作人姓名（如需呈现，'
                    '在系统管理把 report.ALLOW_APPLICANT_NAMES 置为真）。')
    buckets, notes = agg.series_from_datetime(r, qs, 'implement_time',
                                              group_field='level')
    gaps += notes
    items = [
        agg.item('chg_total', '变更实施登记', total_n, '件'),
        agg.item('chg_major', '重大变更', major, '件',
                 '数据库参数/服务器迁移/防火墙策略/核心交换/系统升级'),
        agg.item('chg_major_rate', '重大变更占比', agg.rate(major, total_n), '%',
                 '分母=本期变更登记总数'),
        agg.item('chg_normal', '一般变更', lv.get('normal', 0), '件'),
        agg.item('chg_routine', '日常操作', lv.get('routine', 0), '件'),
        agg.item('chg_per_month', '月均变更',
                 round(total_n / (r.days / 30.4), 1) if r.days else None, '件'),
    ]
    return agg.block('changes', '变更管理', items,
               {'change_total': total_n, 'change_major': major},
               series={'daily': {'unit': '件', 'buckets': buckets,
                                 'value_labels': RESIZE_LEVEL_LABELS}},
               top={'types': top, 'applicants': top_names},
               gaps=gaps, available=total_n > 0)


# --------------------------------------------------------------------------- 防火墙规则申请
def rule_requests(r):
    """防火墙策略申请：审批工作量与放行占比（下发失败留给稳定性块）。"""
    qs = FirewallRuleRequest.objects.filter(**r.time_filter('created_at'))
    st = agg.counts_by(qs, 'status')
    accepted = agg.total(st)
    approved = st.get('approved', 0)
    deployed = st.get('deployed', 0)
    rejected = st.get('rejected', 0)
    pending = st.get('pending', 0)
    failed = st.get('deploy_failed', 0)
    decisions = approved + deployed + rejected
    gaps = ['本块按申请时间统计：一条本期下发失败的申请，若受理在上期，'
            '会计入上期而不是本期。审计口径以申请时间为准，不做跨期挪动。']
    buckets, notes = agg.series_from_datetime(r, qs, 'created_at',
                                              group_field='status')
    gaps += notes
    items = [
        agg.item('fwr_accepted', '策略申请受理', accepted, '件'),
        agg.item('fwr_deployed', '已下发', deployed, '件'),
        agg.item('fwr_approved', '已批准待下发', approved, '件'),
        agg.item('fwr_rejected', '驳回', rejected, '件', '不计入故障'),
        agg.item('fwr_pending', '仍在审核', pending, '件', '截止生成时点的积压'),
        agg.item('fwr_refuse_rate', '驳回率', agg.rate(rejected, decisions), '%',
                 '分母=已决申请（批准+已下发+驳回）=%d 件' % decisions),
    ]
    return agg.block(
        'rule_requests', '防火墙策略申请', items,
        {'fwr_accepted': accepted, 'fwr_deployed': deployed,
         'fwr_approved': approved, 'fwr_rejected': rejected,
         'fwr_pending': pending,
         # 下发失败是故障，但归属稳定性块的 F 系列，这里只提供数值不重复扣分：
         # 两个块都从同一 queryset 的同一状态取数，不存在两套口径。
         'fwr_deploy_failed': failed},
        series={'daily': {'unit': '件', 'buckets': buckets,
                          'value_labels': dict(
                              FirewallRuleRequest._meta.get_field('status').choices)}},
        gaps=gaps, available=accepted > 0)


# --------------------------------------------------------------------------- 自动化下发工作量
def ansible_failures(r):
    """Ansible 下发故障数（供稳定性块 F1 复用，口径唯一收口在这里）。"""
    return AnsibleTaskRecord.objects.filter(
        **r.time_filter('created_at')).filter(status__in=ANSIBLE_FAULTS).count()


def execution(r):
    """自动化下发总量与成功率：Ansible 任务 + serverops 批量命令。

    serverops 的 success/partial/failed/aborted 四种结局分别呈现
    （serverops/models.py:31-33）。partial=60 台里 3 台失败，aborted=人主动中止，
    把它们并成"失败"就夸大了事故面；把它们并成"成功"就掩盖了事故面。
    """
    ans = AnsibleTaskRecord.objects.filter(**r.time_filter('created_at'))
    ans_st = agg.counts_by(ans, 'status')
    ans_total = agg.total(ans_st)
    ans_success = ans_st.get('success', 0)
    ans_running = agg.total(ans_st, ANSIBLE_RUNNING)
    ans_failed = agg.total(ans_st, ANSIBLE_FAULTS)

    jobs = ServerOpsJob.objects.filter(**r.time_filter('created_at'))
    tier = agg.counts_by(jobs, 'tier')
    job_st = agg.counts_by(jobs, 'status')
    job_total = agg.total(job_st)
    agg_hosts = jobs.aggregate(
        ok=Sum('ok_count'), bad=Sum('failed_count'),
        unreach=Sum('unreachable_count'), skip=Sum('skipped_count'))
    unparsed = jobs.filter(parsed=False,
                           status__in=('success', 'partial', 'failed')).count()

    gaps = []
    if ans_failed:
        gaps.append('Ansible 故障（失败+超时）%d 次由稳定性指标统一计分，'
                    '本块只呈现工作量与成功率。' % ans_failed)
    if unparsed:
        gaps.append('有 %d 个批量任务的 ansible 输出未能解析出每主机结果，'
                    '其逐台成功/失败数会偏低（以原始输出为准）。' % unparsed)
    if ans_running:
        gaps.append('另有 %d 个下发任务在区间起点前挂起未结束，'
                    '不进入成功率分母。' % ans_running)

    buckets, notes = agg.series_from_datetime(r, ans, 'created_at',
                                              group_field='status')
    gaps += notes
    jb, jnotes = agg.series_from_datetime(r, jobs, 'created_at',
                                          group_field='status')
    gaps += jnotes
    items = [
        agg.item('ans_total', 'Ansible 下发任务', ans_total, '次'),
        agg.item('ans_success', '其中成功', ans_success, '次'),
        agg.item('ans_failed', '其中失败/超时', ans_failed, '次',
                 '口径同防火墙看板：failed+timeout'),
        agg.item('ans_rate', '下发成功率', agg.rate(ans_success, ans_total), '%',
                 '分母=本期全部下发任务 %d 个' % ans_total),
        agg.item('job_total', '批量命令任务', job_total, '个'),
        agg.item('job_l3', '其中 L3 危险级', tier.get('L3', 0), '个',
                 '危险级都带必填原因与留痕'),
        agg.item('job_partial', '部分成功', job_st.get('partial', 0), '个'),
        agg.item('job_failed', '全部失败', job_st.get('failed', 0), '个'),
        agg.item('job_aborted', '已中止', job_st.get('aborted', 0), '个',
                 '人工中止，不计入故障'),
        agg.item('host_ok', '成功执行台次', int(agg_hosts['ok'] or 0), '台次'),
        agg.item('host_bad', '失败台次', int(agg_hosts['bad'] or 0), '台次'),
        agg.item('host_unreach', '不可达台次', int(agg_hosts['unreach'] or 0),
                 '台次', '多为 WinRM/网络不通，属可用性不是命令错误'),
    ]
    return agg.block(
        'execution', '自动化下发工作量', items,
        {'ansible_total': ans_total, 'ansible_success': ans_success,
         'ansible_failed': ans_failed,
         'job_total': job_total, 'job_l3': tier.get('L3', 0),
         'job_partial': job_st.get('partial', 0),
         'job_failed': job_st.get('failed', 0),
         'job_aborted': job_st.get('aborted', 0),
         'host_ok': int(agg_hosts['ok'] or 0),
         'host_failed': int(agg_hosts['bad'] or 0),
         'host_unreachable': int(agg_hosts['unreach'] or 0),
         'job_unparsed': unparsed},
        series={'ansible_daily': {'unit': '次', 'buckets': buckets,
                                  'value_labels': dict(
                                      AnsibleTaskRecord._meta.get_field(
                                          'status').choices)},
                'job_daily': {'unit': '个', 'buckets': jb,
                              'value_labels': dict(ServerOpsJob.STATUSES)}},
        top={'tiers': [[JOB_TIER_LABELS.get(k, k), v] for k, v in
                       sorted(tier.items())]},
        gaps=gaps, available=(ans_total + job_total) > 0)


# --------------------------------------------------------------------------- 分析与大模型辅助
def analysis(r):
    """影响分析/故障排查次数，以及大模型辅助分析的调用情况。

    刻意**不做 token/费用统计**：本平台的模型调用走内网网关，token 计数既不可信
    也无法换算成成本，写进报表只会变成一个没人能复核的数字。
    大模型的输出一律是"参考意见"，页面上就标了需人工核实（opsanalysis/models.py:230-232），
    报表同样不把它当成效，只统计"用过多少次、其中多少次根本没启用"。
    """
    at = AnalysisTask.objects.filter(**r.time_filter('created_at'))
    at_st = agg.counts_by(at, 'status')
    at_total = agg.total(at_st)
    kinds = agg.counts_by(at, 'kind')
    ll = LlmAnalysisRecord.objects.filter(**r.time_filter('created_at'))
    ll_st = agg.counts_by(ll, 'status')
    ll_total = agg.total(ll_st)
    gaps = []
    if ll_st.get('disabled', 0):
        gaps.append('有 %d 次大模型辅助分析请求因功能未启用而直接落空，'
                    '说明页面上有人尝试但当时不可用。' % ll_st['disabled'])
    if ll_total:
        gaps.append('大模型输出仅作参考意见，未经人工核实不计入任何成效或结论。')
    items = [
        agg.item('an_total', '运维分析任务', at_total, '次'),
        agg.item('an_impact', '操作影响分析', kinds.get('impact', 0), '次'),
        agg.item('an_trouble', '故障辅助排查', kinds.get('troubleshoot', 0), '次'),
        agg.item('an_success', '分析成功', at_st.get('success', 0), '次'),
        agg.item('an_failed', '分析失败', at_st.get('failed', 0), '次'),
        agg.item('ll_total', '大模型辅助调用', ll_total, '次'),
        agg.item('ll_success', '其中成功', ll_st.get('success', 0), '次'),
        agg.item('ll_failed', '其中失败', ll_st.get('failed', 0), '次'),
        agg.item('ll_disabled', '未启用落空', ll_st.get('disabled', 0), '次'),
    ]
    return agg.block('analysis', '运维分析与辅助判断', items,
               {'analysis_total': at_total, 'analysis_failed': at_st.get('failed', 0),
                'analysis_success': at_st.get('success', 0),
                'troubleshoot_total': kinds.get('troubleshoot', 0),
                'llm_total': ll_total, 'llm_failed': ll_st.get('failed', 0),
                'llm_disabled': ll_st.get('disabled', 0)},
               top={'kinds': [[ANALYSIS_KIND_LABELS.get(k, k), v]
                              for k, v in sorted(kinds.items())]},
               gaps=gaps, available=(at_total + ll_total) > 0)


# --------------------------------------------------------------------------- 数据覆盖面
def coverage(r):
    """报表能代表多大范围的机器——所有比率的分母。

    这块不进"成效"，只进"数据可信度"：病毒采集若只覆盖 1 台主机，
    "本期检出 0 个病毒"就不能写成"全网无病毒感染"。宁可让领导看到覆盖率小，
    也不能让他把小样本读成全体。
    """
    hosts = FirewallHost.objects.all()
    host_total = hosts.count()
    host_enabled = hosts.filter(enabled=True).count()
    # "区间内已采集"= 最近一次采集时间落在统计区间里，口径与区间本身一致，
    # 不用防火墙看板的"1 小时内"（那是实时页的告警阈值，放进月报会天天是陈旧）。
    collected = hosts.filter(**r.time_filter('last_collection_time')).count()
    svc = agg.counts_by(ServiceRegistry.objects.all(), 'status')
    svc_total = agg.total(svc)
    av_tracked = AvCollectState.objects.count()
    gaps = []
    if host_enabled and av_tracked < host_enabled:
        pct = agg.rate(av_tracked, host_enabled)
        gaps.append('病毒检测采集仅覆盖 %d/%d 台纳入管理主机（%s%%），'
                    '本期检出数只反映这部分主机，不代表全网无感染。'
                    % (av_tracked, host_enabled, pct))
    if svc.get('candidate', 0) > svc.get('confirmed', 0):
        gaps.append('服务关联登记中待人工确认的条目多于已确认条目，'
                    '链路拓扑里的业务归属关系可信度有限。')
    items = [
        agg.item('host_total', '纳管主机总数', host_total, '台'),
        agg.item('host_enabled', '纳入管理', host_enabled, '台'),
        agg.item('host_collected', '区间内已采集', collected, '台',
                 '最近采集时间落在本区间内'),
        agg.item('svc_confirmed', '服务关联已确认', svc.get('confirmed', 0), '条'),
        agg.item('svc_candidate', '待确认', svc.get('candidate', 0), '条'),
        agg.item('av_tracked', '病毒采集覆盖', av_tracked, '台'),
        agg.item('av_cover', '采集覆盖率', agg.rate(av_tracked, host_enabled), '%',
                 '分母=纳入管理主机数'),
    ]
    return agg.block('coverage', '数据覆盖面', items,
               {'host_total': host_total, 'host_enabled': host_enabled,
                'host_collected': collected, 'svc_confirmed': svc.get('confirmed', 0),
                'svc_candidate': svc.get('candidate', 0),
                'av_tracked': av_tracked, 'av_cover': agg.rate(av_tracked, host_enabled)},
               gaps=gaps, available=host_total > 0)


BUILDERS = (disk_resize, domain_config, access_requests, changes,
            rule_requests, execution, analysis, coverage)


def build(r):
    """跑完所有运维成效块，返回 {blocks, numbers, gaps}。

    numbers 合并后交给 score.py / advice.py；同名键冲突是程序错误，
    直接抛（实现见 agg.merge）。
    """
    return agg.run_builders(BUILDERS, r)
