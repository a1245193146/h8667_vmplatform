"""链路看板数据模型：一轮探测一行 ProbeRun，逐目标逐轮一行 ProbeResult。

为什么不直接从 sysmanage.ExecLog 算存活率（这是本模块最需要解释的一个决定）：
  1. 探活类留痕只保留 SYS_EXECLOG_PROBE_KEEP_DAYS=7 天（settings.py:203，
     由 beat 每天 01:30 清理），季度/年度曲线撑不起来。
  2. 更要紧的是 opsanalysis/services/sync.py:277-280 会把 kind=='probe' 且拿到
     rc 的留痕一律改写成 status='success'。那个改写本身是对的——它区分的是
     "探测动作执行成没成功"，主机 ping 不通不该污染失败筛选列表；但正因为如此，
     "目标在线与否"和"探测失败"在 ExecLog 里已经混成一团，只能靠解析 stdout 重建。
     报表和曲线要的是一个权威事实，不该建立在解析日志文本上。

故：聚合数落在 ProbeRun（长期保留，行数很少），逐目标明细落在 ProbeResult
（短保留，按天清理）。清理明细不影响 ProbeRun 的聚合数，长区间曲线依然完整。
"""
from django.db import models
from django.utils import timezone


class ProbeRun(models.Model):
    """一轮批量探活的执行结果。一行=一轮，长期保留（约 288 行/天）。

    存活率曲线只扫这张表，不碰明细大表——这是本功能不需要再建日汇总表的关键。
    """

    STATUS_CHOICES = (
        ('running', '执行中'),
        ('success', '成功'),
        ('partial', '部分解析失败'),
        ('failed', '本轮失败'),
    )

    # 用显式 default 而不是 auto_now_add：将来补录/修复历史轮次时能改。
    run_at = models.DateTimeField(default=timezone.now, verbose_name='本轮时间')
    duration_ms = models.IntegerField(default=0, verbose_name='本轮耗时(ms)')
    # 耗时本身就是"一轮到底几秒"这个假设的唯一证据，也是 solo worker 的占用监控。
    targets_total = models.IntegerField(default=0, verbose_name='目标总数')
    up_count = models.IntegerField(default=0, verbose_name='在线数')
    down_count = models.IntegerField(default=0, verbose_name='离线数')
    # unknown 单独成列：它不为 0 就必须在页面上可见，绝不能被并进"在线"或"离线"。
    unknown_count = models.IntegerField(default=0, verbose_name='无法判定数')
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default='running',
                              verbose_name='本轮执行状态')
    error = models.TextField(blank=True, default='', verbose_name='失败原因')
    initiated_by = models.CharField(max_length=64, blank=True, default='system',
                                    verbose_name='触发来源')
    # 探测源必须逐行落库：「控制机能到」不等于「平台机能到」，
    # 事后看这条曲线要能追溯当时是站在哪台机器上探的。
    probe_source = models.CharField(max_length=64, blank=True, default='',
                                    verbose_name='探测源')
    # 裸 int，故意不建 ForeignKey：ExecLog 的 probe 档 7 天就被 execlog.purge()
    # 删掉，建 FK 只会得到悬挂引用或级联删除本行。查不到就显示"留痕已过保留期"。
    exec_log_id = models.BigIntegerField(null=True, blank=True, verbose_name='执行留痕ID')

    class Meta:
        verbose_name = '探活轮次'
        verbose_name_plural = '探活轮次'
        ordering = ['-id']
        indexes = [
            models.Index(fields=['run_at']),
            models.Index(fields=['status', '-run_at']),
        ]

    def __str__(self):
        return f'{self.run_at:%Y-%m-%d %H:%M} up={self.up_count} down={self.down_count} unknown={self.unknown_count}'


class ProbeResult(models.Model):
    """单个目标在某一轮的探测结果。短保留（默认 14 天）。"""

    STATE_CHOICES = (
        ('up', '在线'),
        ('down', '离线'),
        ('unknown', '无法判定'),
    )
    CATEGORY_CHOICES = (
        ('platform', '平台自身'),
        ('infra', '基础设施'),
        ('service', '业务服务'),
        ('host', '纳管主机'),
    )

    run = models.ForeignKey(ProbeRun, on_delete=models.CASCADE, related_name='results',
                            verbose_name='所属轮次')
    # 稳定标识（如 infra:mysql / ctrl:192.168.2.250:443 / svc:门户:10.2.20.211:8080）。
    # 跨轮对齐全靠它，所以必须可推导，绝不能用自增 id——同一目标的 node_key
    # 在两轮里相同，才能算"连续离线 N 轮"。
    node_key = models.CharField(max_length=128, verbose_name='节点标识')
    ip = models.CharField(max_length=64, blank=True, default='', verbose_name='IP')
    port = models.IntegerField(null=True, blank=True, verbose_name='端口')
    label = models.CharField(max_length=128, blank=True, default='', verbose_name='展示名')
    category = models.CharField(max_length=16, choices=CATEGORY_CHOICES, default='service',
                                verbose_name='类别')
    # 默认值就是 unknown：目标没被探到时的第一道保证（见 serializers 的三态说明）。
    state = models.CharField(max_length=8, choices=STATE_CHOICES, default='unknown',
                             verbose_name='在线状态')
    # 让"无法判定"有可解释的来源，而不是一个笼统的灰点。
    reason = models.CharField(max_length=24, blank=True, default='', verbose_name='判定依据')
    # 反规范化 run.run_at：区间查询不必 join 轮次表，(node_key, checked_at) 单表扫完。
    checked_at = models.DateTimeField(default=timezone.now, verbose_name='探测时间')

    class Meta:
        verbose_name = '探活明细'
        verbose_name_plural = '探活明细'
        ordering = ['-id']
        constraints = [
            # 同一轮重跑（补录/手工触发撞车）时 update_or_create 幂等，不出双行。
            models.UniqueConstraint(fields=['run', 'node_key'], name='uniq_lb_run_nodekey'),
        ]
        indexes = [
            models.Index(fields=['node_key', '-checked_at']),
            models.Index(fields=['checked_at']),
            models.Index(fields=['category', '-checked_at']),
        ]

    def __str__(self):
        return f'{self.node_key} {self.state}'
