"""报表存档模型：一份报表 = 一行，永久保留。

为什么要落库存档，而不是每次打开页面重算（这是本模块最需要解释的决定）：
  1. **同一区间的数字必须永不漂移。** 采集是持续推进的，"最近 30 天"在今天和
     在下周算出来的值不一样。领导手上两份 PDF 对不上，是最伤信任的结果。
  2. 环比/同比必须有上一期，不然只能现算，而上一期的数据边界又会长大。
  3. 聚合是长任务，在 Celery -P solo 下不该为同一次汇报重复付费。
  4. "谁在什么时候看到过哪组数字"本身就是审计价值。

`data` 的结构性约束（安全红线，不是风格偏好）：里面**只允许** int / float /
None / bool / 受控枚举标签 / 本模块自己写的模板文案。**任何来自数据库的自由文本
字段一律不得进入**——`DiskResizeTask.result`、`AnsibleTaskRecord.output`、
`ExecLog.stdout`、`AvDetection.original_path` 这些字段里混着命令原文与回显，
而本平台的 resize/services/domain_service.py:56 把 nginxWebUI 的
`?name=root&pass=Admin123` 直接拼进了 URL，那条口令正是顺着"自由文本 → 报表"
这条路出机器的。报表是平台唯一把数据搬出机器的通道，所以闸必须建在数据结构上，
而不是建在"记得调脱敏函数"的自觉上。
"""
from django.db import models
from django.utils import timezone


class ReportSnapshot(models.Model):
    STATUS_CHOICES = (
        ('pending', '排队中'),
        ('running', '生成中'),
        ('success', '已生成'),
        ('failed', '生成失败'),
    )
    LEVEL_CHOICES = (
        ('', '未评'),
        ('excellent', '优'),
        ('good', '良'),
        ('fair', '中'),
        ('poor', '差'),
    )

    period_start = models.DateField(verbose_name='区间起(含)')
    period_end = models.DateField(verbose_name='区间止(含)')
    # 冗余存天数：列表页一眼看出区间长度，也用来算对称的上一期。
    days = models.IntegerField(default=0, verbose_name='区间天数')
    # 与 opsanalysis.AnalysisTask / serverops.ServerOpsJob 同族枚举，
    # 前端轮询代码可以直接照抄现有看板那套。
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default='pending',
                              verbose_name='生成状态')
    # SSO 的中文姓名，不是外键——平台里没有用户表，审批人向来也是字符串列
    # （见 resize/models.py:87 approved_by）。
    generated_by = models.CharField(max_length=100, blank=True, default='', db_index=True,
                                    verbose_name='生成人')
    started_at = models.DateTimeField(null=True, blank=True, verbose_name='开始时间')
    finished_at = models.DateTimeField(null=True, blank=True, verbose_name='结束时间')
    # 报表本身也是"平台跑了多久"的证据，别小看这一列。
    duration_ms = models.IntegerField(default=0, verbose_name='生成耗时(ms)')

    data = models.JSONField(default=dict, blank=True, verbose_name='聚合数据')
    risk_score = models.IntegerField(null=True, blank=True, verbose_name='风险评分')
    # 16 而不是 8：LEVEL_CHOICES 里最长的值是 'excellent'（9 个字符），
    # 按 8 建列，MySQL 会把"优"这一档存成 'excellen'，于是最好的那一档反而丢了标签
    # （get_risk_level_display 落回空、详情的着色映射也认不出来）。Django 系统检查
    # fields.E009 报的就是这个，sqlite 不裁长度所以沙箱里看不出来，只有真库会坏。
    risk_level = models.CharField(max_length=16, choices=LEVEL_CHOICES, default='',
                                  blank=True, verbose_name='风险等级')
    # 评分分解单独成列：列表页要能一眼看到"为什么是 78 分"，
    # 不该为此把几十 KB 的全量 data 读出来。
    score_breakdown = models.JSONField(default=list, blank=True, verbose_name='评分分解')
    advice = models.JSONField(default=list, blank=True, verbose_name='下一步建议')
    summary = models.TextField(blank=True, default='', verbose_name='一句话结论')
    # 本期哪些指标缺数据、被保留期截断、或表里根本没有。
    # 这是"诚实"落到字段级的地方：页面与 PDF 都必须渲染它，缺数据的维度
    # 明写"不可统计"，绝不补 0，也绝不因为没数据就给满分。
    data_gaps = models.JSONField(default=list, blank=True, verbose_name='数据缺口')

    # 裸 int，不建 FK：删除一份报表不该牵连另一份的环比基准。
    prev_report_id = models.IntegerField(null=True, blank=True, verbose_name='环比基准报表')
    # sha256(区间 + 各 block 的数字)。同一区间反复点击时复用，
    # 不产生第二条几乎相同的存档——存档永久保留，重复行会一直堆在那。
    fingerprint = models.CharField(max_length=64, blank=True, default='', db_index=True,
                                   verbose_name='数据指纹')
    error = models.TextField(blank=True, default='', verbose_name='失败原因')
    # 只有脱敏闸 assert_no_secrets() 通过才置 True，且 report_pdf 视图
    # **拒绝渲染 redacted=False 的行**。把"过了脱敏"变成一个可查询的事实，
    # 而不是一句口头承诺——将来有人改了聚合代码引入泄漏，这一列会把他拦住。
    redacted = models.BooleanField(default=False, verbose_name='已通过脱敏闸')
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        verbose_name = '报表存档'
        verbose_name_plural = '报表存档'
        ordering = ['-id']
        indexes = [
            models.Index(fields=['period_end', 'status']),
            models.Index(fields=['status', '-created_at']),
        ]
        # 刻意不加 unique(period_start, period_end)：数据补齐后对同一区间
        # 重新生成一次是真实需求，去重交给 fingerprint。

    def __str__(self):
        return f'#{self.pk} {self.period_start}~{self.period_end} {self.status}'

    @property
    def period_label(self):
        return '%s ~ %s' % (self.period_start, self.period_end)
