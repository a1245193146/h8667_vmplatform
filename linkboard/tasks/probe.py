"""链路看板的周期任务：探活一轮 + 清理逐目标明细。

关于"周期"这件事有个必须写下来的约束：beat 的 crontab 在 settings 导入期就求值了，
而 SYS_PROBE_INTERVAL_MIN 的库内覆盖值要等 sysmanage.apps.ready() 之后才拿得到。
所以 settings 里那条 `*/5` 是**最快节奏**，真实节奏由本任务在内部再卡一道闸：
  - 库里配 10/15/30 分钟 → 任务被叫到了但时间没到 → 直接返回 skipped，不发探测；
  - 想快于 5 分钟 → 必须改 settings 的 crontab 并重启 beat。
这样"改了不生效但界面装作能改"这个坑就不会出现（结论也写进了 MANUAL.md 的部署段）。
"""
import logging
from datetime import timedelta

from celery import shared_task
from django.utils import timezone

from linkboard.models import ProbeResult, ProbeRun

logger = logging.getLogger(__name__)

# 视为"上一轮还在飞"的窗口：明显大于 SSH_TIMEOUT 就行。
# 撞上它说明有别的进程（页面手工触发）正在探，本轮直接放弃，不并行发两条脚本。
INFLIGHT_PAD_MINUTES = 5


@shared_task(name='linkboard.tasks.probe.probe_round_task')
def probe_round_task(force=False, initiated_by='beat'):
    """跑一轮批量探活。force=True（页面按钮）跳过节奏闸，仍然受在飞保护。"""
    from linkboard.services.probe import interval_min
    interval = interval_min()
    last = ProbeRun.objects.order_by('-run_at').first()
    if last is not None and not force:
        elapsed = (timezone.now() - last.run_at).total_seconds() / 60.0
        if elapsed < interval - 1:      # 留 1 分钟容差：beat 的分钟边界不精确
            return {'skipped': True, 'reason': '距上一轮 %.1f 分钟，未到 %d 分钟周期'
                    % (elapsed, interval), 'interval_min': interval}
    if last is not None and last.status == 'running':
        since = (timezone.now() - last.run_at).total_seconds() / 60.0
        from django.conf import settings
        pad = settings.LINKBOARD_CONFIG.get('SSH_TIMEOUT', 90) / 60.0 + INFLIGHT_PAD_MINUTES
        if since < pad:
            return {'skipped': True, 'reason': '上一轮仍在执行中（已运行 %.1f 分钟）' % since}
    from linkboard.services.probe import run_round
    res = run_round(initiated_by=initiated_by)
    logger.info('链路探活一轮完成：%s', res)
    return res


@shared_task(name='linkboard.tasks.probe.purge_probe_results_task')
def purge_probe_results_task():
    """按 RESULT_KEEP_DAYS 清理逐目标明细；ProbeRun 的聚合数**不清**。

    分片删（每片 5000）而不是 DELETE 一条大语句：256 目标 × 288 轮 ≈ 每天七万多行，
    一条语句删一天量会在 MySQL 上开一个长事务，而 worker 是 -P solo，
    这期间采集、下发、报表全排在它后面。明细删掉不影响季度曲线——曲线读 ProbeRun。
    """
    from django.conf import settings
    keep = int(settings.LINKBOARD_CONFIG.get('RESULT_KEEP_DAYS', 14))
    cutoff = timezone.now() - timedelta(days=keep)
    deleted = 0
    while True:
        pks = list(ProbeResult.objects.filter(checked_at__lt=cutoff)
                   .values_list('pk', flat=True)[:5000])
        if not pks:
            break
        ProbeResult.objects.filter(pk__in=pks).delete()
        deleted += len(pks)
    logger.info('探活明细清理完成：删除 %d 行（保留 %d 天，截止 %s）',
                deleted, keep, cutoff.date())
    return {'deleted': deleted, 'keep_days': keep, 'cutoff': str(cutoff.date())}
