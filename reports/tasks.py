"""报表生成任务。

为什么报表走异步而不是在页面里现算：一次生成要跑上百条聚合查询（沙箱实测
30 天区间 97 条），而 worker 是 `-P solo`——一条长任务会把采集、下发、探活全排在
它后面。所以页面只投递一次任务、然后轮询那一行的状态，聚合永远不在 web 进程里跑。

为什么任务开头要先把配置重新应用一遍：TOP_N / ADVICE_MAX / ALLOW_DETAIL_IPS 这些
报表口径是能从前端改的，而 sysmanage 的覆盖机制是"把库里的值写回本进程 settings"。
worker 是长驻进程，只靠 beat 的周期 reapply 会留下几分钟窗口，
在这个窗口里出的件用的是旧口径——两份同区间的 PDF 印出不同条数的 TOP 榜，
这种不一致比任何一个口径数字都更伤信任。一次 apply 只要几条查询，值得买。

为什么失败要继续往上抛：原因已经写进 ReportSnapshot.error 给页面看了，
再抛一次是为了让 worker 日志里留一条完整 traceback——报表出错最常见的原因是
某张采集表的结构或字段变了，那需要栈，不需要一句中文。
这里没配 autoretry，所以抛出去不会让这 97 条查询重跑一遍。

为什么不写 ExecLog：报表不碰任何执行通道（不发 ansible、不连控制机、不动 nginx），
它读的是已经落库的数据；而"谁在什么时候出了哪一份件"本身就是 ReportSnapshot
那行记录在审计的事情，再抄一份到 ExecLog 只会让两处说法有可能对不上。
"""
import logging

from celery import shared_task

logger = logging.getLogger(__name__)


@shared_task(name='reports.tasks.generate_report_task')
def generate_report_task(snapshot_id):
    """把一行 pending 存档算完落库；返回 report.run_generate 的结果 dict。"""
    from sysmanage.services.config import apply_to_settings
    try:
        apply_to_settings()
    except Exception:
        # 配置层读不动就按 settings 现值出件：报表不能因为覆盖层抖动而拒绝生成
        logger.warning('生成报表前未能应用库内配置覆盖，按 settings 现值出件', exc_info=True)
    from reports.services import report
    res = report.run_generate(snapshot_id)
    logger.info('报表生成任务结束：%s', res)
    return res
