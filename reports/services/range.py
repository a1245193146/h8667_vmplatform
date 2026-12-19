"""日期区间层：一次算好闭区间与两种过滤器，供所有 metrics_*.py 复用。

区间取法照抄 sysmanage/views.py:28-32 的现成写法（GET 的 start/end + parse_date），
保证与「系统管理 → 执行留痕」页的区间语义完全一致——同一个 start/end 在两个页面
必须框出同一批数据，否则报表和留痕对不上，运维没法自证。

为什么这里同时提供 date_filter 和 time_filter：
  * `field__date__gte=` 在 MySQL 上会被翻译成 `DATE(field) >= ...`，
    **对字段加了索引也用不上**（函数包裹了列）。仓库现有代码这么写是在
    留痕页那种小结果集上，无所谓；报表要跨一年扫事件表，必须走 datetime 区间
    才能吃到 created_at / detected_at 的 db_index。故 metrics 一律优先用
    time_filter，date_filter 只留给 DateField 本身（如 DailyFirewallStat.date）。

字段名陷阱必须显式传参，Range 不猜：
  resize 系模型是 `create_time`（resize/models.py:116/206 等），其余 app 是
  `created_at`；ChangeRecord 的业务时间是 `implement_time`(:463)；
  AvDetection 用 `detected_at`(:43)；FirewallEvent 有业务 `timestamp`(:32)
  与入库 `created_at`(:45) 两个时间，口径不同，由各 block 自己声明用哪个。
"""
from datetime import date as _date, datetime, time as _time, timedelta
from typing import NamedTuple

from django.utils import timezone
from django.utils.dateparse import parse_date


class RangeError(ValueError):
    """区间非法（缺参、起止颠倒、超上限）。视图据此回表单，不抛 500。"""


class Range(NamedTuple):
    start: _date
    end: _date
    start_dt: datetime
    end_dt: datetime          # 次日 00:00，配 __lt 用（见 time_filter）
    days: int

    @classmethod
    def build(cls, start, end, max_days=None):
        """校验并构造。max_days 留空则读 settings.REPORT_CONFIG['MAX_DAYS']。"""
        if max_days is None:
            from django.conf import settings
            max_days = getattr(settings, 'REPORT_CONFIG', {}).get('MAX_DAYS', 370)
        if not isinstance(start, _date):
            start = parse_date(str(start or ''))
        if not isinstance(end, _date):
            end = parse_date(str(end or ''))
        if not start or not end:
            raise RangeError('必须同时给出开始日期和结束日期')
        if start > end:
            raise RangeError('开始日期不能晚于结束日期')
        days = (end - start).days + 1          # 闭区间天数
        if days > int(max_days):
            raise RangeError('统计区间最长 %d 天（当前 %d 天）。'
                             '区间过长会把单进程 Celery 钉住，且早于留痕保留期的'
                             '数据本来就不在了。' % (int(max_days), days))
        tz = timezone.get_current_timezone()
        start_dt = timezone.make_aware(datetime.combine(start, _time.min), tz)
        end_dt = timezone.make_aware(datetime.combine(end + timedelta(days=1), _time.min), tz)
        return cls(start=start, end=end, start_dt=start_dt, end_dt=end_dt, days=days)

    # ------------------------------------------------------------------ 过滤器
    def time_filter(self, field='created_at'):
        """datetime 半开区间 [start 00:00, 次日 00:00)，能吃到 db_index。"""
        return {f'{field}__gte': self.start_dt, f'{field}__lt': self.end_dt}

    def date_filter(self, field='created_at'):
        """给**真正的 DateField** 用的闭区间（firewall.DailyFirewallStat.date）。

        这里刻意不写成 `field__date__gte`：对 DateField 再加一次 `__date` 截断，
        MySQL 会翻译成 `DATE(`date`) >= ...`，函数包裹列之后该列的索引
        （DailyFirewallStat 上那个 `models.Index(fields=['date'])`）就用不上了，
        而且语义完全没变。日期列直接和 date 比较即可。
        datetime 列请用 time_filter，两者不能混。
        """
        return {f'{field}__gte': self.start, f'{field}__lte': self.end}

    def day_bounds(self):
        """给"业务时间 vs 入库时间"这类要手工比较的场景用。"""
        return self.start_dt, self.end_dt

    # ------------------------------------------------------------------ 环比
    def previous(self):
        """对称的上一期（长度相同、紧邻在前）。用于环比。"""
        prev_end = self.start - timedelta(days=1)
        prev_start = prev_end - timedelta(days=self.days - 1)
        return Range.build(prev_start, prev_end)

    def days_before_start(self):
        """区间起点距今天数——判断 ExecLog 是否已被保留策略清掉要用它。"""
        return (timezone.localdate() - self.start).days

    def month_labels(self):
        """区间覆盖的月份标签（图表 x 轴用），跨年也连续。"""
        labels, y, m = [], self.start.year, self.start.month
        while (y, m) <= (self.end.year, self.end.month):
            labels.append('%d-%02d' % (y, m))
            m += 1
            if m == 13:
                y, m = y + 1, 1
        return labels
