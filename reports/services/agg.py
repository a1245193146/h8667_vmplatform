"""报表聚合的公共小工具。

这里存在的理由是把三条"口径纪律"写在一处，让所有 metrics_*.py 无从绕开：

  1. **分母为 0 一律返回 None，绝不返回 0 或 100。** 没有数据不等于零成就，
     也不等于满分——把 None 画成 0% 会被读成"这季度一次故障都没有"。
  2. **趋势桶先按区间长度建满空桶再回填**，缺的日期/月份显式为 0，
     x 轴保持连续；不会因为某天没数据就把曲线压缩错位。
  3. **TruncDate 的静默失效要能被察觉。** USE_TZ=True + TIME_ZONE='Asia/Shanghai'
     下，Django 在 MySQL 侧要靠 CONVERT_TZ 把 UTC 存值换算成本地日期；若
     mysql.time_zone_* 时区表没导入，CONVERT_TZ 返回 NULL，聚合结果会
     **静默全空而不报错**——这种"趋势图一片零"是最容易被当成真实数据写进 PDF
     呈给领导的失败模式。series_from_datetime() 检测到全 NULL 就退回逐行
     Python 分桶，并回报一条 gap 说明。

图表数据结构在两个 series 函数之间统一成 [{'label': str, 'values': {k: int}}]，
这样 report_detail.html 的 ECharts 与 PDF 里 reportlab 重画的那张图
读的是同一个形状，不存在"两边各自解释一遍数据"的分叉点。
"""
from datetime import date as _date, timedelta

from django.db.models import Count, Sum
from django.db.models.functions import TruncDate
from django.utils import timezone

# 区间超过这么多天就按月聚合：一年报表画 365 根柱子既难看也没人看。
DAY_BUCKET_LIMIT = 62


def rate(num, den):
    """百分比（0-100，一位小数）。分母为 0 / 任一为空 → None = 无数据。"""
    if num is None or den is None:
        return None
    try:
        den = float(den)
    except (TypeError, ValueError):
        return None
    if den <= 0:
        return None
    return round(float(num) / den * 100.0, 1)


def bucket_labels(r):
    """按区间长度决定粒度：<=62 天按天，否则按月。返回标签字符串列表。"""
    if r.days <= DAY_BUCKET_LIMIT:
        return [(r.start + timedelta(days=i)).isoformat() for i in range(r.days)]
    return r.month_labels()


def is_monthly(r):
    return r.days > DAY_BUCKET_LIMIT


def key_of(d, monthly):
    """把 date / datetime 归到桶标签；datetime 一律先转本地时区再取日期。"""
    if d is None:
        return None
    if hasattr(d, 'date') and not isinstance(d, _date):
        d = timezone.localtime(d).date()
    return '%d-%02d' % (d.year, d.month) if monthly else d.isoformat()


def _empty_buckets(r):
    return [{'label': lb, 'values': {}} for lb in bucket_labels(r)]


def series_from_datetime(r, qs, date_field, group_field=None):
    """在 datetime 字段上做按天/按月计数（走 TruncDate，含 NULL 兜底）。

    group_field 给出时，values 以该字段取值为键（如 action 的 DROP/ALLOW）；
    不给时统一用键 'n'。返回 (buckets, notes)。
    """
    monthly = is_monthly(r)
    buckets = _empty_buckets(r)
    index = {b['label']: b['values'] for b in buckets}
    notes = []

    grouped = qs.annotate(
        _d=TruncDate(date_field, tzinfo=timezone.get_current_timezone()))
    fields = ['_d'] + ([group_field] if group_field else [])
    rows = [(row['_d'], row.get(group_field) if group_field else None, row['cnt'])
            for row in grouped.values(*fields).annotate(cnt=Count('id'))]

    if rows and all(d is None for d, _g, _c in rows):
        # TruncDate 有数据却全返回 NULL —— 基本只有时区表没导入这一种解释。
        notes.append('数据库时区表(mysql.time_zone_*)疑似未导入，按日期截断返回空值；'
                     '本序列已改用逐行统计，数值仍可靠，但请让 DBA 补导入时区表。')
        pick = [date_field] + ([group_field] if group_field else [])
        rows = [(v[0], (v[1] if group_field else None), 1)
                for v in qs.values_list(*pick)]

    for raw_date, grp, cnt in rows:
        lb = key_of(raw_date, monthly)
        if lb is None or lb not in index:
            continue
        key = str(grp) if group_field else 'n'
        bucket = index[lb]
        bucket[key] = bucket.get(key, 0) + int(cnt)
    return buckets, notes


def series_from_date_field(r, qs, date_field, sums):
    """直接在 DateField 上求和——**完全不经过 TruncDate，因此免疫时区表问题**。

    sums 形如 {'drop': 'drop_count', 'allow': 'allow_count'}（输出名 → 模型列名）。
    现成的最佳场景是 firewall.DailyFirewallStat.date：beat 每天 00:30 已经把
    FirewallEvent 按主机按日聚合过了（firewall/tasks/lifecycle.py:33-59），
    报表只该 SUM 这张小表，绝不该去扫事件大表。
    """
    monthly = is_monthly(r)
    buckets = _empty_buckets(r)
    index = {b['label']: b['values'] for b in buckets}
    ann = {out: Sum(col) for out, col in sums.items()}
    for row in qs.annotate(**ann).values(date_field, *sums.keys()).order_by(date_field):
        lb = key_of(row[date_field], monthly)
        if lb is None or lb not in index:
            continue
        target = index[lb]
        for out in sums:
            target[out] = target.get(out, 0) + int(row[out] or 0)
    return buckets


def top_counts(qs, field, n=None):
    """TOP 榜。写法照抄 firewall/serializers.py:102-111（排空 + order_by('-n')[:N]）。

    返回 [[标签, 次数]]。若 field 是自由文本（如 AvDetection.severity 来自
    Defender 资源码还原，值域不受我们控制），只能这样"呈现观测到的分布"，
    **绝不可拿它当枚举做 filter= 过滤**。
    """
    if n is None:
        from django.conf import settings
        n = getattr(settings, 'REPORT_CONFIG', {}).get('TOP_N', 8)
    q = qs.exclude(**{field + '__isnull': True}).exclude(**{field: ''})
    return [[str(row[field]), row['n']] for row in
            q.values(field).annotate(n=Count('id')).order_by('-n')[:int(n)]]


def counts_by(qs, field):
    """受控枚举字段的完整分布（不排空）：{取值: 数量}。用于 status 一类字段。"""
    return {str(row[field] or ''): row['n'] for row in
            qs.values(field).annotate(n=Count('id'))}


def total(dist, keys=None):
    """分布字典求和；keys 给出时只加这些键。"""
    if keys is None:
        return int(sum(dist.values()))
    return int(sum(dist.get(k, 0) for k in keys))


def item(key, label, value, unit='', hint=''):
    """KPI 单元。

    **value 只允许 int / float / None**，label/hint 只允许我们自己写的模板文案。
    这条纪律不是洁癖：报表是平台唯一把数据搬出机器的通道，而库里那些自由文本
    字段（result / output / stdout / 路径）里混着命令原文与回显，
    resize/services/domain_service.py:56 更是把 `?name=root&pass=Admin123`
    拼进了 URL。只要 KPI 网格的数据结构容不下"一段来自数据库的文本"，
    这类内容就物理上进不了报表和 PDF。
    """
    if isinstance(value, str):
        raise TypeError('KPI value 必须是数字或 None，不能放字符串（防止把库里的'
                        '自由文本带进报表）：key=%s' % key)
    return {'key': key, 'label': label, 'value': value, 'unit': unit, 'hint': hint}


def cfg():
    """报表参数（settings.REPORT_CONFIG，可被系统管理的库内配置覆盖）。

    用 `getattr` 兜空 dict：沙箱、迁移、以及任何没加载到该项的场景都不该因为
    取配置而崩；缺省值由调用点给出。
    """
    from django.conf import settings
    return getattr(settings, 'REPORT_CONFIG', {}) or {}


def block(key, title, items, numbers, series=None, top=None, gaps=None,
          available=True):
    """统一的数据块形状。

    {key,title,items,series,top,gaps,available,numbers}
      - numbers 是**唯一给 score.py / advice.py 读的地方**（单一事实来源），
        改文案、改图表都不会动到评分；
      - numbers 的值同样禁止字符串，理由与 item() 一致；
      - available=False 表示"本期这块没有可判定的数据"，评分据此不加分，
        并把缺口计入数据可信度——绝不出现"因为没数据所以满分"。
    """
    for k, v in numbers.items():
        if isinstance(v, str):
            raise TypeError('numbers 里不能放字符串：block=%s key=%s' % (key, k))
    for it in items:
        if not isinstance(it, dict) or 'value' not in it:
            raise TypeError('items 必须由 agg.item() 构造：block=%s' % key)
    return {'key': key, 'title': title, 'items': items, 'series': series or {},
            'top': top or {}, 'gaps': list(gaps or []), 'available': available,
            'numbers': numbers}


def merge(blocks):
    """把多个 block 合成 {blocks, numbers, gaps}（三个 metrics_*.py 共用一份实现）。

    同名键且取值不同 → 直接抛错。两个块撞了指标名，说明它们在算同一件事，
    必须先分清楚才允许进报表；静默覆盖会让评分读到其中任意一个值，
    而这种 bug 在 PDF 上是完全看不出来的。
    """
    numbers, gaps = {}, []
    for b in blocks:
        for k, v in b['numbers'].items():
            if k in numbers and numbers[k] != v:
                raise KeyError('numbers 键冲突且取值不同：%s（block=%s）'
                               % (k, b['key']))
            numbers[k] = v
        gaps += ['%s：%s' % (b['title'], g) for g in b['gaps']]
    return {'blocks': list(blocks), 'numbers': numbers, 'gaps': gaps}


def run_builders(builders, r):
    """依次跑一组 block 构造函数并合并。"""
    return merge([fn(r) for fn in builders])

