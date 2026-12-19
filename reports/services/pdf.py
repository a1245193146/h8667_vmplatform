"""报表 PDF：从已存档且已过脱敏闸的 payload 直接排版出件。

为什么用 reportlab 而不是"浏览器打印另存 PDF"：交给领导的是一份要归档、要打印、
可能要盖文件的**文件**，不是屏幕截图。浏览器打印出来的东西取决于当时那个人
的缩放比例、是否装了打印机驱动、有没有把表头带到第二页——一份要签字的报表
不该有这种不确定性。网页打印样式另外留着（report.css 的 @media print），
那条路只当快速看一遍用。

三条实现上的硬约束：

1. **入口只认 `redacted is True`**。redact.assert_ready() 在 build_pdf() 的第一句，
   没过闸的 payload 直接抛 ReportLeakError，视图据此拒绝出件。
   这一句看着多余（存档时已经过闸了），但它是防"将来有人写了一条绕过闸的入库路径"
   时还能在最后一道门口被拦下——出件的门只有一扇。
2. **中文字体拿不到就明说**。找不到 TTF 时退回 reportlab 内置的 STSong-Light：
   那是只写字体引用、不嵌字体文件的 CID 字体，阅读者机器上没装中文字体就是方块。
   所以降级不是"悄悄用备用字体"，而是**第一页顶部印一条警告**，
   让出件的人当场知道自己拿到的这份可能乱码。
3. **None 一律印成"不可统计"，绝不印 0**。分母为 0 与真的 0 件在纸面上长得一样，
   但对领导的含义相反：前者是"没采到证据"，后者是"确实没出事"。
"""
import io
import logging
import os
import re
from xml.sax.saxutils import escape as _x

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (KeepTogether, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from reports.services import redact

logger = logging.getLogger(__name__)

# Windows 自带的三套中文字体按"能不能嵌"排：雅黑/黑体是 TTF/TTC 轮廓可直接嵌入，
# 宋体也带上做最后一线希望。VMP_RPT_FONT_PATH（settings.REPORT_CONFIG['FONT_PATH']）
# 排在最前，让内网能指定自己认可的字体文件。
FONT_CANDIDATES = ('C:\\Windows\\Fonts\\msyh.ttc', 'C:\\Windows\\Fonts\\simhei.ttf',
                   'C:\\Windows\\Fonts\\simsun.ttc', 'C:\\Windows\\Fonts\\simkai.ttf',
                   '/usr/share/fonts/truetype/arphic/uming.ttc',
                   '/usr/share/fonts/wqy-zenhei/wqy-zenhei.ttc')
CID_FALLBACK = 'STSong-Light'

INK = colors.HexColor('#2f2f2f')
MUTED = colors.HexColor('#6b6b6b')
RULE = colors.HexColor('#d8cfc0')
GOOD = colors.HexColor('#5c7a4e')
BAD = colors.HexColor('#c0504d')
WARN = colors.HexColor('#d8a13c')
HEAD_BG = colors.HexColor('#f2ece1')

# 堆叠柱图的分段色：低饱和，打印成黑白也还能靠明暗分开
SERIES_COLORS = ('#5c7a4e', '#c0504d', '#d8a13c', '#4a6b8a', '#7a5a8a',
                 '#8a8a8a', '#bcae98', '#3f5d52', '#a36433')


class PdfFontError(RuntimeError):
    """连 CID 备用字体都注册不上——这时出不了件，而不是出一份乱码件。"""


_BOLD_RE = re.compile(r'\*\*(.*?)\*\*')


def _try_ttf(path, name):
    try:
        # .ttc 是集（TrueType Collection），必须给 subfontIndex，否则 reportlab 抛错
        if path.lower().endswith('.ttc'):
            pdfmetrics.registerFont(TTFont(name, path, subfontIndex=0))
        else:
            pdfmetrics.registerFont(TTFont(name, path))
        return name
    except Exception as exc:
        logger.debug('PDF 字体 %s 注册失败：%s', path, exc)
        return None


def resolve_font():
    """选中正文字体，返回 (字体名, 警告文本或 '')。

    警告非空时**必须**印在 PDF 第一页：它说的是"这份文件的中文能不能看见"，
    不是排版细节。
    """
    from django.conf import settings
    cfg_path = (getattr(settings, 'REPORT_CONFIG', {}) or {}).get('FONT_PATH') or ''
    tried = []
    for path in ([cfg_path] if cfg_path else []) + list(FONT_CANDIDATES):
        if not path or not os.path.exists(path):
            continue
        name = _try_ttf(path, 'VmpCJK')
        if name:
            return name, ''
        tried.append(path)
    try:
        pdfmetrics.registerFont(UnicodeCIDFont(CID_FALLBACK))
        return CID_FALLBACK, (
            '未能在本机上找到可嵌入的中文字体文件（已试：%s）。'
            '本报告改用内置的 %s 引用显示中文：该字体不随文件嵌入，'
            '打开这份 PDF 的机器若没装中文字体会显示成方块。'
            '处理办法：在服务器放一份 msyh.ttc/simhei.ttf，'
            '或设环境变量 VMP_RPT_FONT_PATH 指向一个中文 TTF 后重新导出。'
            % ('、'.join(tried) or '系统字体目录', CID_FALLBACK))
    except Exception as exc:
        raise PdfFontError('PDF 中文字体注册全部失败：%s' % exc)


def _P(text, style):
    """模板文案 → Paragraph。先 XML 转义，再剥掉 markdown 的 **。

    剥标记是必须的：那些 `**没采到**` 是我们写在 Python 文案里的强调记号，
    PDF 不认 markdown，留着就是在给领导的纸上印两颗星号。
    注意只去掉记号、留下里面的字（`sub(r'\\1')`）——写成 `sub('')` 会把
    "数据采集有断点""没采到"这些最该被看见的句子整句吞掉，而 PDF 照样出件、
    谁也不会发现少了一句话。这条是被回归抓到的。
    """
    return Paragraph(_BOLD_RE.sub(r'\1', _x(str(text))), style)


class _Styles(object):
    def __init__(self, font):
        self.body = ParagraphStyle('body', fontName=font, fontSize=8.6,
                                   leading=12.4, textColor=INK)
        self.small = ParagraphStyle('small', parent=self.body, fontSize=7.6, leading=10.6,
                                    textColor=MUTED)
        self.h1 = ParagraphStyle('h1', fontName=font, fontSize=17, leading=22,
                                 textColor=INK, spaceAfter=4)
        self.h2 = ParagraphStyle('h2', fontName=font, fontSize=11.5, leading=15,
                                 textColor=INK, spaceBefore=8, spaceAfter=3)
        self.cell = ParagraphStyle('cell', fontName=font, fontSize=8.2, leading=11)
        self.cellnum = ParagraphStyle('cellnum', parent=self.cell, alignment=2)
        self.warn = ParagraphStyle('warn', fontName=font, fontSize=8.6, leading=12.4,
                                   textColor=BAD)


def _table(data, widths, style_extra=()):
    t = Table(data, colWidths=widths, repeatRows=1)
    # 不写 FONTNAME：每个格子都是 Paragraph，字体已经带在自己的样式上；
    # 那一条样式只对手写的裸字符串生效，留着只会让人以为改它能换字体。
    t.setStyle(TableStyle([
        ('GRID', (0, 0), (-1, -1), 0.4, RULE),
        ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ('BACKGROUND', (0, 0), (-1, 0), HEAD_BG),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
        ('LEFTPADDING', (0, 0), (-1, -1), 4),
        ('RIGHTPADDING', (0, 0), (-1, -1), 4),
    ] + list(style_extra)))
    return t


def _num(value, unit='', na='不可统计'):
    """数字 → 纸面文本。None 显式写"不可统计"，绝不显示 0。"""
    if value is None:
        return na
    if isinstance(value, bool):
        return '是' if value else '否'
    if isinstance(value, float):
        s = '%g' % value
    else:
        s = str(value)
    if not unit:
        return s
    return s + (unit if unit == '%' else ' ' + unit)


def _kpi_table(block, st, widths):
    rows = [[_P('指标', st.cell), _P('本期', st.cellnum), _P('口径说明', st.cell)]]
    bad_rows = []
    for i, it in enumerate(block['items'], start=1):
        val = it.get('value')
        na = val is None
        if na:
            bad_rows.append(i)
        rows.append([_P(it['label'], st.cell),
                     _P(_num(val, it.get('unit', '')), st.cellnum),
                     _P(it.get('hint', ''), st.cell)])
    t = _table(rows, widths, [('TEXTCOLOR', (1, i), (1, i), MUTED) for i in bad_rows])
    return t


def _chart(block, series, st, cap='', width=168 * mm):
    """把 [{'label':..,'values':{k:n}}] 画成堆叠柱图（每个桶的总高=当期总量）。

    堆叠而非并列是没法选的：disk_resize 一天的桶里有 7 个状态，并列柱在
    A4 的一栏宽度里每根只剩 1mm，读者只会看到一片锯齿，看不出任何趋势。
    cap 是系列名：一个块可以带两条系列，图上不写清就变成两张一模一样的图。
    """
    from reportlab.graphics.charts.barcharts import VerticalBarChart
    from reportlab.graphics.shapes import Drawing, String

    buckets = series.get('buckets') or []
    unit = series.get('unit', '')
    labels = series.get('value_labels') or {}
    name = block['title'] + (' · ' + cap if cap else '')
    if not buckets:
        return Paragraph(_x('%s：本期没有可用的趋势数据。' % name), st.small)
    keys = []
    for b in buckets:
        for k in (b.get('values') or {}):
            if k not in keys:
                keys.append(k)
    if not keys:
        # 桶有、但每个桶里的分段全空——reportlab 在这时会 ValueError('max() iterable
        # argument is empty')，出件直接 500。这种序列没有可画的量，说一句话比炸掉好。
        return Paragraph(_x('%s：本期趋势各分段均为空，未绘制。' % name), st.small)
    keys.sort(key=lambda k: (list(labels).index(k) if k in labels else 99, k))
    step = max(1, (len(buckets) + 15) // 16)     # x 轴最多约 16 个标签，其余留空
    n = len(keys)
    height = (64 + 12) * mm
    d = Drawing(width, height)
    bc = VerticalBarChart()
    bc.x, bc.y = 8 * mm, 20 * mm
    bc.width, bc.height = width - 12 * mm, height - 30 * mm
    bc.data = [[float((b['values'].get(k) or 0)) for b in buckets] for k in keys]
    bc.categoryAxis.categoryNames = [
        b['label'] if (i % step == 0) else '' for i, b in enumerate(buckets)]
    bc.categoryAxis.labels.fontName = st.body.fontName
    bc.categoryAxis.labels.fontSize = 6
    bc.categoryAxis.labels.angle = 90
    bc.categoryAxis.labels.dy = -12
    bc.valueAxis.valueMin = 0
    bc.valueAxis.labels.fontName = st.body.fontName
    bc.valueAxis.labels.fontSize = 6
    bc.barSpacing = 0
    bc.groupSpacing = 4
    # 堆叠的开关在 categoryAxis.style 上，不叫 stockStyle（那是 reportlab 的属性名，
    # 猜错的表现是出件时 AttributeError，而不是图画错——所以留这一句给下一个改图的人）
    bc.categoryAxis.style = 'stacked'
    bc.barLabels.nudge = 4
    bc.bars.strokeColor = None
    for i in range(n):
        bc.bars[i].fillColor = colors.HexColor(SERIES_COLORS[i % len(SERIES_COLORS)])
        bc.bars[i].strokeColor = None
    d.add(bc)
    lx, ly = 8 * mm, height - 12 * mm
    for i, k in enumerate(keys):
        col = colors.HexColor(SERIES_COLORS[i % len(SERIES_COLORS)])
        d.add(String(lx, ly, '■', fillColor=col, fontSize=7,
                     fontName=st.body.fontName))
        txt = '%s' % labels.get(k, k)
        d.add(String(lx + 5, ly, txt, fillColor=INK, fontSize=6.6,
                     fontName=st.body.fontName))
        lx += 8 + 6.2 * len(txt)
        if lx > width - 30:
            lx, ly = 8 * mm, ly - 9
    top = String(8 * mm, height - 3 * mm,
                 '%s · 单位：%s · %d 个%s桶' % (name, unit or '计数',
                                                len(buckets),
                                                '月' if len(buckets) <= 14 else '日'),
                 fillColor=MUTED, fontSize=7, fontName=st.body.fontName)
    d.add(top)
    return d


def _top_table(key, rows, st, widths):
    labels = {'threats': '威胁名称', 'severities': '严重级别', 'hosts': '主机',
              'ports': '目的端口', 'src_ips': '来源 IP', 'types': '变更类型',
              'applicants': '登记人', 'tiers': '风险层级', 'kinds': '分析类型',
              'actors': '操作人', 'modules': '来源模块', 'sensitive_ports': '敏感端口'}
    data = [[_P(labels.get(key, key), st.cell), _P('次数', st.cellnum)]]
    for label, cnt in rows:
        data.append([_P(label, st.cell), _P(cnt, st.cellnum)])
    if len(data) == 1:
        data.append([_P('本期没有记录', st.cell), _P('—', st.cellnum)])
    return _table(data, widths)


def _score_section(payload, st, widths):
    sc = payload['score']
    out = [_P('一、风险评分', st.h2)]
    out.append(_P(sc['headline'], st.body))
    out.append(_P('计分基数（已判定权重）%s 分，未判定权重 %s 分，本期扣分 %s 分，评级：%s。'
                  '分数只覆盖已判定的部分——未判定的那些不是"没问题"，是"没采到证据"。'
                  % (sc['judged_max'], sc['unjudged_max'], sc['penalty'], sc['grade']),
                  st.small))
    out.append(Spacer(1, 3 * mm))
    if sc['coverage_pct'] is not None and sc['coverage_pct'] < 60:
        out.append(_P('本期判定覆盖不足 60%%：得分低主要说明**数据采集有断点**，'
                      '不能直接读成"系统很差"。请先看"数据缺口"。', st.warn))
    rows = [[_P('维度', st.cell), _P('可判定权重', st.cellnum), _P('扣分', st.cellnum),
             _P('得分', st.cellnum), _P('说明', st.cell)]]
    for dim in sc['dims']:
        worst = sorted([i for i in dim['items'] if i['judged']],
                       key=lambda i: -i['penalty'])[:1]
        note = worst[0]['basis'] if worst and worst[0]['penalty'] > 0 else '本维度内各项均在阈值内'
        rows.append([_P(dim['label'], st.cell), _P(dim['judged_max'], st.cellnum),
                     _P(dim['penalty'], st.cellnum), _P(dim['score'], st.cellnum),
                     _P(note, st.cell)])
    out.append(_table(rows, widths))
    if sc['unjudged']:
        out.append(Spacer(1, 2 * mm))
        out.append(_P('以下 %d 项本期**无法判定**（不代表没有问题，只代表没采到证据）：'
                      % len(sc['unjudged']), st.small))
        for u in sc['unjudged']:
            out.append(_P('· %s／%s：%s' % (u['dim'], u['label'], u['reason']), st.small))
    return out


def _compare_section(payload, st, widths):
    cp = payload['compare']
    out = [_P('二、与上一期比较', st.h2)]
    if not cp['available']:
        out.append(_P(cp['reason'], st.small))
        return out
    out.append(_P('基准：%s（同区间长度的上一期已定稿报表）' % cp['prev_label'], st.small))
    rows = [[_P('指标', st.cell), _P('本期', st.cellnum), _P('上期', st.cellnum),
             _P('变化', st.cellnum), _P('读数', st.cell)]]
    for x in cp['rows']:
        delta = x['delta']
        if delta is None:
            read = '两期至少有一期无可统计数据，不作比较'
        elif delta == 0:
            read = '持平'
        else:
            better = {'low': x['delta'] < 0, 'high': x['delta'] > 0}.get(x['better'])
            arrow = '↑' if delta > 0 else '↓'
            read = ('%s %s%s' % (arrow, abs(delta), x['unit'] or '')) + (
                '（变好）' if better else '（变差）' if better is False else '（无好坏指向）')
        rows.append([_P(x['label'], st.cell), _P(_num(x['cur'], x['unit']), st.cellnum),
                    _P(_num(x['prev'], x['unit']), st.cellnum),
                    _P('—' if delta is None else '%+.1f' % delta, st.cellnum),
                    _P(read, st.cell)])
    out.append(_table(rows, widths))
    return out


def _advice_section(payload, st, widths):
    ad = payload['advice']
    out = [_P('三、下一步建议', st.h2)]
    out.append(_P('以下每条都由本期具体数字触发（依据见最后一列），'
                  '按严重度排序；不调用大模型，不代替人做处置决定。', st.small))
    if ad['dropped']:
        out.append(_P('本期共触发 %d 条，按上限截断后呈现前 %d 条，'
                      '其余 %d 条为低优先级——**不是"没有更多问题"**。'
                      % (ad['generated'], len(ad['items']), ad['dropped']), st.warn))
    rows = [[_P('优先级', st.cell), _P('事项', st.cell), _P('建议动作', st.cell),
             _P('依据', st.cell)]]
    for a in ad['items']:
        rows.append([_P('%s %s' % (a['sev'], a['id']), st.cell), _P(a['title'], st.cell),
                     _P(a['action'], st.cell), _P(a['basis'], st.cell)])
    out.append(_table(rows, widths))
    return out


def _blocks_section(payload, st, widths):
    out = [_P('四、分模块指标明细', st.h2)]
    out.append(_P('每张表下面的"口径"就是这张表能不能全信的理由；'
                  '标注"无可判定数据"的模块不是 0 件，是**没采到**。', st.small))
    total = sum(widths)
    pair = [total * 0.72, total * 0.28]        # TOP 榜只有两列：名称给足宽度，计数收窄
    for b in payload['blocks']:
        head = b['title'] + ('' if b['available'] else '　【本期无可判定数据】')
        out.append(KeepTogether([Spacer(1, 3 * mm), _P(head, st.h2),
                                 _kpi_table(b, st, widths)]))
        for key, series in (b['series'] or {}).items():
            out.append(Spacer(1, 2 * mm))
            out.append(_chart(b, series, st, key))
        for key, rows in (b['top'] or {}).items():
            out.append(Spacer(1, 2 * mm))
            out.append(_P('%s · %s TOP（取前 %d）' % (b['title'], key, len(rows)), st.small))
            out.append(_top_table(key, rows, st, pair))
        for g in b['gaps']:
            out.append(_P('口径：%s' % g, st.small))
    return out


def _gaps_section(payload, st):
    # 只留标题和缺口条目：这一节讲的是什么，标题已经说完了，
    # 成段的"为什么要看这一节"属于讲道理，页面与 PDF 都不摆。
    out = [_P('五、数据缺口与可信度说明', st.h2)]
    if not payload['gaps']:
        out.append(_P('本期未记录到数据缺口。', st.body))
    for g in payload['gaps']:
        out.append(_P('· %s' % g, st.body))
    return out


def _closing(payload, st):
    rd = payload.get('redaction') or {}
    masked = rd.get('masked') or {}
    cfg = payload.get('config') or {}
    lines = [_P('六、出件与脱敏说明', st.h2),
             _P('本报告内容在出件前经过三层闸：数据结构只收数字与自有模板文案 → '
                '全部字符串按凭据/令牌/绝对路径模式打码 → 与配置里登记的凭据明文逐值比对，'
                '并对管理员设定的禁区字面量硬拦。未通过则拒绝出件，而不是"打个码继续出"。', st.body),
             _P('本次检查字符串 %s 处，打码 %d 处%s，标签超长截断 %s 处，'
                '比对已知凭据 %s 项，禁区词 %s 项。'
                % (rd.get('checked_strings', 0), rd.get('masked_total', 0),
                   ('（%s）' % '、'.join('%s×%d' % (k, v) for k, v in masked.items())
                    if masked else ''),
                   rd.get('labels_truncated', 0),
                   rd.get('known_secrets_compared', 0), rd.get('ban_words', 0)), st.body),
             _P('统计区间：%s；生成时间：%s；生成人：%s；数据指纹：%s。'
                % (payload['period']['label'], payload['generated_at'],
                   payload['generated_by'] or '—', (payload['snapshot']['fingerprint'] or '')[:12]),
                st.small),
             _P('本报告只呈现聚合结果与自有文案，不含口令、密钥、连接串与绝对路径。'
                '本次出件的明细口径：主机 IP %s、登记人姓名 %s（TOP 榜与"操作人"类榜单是否出现个体标识）。'
                '如需更严格口径（不呈现 IP 明细），在系统管理把 report.ALLOW_DETAIL_IPS 置为否后重新生成。'
                % ('呈现' if cfg.get('allow_detail_ips') else '不呈现',
                   '呈现' if cfg.get('allow_applicant_names') else '不呈现'), st.small)]
    return lines


def _page_footer(canvas, doc, payload, warn, font):
    """页脚：区间 + 页码 + （降级时）一行红字。

    字体名必须从外面传进来：SimpleDocTemplate 没有 fontName 属性，
    想当然地读 doc.fontName 会在**第一页渲染时**抛 AttributeError，
    而这时的表现是"点了导出 PDF 报 500"，排查起来完全看不出是页脚。
    """
    canvas.saveState()
    canvas.setFont(font, 7)
    canvas.setFillColor(MUTED)
    w, h = A4
    canvas.drawString(16 * mm, 9 * mm, '信息系统运维平台 · 运行报表 %s'
                      % payload['period']['label'])
    canvas.drawRightString(w - 16 * mm, 9 * mm, '第 %d 页' % doc.page)
    if warn:
        canvas.setFont(font, 6.5)
        canvas.setFillColor(BAD)
        canvas.drawString(16 * mm, 4.5 * mm, '（字体降级：中文可能显示为方块，见首页说明）')
    canvas.restoreState()


def build_pdf(snapshot):
    """ReportSnapshot → PDF 字节。未过闸的存档在这里就被拒绝。

    载荷走 report.payload_of() 而不是直接读 snapshot.data：出件页要印的
    风险等级中文、数据指纹、耗时都在运行时补上去的那几个字段里，
    直接读库里的 JSON 会让这些槽位 KeyError——而它们正是"这份文件凭什么可信"的落款。
    """
    from reports.services import report
    payload = report.payload_of(snapshot)
    redact.assert_ready(payload)
    font, warn = resolve_font()
    st = _Styles(font)
    buf = io.BytesIO()
    w, h = A4
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=16 * mm, rightMargin=16 * mm,
                            topMargin=16 * mm, bottomMargin=16 * mm,
                            title='运行报表 %s' % snapshot.period_label,
                            author='信息系统运维平台',
                            subject='系统运行与风险评估报告')
    body_w = w - 32 * mm
    widths = [body_w * 0.30, body_w * 0.12, body_w * 0.10, body_w * 0.10, body_w * 0.38]
    story = []
    story.append(_P('信息系统运维平台 · 运行报表', st.h1))
    story.append(_P('统计区间 %s（%d 天，趋势粒度：%s）'
                    % (payload['period']['label'], payload['period']['days'],
                       payload['period']['granularity']), st.body))
    story.append(_P('生成 %s · 生成人 %s · 风险等级 %s'
                    % (payload['generated_at'], payload['generated_by'] or '—',
                       payload['snapshot']['risk_level_label'] or '未评级'), st.small))
    if payload['snapshot'].get('status') != 'success':
        story.append(_P('注意：这份存档的状态是「%s」，正常情况下不应出件。'
                        % payload['snapshot']['status_label'], st.warn))
    for t in payload.get('duplicate_of') or []:
        story.append(_P('提示：本报告与 #%s（%s）的数据指纹完全一致，'
                        '属于同一区间的重复出件，归档时以更早的那份为准。'
                        % (t['id'], t['period']), st.small))
    if warn:
        story.append(Spacer(1, 2 * mm))
        story.append(_P('字体提示：' + warn, st.warn))
    story.append(Spacer(1, 3 * mm))
    story.append(_P('结论', st.h2))
    story.append(_P(payload['headline'], st.body))
    story.append(Spacer(1, 4 * mm))
    story += _score_section(payload, st, widths)
    story.append(PageBreak())
    story += _compare_section(payload, st, widths)
    story += _advice_section(payload, st, widths)
    story.append(PageBreak())
    story += _blocks_section(payload, st, widths)
    story.append(PageBreak())
    story += _gaps_section(payload, st)
    story += _closing(payload, st)

    def on_page(canvas, doc_):
        _page_footer(canvas, doc_, payload, warn, font)

    doc.build(story, onFirstPage=on_page, onLaterPages=on_page)
    data = buf.getvalue()
    buf.close()
    logger.info('报表 #%s PDF 出件：%d 字节，字体 %s，降级=%s',
                snapshot.pk, len(data), font, bool(warn))
    return data, {'font': font, 'font_warning': warn}
