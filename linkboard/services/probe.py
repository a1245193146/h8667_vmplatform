"""批量 TCP 探活：一条脚本在控制机上跑完一整轮，落一行 ProbeRun + 逐目标 ProbeResult。

为什么让控制机跑脚本、而不是平台自己 socket 连（可行性已确认，这里记的是取舍）：
  1. 平台进程在 Windows 上，网络位置与企业终端不同；"平台连得通"不等于"业务机能连上"，
     反之"平台连不通"也可能是平台自己的路由问题。控制机是这些采集与下发的**实际执行点**，
     从它那里得到的连通性结论才对排障有意义。
  2. 一轮 256 个目标若在平台侧逐个 connect，即便用线程池也要占住 web/worker 的 socket 与
     GIL；一条 `bash + /dev/tcp` 脚本把并发交给控制机，平台只发一条命令、读一段输出。
  3. 顺带把"平台往控制机发过什么"这条审计走完：共用 opsanalysis.services.sync.ssh_exec，
     它每次调用都写 sysmanage.ExecLog，不新开第二条 SSH 通道（新通道＝审计盲区）。

三态（up/down/unknown）是本模块的核心设计，unknown 有五种来源，每种都可解释：
  round_failed    控制机 SSH 本身不通 / 脚本非 0 退出 —— 这一轮一个结论都没有
  no_probe_tool   控制机既没有 timeout+/dev/tcp 也没有 nc —— 无法发起探测
  no_output       脚本没为这个目标回行（被 kill、行丢失）
  truncated       输出里缺 DONE 哨兵 —— 读超时把stdout 截断了，已收到的行仍可用
  not_probed_over_cap  目标数超出每轮上限，本轮压根没探它
**任何一态都不许被折叠成"在线"或"离线"**，页面上 unknown 是灰、不是绿。
"""
import logging
import time
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from linkboard.models import ProbeResult, ProbeRun
from linkboard.services import targets

logger = logging.getLogger(__name__)

DONE = 'DONE'
REASON_LEN = 24          # ProbeResult.reason 的字段长度，reason 值必须短于此

# 探测脚本：MODE 自检 → 分批并发探测 → DONE。
# 用带引号的 heredoc（<<'TGT'）传目标清单：那样 shell 不会对内容做任何变量展开，
# 目标名里真出现 $ 或反引号也只是字符串，不会被执行。
#
# MODE 自检只问"这台机器有没有探测能力"，绝不问"有没有东西在监听"：
# 早期版本去连 127.0.0.1:22，于是控制机若把 sshd 绑在业务口而非 loopback、
# 或改用非 22 端口，自检就失败 → MODE=none → 整块看板齐刷刷显示"没有探测工具"，
# 一个和存活率毫无关系的实现问题被放大成全板未知。
# 现在改连 127.0.0.1:1（本机不会有人监听）：机制可用时内核回 Connection refused，
# bash 编译掉 /dev/tcp 时报的是 No such file or directory。
# 两种情况退出码都是非 0，所以判据只能取错误文本，不能取 rc。
SCRIPT = r'''
set +e
T=%(timeout)d
B=%(batch)d
MODE=none
if command -v timeout >/dev/null 2>&1; then
  SC=$(timeout -s KILL "$T" bash -c "exec 3<>/dev/tcp/127.0.0.1/1" 2>&1)
  if [ -z "$SC" ] || printf %%s "$SC" | grep -qi "connect:"; then
    MODE=devtcp
  fi
fi
if [ "$MODE" = none ] && command -v nc >/dev/null 2>&1; then
  MODE=nc
fi
echo "MODE|$MODE"
probe_one() {
  if [ "$MODE" = devtcp ]; then
    timeout -s KILL "$T" bash -c "exec 3<>/dev/tcp/$2/$3" >/dev/null 2>&1
  elif [ "$MODE" = nc ]; then
    nc -z -w "$T" "$2" "$3" >/dev/null 2>&1
  else
    echo "$1|unknown|no_probe_tool"
    return
  fi
  if [ $? -eq 0 ]; then echo "$1|up"; else echo "$1|down"; fi
}
i=0
while IFS='|' read -r K IP P; do
  [ -n "$K" ] || continue
  probe_one "$K" "$IP" "$P" &
  i=$((i+1))
  if [ $((i %% B)) -eq 0 ]; then wait; fi
done <<'TGT'
%(targets)s
TGT
wait
echo %(done)s
exit 0
'''


def cfg():
    return getattr(settings, 'LINKBOARD_CONFIG', {}) or {}


def build_script(targets, per_timeout=None, batch_size=None):
    """把目标清单拼成一条 shell 脚本（纯函数，不碰库不碰网络，便于离线验）。"""
    c = cfg()
    t = int(per_timeout if per_timeout is not None else c.get('PER_CONNECT_TIMEOUT', 2))
    b = int(batch_size if batch_size is not None else c.get('BATCH_SIZE', 64))
    b = max(1, b)
    lines = '\n'.join('%s|%s|%s' % (x['node_key'], x['ip'], x['port']) for x in targets)
    return SCRIPT % {'timeout': max(1, t), 'batch': b, 'targets': lines, 'done': DONE}


def parse_output(text):
    """解析脚本 stdout → (mode, {node_key: (state, reason)}, done, 坏行数)。

    只认我们约定的行形态，不猜：`key|up` / `key|down` / `key|unknown|原因`。
    DONE 哨兵缺失代表输出被截断，调用方据此把"没回行的目标"判成 truncated 而不是 down。
    """
    results, bad = {}, 0
    mode = ''
    done = False
    for raw in (text or '').splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split('|')
        if parts[0] == 'MODE':
            mode = parts[1] if len(parts) > 1 else ''
            continue
        if parts[0] == DONE and len(parts) == 1:
            done = True
            continue
        if len(parts) < 2 or not parts[0]:
            bad += 1
            continue
        key, state = parts[0], parts[1]
        if state in ('up', 'down'):
            results[key] = (state, '')
        elif state == 'unknown':
            results[key] = ('unknown', (parts[2] if len(parts) > 2 else '')[:REASON_LEN])
        else:
            bad += 1
    return mode, results, done, bad


def interval_min():
    """探活周期（分钟）的唯一归属者：库内覆盖值优先，退回 settings 常量。

    必须只有一个函数在做这件事。看板、beat 闸、新鲜度熔断、报表的 available 判定
    若各自读一处，就会出现"库里改成 15 分钟、熔断阈值仍按 5×3=15 分钟算"这种
    组合——真实节奏 15 分钟意味着每轮刚落地就算过期，看板会常年一片灰，
    而报表同时说"可用率 100%"。两边都改读这里，就不会再各说各话。
    """
    try:
        from sysmanage.services.config import effective
        return max(1, int(effective('SYS_PROBE_INTERVAL_MIN') or 5))
    except Exception as exc:
        logger.debug('读库内探活周期失败，退回 settings：%s', exc)
        return max(1, int(getattr(settings, 'SYS_PROBE_INTERVAL_MIN', 5)))


def stale_limit():
    """整板降级阈值：最近一轮超过 STALE_FACTOR × 探活周期 就算"陈旧"。

    阈值与报表侧（reports/services/metrics_stability.py 的 available 判定）共用同一组
    配置，绝不在两处各写一个倍数——否则页面已经灰了、报表还算它"正常"。
    """
    return timezone.now() - timedelta(
        minutes=interval_min() * int(cfg().get('STALE_FACTOR', 3)))


def _ctrl_state(run_id):
    """本轮控制机自己通不通。它不通时，其它所有结论都是噪声。"""
    first = ProbeResult.objects.filter(run_id=run_id, node_key__startswith='ctrl:').first()
    return first.state if first else 'unknown'


def run_round(initiated_by='system'):
    """跑一轮探活并落库。返回 {run_id, status, up, down, unknown, duration_ms, notes}。

    本函数不会把**探测通道**的异常抛给调用方：调用方是 beat 定时任务，抛出去只会在
    broker 里重试，把一次网络抖动放大成一堆重复留痕。失败的事实要落在
    ProbeRun(status=failed) 上，让页面和报表显式看到"这一轮没探成"。
    唯一的例外是数据库本身写不进去——那一刻没有别的地方可以记录失败，
    让它抛出来反而会被 Celery 的日志抓到。
    """
    c = cfg()
    started = time.monotonic()
    probe_targets, over_cap, notes = targets.build_targets()
    run = ProbeRun.objects.create(run_at=timezone.now(), targets_total=len(probe_targets)
                                  + len(over_cap), initiated_by=initiated_by[:64],
                                  status='running')
    rc = out = err = None
    if probe_targets:
        # "这条命令压根发不出去"也必须表现为"这一轮失败了"，而不是把异常抛给 beat。
        # 会走到这儿的真实情况：paramiko 没装/装坏了、ANSIBLE_CONFIG 被改坏、
        # ssh_exec 自身出了它承诺之外的意外。它们的正确表现只有一种——
        # 本轮全部降级为 unknown/round_failed，并在 ProbeRun 上写明原因。
        try:
            from opsanalysis.services.sync import ssh_exec
            rc, out, err = ssh_exec(
                build_script(probe_targets), timeout=int(c.get('SSH_TIMEOUT', 90)),
                module='linkboard', kind='probe', target='控制机批量探活',
                initiated_by=initiated_by, task_ref='lb-run:%d' % run.id,
                note='一轮 %d 个目标，批量 %d 并发' % (len(probe_targets), c.get('BATCH_SIZE', 64)))
        except Exception as exc:
            rc, out, err = None, '', '%s: %s' % (type(exc).__name__, exc)
            logger.warning('探活命令下发通道不可用：%s', exc)
    mode, results, done, bad = parse_output(out)
    run.probe_source = ('%s/%s' % ((getattr(settings, 'ANSIBLE_CONFIG', {}) or {}).get('HOST', ''),
                                    mode or 'none'))[:64]
    # 本轮能不能算结论，先于"某个目标通不通"来判断：
    # 控制机不通 / 脚本非 0 / 没有探测手段，这三种情况下一个 up 都不该出现。
    dead_round = rc is None or rc != 0
    no_tool = mode == 'none'
    rows = []
    now = timezone.now()
    for t in probe_targets:
        if no_tool:
            state, reason = 'unknown', 'no_probe_tool'
        elif dead_round:
            state, reason = 'unknown', 'round_failed'
        elif t['node_key'] in results:
            state, reason = results[t['node_key']]
        else:
            # 缺行只有两种解释：输出被读超时截断，或那一行在管道里丢了
            state, reason = 'unknown', ('truncated' if not done else 'no_output')
        rows.append(ProbeResult(run=run, node_key=t['node_key'], ip=t['ip'],
                                port=t['port'], label=t['label'][:128],
                                category=t['category'], state=state, reason=reason[:REASON_LEN],
                                checked_at=now))
    for t in over_cap:
        rows.append(ProbeResult(run=run, node_key=t['node_key'], ip=t['ip'], port=t['port'],
                                label=t['label'][:128], category=t['category'],
                                state='unknown', reason='not_probed_over_cap', checked_at=now))
    ProbeResult.objects.bulk_create(rows)

    up = sum(1 for r in rows if r.state == 'up')
    down = sum(1 for r in rows if r.state == 'down')
    unknown = len(rows) - up - down
    duration = int((time.monotonic() - started) * 1000)
    if not probe_targets:
        status, error = 'failed', '本轮没有可探测的目标（配置里取不出合法 IP 或清单为空）'
    elif rc is None:
        # 连退出码都没有＝命令没发出去（到控制机的通道不可用），
        # 报成"退出码 None"会让人以为脚本跑过了。
        status, error = 'failed', '探测命令未能下发：到控制机的执行通道不可用'
    elif rc != 0:
        status, error = 'failed', '探测脚本退出码 %s' % rc
    elif no_tool:
        status, error = 'failed', '控制机既没有 timeout+/dev/tcp 也没有 nc，无法发起 TCP 探测'
    elif not done:
        status, error = 'partial', '输出缺少 DONE 哨兵：SSH 读超时把输出截断了，已收到的行仍可用'
    elif bad:
        status, error = 'partial', '%d 行输出不符合约定形态，已忽略' % bad
    else:
        status, error = 'success', ''
    from sysmanage.services.redact import redact_text
    run.up_count, run.down_count, run.unknown_count = up, down, unknown
    run.duration_ms = duration
    run.status = status
    # stderr 里可能夹着控制机上的路径与账号，进库前按留痕口径打码（long_b64=False：
    # 这里保住可追溯性比一刀切抹平更重要，见 sysmanage/services/redact.py 的说明）
    run.error = redact_text('%s %s' % (error, (err or '')[:400]), long_b64=False)[:2000]
    run.save(update_fields=['up_count', 'down_count', 'unknown_count', 'duration_ms',
                            'status', 'error', 'probe_source'])
    host_synced = _write_back_host_online(rows)
    try:
        from sysmanage.models import ExecLog
        run.exec_log_id = (ExecLog.objects.filter(task_ref='lb-run:%d' % run.id)
                           .order_by('id').values_list('id', flat=True).first())
        if run.exec_log_id:
            run.save(update_fields=['exec_log_id'])
    except Exception:
        logger.warning('探活轮次回填 exec_log_id 失败（忽略）', exc_info=True)
    return {'run_id': run.id, 'status': status, 'up': up, 'down': down, 'unknown': unknown,
            'duration_ms': duration, 'mode': mode, 'ctrl': _ctrl_state(run.id),
            'notes': notes, 'over_cap': len(over_cap),
            'host_online_synced': host_synced}


def _write_back_host_online(rows):
    """把纳管主机的探活结论回写到主机清单（FirewallHost.is_online），返回更新行数。

    防火墙状态采集下线（2026-12）后，主机表没有别的途径更新在线状态；而探活本来
    就在每轮里对每台纳管主机连一次 WinRM(5985)/SSH(22)——"这个口通不通"正是
    "平台还管不管得着它"，原先写在线状态的采集走的也是这两个口。

    只有 up / down 两种结论会回写：unknown 不动旧值。"不知道"既不能把一台在线的
    机器涂成离线，也不能把离线的洗成在线——与看板上"未知不显示成绿"是同一条纪律。
    回写失败只告警，不影响本轮探活结果落库。
    """
    verdict = {}
    for r in rows:
        if r.category == 'host' and r.state in ('up', 'down'):
            verdict[r.ip] = r.state == 'up'
    if not verdict:
        return 0
    try:
        from firewall.models import FirewallHost
        now = timezone.now()
        done = 0
        for online in (True, False):
            ips = [ip for ip, up in verdict.items() if up == online]
            if ips:
                done += FirewallHost.objects.filter(ip__in=ips, enabled=True).update(
                    is_online=online, updated_at=now)
        return done
    except Exception:
        logger.warning('探活结论回写主机在线状态失败（忽略）', exc_info=True)
        return 0
