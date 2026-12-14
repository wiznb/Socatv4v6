#!/bin/sh
# socat 端口转发。用 sh socat-forward-v2.sh 添加一条规则。
# preview 预览原版和第一版优化规则迁移，migrate 写入，rollback 恢复上一次 rc.local。
# 运行时复制到 /usr/local/sbin/socat-rc，配置只在 /etc/rc.local。
# 需要 Linux /proc、Python 3.6+ 和 socat。不要用 curl | sh。
# /etc/rc.local 中示例（只改 start 后的三个字段即可）：
# /usr/local/sbin/socat-rc start 24004 node.example.com 24004 || echo "socat 启动失败" >&2  # 备注：东京。
# DDNS 每 60 秒查询。只清理连续两次未解析到的旧 UDP 出站会话。
# 修改 rc.local 后下次开机生效，不要重复运行整个 rc.local。
# 自启支持 systemd 和 OpenRC。脚本不会关闭防火墙、SELinux 或重启服务器。
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
case ${1:-add} in
  -h|--help|help)
    echo "sh $0 [add | preview [文件] | migrate | rollback | show 本地端口 目标 远程端口]"
    echo "add 交互添加并立即启动。migrate 和 rollback 修改下次启动配置。"
    exit 0 ;;
  show|preview) ;;
  add|migrate|rollback|start|watch)
    [ "$(id -u)" = 0 ] || { echo '请用 root 运行。' >&2; exit 1; } ;;
  *) echo "未知命令，请查看 sh $0 --help" >&2; exit 1 ;;
esac
case ${1:-add} in
  add|migrate)
    if ! command -v socat >/dev/null || ! command -v python3 >/dev/null; then
      if command -v apk >/dev/null; then apk add --no-cache socat python3
      elif command -v apt-get >/dev/null; then
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y socat python3
      elif command -v dnf >/dev/null; then dnf install -y socat python3
      elif command -v yum >/dev/null; then yum install -y socat python3
      elif command -v zypper >/dev/null; then zypper --non-interactive install socat python3
      else echo '请先安装 socat 和 Python 3.6+。' >&2; exit 1; fi
    fi
    command -v socat >/dev/null || { echo '找不到 socat，请检查软件源。' >&2; exit 1; } ;;
esac
command -v python3 >/dev/null || { echo '需要 Python 3.6+。' >&2; exit 1; }
umask 077
# fd 3 为交互输入。Python 程序由此文件内嵌提供。
exec python3 -I - "$0" "$@" 3<&0 <<'PY'
# socat-rc-v1
import os, sys, fcntl, re, shlex, ipaddress, socket, struct, signal
import shutil, subprocess as sp, tempfile, time, difflib
from pathlib import Path as P

if sys.version_info < (3,6):
    sys.exit('请安装 Python 3.6+')
if hasattr(sys.stdout,'reconfigure'):
    sys.stdout.reconfigure(encoding='utf-8')
    sys.stderr.reconfigure(encoding='utf-8')
else:
    import io
    sys.stdout = io.TextIOWrapper(sys.stdout.detach(),encoding='utf-8',line_buffering=True)
    sys.stderr = io.TextIOWrapper(sys.stderr.detach(),encoding='utf-8',line_buffering=True)
HERE = P(sys.argv[1]).resolve()
RUN = P('/usr/local/sbin/socat-rc')
RC = P('/etc/rc.local')
ALT = P('/etc/rc.d/rc.local')
LOG = P('/root/socat.log')
STATE = P('/root/.socat-rc')
BACKUP, LAST = STATE/'rc.local.bak', STATE/'rc.local.last'
INTERVAL = 60       # DDNS 检查间隔，连续两次缺失才清理旧 UDP 会话
UDP_IDLE = 120      # UDP 空闲超时，按需改为 600
TCP_LIMIT = 512
UDP_LIMIT = 256     # 每个 UDP 监听器
MARK = b'# socat-rc-v1'

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def rule(local, host, remote):
    for x in (local, remote):
        require(re.fullmatch('[1-9][0-9]{0,4}', x) and int(x) <= 65535, '端口应为 1–65535 的十进制整数')
    if host.startswith('[') and host.endswith(']'):
        host = host[1:-1]
    require(host and '%' not in host, '请使用不含接口名的 IP 或域名')
    if re.fullmatch(r'[0-9.]+',host):
        require(all(x=='0' or not x.startswith('0') for x in host.split('.')), 'IPv4 请勿使用前导零')
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        host = host.encode('idna').decode('ascii').lower()
        labels = host[:-1].split('.') if host.endswith('.') else host.split('.')
        require(len(host.rstrip('.')) <= 253 and not re.fullmatch(r'[0-9.]+',host) and
                all(re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', s) for s in labels),
                '地址无效，请输入 IPv4、IPv6 或域名，不要带协议、路径或端口')
        return local, host, remote, ''
    return local, str(ip), remote, str(ip.version)

def entry(r, note):
    # 备注始终在注释中，末尾的句点避免反斜线续行。
    require(len(note)<=160 and (not note or note.isprintable()), '备注最多 160 个可打印字符')
    return '{} start {} {} {} || echo "socat 启动失败" >&2  # 备注：{}。\n'.format(
        RUN, *r[:3], note or '未填写')

def commands(r):
    p, h, q, family = r
    dst = family + ':' + ('['+h+']' if family=='6' else h) + ':' + q
    v6 = socket.has_ipv6 and P('/proc/net/if_inet6').exists() and bool(P('/proc/net/if_inet6').read_text().strip())
    require(v6 or family != '6', '本机未启用 IPv6，不能转发到 IPv6 地址')
    t = ('TCP6-LISTEN:'+p+',bind=[::],ipv6only=0' if v6 else 'TCP4-LISTEN:'+p)
    t += ',reuseaddr,fork,nodelay,keepalive,backlog=512,max-children='+str(TCP_LIMIT)
    result = [['socat','-b','32768',t,'TCP'+dst+',nodelay,keepalive,connect-timeout=5']]
    listeners = ['UDP4-LISTEN:'+p]
    if v6:
        listeners.append('UDP6-LISTEN:'+p+',bind=[::],ipv6only=1')
    for u in listeners:
        result.append(['socat','-T',str(UDP_IDLE),'-b','65535',
                       u+',reuseaddr,fork,max-children='+str(UDP_LIMIT),'UDP'+dst])
    return result

def sockets(proto):
    # Linux /proc/net 的地址按本机字节序的 32 位字排列。
    for suffix in ('','6'):
        path = P('/proc/net/'+proto+suffix)
        if not path.exists():
            continue
        for line in path.read_text().splitlines()[1:]:
            c = line.split()
            yield int(c[1].split(':')[1],16), c[2], c[3], c[9]

def proc(pid):
    try:
        info = P('/proc',str(pid),'stat').read_text().rsplit(')',1)[1].split()
        return int(info[1]), info[19]  # 父进程、进程启动时刻
    except (OSError, IndexError, ValueError):
        return None, None

def inodes(pid):
    try:
        for f in P('/proc',str(pid),'fd').iterdir():
            try:
                link = os.readlink(str(f))
                if link.startswith('socket:['):
                    yield link[8:-1]
            except OSError:
                pass
    except OSError:
        pass

def children(parent):
    try:
        return [int(n) for n in P('/proc',str(parent),'task',str(parent),'children').read_text().split()]
    except OSError:
        return [int(x.name) for x in P('/proc').iterdir() if x.name.isdigit() and proc(x.name)[0]==parent]

def stale(r, parents, current):
    # 仅检查本规则 UDP 子进程的出站 socket。忽略监听端以及客户端源端口碰巧等于目标端口的情况。
    p, _, q, _ = r
    bad = {}
    for local, peer, _, inode in sockets('udp'):
        raw, port = peer.split(':')
        if local==int(p) or int(port,16)!=int(q):
            continue
        addr = ipaddress.ip_address(b''.join(struct.pack('=I',int(raw[i:i+8],16)) for i in range(0,len(raw),8)))
        if addr not in current and getattr(addr, 'ipv4_mapped',None) not in current:
            bad[inode] = addr
    result = set()
    if bad:
        for parent, birth in parents:
            if proc(parent)[1]!=birth:
                continue
            for pid in children(parent):
                pp, stamp = proc(pid)
                if pp==parent:
                    for inode in inodes(pid):
                        if inode in bad:
                            result.add((pid,pp,stamp,inode,bad[inode]))
    return result

def watch(r, tokens):
    parents = [(int(t.split(':')[0]),t.split(':')[1]) for t in tokens]
    previous = set()
    while True:
        parents = [(pid,b) for pid,b in parents if proc(pid)[1]==b]
        if not parents:
            return
        try:
            current = {ipaddress.ip_address(ai[4][0]) for ai in
                       socket.getaddrinfo(r[1],int(r[2]),socket.AF_UNSPEC,socket.SOCK_DGRAM)}
            now = stale(r,parents,current) if current else set()
            for pid,pp,stamp,inode,old in previous & now:
                if inode in inodes(pid) and proc(pid)==(pp,stamp):
                    try:
                        os.kill(pid,signal.SIGTERM)
                        print(time.strftime('%F %T'),r[0], 'DDNS 清理旧 UDP 会话',old,pid,flush=True)
                    except ProcessLookupError:
                        pass
            previous = now
        except (OSError,ValueError):
            previous = set()  # 解析失败保留会话
        time.sleep(INTERVAL)

def stop(jobs):
    for job in reversed(jobs):
        if job.poll() is None:
            try:
                os.killpg(job.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass

def start(r):
    cmds = commands(r)
    for proto, state in [('tcp','0A'),('udp','07')]:
        require(not any(a==int(r[0]) and s==state for a,_,s,_ in sockets(proto)),
                r[0]+' 已被 '+proto.upper()+' 占用，未覆盖')
    jobs = []
    try:
        with LOG.open('ab') as log:
            def launch(cmd):
                jobs.append(sp.Popen(cmd,start_new_session=True,stdin=sp.DEVNULL,stdout=log,stderr=log))
            for cmd in cmds:
                launch(cmd)
            if not r[3]:
                tokens = [str(j.pid)+':'+str(proc(j.pid)[1]) for j in jobs[1:]]
                launch([str(RUN),'watch']+list(r[:3])+tokens)
            time.sleep(0.45)
            require(all(j.poll() is None for j in jobs),'启动失败，请检查 '+str(LOG))
            for cmd,j in zip(cmds,jobs):
                state = '0A' if cmd[-2].startswith('TCP') else '07'
                listen = {ino for a,_,s,ino in sockets(cmd[-2][:3].lower()) if a==int(r[0]) and s==state}
                require(listen.intersection(inodes(j.pid)), '未检测到监听，请检查 '+str(LOG))
        return jobs
    except BaseException:
        stop(jobs)
        raise

def write(path, data, mode):
    # 临时文件与目标同目录，成功后才替换。
    with tempfile.NamedTemporaryFile(dir=str(path.parent),delete=False) as f:
        tmp = P(f.name)
        try:
            f.write(data)
            f.flush()
            os.fchmod(f.fileno(),mode)
            os.fsync(f.fileno())
            os.replace(str(tmp),str(path))
        finally:
            if tmp.exists():
                tmp.unlink()
    if shutil.which('restorecon') and str(path).startswith(('/etc/','/usr/')):
        sp.call(['restorecon',str(path)])

def boot():
    if P('/run/systemd/system').is_dir() and shutil.which('systemctl'):
        unit = 'rc-local.service'
        def get(key):
            res = sp.run(['systemctl','show',unit,'-p',key],stdout=sp.PIPE,universal_newlines=True)
            require(res.stdout.startswith(key+'='), '无法读取 rc-local.service 状态')
            return res.stdout.strip().split('=',1)[1]
        state = get('LoadState')
        if state=='not-found':
            target = P('/etc/systemd/system')/unit
            require(not target.exists() and not target.is_symlink(), '请检查现有 rc-local.service')
            write(target,b"""[Unit]
Description=Run /etc/rc.local
After=network.target
ConditionFileIsExecutable=/etc/rc.local
[Service]
Type=forking
GuessMainPID=no
ExecStart=/etc/rc.local start
TimeoutSec=0
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
""",0o644)
        else:
            execstart = get('ExecStart')
            require(state=='loaded' and any(str(p) in execstart and p.resolve()==RC.resolve() for p in (RC,ALT)), 'rc-local.service 被屏蔽或启动路径不匹配，请检查')
        sp.check_call(['systemctl','daemon-reload'])
        sp.check_call(['systemctl','add-wants','multi-user.target',unit])
    elif shutil.which('rc-update') and P('/etc/init.d/local').exists():
        d = P('/etc/local.d')
        d.mkdir(exist_ok=True)
        hook = d/'socat-rc.start'
        data = b'#!/bin/sh\nexec /etc/rc.local start\n'
        others = [p for p in d.glob('*.start') if p!=hook and os.access(str(p),os.X_OK)
                  and b'/etc/rc.local' in p.read_bytes()]
        if not others:
            require(not hook.is_symlink() and (not hook.exists() or hook.read_bytes()==data),'OpenRC 启动文件存在冲突')
            write(hook,data,0o755)
        sp.check_call(['rc-update','add','local','default'])
    else:
        raise ValueError('未检测到 systemd 或 OpenRC，未配置自启')

def migrate(src):
    # 只接受两种已知的三行模板。已存在的单行规则（含备注）逐字保留。
    lines = src.splitlines(True)
    result, seen = [], set()
    i = 0
    while i<len(lines):
        line = lines[i].strip()
        m = re.fullmatch(r'nohup socat TCP6-LISTEN:(\d+),bind=\[::\],reuseaddr,fork TCP:(\S+):(\d+) >> /root/socat\.log 2>&1 &',line)
        opt = re.fullmatch(r"nohup socat 'TCP6-LISTEN:(\d+),bind=\[::\],ipv6only=0,reuseaddr,fork,nodelay,keepalive' 'TCP([46]?):([^'\s,]+):(\d+),nodelay,keepalive' >> /root/socat\.log 2>&1 &",line)
        if not m and not opt:
            require(not re.match(r'nohup\s+socat\b',line),'第 {} 行与已知三行模板不匹配，为避免误改已停止'.format(i+1))
            result.append(lines[i])
            i += 1
            continue
        if opt:
            p,family,h,q = opt.groups()
            require(rule(p,h,q)[3]==family, '目标与地址族不匹配 '+p)
            prefix = "nohup socat -T 600 -b 65535 '"
            tail = ",reuseaddr,fork' 'UDP"+family+":"+h+":"+q+"' >> /root/socat.log 2>&1 &"
            expected = [prefix+'UDP4-LISTEN:'+p+tail,
                        prefix+'UDP6-LISTEN:'+p+',bind=[::],ipv6only=1'+tail]
        else:
            p,h,q = m.groups()
            tail = ':'+q+' >> /root/socat.log 2>&1 &'
            expected = ['nohup socat -T 600 UDP4-LISTEN:'+p+',reuseaddr,fork UDP4:'+h+tail,
                        'nohup socat -T 600 UDP6-LISTEN:'+p+',bind=[::],reuseaddr,fork UDP6:['+h+']'+tail]
        require([x.strip() for x in lines[i+1:i+3]]==expected, '规则不完整或不匹配 '+p)
        require(p not in seen and not occupied(src,p,True),'重复端口 '+p)
        seen.add(p)
        result.append(entry(rule(p,h,q),'原规则 '+p))
        i += 3
    require(seen, '没有待迁移的三行规则。已有的单行规则无需迁移。')
    return ''.join(result)

def occupied(src,p,managed=False):
    for line in src.splitlines():
        if line.lstrip().startswith('#'):
            continue
        if re.search(re.escape(str(RUN))+r'\s+start\s+'+p+r'\b',line):
            return True
        if not managed and re.search(r'(?:UDP|TCP)[46]?-LISTEN:'+p+r'\b',line,re.I):
            return True
    return False

def add(src, r, note):
    require(not occupied(src,r[0]),'rc.local 已存在端口 '+r[0]+'，请直接编辑，或用 preview 查看旧版规则')
    lines = src.splitlines(True)
    exits = [i for i,l in enumerate(lines) if re.fullmatch(r'exit(?:\s+0)?\s*(?:#.*)?',l.strip())]
    pos = len(lines)
    if exits:
        pos = exits[-1]
        require(len(exits)==1 and all(not l.strip() or l.lstrip().startswith('#') for l in lines[pos+1:]),
                '存在非末尾 exit，请先整理 rc.local')
    return ''.join(lines[:pos]).rstrip('\n')+'\n'+entry(r,note)+''.join(lines[pos:])

def main():
    mode = sys.argv[2] if len(sys.argv)>2 else 'add'
    args = sys.argv[3:]
    if mode in ('show','start','watch'):
        require(len(args)>=4 if mode=='watch' else len(args)==3,'参数错误，请查看 --help')
        r = rule(*args[:3])
        if mode=='show':
            print(entry(r,'示例').rstrip())
            for cmd in commands(r):
                print(' '.join(shlex.quote(x) for x in cmd))
        elif mode=='watch':
            watch(r,args[3:])
        else:
            start(r)
        return
    if mode=='preview':
        require(len(args)<=1,'preview 最多接受一个文件')
        src = (P(args[0]) if args else RC).read_bytes().decode()
        print(''.join(difflib.unified_diff(src.splitlines(True),migrate(src).splitlines(True),'原配置','迁移后',n=0)))
        return
    require(not args,'请运行 --help 查看用法')
    if mode=='add':
        with os.fdopen(3,'r',encoding='utf-8') as inp:
            def ask(prompt):
                print(prompt,end='',flush=True)
                line=inp.readline()
                require(line,'输入已结束，取消操作')
                return line.strip()
            p = ask('请输入本地端口：')
            q = ask('请输入远程端口：')
            h = ask('请输入远程 IPv4、IPv6 或域名：')
            note = ask('请输入备注（可留空）：')
        r = rule(p,h,q)
    STATE.mkdir(mode=0o700,exist_ok=True)
    require(not STATE.is_symlink() and STATE.stat().st_uid==0 and not STATE.stat().st_mode&0o077,'备份目录权限异常')
    lock = (STATE/'lock').open('a')
    fcntl.flock(lock,fcntl.LOCK_EX)
    if (ALT.exists() or P('/etc/redhat-release').exists() and ALT.parent.is_dir()) and not RC.exists() and not RC.is_symlink():
        RC.symlink_to(ALT)
    if ALT.exists() and RC.exists():
        require(RC.samefile(ALT),'有两份独立 rc.local，请先核对自启路径')
    path = RC.resolve()
    require(path in (P('/etc/rc.local'),ALT),'rc.local 指向非常规路径，未修改')
    exists = path.exists()
    if exists:
        st = path.stat()
        require(path.is_file() and st.st_uid==0 and not st.st_mode&0o022,'请检查 rc.local 所有者和写权限')
    old = path.read_bytes() if exists else b''
    permissions = (st.st_mode & 0o777) | 0o700 if exists else 0o700
    if mode=='rollback':
        require(BACKUP.exists() and LAST.exists() and old==LAST.read_bytes(),'无匹配备份或已手动编辑，拒绝覆盖')
        write(path,BACKUP.read_bytes(),permissions)
        print('已恢复上一版 rc.local 内容，下次启动生效。')
        return
    src = old.decode() if old.strip() else '#!/bin/sh\nexit 0\n'
    require(re.match(r'^#!\s*(?:/usr)?/bin/(?:ba|da|a)?sh(?:\s|$)',src),'需要以 #!/bin/sh 或 #!/bin/bash 等开头的 rc.local')
    new = (add(src,r,note) if mode=='add' else migrate(src)).encode()
    sp.run([src.splitlines()[0][2:].strip().split()[0],'-n'],input=new,check=True)
    script = HERE.read_bytes()
    require(MARK in script and not RUN.is_symlink() and (not RUN.exists() or MARK in RUN.read_bytes()),'运行文件路径冲突')
    RUN.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    if not RUN.exists() or RUN.read_bytes()!=script or not os.access(str(RUN),os.X_OK):
        write(RUN,script,0o755)
    jobs = []
    try:
        if mode=='add':
            jobs = start(r)
        require((path.read_bytes() if path.exists() else b'')==old,'rc.local 已发生变化，请重试')
        # 自启配置失败时，保留此前最后一次成功的回滚点。
        pending = STATE/'rc.local.pending'
        write(pending,old or b'#!/bin/sh\nexit 0\n',0o600)
        write(path,new,permissions)
        boot()
        os.replace(str(pending),str(BACKUP))
        write(LAST,new,0o600)
    except BaseException:
        stop(jobs)
        if path.exists() and path.read_bytes()==new:
            if exists:
                write(path,old,st.st_mode & 0o777)
            else:
                path.unlink()
        raise
    print('配置：',RC,'  上一版：',BACKUP)
    if mode=='add':
        print('已启动 TCP 和 UDP 监听：{} → {} 端口 {}，备注：{}'.format(*r[:3],note))
        print('监听所有可用网卡。请按需限制防火墙来源。远端连通性需单独验证。')
    else:
        print('迁移完成。保留运行中的连接，下次启动时使用新配置。')

try:
    main()
except (OSError, ValueError, TypeError, sp.CalledProcessError) as exc:
    sys.exit('socat-rc：'+str(exc))
PY
