# -*- coding: utf-8 -*-
"""
直播哨兵 LiveSentinel v0.1 —— 抖音/B站 游戏直播 后台监测与码率档位顾问
零第三方依赖：仅用 Python 标准库 + 系统自带 ping / nvidia-smi / typeperf / curl / tasklist

功能：
  1. 网络探针：网关 / 抖音 / B站 的时延、抖动(RTT标准差)、丢包
  2. 性能探针：GPU 利用率 / 温度 / 显存 / 功耗，CPU / 内存
  3. 档位状态机：标准6000 → 高峰5000 → 拥塞4000（降级灵敏、升级滞后）
  4. 悬浮面板：实时显示推荐码率与原因，档位变化蜂鸣提醒
  5. 手动上行测速（直播中勿点，会抢占上行带宽）
  6. 日志落盘 sentinel.log

用法：
  python sentinel.py            # 启动悬浮面板
  python sentinel.py --selftest # 无界面跑一轮探针，输出JSON（调试用）
"""
import ctypes
import json
import math
import os
import queue
import re
import socket
import statistics
import subprocess
import sys
import threading
import time
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
LOG_PATH = os.path.join(BASE_DIR, "sentinel.log")
SYS32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
PING = os.path.join(SYS32, "ping.exe")
CURL = os.path.join(SYS32, "curl.exe")
TASKLIST = os.path.join(SYS32, "tasklist.exe")
TYPEPERF = os.path.join(SYS32, "typeperf.exe")
NVIDIA_SMI = os.path.join(SYS32, "nvidia-smi.exe")
CREATE_NO_WINDOW = 0x08000000

DEFAULT_CONFIG = {
    "ping_count": 8,
    "net_interval_sec": 12,
    "sys_interval_sec": 3,
    "targets": {
        "网关": "192.168.1.1",
        "抖音": "live.douyin.com",
        "B站": "live.bilibili.com",
    },
    "tiers": [
        {"name": "标准档", "bitrate": 6000},
        {"name": "高峰档", "bitrate": 5000},
        {"name": "拥塞档", "bitrate": 4000},
    ],
    "downgrade": {"loss_pct": 2.0, "jitter_ms": 15.0, "sustain_cycles": 2},
    "upgrade": {"loss_pct": 1.0, "jitter_ms": 8.0, "sustain_cycles": 10},
    "gpu_temp_warn": 82,
    "peak_hours": {"enabled": True, "start": 20, "end": 23, "max_tier_index": 1},
    "uplink_mbps": None,
    "uplink_ratio": 0.6,
    "protocol_overhead": 1.1,
    "game_processes": ["r5apex", "r5apex_dx12", "cs2", "DeltaForceClient"],
    "companion_processes": ["webcast_mate", "直播伴侣"],
    "upload_test_bytes": 5000000,
    "upload_url": "https://speed.cloudflare.com/__up",
    "active_platform": "抖音",
}


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                user = json.load(f)
            for k, v in user.items():
                if isinstance(v, dict) and isinstance(cfg.get(k), dict):
                    merged = dict(cfg[k]); merged.update(v); cfg[k] = merged
                else:
                    cfg[k] = v
        except Exception as e:
            log(f"config.json 读取失败，使用默认配置: {e}")
    else:
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_CONFIG, f, ensure_ascii=False, indent=2)
    return cfg


def log(msg):
    line = f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}"
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    print(line)


def run(cmd, timeout=30):
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=timeout,
                           creationflags=CREATE_NO_WINDOW)
        return p.stdout.decode("gbk", errors="replace")
    except Exception:
        return ""


# ---------------- 探针 ----------------

def probe_ping(host, count):
    """返回 {avg, jitter, loss_pct, ok}；jitter 为 RTT 标准差"""
    out = run([PING, "-n", str(count), "-w", "1000", host], timeout=count * 2 + 5)
    times = [int(m) for m in re.findall(r"(?:时间|time)[=<]\s*(\d+)\s*ms", out, re.I)]
    if not times:
        return {"avg": None, "jitter": None, "loss_pct": 100.0, "ok": False}
    loss = max(0.0, (count - len(times)) / count * 100.0)
    jitter = statistics.pstdev(times) if len(times) > 1 else 0.0
    return {"avg": sum(times) / len(times), "jitter": jitter,
            "loss_pct": loss, "ok": True}


_IP_CACHE = {}
_IP_CACHE_TS = {}


def resolve_cached(host, ttl=600, want_multi=False):
    """DNS 结果缓存 10 分钟。校园网高负载下 getaddrinfo 偶尔要 700ms+，
    若每次握手都重新解析，解析耗时会被误当成网络抖动（v0.1 已实测踩到）。
    want_multi=True 时返回最多 4 个 IP，用于分摊探测、规避单节点限流。"""
    now = time.time()
    key = host + ("|multi" if want_multi else "")
    if key in _IP_CACHE and now - _IP_CACHE_TS.get(key, 0) < ttl:
        return _IP_CACHE[key]
    ips = []
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
        for i in infos:
            ip = i[4][0]
            if ip not in ips:
                ips.append(ip)
    except socket.gaierror:
        pass
    if not ips:
        return [host] if want_multi else host
    _IP_CACHE[key] = ips[:4] if want_multi else ips[0]
    _IP_CACHE_TS[key] = now
    return _IP_CACHE[key]


def probe_tcp(host, count, port=443):
    """TCP 443 握手探针：与推流同协议。
    抖音/B站服务器会对 ICMP ping 降优先级（实测 ping 丢包37%但TCP全通），
    所以外网目标一律用 TCP 判定，ping 只用于网关。"""
    ips = resolve_cached(host, want_multi=True)
    per_ip = {ip: {"t": [], "fail": 0} for ip in ips}
    # 预热一次（不计入统计）：建连首包与 socket 初始化开销不进样本
    try:
        s = socket.create_connection((ips[0], port), timeout=3)
        s.close()
    except OSError:
        pass
    for i in range(count):
        target = ips[i % len(ips)]   # 多 IP 轮询，规避单节点握手限流造成的假丢包
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((target, port), timeout=2)
            s.close()
            per_ip[target]["t"].append((time.perf_counter() - t0) * 1000)
        except OSError:
            per_ip[target]["fail"] += 1
        time.sleep(0.4)

    # 按 IP 分组评估，取最优节点：平台有多个接入节点，只要有一个通就能推流，
    # 某个节点拒连不应被记成"你的网络丢包"（v0.1 实测踩到，会误降档）
    results = []
    for ip, d in per_ip.items():
        total = len(d["t"]) + d["fail"]
        if total == 0 or not d["t"]:
            continue
        times = d["t"]
        med = statistics.median(times)
        mad = statistics.median([abs(t - med) for t in times])
        jitter = mad * 1.4826
        # 物理合理性闸门：抖动不可能超过中位数的 2 倍，超过说明样本被极端尖峰污染
        # （CDN 限速、SYN 重传），按上限截断，避免单次异常触发误降档
        if jitter > med * 2:
            jitter = med * 0.5
        results.append({"ip": ip, "avg": med, "jitter": jitter,
                        "loss_pct": d["fail"] / total * 100.0, "ok": True})
    if not results:
        return {"avg": None, "jitter": None, "loss_pct": 100.0, "ok": False}
    results.sort(key=lambda r: (r["loss_pct"], r["jitter"]))
    return results[0]


def probe_gpu():
    out = run([NVIDIA_SMI,
               "--query-gpu=name,utilization.gpu,temperature.gpu,memory.used,memory.total,power.draw",
               "--format=csv,noheader,nounits"], timeout=10)
    line = out.strip().splitlines()[0] if out.strip() else ""
    parts = [p.strip() for p in line.split(",")]
    if len(parts) >= 6:
        try:
            return {"name": parts[0], "util": float(parts[1]), "temp": float(parts[2]),
                    "vram_used": float(parts[3]), "vram_total": float(parts[4]),
                    "power": float(parts[5]), "ok": True}
        except ValueError:
            pass
    return {"ok": False}


class MEMORYSTATUSEX(ctypes.Structure):
    _fields_ = [("dwLength", ctypes.c_ulong), ("dwMemoryLoad", ctypes.c_ulong),
                ("ullTotalPhys", ctypes.c_ulonglong), ("ullAvailPhys", ctypes.c_ulonglong),
                ("ullTotalPageFile", ctypes.c_ulonglong), ("ullAvailPageFile", ctypes.c_ulonglong),
                ("ullTotalVirtual", ctypes.c_ulonglong), ("ullAvailVirtual", ctypes.c_ulonglong),
                ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]


def probe_mem():
    m = MEMORYSTATUSEX(); m.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
    ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
    return m.dwMemoryLoad


def probe_cpu():
    out = run([TYPEPERF, r"\Processor Information(_Total)\% Processor Utility", "-sc", "1"],
              timeout=15)
    nums = re.findall(r'"([\d.]+)"\s*$', out, re.M)
    try:
        return min(100.0, float(nums[-1])) if nums else None
    except ValueError:
        return None


def probe_processes(cfg):
    out = run([TASKLIST, "/fo", "csv", "/nh"], timeout=15).lower()
    games = [g for g in cfg["game_processes"] if g.lower() in out]
    companion = any(c.lower() in out for c in cfg["companion_processes"])
    return games, companion


def probe_upload(cfg):
    """手动触发：POST 随机字节测真实上行，返回 Mbps"""
    data = os.urandom(cfg["upload_test_bytes"])
    tmp = os.path.join(BASE_DIR, "_upload_probe.bin")
    with open(tmp, "wb") as f:
        f.write(data)
    try:
        out = run([CURL, "-s", "-o", "NUL", "-X", "POST",
                   "--data-binary", "@" + tmp,
                   "-w", "%{speed_upload}", "--max-time", "30", cfg["upload_url"]],
                  timeout=40)
        bps = float(out.strip() or 0)
        return bps * 8 / 1_000_000
    except ValueError:
        return 0.0
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass


# ---------------- 档位状态机 ----------------

class TierEngine:
    """降级灵敏（连续2个坏周期立即降），升级滞后（连续10个好周期才升）"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.index = 0          # 当前状态档位
        self.bad_streak = 0
        self.good_streak = 0
        self.reason = "初始状态"
        self.last_change_ts = 0.0
        self.cooldown_sec = 90  # 降档冷却：避免一次持续异常连降两级砸到谷底

    def feed(self, net):
        """只看当前直播平台的目标（二选一轮流播，不被另一家探测噪声拖累）；
        网关丢包≥50%时视为本地断网，同样计入"""
        plat = self.cfg.get("active_platform", "抖音")
        wan = []
        v = net.get(plat)
        if v is not None:
            wan.append(v if v.get("ok") else {"avg": None, "jitter": 0.0, "loss_pct": 100.0, "ok": True})
        gw = net.get("网关")
        if gw and gw.get("ok") and gw["loss_pct"] >= 50:
            wan.append(gw)
        if not wan:
            self.reason = "外网探测全部失败，维持当前档"
            return None
        worst_loss = max(v["loss_pct"] for v in wan)
        worst_jitter = max(v["jitter"] for v in wan)
        dg, up = self.cfg["downgrade"], self.cfg["upgrade"]
        changed = None
        cooldown_ok = (time.time() - self.last_change_ts) >= self.cooldown_sec
        if worst_loss >= dg["loss_pct"] or worst_jitter >= dg["jitter_ms"]:
            self.bad_streak += 1; self.good_streak = 0
            if (self.bad_streak >= dg["sustain_cycles"] and cooldown_ok
                    and self.index < len(self.cfg["tiers"]) - 1):
                self.index += 1; self.bad_streak = 0
                self.last_change_ts = time.time()
                self.reason = f"丢包{worst_loss:.0f}% / 抖动{worst_jitter:.0f}ms 超标，降档"
                changed = "down"
        elif worst_loss < up["loss_pct"] and worst_jitter < up["jitter_ms"]:
            self.good_streak += 1; self.bad_streak = 0
            if (self.good_streak >= up["sustain_cycles"] and cooldown_ok
                    and self.index > 0):
                self.index -= 1; self.good_streak = 0
                self.last_change_ts = time.time()
                self.reason = f"连续{up['sustain_cycles']}周期网络良好，升档"
                changed = "up"
        else:
            self.bad_streak = 0; self.good_streak = 0
        return changed

    def recommended(self):
        """叠加高峰时段上限 + 实测上行上限后的最终推荐"""
        idx = self.index
        ph = self.cfg["peak_hours"]
        peak_active = False
        if ph["enabled"] and ph["start"] <= datetime.now().hour < ph["end"]:
            if idx < ph["max_tier_index"]:
                idx = ph["max_tier_index"]; peak_active = True
        base = dict(self.cfg["tiers"][idx])
        reason = self.reason
        if peak_active:
            reason = f"高峰时段({ph['start']}:00-{ph['end']}:00)自动限档"
        # 上行带宽硬约束：码率×协议开销不得超过实测上行的 60%，
        # 否则推流和游戏共用一条上行，必卡。实测过低时直接压到安全值。
        up_mbps = self.cfg.get("uplink_mbps")
        if up_mbps:
            cap = int(up_mbps * 1000 * self.cfg["uplink_ratio"] / self.cfg["protocol_overhead"] // 100 * 100)
            if base["bitrate"] > cap:
                reason = f"实测上行{up_mbps:.1f}M 仅支持约 {cap} kbps（推流别吃满上行）"
                base["bitrate"] = cap
        return base, reason, peak_active


# ---------------- 后台采集线程 ----------------

class Collector(threading.Thread):
    def __init__(self, cfg, events):
        super().__init__(daemon=True)
        self.cfg, self.events = cfg, events
        self.engine = TierEngine(cfg)
        self.net, self.gpu, self.cpu, self.mem = {}, {}, None, None
        self.games, self.companion = [], False
        self.stop_flag = threading.Event()
        self._last_sys = 0.0
        self._last_proc = 0.0

    def run(self):
        while not self.stop_flag.is_set():
            now = time.time()
            if now - self._last_sys >= self.cfg["sys_interval_sec"]:
                self._last_sys = now
                self.gpu = probe_gpu()
                self.cpu = probe_cpu()
                self.mem = probe_mem()
                if self.gpu.get("ok") and self.gpu["temp"] >= self.cfg["gpu_temp_warn"]:
                    self.events.put(("warn", f"GPU {self.gpu['temp']:.0f}°C ≥{self.cfg['gpu_temp_warn']}°C，注意散热（垫高/清灰），可能降频"))
            if now - self._last_proc >= 15:
                self._last_proc = now
                self.games, self.companion = probe_processes(self.cfg)
            # 网络探针：网关用 ping，外网用 TCP 443（防 ICMP 假丢包误降档）
            net = {}
            for name, host in self.cfg["targets"].items():
                if self.stop_flag.is_set():
                    return
                if name == "网关":
                    net[name] = probe_ping(host, self.cfg["ping_count"])
                else:
                    net[name] = probe_tcp(host, self.cfg["ping_count"])
            self.net = net
            changed = self.engine.feed(net)
            tier, reason, peak = self.engine.recommended()
            if changed:
                arrow = "↓ 降档" if changed == "down" else "↑ 升档"
                msg = f"{arrow}：推荐码率 {tier['bitrate']} kbps（{tier['name']}）— {reason}"
                log(msg)
                self.events.put(("tier", msg))
            self.events.put(("update", None))
            # 每60秒落一条快照
            if int(now) % 60 < self.cfg["net_interval_sec"]:
                snap = {"net": net, "gpu": self.gpu, "cpu": self.cpu, "mem": self.mem,
                        "tier": tier["bitrate"]}
                log("快照 " + json.dumps(snap, ensure_ascii=False))
            time.sleep(1)


# ---------------- 悬浮面板 ----------------

def fmt_ping(v):
    if not v or not v.get("ok"):
        return "超时/不可达"
    return f"{v['avg']:.0f}ms  抖{v['jitter']:.1f}  丢{v['loss_pct']:.0f}%"


def build_ui(cfg):
    import tkinter as tk
    import winsound

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    events = queue.Queue()
    collector = Collector(cfg, events)

    BG, FG, DIM, ACCENT = "#16181d", "#e8e8e8", "#8a8f98", "#4dd0a6"
    WARN, BAD = "#e6b455", "#e06c60"

    root = tk.Tk()
    root.title("直播哨兵")
    root.configure(bg=BG)
    root.attributes("-topmost", True)
    root.geometry("330x520+40+40")
    root.minsize(300, 480)

    big = tk.Label(root, text="6000", font=("Consolas", 34, "bold"), bg=BG, fg=ACCENT)
    big.pack(pady=(10, 0))
    sub = tk.Label(root, text="kbps · 标准档 · 初始化探针…", font=("Microsoft YaHei", 10), bg=BG, fg=DIM)
    sub.pack()

    plat_frame = tk.Frame(root, bg=BG)
    plat_frame.pack(pady=(4, 0))
    tk.Label(plat_frame, text="今晚播:", font=("Microsoft YaHei", 9), bg=BG, fg=DIM).pack(side="left")
    plat_var = tk.StringVar(value=cfg.get("active_platform", "抖音"))

    def switch_platform(choice):
        cfg["active_platform"] = choice
        collector.cfg["active_platform"] = choice
        collector.engine.bad_streak = 0
        collector.engine.good_streak = 0
        collector.engine.reason = f"已切换判档平台为 {choice}"
        try:
            with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                json.dump(cfg, f, ensure_ascii=False, indent=2)
        except OSError:
            pass
        add_log(f"判档平台切换为 {choice}，升降档计数已重置")

    plat_menu = tk.OptionMenu(plat_frame, plat_var, "抖音", "B站", command=switch_platform)
    plat_menu.configure(bg="#23262d", fg=FG, relief="flat", highlightthickness=0,
                        font=("Microsoft YaHei", 9), width=4)
    plat_menu["menu"].configure(bg="#23262d", fg=FG)
    plat_menu.pack(side="left", padx=4)

    body = tk.Label(root, text="", font=("Consolas", 10), bg=BG, fg=FG,
                    justify="left", anchor="w")
    body.pack(fill="x", padx=14, pady=(8, 4))

    reason_lbl = tk.Label(root, text="", font=("Microsoft YaHei", 9), bg=BG, fg=WARN,
                          wraplength=300, justify="left", anchor="w")
    reason_lbl.pack(fill="x", padx=14)

    logbox = tk.Text(root, height=7, bg="#101216", fg=DIM, font=("Microsoft YaHei", 9),
                     bd=0, state="disabled", wrap="word")
    logbox.pack(fill="both", expand=True, padx=10, pady=8)

    btns = tk.Frame(root, bg=BG)
    btns.pack(fill="x", padx=10, pady=(0, 10))

    def add_log(msg, color=None):
        logbox.configure(state="normal")
        logbox.insert("end", f"{datetime.now():%H:%M:%S} {msg}\n")
        logbox.see("end")
        logbox.configure(state="disabled")

    def do_upload():
        import tkinter.messagebox as mb
        if not mb.askyesno("测上行", "将上传约5MB数据测真实上行带宽。\n直播进行中请勿测试（会抢占推流带宽导致卡顿）。\n\n确定现在测试？"):
            return
        add_log("上行测速中（约10-30秒）…")

        def worker():
            mbps = probe_upload(cfg)
            if mbps <= 0:
                events.put(("upload", "上行测速失败（网络异常或被限速），未更新上限"))
                return
            cap = int(mbps * 1000 * cfg["uplink_ratio"] / cfg["protocol_overhead"] // 100 * 100)
            cfg["uplink_mbps"] = round(mbps, 1)
            collector.cfg["uplink_mbps"] = cfg["uplink_mbps"]
            try:
                with open(CONFIG_PATH, "w", encoding="utf-8") as f:
                    json.dump(cfg, f, ensure_ascii=False, indent=2)
            except OSError:
                pass
            events.put(("upload", f"实测上行 {mbps:.1f} Mbps → 安全码率上限 {cap} kbps（已写入配置，推荐值同步下调）"))
        threading.Thread(target=worker, daemon=True).start()

    topmost_var = [True]

    def toggle_top():
        topmost_var[0] = not topmost_var[0]
        root.attributes("-topmost", topmost_var[0])
        top_btn.configure(text="取消置顶" if topmost_var[0] else "窗口置顶")

    def quit_app():
        collector.stop_flag.set()
        root.destroy()

    up_btn = tk.Button(btns, text="测上行", command=do_upload, bg="#23262d", fg=FG,
                       relief="flat", padx=8)
    up_btn.pack(side="left")
    top_btn = tk.Button(btns, text="取消置顶", command=toggle_top, bg="#23262d", fg=FG,
                        relief="flat", padx=8)
    top_btn.pack(side="left", padx=6)
    tk.Button(btns, text="退出", command=quit_app, bg="#23262d", fg=BAD,
              relief="flat", padx=8).pack(side="right")

    last_warn = [0.0]

    def refresh():
        tier, reason, peak = collector.engine.recommended()
        big.configure(text=str(tier["bitrate"]),
                      fg=ACCENT if collector.engine.index == 0 else (WARN if collector.engine.index == 1 else BAD))
        sub.configure(text=f"kbps · {tier['name']}" + (" · 高峰限档" if peak else ""))
        g = collector.gpu
        gpu_line = (f"GPU {g['util']:.0f}%  {g['temp']:.0f}°C  "
                    f"{g['vram_used']/1024:.1f}/{g['vram_total']/1024:.1f}G  {g['power']:.0f}W") if g.get("ok") else "GPU 读取失败"
        cpu_line = f"CPU {collector.cpu:.0f}%" if collector.cpu is not None else "CPU --"
        mem_line = f"内存 {collector.mem}%" if collector.mem is not None else "内存 --"
        net_lines = "\n".join(f"{k:<4} {fmt_ping(v)}" for k, v in collector.net.items()) or "网络探针启动中…"
        game_line = ("游戏 " + ",".join(collector.games)) if collector.games else "游戏 未检测到"
        comp_line = "伴侣 运行中" if collector.companion else "伴侣 未运行"
        body.configure(text=f"{net_lines}\n{gpu_line}\n{cpu_line}   {mem_line}\n{game_line}   {comp_line}\n判档依据: {cfg.get('active_platform', '抖音')}   上行: "
                        + (f"{cfg['uplink_mbps']:.1f}M" if cfg.get("uplink_mbps") else "未测（点「测上行」）"))
        reason_lbl.configure(text=reason)
        # 处理事件
        try:
            while True:
                kind, msg = events.get_nowait()
                if kind == "tier":
                    add_log(msg)
                    winsound.MessageBeep(winsound.MB_ICONEXCLAMATION)
                elif kind == "warn":
                    if time.time() - last_warn[0] > 120:
                        last_warn[0] = time.time()
                        add_log(msg)
                        log(msg)
                        winsound.MessageBeep(winsound.MB_ICONHAND)
                elif kind == "upload":
                    add_log(msg); log(msg)
        except queue.Empty:
            pass
        root.after(1000, refresh)

    add_log("哨兵启动。推荐码率仅供参考，需在直播伴侣中手动设置。")
    add_log("降级快(2周期)、升级慢(10周期)，避免档位抖动。")
    collector.start()
    root.after(500, refresh)
    root.protocol("WM_DELETE_WINDOW", quit_app)
    root.mainloop()


def selftest(cfg):
    print("== 网络探针（网关ping / 外网TCP443） ==")
    net = {}
    for name, host in cfg["targets"].items():
        net[name] = probe_ping(host, cfg["ping_count"]) if name == "网关" else probe_tcp(host, cfg["ping_count"])
        print(name, json.dumps(net[name], ensure_ascii=False))
    print("== 系统探针 ==")
    print("GPU", json.dumps(probe_gpu(), ensure_ascii=False))
    print("CPU", probe_cpu(), "MEM", probe_mem())
    games, comp = probe_processes(cfg)
    print("游戏进程", games, "直播伴侣", comp)
    engine = TierEngine(cfg)
    engine.feed(net)
    tier, reason, peak = engine.recommended()
    print("推荐:", json.dumps(tier, ensure_ascii=False), reason, "高峰限档:", peak)


if __name__ == "__main__":
    cfg = load_config()
    if "--selftest" in sys.argv:
        selftest(cfg)
    else:
        log("==== 直播哨兵启动 ====")
        build_ui(cfg)