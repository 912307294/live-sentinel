# -*- coding: utf-8 -*-
"""日志分析：统计 sentinel.log 的网络/硬件指标，用于校准阈值"""
from pathlib import Path
import json
import statistics
import sys

p = sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent / "sentinel.log")
lines = open(p, encoding="utf-8").read().splitlines()
print("总行数", len(lines))
print("首行:", lines[0][:80])
print("末行:", lines[-1][:80])

snaps, events = [], []
for ln in lines:
    if "快照 " in ln:
        try:
            snaps.append((ln[1:20], json.loads(ln.split("快照 ", 1)[1])))
        except Exception:
            pass
    elif "档位" in ln or "启动" in ln or "GPU" in ln:
        events.append(ln)

print("\n== 事件 ==")
for e in events:
    print(e)

NEW_MARK = "2026-11-18 23:28"
new = [(t, s) for t, s in snaps if t >= NEW_MARK]
old = [(t, s) for t, s in snaps if t < NEW_MARK]
print(f"\n快照数: v0.2后 {len(new)} / 旧版 {len(old)}")


def grp_stats(name, grp):
    if not grp:
        return
    print(f"\n-- {name} --")
    for target in ("抖音", "B站", "网关"):
        vals = [s["net"].get(target) for _, s in grp if s["net"].get(target)]
        if not vals:
            continue
        jit = [v.get("jitter") or 0 for v in vals]
        avg = [v.get("avg") for v in vals if v.get("avg")]
        loss = [v.get("loss_pct") or 0 for v in vals]
        s = f"{target}: 抖动 max={max(jit):.1f} 中位={statistics.median(jit):.1f}"
        if avg:
            s += f" | 时延 中位={statistics.median(avg):.0f} max={max(avg):.0f}"
        s += f" | 丢包 max={max(loss):.1f}% 均值={statistics.mean(loss):.1f}%"
        print(s)
    temp = [s["gpu"]["temp"] for _, s in grp if s["gpu"].get("ok")]
    util = [s["gpu"]["util"] for _, s in grp if s["gpu"].get("ok")]
    vram = [s["gpu"]["vram_used"] for _, s in grp if s["gpu"].get("ok")]
    cpu = [s["cpu"] for _, s in grp if s["cpu"]]
    if temp:
        print(f"GPU: 温度 max={max(temp):.0f}C 中位={statistics.median(temp):.0f}C | "
              f"利用率 中位={statistics.median(util):.0f}% max={max(util):.0f}% | "
              f"显存 max={max(vram)/1024:.1f}G")
    if cpu:
        print(f"CPU: 中位={statistics.median(cpu):.0f}% max={max(cpu):.0f}%")
    dist = {t: sum(1 for _, s in grp if s["tier"] == t) for t in (6000, 5000, 4000)}
    print("档位分布:", dist)


grp_stats("旧版 (23:28 之前)", old)
grp_stats("v0.2 (23:28 之后)", new)

# 误判风险评估：按当前阈值回放 v0.2 数据，看会不会触发降档
if new:
    dg_loss, dg_jit = 2.0, 15.0
    bad = [(t, s["net"]["抖音"]["jitter"], s["net"]["抖音"]["loss_pct"]) for t, s in new
           if s["net"].get("抖音") and (s["net"]["抖音"].get("jitter", 0) >= dg_jit
                                        or (s["net"]["抖音"].get("loss_pct") or 0) >= dg_loss)]
    print(f"\n按当前阈值(丢包2%/抖动15ms)回放 v0.2: 不合格周期 {len(bad)}/{len(new)}")
    for b in bad:
        print("   ", b)
