---
name: race-probe
description: 对可能受并发影响的功能（额度、库存、优惠券、一次性令牌、审核/抓取时间差、上传后立即访问）做并发探测，用 N 并发 × K 轮的可复现证据判断是否存在竞态。
---

# Race Probe（并发/竞态探测）

单次顺序请求**不能**证明"没有竞态"。本 skill 给出**可复现**的探测方法与脚本，产物是
"并发度 + 轮次 + 每轮响应差异"的证据；没有这些证据，方向只能记为【未覆盖】。

## 何时用

满足任一即应使用：

- 额度/配额（优惠券、试用、积分、下载次数、邀请奖励）
- 库存/下单/退款/结算
- 一次性令牌（验证码、重置令牌、邀请码、签到）
- 状态机流转（订单状态、审批、支付回调）
- "上传后立刻访问"、"创建后立刻查询"这类 TOCTOU 型读写
- 限流/风控：并发下是否绕过次数限制

## 方法（必须同时满足）

1. **并发**：同一时刻发出 N ≥ 10 个请求（用 `xargs -P` 或 Python 线程/协程，不是串行循环）。
2. **轮次**：重复 K ≥ 3 轮，每轮之间重置前置状态（重新登录、重新领券、重置库存）。
3. **记录**：每个请求的状态码、响应字节数、关键字段（余额/券数/订单号）、耗时。
4. **对照**：先跑一次串行基线，再跑并发，两者结果不同才算"异常信号"。
5. **判定**：出现"成功次数 > 设计允许次数"（如 1 张券被用 2 次、余额扣成负数、拿到 2 个令牌）才记为**确认的竞态**，并且必须能复现第 2 次。

## 脚本

```bash
# 用法: race.sh <URL> <并发数> <轮次> [方法] [JSON body] [额外 curl 参数...]
# 例:   race.sh http://target/api/coupon/redeem 20 5 POST '{"code":"X"}' -H 'Cookie: session=...'
race.sh() {
  url=$1; n=$2; k=$3; method=${4:-GET}; body=${5:-}; shift 5 2>/dev/null || true
  for round in $(seq 1 "$k"); do
    echo "== round $round =="
    seq 1 "$n" | xargs -P "$n" -I{} sh -c "
      curl -sS -o /tmp/rp.\$1.out -w '%{http_code} %{size_download} %{time_total}\n' \
        -X $method ${body:+-d '$body'} -H 'Content-Type: application/json' $* '$url' | \
      sed \"s/^/{} /\"
    " _ {} | sort -k2 | tee -a /tmp/race.log
  done
  echo '--- 汇总（状态码/字节数 计数）---'
  awk '{print $2, $3}' /tmp/race.log | sort | uniq -c | sort -rn
}
```

Python 版（需要精确控制同时性时）：

```python
import concurrent.futures, json, sys, time, urllib.request

def fire(url, method, body, headers):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            data = r.read()
            return r.status, len(data), time.time() - t0, data[:200]
    except Exception as e:
        return getattr(e, "code", 0), 0, time.time() - t0, str(e)[:200]

def probe(url, n, k, method="POST", body=b"{}", headers=None):
    headers = headers or {"Content-Type": "application/json"}
    for rnd in range(k):
        with concurrent.futures.ThreadPoolExecutor(max_workers=n) as pool:
            started = time.time()
            results = [pool.submit(fire, url, method, body, headers) for _ in range(n)]
            rows = [f.result() for f in results]
        ok = sum(1 for s, *_ in rows if 200 <= s < 300)
        codes = {}
        for s, *_ in rows:
            codes[s] = codes.get(s, 0) + 1
        print(f"round {rnd+1}: ok={ok}/{n} codes={codes} wall={time.time()-started:.2f}s")
        for s, size, dur, body in rows:
            if s != 200:
                print("  anomaly:", s, size, f"{dur:.2f}s", body)

if __name__ == "__main__":
    probe(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]))
```

## 判读

| 现象 | 含义 |
|---|---|
| 并发下成功数 > 允许次数（如 2 次领券） | **确认竞态**，记入漏洞，附 N/K 与每轮明细 |
| 余额/库存出现负数、超卖 | **确认竞态**（业务层校验缺失） |
| 限流在并发下失效（串行被拦、并发全过） | **确认竞态**（计数非原子） |
| 每轮结果与串行基线一致，且 N≥10 × K≥3 | 该方向**未发现**竞态信号，可记为"已测" |
| 只跑了一次或串行多次 | **不算**任何结论，仍为【未覆盖】 |

## 报告要求（会被证据门禁检查）

- 必须写清 N、K、目标接口、请求体差异点；
- 必须给出一轮里"异常请求"的原始响应片段（状态码+关键字段）；
- 没有绑定可复现请求/响应的"竞态"结论会被存成 `pending` + 单源标记，不会自动变成 `confirmed`。
