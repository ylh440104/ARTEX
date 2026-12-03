---
name: intranet-coverage
description: "拿到主机权限后的内网六维覆盖：files / creds / privesc / web / db / lateral。横向移动前先把当前主机吃透，未完成的维度会持续回到待办。"
---

# 内网六维覆盖

拿到 shell 不等于“这台机器打完了”。真正值钱的东西通常在拿到权限**之后**，
而且要逐项去找。

## 六维清单

| 维度 | 找什么 | 典型产出 |
|---|---|---|
| `files` | `/etc` 配置、`.git`、备份包、脚本、密钥文件、`.env` | 数据库口令、API key、内网地址 |
| `creds` | `/etc/shadow`、SSH 私钥、浏览器保存的口令、内存中的凭据 | 可复用账号、hash、跳板机 key |
| `privesc` | sudo -l、SUID、capabilities、内核版本、服务配置、cron | root 权限、持久化位置 |
| `web` | 内网管理面、未授权接口、内网应用的组件漏洞 | 后台权限、横向入口 |
| `db` | MySQL/Redis/Mongo/ES 的默认口令与未授权 | 业务数据、更多凭据 |
| `lateral` | 路由表、ARP/邻居表、hosts、VPN 配置、信任关系 | 可达网段、下一跳目标 |

## 执行纪律

1. **先登记再干活**：`register_host_access(host_asset_id)` 生成六维待办；
2. 每查完一维：`mark_host_coverage(host_asset_id, dimension, state, note)`；
3. `done` = 查过有结论（没东西也是结论，写清楚查了什么）；
   `na` = 该主机确实没有这一面（例如纯 Windows 域控没有 `db` 维度里的 MySQL）；
4. **横向移动前先跑 `intranet_status`**：还有 pending 就说明这台机器没吃透。

## 为什么不要急着横向

- 凭据常常就藏在当前主机的备份文件或配置里，横向过去反而要重新找；
- 每跳一次都会增加被发现的概率；宁可在一台上待久一点，把凭据拿全，
  一次跳到多个目标；
- 内网拓扑（路由、邻居、信任）本身往往比单个 shell 更值钱。

## 收口自检

```
intranet_status
```

- `open_hosts > 0`：报告里必须写明哪台主机、缺哪几维、为什么没做完；
- 不允许把“拿到 shell”当成“主机已完成”。
