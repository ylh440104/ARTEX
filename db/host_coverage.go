package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// 内网覆盖度：拿到一台主机的权限之后，六件事必须逐项过一遍，
// 没过的会持续回到待办队列（参考 dsh-redteam-mode 的内网覆盖度）。
//
// 与单资产五维的区别：五维针对“对外暴露面”，这里针对“已经进去之后还能
// 往下拿到什么”。两套都登记，报告才能说清“我到底查了什么、没查什么”。

// HostCoverageDimensions 是内网六维，顺序即展示顺序。
var HostCoverageDimensions = []string{"files", "creds", "privesc", "web", "db", "lateral"}

// HostCoverageStates 允许的状态（与五维共用语义）。
var HostCoverageStates = []string{"pending", "done", "na"}

// HostCoverageDimensionDoc 是给模型看的维度说明（工具描述与技能共用同一份措辞）。
var HostCoverageDimensionDoc = map[string]string{
	"files":   "文件与备份：配置、源码、备份包、密钥文件、脚本",
	"creds":   "凭据：本地账号、hash、明文口令、SSH key、数据库口令",
	"privesc": "提权：sudo/SUID/内核/服务配置/计划任务",
	"web":     "内网 Web：管理面、未授权接口、已知组件漏洞",
	"db":      "数据库与中间件：默认口令、未授权访问、可写配置",
	"lateral": "横向移动：可达网段、可复用凭据、信任关系",
}

func validHostCoverageDimension(d string) bool {
	for _, v := range HostCoverageDimensions {
		if d == v {
			return true
		}
	}
	return false
}

func validHostCoverageState(s string) bool {
	for _, v := range HostCoverageStates {
		if s == v {
			return true
		}
	}
	return false
}

// RegisterHostAccess 在拿到主机权限时调用：为该主机补齐六维待办（幂等）。
// 已存在的格子不会被重置，避免把做完的项重新打回 pending。
func (s *AssetStore) RegisterHostAccess(ctx context.Context, taskID, hostAssetID int64, note string) (int, error) {
	if taskID <= 0 || hostAssetID <= 0 {
		return 0, errors.New("task_id 与 host_asset_id 都必须为正")
	}
	inserted := 0
	for _, dim := range HostCoverageDimensions {
		res, err := s.db.ExecContext(ctx, `
INSERT INTO host_coverage (task_id, host_asset_id, dimension, state, note)
VALUES ($1,$2,$3,'pending',$4)
ON CONFLICT (task_id, host_asset_id, dimension) DO NOTHING`,
			taskID, hostAssetID, dim, note)
		if err != nil {
			return inserted, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
	}
	return inserted, nil
}

// SetHostCoverage 登记某一维的结果。
func (s *AssetStore) SetHostCoverage(ctx context.Context, taskID, hostAssetID int64, dimension, state, note string) error {
	if taskID <= 0 || hostAssetID <= 0 {
		return errors.New("task_id 与 host_asset_id 都必须为正")
	}
	dimension = strings.ToLower(strings.TrimSpace(dimension))
	state = strings.ToLower(strings.TrimSpace(state))
	if !validHostCoverageDimension(dimension) {
		return fmt.Errorf("未知内网维度 %q（允许：%s）", dimension, strings.Join(HostCoverageDimensions, "/"))
	}
	if !validHostCoverageState(state) {
		return fmt.Errorf("未知状态 %q（允许：%s）", state, strings.Join(HostCoverageStates, "/"))
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO host_coverage (task_id, host_asset_id, dimension, state, note, updated_at)
VALUES ($1,$2,$3,$4,$5,NOW())
ON CONFLICT (task_id, host_asset_id, dimension)
DO UPDATE SET state=EXCLUDED.state, note=EXCLUDED.note, updated_at=NOW()`,
		taskID, hostAssetID, dimension, state, note)
	return err
}

// HostCoverageProgress 是内网覆盖度汇总。
type HostCoverageProgress struct {
	Hosts     int `json:"hosts"`
	Done      int `json:"done"`
	Total     int `json:"total"`
	Pending   int `json:"pending"`
	OpenHosts int `json:"open_hosts"`
}

// HostCoverageProgressFor 统计任务的内网覆盖度。
func (s *AssetStore) HostCoverageProgressFor(ctx context.Context, taskID int64) (*HostCoverageProgress, error) {
	out := &HostCoverageProgress{}
	if taskID <= 0 {
		return out, nil
	}
	if err := s.db.QueryRowContext(ctx, `
SELECT
  COALESCE((SELECT count(DISTINCT host_asset_id) FROM host_coverage WHERE task_id=$1),0),
  COALESCE((SELECT count(*) FROM host_coverage WHERE task_id=$1 AND state IN ('done','na')),0),
  COALESCE((SELECT count(*) FROM host_coverage WHERE task_id=$1),0),
  COALESCE((SELECT count(DISTINCT host_asset_id) FROM host_coverage WHERE task_id=$1 AND state='pending'),0)`,
		taskID).Scan(&out.Hosts, &out.Done, &out.Total, &out.OpenHosts); err != nil {
		return nil, err
	}
	out.Pending = out.Hosts*len(HostCoverageDimensions) - out.Done
	if out.Pending < 0 {
		out.Pending = 0
	}
	return out, nil
}

// PendingHostCoverage 是一台还没过完六维的主机。
type PendingHostCoverage struct {
	HostAssetID int64    `json:"host_asset_id"`
	Domain      string   `json:"domain,omitempty"`
	IP          string   `json:"ip,omitempty"`
	Type        string   `json:"type,omitempty"`
	Missing     []string `json:"missing"`
}

// PendingHostCoverageItems 返回还有 pending 的主机及缺失维度。
func (s *AssetStore) PendingHostCoverageItems(ctx context.Context, taskID int64, limit int) ([]PendingHostCoverage, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT h.host_asset_id, a.type, COALESCE(a.domain,''), COALESCE(a.ip,''),
       array_agg(h.dimension ORDER BY h.dimension) FILTER (WHERE h.state='pending') AS missing
FROM host_coverage h
LEFT JOIN assets a ON a.id = h.host_asset_id
WHERE h.task_id=$1
GROUP BY h.host_asset_id, a.type, a.domain, a.ip
HAVING count(*) FILTER (WHERE h.state='pending') > 0
ORDER BY h.host_asset_id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingHostCoverage
	for rows.Next() {
		var p PendingHostCoverage
		var missing sql.NullString
		if err := rows.Scan(&p.HostAssetID, &p.Type, &p.Domain, &p.IP, &missing); err != nil {
			return nil, err
		}
		if missing.Valid && missing.String != "" {
			p.Missing = strings.Split(strings.Trim(missing.String, "{}"), ",")
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
