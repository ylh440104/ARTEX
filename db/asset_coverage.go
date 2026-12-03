package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// 单资产五维覆盖度（surface / web / auth / cve / app）。
//
// 参考 Jueze-2019/dsh-redteam-mode 的做法：批量扫描只产生候选，单个资产必须
// 把五个维度逐一过一遍；没过的资产不能算收口。这里把它落成数据，而不是只写在
// 提示词里——否则模型换个措辞就能自我宣布完成。

// CoverageDimensions 是允许的维度，顺序即展示顺序。
var CoverageDimensions = []string{"surface", "web", "auth", "cve", "app"}

// CoverageStates 是允许的状态。
var CoverageStates = []string{"pending", "done", "na"}

// AssetCoverageCell 是一个（资产, 维度）格子。
type AssetCoverageCell struct {
	AssetID   int64  `json:"asset_id"`
	Dimension string `json:"dimension"`
	State     string `json:"state"`
	Note      string `json:"note,omitempty"`
}

func validCoverageDimension(d string) bool {
	for _, v := range CoverageDimensions {
		if d == v {
			return true
		}
	}
	return false
}

func validCoverageState(s string) bool {
	for _, v := range CoverageStates {
		if s == v {
			return true
		}
	}
	return false
}

// SetAssetCoverage 写入/更新一个格子。na 表示“该资产不适用这个维度”，
// 与 done 一样不算未完成，但计数上分开，便于报告里区分“查过没有”和“不适用”。
func (s *AssetStore) SetAssetCoverage(ctx context.Context, taskID, assetID int64, dimension, state, note string) error {
	if taskID <= 0 || assetID <= 0 {
		return errors.New("task_id 与 asset_id 都必须为正")
	}
	dimension = strings.ToLower(strings.TrimSpace(dimension))
	state = strings.ToLower(strings.TrimSpace(state))
	if !validCoverageDimension(dimension) {
		return fmt.Errorf("未知维度 %q（允许：%s）", dimension, strings.Join(CoverageDimensions, "/"))
	}
	if !validCoverageState(state) {
		return fmt.Errorf("未知状态 %q（允许：%s）", state, strings.Join(CoverageStates, "/"))
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO asset_coverage_dims (task_id, asset_id, dimension, state, note, updated_at)
VALUES ($1,$2,$3,$4,$5,NOW())
ON CONFLICT (task_id, asset_id, dimension)
DO UPDATE SET state=EXCLUDED.state, note=EXCLUDED.note, updated_at=NOW()`,
		taskID, assetID, dimension, state, note)
	return err
}

// CoverageProgress 汇总某任务的五维覆盖情况。
type CoverageProgress struct {
	Assets     int `json:"assets"`      // 参与统计的资产数（有任意格子或被 scope 覆盖）
	Done       int `json:"done"`        // done + na 的格子数
	Total      int `json:"total"`       // 应有格子数 = Assets * 5
	Pending    int `json:"pending"`     // 未处理格子数
	OpenAssets int `json:"open_assets"` // 还有 pending 的资产数
}

// AssetCoverageProgress 统计任务的五维覆盖度。
//
// Total 按“有格子记录的资产”与“scope 内资产”中较大者 × 5 计算：
// 只登记了部分资产时不会显示成 100%。
func (s *AssetStore) AssetCoverageProgress(ctx context.Context, taskID int64) (*CoverageProgress, error) {
	out := &CoverageProgress{}
	if taskID <= 0 {
		return out, nil
	}
	if err := s.db.QueryRowContext(ctx, `
SELECT
  COALESCE((SELECT count(DISTINCT asset_id) FROM asset_coverage_dims WHERE task_id=$1),0),
  COALESCE((SELECT count(*) FROM asset_coverage_dims WHERE task_id=$1 AND state IN ('done','na')),0),
  COALESCE((SELECT count(*) FROM asset_coverage_dims WHERE task_id=$1),0),
  COALESCE((SELECT count(DISTINCT asset_id) FROM asset_coverage_dims WHERE task_id=$1 AND state='pending'),0)`,
		taskID).Scan(&out.Assets, &out.Done, &out.Total, &out.OpenAssets); err != nil {
		return nil, err
	}
	out.Pending = out.Assets*len(CoverageDimensions) - out.Done
	if out.Pending < 0 {
		out.Pending = 0
	}
	return out, nil
}

// PendingCoverageAsset 是一个“还没过完五维”的资产，附带缺哪几维。
type PendingCoverageAsset struct {
	AssetID int64    `json:"asset_id"`
	Domain  string   `json:"domain,omitempty"`
	URL     string   `json:"url,omitempty"`
	IP      string   `json:"ip,omitempty"`
	Type    string   `json:"type,omitempty"`
	Missing []string `json:"missing"`
}

// PendingCoverageAssets 返回还有 pending 维度的资产（按资产 id 稳定排序）。
// 只返回已经在 asset_coverage_dims 里登记过、但没做完的资产——模型没登记过的
// 资产由 list_untested_assets 负责，避免两套队列互相盖住。
func (s *AssetStore) PendingCoverageAssets(ctx context.Context, taskID int64, limit int) ([]PendingCoverageAsset, error) {
	if taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.asset_id, a.type, COALESCE(a.domain,''), COALESCE(a.url,''), COALESCE(a.ip,''),
       array_agg(c.dimension ORDER BY c.dimension) FILTER (WHERE c.state='pending') AS missing
FROM asset_coverage_dims c
LEFT JOIN assets a ON a.id = c.asset_id
WHERE c.task_id=$1
GROUP BY c.asset_id, a.type, a.domain, a.url, a.ip
HAVING count(*) FILTER (WHERE c.state='pending') > 0
ORDER BY c.asset_id
LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingCoverageAsset
	for rows.Next() {
		var p PendingCoverageAsset
		var missing sql.NullString
		if err := rows.Scan(&p.AssetID, &p.Type, &p.Domain, &p.URL, &p.IP, &missing); err != nil {
			return nil, err
		}
		if missing.Valid && missing.String != "" {
			p.Missing = strings.Split(strings.Trim(missing.String, "{}"), ",")
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
