package db

import "context"

// 覆盖度在这套系统里长出了三份：
//
//	assets.tested           —— 资产级布尔（“碰过没有”）
//	asset_coverage_dims     —— 单资产五维（surface/web/auth/cve/app）
//	host_coverage           —— 内网六维（files/creds/privesc/web/db/lateral）
//
// 写侧各有用途，不该合并；但**读侧**必须只有一个口径，否则报告里的“覆盖率”
// 到底指哪个都说不清，UI 也得自己拼三张表。
//
// CoverageView 就是那个统一口径：只读聚合，不改任何写入路径。

// CoverageAssets 是资产级别的覆盖（来自 assets.tested）。
type CoverageAssets struct {
	Enabled    bool `json:"enabled"`
	Total      int  `json:"total"`
	Tested     int  `json:"tested"`
	Unanchored bool `json:"unanchored"` // scope 未锚定（没有范围行）
}

// CoverageDims 是某一层维度覆盖的进度。
type CoverageDims struct {
	Subjects int `json:"subjects"` // 参与的资产/主机数
	Done     int `json:"done"`     // 已过完的格子数
	Total    int `json:"total"`    // 应有格子数
	Open     int `json:"open"`     // 还有 pending 的主体数
}

// CoverageView 是给报告与 UI 的统一覆盖度视图。
type CoverageView struct {
	Assets    CoverageAssets `json:"assets"`
	AssetDims CoverageDims   `json:"asset_dims"`
	HostDims  CoverageDims   `json:"host_dims"`
}

// Complete 判断本次任务是否“没有未完成的覆盖”。
//
// 规则（宁可保守）：
//   - 资产级：scope 未锚定视为未完成（因为无法证明覆盖了哪些）；
//   - 两个维度层：任一 open>0 即未完成；
//   - 若全部为零（任务没有任何资产/维度记录），也视为未完成——
//     空集不是“全部覆盖”，是“什么都没做”。
func (v *CoverageView) Complete() bool {
	if v == nil {
		return false
	}
	if v.Assets.Unanchored || !v.Assets.Enabled {
		return false
	}
	if v.Assets.Total == 0 && v.AssetDims.Total == 0 && v.HostDims.Total == 0 {
		return false
	}
	return v.AssetDims.Open == 0 && v.HostDims.Open == 0
}

// Summary 给报告用的一句话摘要。
func (v *CoverageView) Summary() string {
	if v == nil {
		return "覆盖度：未知"
	}
	parts := ""
	if v.Assets.Total > 0 {
		parts = itoaLocal(v.Assets.Tested) + "/" + itoaLocal(v.Assets.Total) + " 个资产已触达"
	}
	if v.AssetDims.Total > 0 {
		if parts != "" {
			parts += "；"
		}
		parts += "五维 " + itoaLocal(v.AssetDims.Done) + "/" + itoaLocal(v.AssetDims.Total) + " 格"
		if v.AssetDims.Open > 0 {
			parts += "（" + itoaLocal(v.AssetDims.Open) + " 个资产未过完）"
		}
	}
	if v.HostDims.Total > 0 {
		if parts != "" {
			parts += "；"
		}
		parts += "内网六维 " + itoaLocal(v.HostDims.Done) + "/" + itoaLocal(v.HostDims.Total) + " 格"
		if v.HostDims.Open > 0 {
			parts += "（" + itoaLocal(v.HostDims.Open) + " 台主机未过完）"
		}
	}
	if parts == "" {
		return "覆盖度：尚未开始"
	}
	return parts
}

func itoaLocal(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// CoverageReport 聚合三层覆盖度，供报告与 UI 使用（只读）。
func (s *AssetStore) CoverageReport(ctx context.Context, taskID, expID int64) (*CoverageView, error) {
	out := &CoverageView{}
	if taskID <= 0 || s == nil || s.db == nil {
		return out, nil
	}

	// 1) 资产级：沿用既有 TaskCoverage（内部处理 coverage_enabled 开关）
	if cov, err := s.TaskCoverage(taskID, expID); err == nil && cov != nil {
		out.Assets.Enabled = cov.Enabled
		out.Assets.Total = cov.Denominator
		out.Assets.Tested = cov.Tested
		out.Assets.Unanchored = cov.ScopeRows == 0
	}

	// 2) 单资产五维
	if prog, err := s.AssetCoverageProgress(ctx, taskID); err == nil && prog != nil {
		out.AssetDims = CoverageDims{
			Subjects: prog.Assets,
			Done:     prog.Done,
			Total:    prog.Assets * len(CoverageDimensions),
			Open:     prog.OpenAssets,
		}
	}

	// 3) 内网六维
	if prog, err := s.HostCoverageProgressFor(ctx, taskID); err == nil && prog != nil {
		out.HostDims = CoverageDims{
			Subjects: prog.Hosts,
			Done:     prog.Done,
			Total:    prog.Hosts * len(HostCoverageDimensions),
			Open:     prog.OpenHosts,
		}
	}

	return out, nil
}
