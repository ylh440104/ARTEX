package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// 独立复现（参考 Xalgorix 的 independent verifier）。
//
// 我们原来的证据门禁只认“是否绑定了流量”，但流量只能证明请求发出去过，
// 不能证明效果可重复：一次 500 可能是时序问题，一次越权可能是缓存。
// Xalgorix 的做法是让另一路（独立上下文）重新打一次，只有复现成功才算数，
// 复现不出来就明确标成“待复核”，不粉饰成已确认。
//
// 这里只落“复现记录”，不改变既有 confirmed 语义（避免破坏现有任务流），
// 由提示词要求高/严重结论必须留下复现记录。

// VerificationResults 是允许的复现结果。
var VerificationResults = []string{"reproduced", "inconclusive", "failed"}

func validVerificationResult(r string) bool {
	for _, v := range VerificationResults {
		if r == v {
			return true
		}
	}
	return false
}

// RecordFindingVerification 记录一次独立复现尝试。
func (s *AssetStore) RecordFindingVerification(ctx context.Context, taskID, nodeID int64, result, note string) error {
	if s == nil || s.db == nil {
		return errors.New("asset store 未初始化")
	}
	if taskID <= 0 || nodeID <= 0 {
		return errors.New("task_id 与 finding_id 都必须为正")
	}
	result = strings.ToLower(strings.TrimSpace(result))
	if !validVerificationResult(result) {
		return fmt.Errorf("未知复现结果 %q（允许：%s）", result, strings.Join(VerificationResults, "/"))
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO finding_verifications (task_id, node_id, result, note)
VALUES ($1,$2,$3,$4)`, taskID, nodeID, result, note)
	return err
}

// VerificationSummary 是一批复现记录的小结。
type VerificationSummary struct {
	Total        int `json:"total"`
	Reproduced   int `json:"reproduced"`
	Inconclusive int `json:"inconclusive"`
	Failed       int `json:"failed"`
}

// FindingVerificationSummary 汇总某任务的复现情况。
func (s *AssetStore) FindingVerificationSummary(ctx context.Context, taskID int64) (*VerificationSummary, error) {
	out := &VerificationSummary{}
	if taskID <= 0 || s == nil || s.db == nil {
		return out, nil
	}
	err := s.db.QueryRowContext(ctx, `
SELECT count(*),
       count(*) FILTER (WHERE result='reproduced'),
       count(*) FILTER (WHERE result='inconclusive'),
       count(*) FILTER (WHERE result='failed')
FROM finding_verifications WHERE task_id=$1`, taskID).
		Scan(&out.Total, &out.Reproduced, &out.Inconclusive, &out.Failed)
	if err != nil {
		return nil, err
	}
	return out, nil
}
