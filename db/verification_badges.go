package db

import (
	"context"
	"strings"
)

// 复现状态标签，供报告渲染使用。
const (
	VerifyNone       = "none" // 没有复现记录
	VerifyFailed     = "failed"
	VerifyInconcl    = "inconclusive"
	VerifyReproduced = "reproduced"
)

// VerificationStatesForNodes 返回每个 finding 节点的“最好”复现状态。
//
// 优先顺序：reproduced > inconclusive > failed > none。
// 同一节点可能被复现多次（先失败后成功很常见），报告要展示最终结论。
func (s *AssetStore) VerificationStatesForNodes(ctx context.Context, taskID int64, nodeIDs []int64) (map[int64]string, error) {
	out := make(map[int64]string, len(nodeIDs))
	if s == nil || s.db == nil || taskID <= 0 || len(nodeIDs) == 0 {
		return out, nil
	}
	filtered := make([]int64, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		if id > 0 {
			filtered = append(filtered, id)
		}
	}
	if len(filtered) == 0 {
		return out, nil
	}

	// 用 ANY($2) 一次查完，避免按节点 N 次往返。
	const q = "SELECT node_id, result FROM finding_verifications WHERE task_id = $1 AND node_id = ANY($2)"
	rows, err := s.db.QueryContext(ctx, q, taskID, filtered)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	rank := map[string]int{VerifyNone: 0, VerifyFailed: 1, VerifyInconcl: 2, VerifyReproduced: 3}
	for rows.Next() {
		var nodeID int64
		var result string
		if err := rows.Scan(&nodeID, &result); err != nil {
			return nil, err
		}
		result = strings.ToLower(strings.TrimSpace(result))
		if rank[result] > rank[out[nodeID]] {
			out[nodeID] = result
		}
	}
	for _, id := range filtered {
		if _, ok := out[id]; !ok {
			out[id] = VerifyNone
		}
	}
	return out, rows.Err()
}