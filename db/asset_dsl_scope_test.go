package db

import (
	"fmt"
	"testing"
	"time"
)

// upstream GHSA-fjhc-prxm-c237：DSL 里 "a OR b" 不带括号时，调用方随后拼的
// "AND id IN (scope)" 只绑到最后一个分支，第一个分支就逃出任务作用域。
// 这里直接构造一个 OR 查询：一个分支命中域内资产，另一个分支命中域外资产。
func TestDSLOrCannotEscapeTaskScope(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	task, err := d.CreateTask("dsl or scope", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	stamp := time.Now().UnixNano()
	inRoot := fmt.Sprintf("in%d.invalid", stamp)
	outRoot := fmt.Sprintf("out%d.invalid", stamp)
	if err := assets.upsertTaskScope(TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: inRoot}); err != nil {
		t.Fatalf("seed scope: %v", err)
	}

	insert := func(typ, domain, rootDom string) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,last_seen)
			VALUES ($1,$2,$3,now()) RETURNING id`, typ, domain, rootDom).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", domain, err)
		}
		return id
	}
	inID := insert("subdomain", "api."+inRoot, inRoot)
	outID := insert("subdomain", "x."+outRoot, outRoot)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{inID, outID})
	})

	dsl := fmt.Sprintf("domain=%q OR domain=%q", "api."+inRoot, "x."+outRoot)
	got, err := assets.QueryDSLInScope(dsl, "", task.ID, 50, 0)
	if err != nil {
		t.Fatalf("QueryDSLInScope: %v", err)
	}
	seen := map[int64]bool{}
	for _, a := range got {
		seen[a.ID] = true
	}
	if !seen[inID] {
		t.Fatalf("in-scope asset %d missing from OR query result", inID)
	}
	if seen[outID] {
		t.Fatalf("out-of-scope asset %d leaked through OR clause", outID)
	}
}

// OR 子句必须自带外层括号，避免任何调用方拼接 AND 时被切开。
func TestBuildDSLWhereWrapsOr(t *testing.T) {
	node, err := ParseDSL(`domain="a.invalid" OR domain="b.invalid"`)
	if err != nil {
		t.Fatal(err)
	}
	where, _, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if len(where) == 0 || where[0] != '(' {
		t.Fatalf("OR clause must be parenthesised, got %q", where)
	}
	// 括号必须闭合在同一条子句末尾：否则调用方拼接 " AND ..." 时仍会被切开。
	depth := 0
	closedAt := -1
	for i, r := range where {
		switch r {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				closedAt = i
			}
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced parentheses in %q", where)
	}
	if closedAt != len(where)-1 {
		t.Fatalf("OR clause is not a single parenthesised group: %q", where)
	}
}
