package agent

import (
	"context"
	"fmt"
	"github.com/ylh440104/ARTEX/policy"
	"github.com/ylh440104/ARTEX/scope"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ylh440104/ARTEX/db"
	"github.com/ylh440104/ARTEX/sandbox"
)

// taskSandbox prepares the task workspace and returns the identity and untrusted
// roots that must be attached to every agent session of that task.
//
// The workspace is chowned to a uid derived from the task id and made 0700, so a
// target that manages to run code as that uid can neither read another task's
// captured evidence nor write into it. Roots are scoped to the task directory
// rather than the whole tasks tree for the same reason.
func taskSandbox(workDir string, taskID int64) (uid, gid int, roots []string, err error) {
	if !sandbox.Enabled() || taskID <= 0 || workDir == "" {
		return 0, 0, nil, nil
	}
	uid, gid = sandbox.UIDForTask(taskID)
	taskDir := filepath.Join(workDir, "tasks", strconv.FormatInt(taskID, 10))
	if err = sandbox.PrepareTaskDir(taskDir, uid, gid); err != nil {
		return 0, 0, nil, err
	}
	return uid, gid, []string{taskDir}, nil
}

// taskEgressAllowlist turns the task's scope rows into iptables destinations.
//
// IP / CIDR 行直接进入允许集；域名行交给 policy 判定是否合法，再由这里解析成
// 地址——**本包只负责 DNS**，地址语义全部来自 policy，避免第三套归一化实现。
// 解析不出来的名字被跳过，而不是放宽成“什么都允许”。
func taskEgressAllowlist(as *db.AssetStore, taskID int64) []string {
	if as == nil || taskID <= 0 {
		// No task scope rows to read: only the toolchain endpoints remain.
		return ToolingHosts()
	}
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		return nil
	}

	b := policy.NewBuilder()
	for _, r := range rows {
		switch r.Kind {
		case "ip":
			b.AddAddr(r.Value)
		case "cidr":
			if r.Net != "" {
				b.AddAddr(r.Net)
			} else {
				b.AddAddr(r.Value)
			}
		case "root_domain", "subdomain", "domain":
			host := r.Domain
			if host == "" {
				host = r.Value
			}
			if host != "" {
				b.AddHost(host)
			}
		}
	}
	set := b.Build()
	if rej := set.Rejected(); len(rej) > 0 {
		log.Printf("[egress] 丢弃 %d 条非法 scope 条目（示例 %q）", len(rej), rej[0])
	}

	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, c := range set.CIDRs() {
		add(c)
	}
	for _, host := range set.Domains() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		ips, _ := net.DefaultResolver.LookupHost(ctx, host)
		cancel()
		for _, ip := range ips {
			add(ip)
		}
	}
	// Toolchain endpoints (package registries, mirrors) are allowed separately
	// from the attack surface, so installing pwntools does not require widening
	// the target scope.
	for _, ip := range ToolingHosts() {
		add(ip)
	}
	return out
}

// ensureTaskEgress installs the per-task outbound allowlist. A task with no
// resolvable scope keeps unrestricted egress (there would be nothing to allow);
// the call is idempotent so every run can re-assert the policy.
// taskAllowHosts is what WebFetch and the proxy are allowed to reach. A task
// with no resolvable scope gets a sentinel that matches nothing, so retries and
// re-assignments cannot fall back to "no restriction".
func taskAllowHosts(as *db.AssetStore, taskID int64) []string {
	hosts := taskScopeHosts(as, taskID)
	if len(hosts) == 0 {
		return []string{scope.DenyAll}
	}
	return hosts
}

func ensureTaskEgress(as *db.AssetStore, taskID int64, uid int) {
	if !sandbox.Enabled() {
		return
	}
	// The recording proxy dials as the server process, so it needs the same
	// scope the worker is confined to; register before anything else.
	hosts := taskAllowHosts(as, taskID)
	allow := taskEgressAllowlist(as, taskID)
	scope.Register(taskID, append(append([]string{}, hosts...), allow...))
	if uid <= 0 {
		return
	}
	if len(allow) == 0 {
		// No resolvable scope: install a deny-all policy for this uid rather than
		// leaving the sandbox with unrestricted egress.
		if err := sandbox.ApplyEgress(uid, nil); err != nil {
			fmt.Fprintf(os.Stderr, "[sandbox] task %d deny-all egress not applied: %v\n", taskID, err)
		}
		return
	}
	if err := sandbox.ApplyEgress(uid, allow); err != nil {
		fmt.Fprintf(os.Stderr, "[sandbox] task %d egress policy not applied: %v\n", taskID, err)
	}
}

// prepareRunDir hands the per-intent run directory to the task's sandbox
// identity. Without it the child (a different uid) cannot write the scripts and
// artifacts the run is supposed to produce.
func prepareRunDir(dir string, uid, gid int) {
	if uid <= 0 {
		return
	}
	_ = sandbox.PrepareTaskDir(dir, uid, gid)
}

// taskScopeHosts returns the task's authorised network scope as raw entries
// (hosts, parent domains, IPs, CIDRs). WebFetch uses it so a page cannot talk
// the model into reaching a host outside the engagement.
func taskScopeHosts(as *db.AssetStore, taskID int64) []string {
	if as == nil || taskID <= 0 {
		return nil
	}
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]bool, len(rows))
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, r := range rows {
		switch r.Kind {
		case "ip":
			add(r.Value)
		case "cidr":
			if r.Net != "" {
				add(r.Net)
			} else {
				add(r.Value)
			}
		case "root_domain", "subdomain", "domain":
			if r.Domain != "" {
				add(r.Domain)
			} else {
				add(r.Value)
			}
		}
	}
	return out
}
