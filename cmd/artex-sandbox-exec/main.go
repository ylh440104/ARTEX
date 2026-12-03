// Command artex-sandbox-exec 在 exec 目标命令之前施加 Landlock 约束。
//
// Landlock 只能作用于“当前进程及其子进程”，且不可撤销；执行器是长期进程、
// 又要服务多个任务，所以不能自己在进程内开 Landlock，必须由这个一次性辅助
// 程序完成：apply → exec。
//
// 用法：
//
//	artex-sandbox-exec -rw /data/tasks/42 -ro /usr -ro /lib -ro /bin -- sh -c '...'
//
// 失败语义：内核不支持时按 -on-unsupported 决定（默认 fail，宁可拒绝执行）。
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"syscall"

	"github.com/ylh440104/ARTEX/sandbox"
)

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func main() {
	var rw, ro multiFlag
	flag.Var(&rw, "rw", "可读写目录（可重复）")
	flag.Var(&ro, "ro", "只读目录（可重复）")
	onUnsupported := flag.String("on-unsupported", "fail", "内核不支持时的行为：fail | allow")
	probe := flag.Bool("probe", false, "只打印 Landlock ABI 版本后退出（0 = 内核不支持）")
	flag.Parse()

	if *probe {
		abi := sandbox.LandlockABI()
		fmt.Printf("landlock_abi=%d\n", abi)
		if abi <= 0 {
			os.Exit(1)
		}
		return
	}

	cmd := flag.Args()
	if len(cmd) == 0 {
		fmt.Fprintln(os.Stderr, "[sandbox-exec] 缺少要执行的命令")
		os.Exit(2)
	}

	// 只读目录默认补齐常见系统路径：缺一个（如 /lib64）就会 exec 失败，
	// 这类错误很容易被误判成“目标拒绝执行”。
	defaults := []string{"/usr", "/lib", "/lib64", "/bin", "/sbin", "/etc", "/proc", "/dev"}
	roDirs := append(append([]string{}, defaults...), ro...)

	// 临时目录必须可写：curl、nmap、python 都会往 /tmp 落文件。
	// 不放开的话表现为“工具莫名失败”，比不放沙箱更难排查。
	rwDirs := append([]string{"/tmp", "/dev/shm"}, rw...)

	if err := sandbox.ApplyLandlock(rwDirs, roDirs); err != nil {
		if err == sandbox.ErrLandlockUnsupported && *onUnsupported == "allow" {
			fmt.Fprintln(os.Stderr, "[sandbox-exec] landlock 不可用，按 allow 继续执行")
		} else {
			fmt.Fprintf(os.Stderr, "[sandbox-exec] %v\n", err)
			os.Exit(1)
		}
	}

	// exec 之后本进程消失，Landlock 约束随内核域继承给目标命令。
	if err := syscall.Exec(cmd[0], cmd, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "[sandbox-exec] exec %s: %v\n", cmd[0], err)
		os.Exit(127)
	}
}
