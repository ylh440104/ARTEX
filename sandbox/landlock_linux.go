//go:build linux

package sandbox

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Landlock 是 Linux 5.13+ 的 LSM：进程可以给自己声明“只允许访问这些目录”，
// 由内核强制执行，**不需要 root、也不依赖容器**。参考 landlock-lsm/go-landlock。
//
// 对 ARTEX 的价值：执行器里的目标侧命令目前只靠 uid 隔离（不同 uid 的 0700
// 目录互相挡），一旦某层目录权限设错就会穿透。Landlock 把“能看哪些目录”变成
// 内核级约束，是 uid 之外的第二道墙。

// Landlock ABI 的文件系统访问位（linux/landlock.h）。
const (
	llExecute    uint64 = 1 << 0
	llWriteFile  uint64 = 1 << 1
	llReadFile   uint64 = 1 << 2
	llReadDir    uint64 = 1 << 3
	llRemoveDir  uint64 = 1 << 4
	llRemoveFile uint64 = 1 << 5
	llMakeChar   uint64 = 1 << 6
	llMakeDir    uint64 = 1 << 7
	llMakeReg    uint64 = 1 << 8
	llMakeSock   uint64 = 1 << 9
	llMakeFifo   uint64 = 1 << 10
	llMakeBlock  uint64 = 1 << 11
	llMakeSym    uint64 = 1 << 12
	llRefer      uint64 = 1 << 13 // ABI 2
	llTruncate   uint64 = 1 << 14 // ABI 3
	llIoctlDev   uint64 = 1 << 15 // ABI 5
)

const (
	landlockVersionFlag     = 1 << 0
	landlockRulePathBeneath = 1
)

// ErrLandlockUnsupported 表示内核不支持 Landlock（<5.13、未启用，或被 seccomp 拦）。
var ErrLandlockUnsupported = errors.New("landlock 不可用（内核 < 5.13 或未启用）")

// LandlockABI 返回内核支持的 ABI 版本；0 表示不支持。
func LandlockABI() int {
	r, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, landlockVersionFlag)
	if errno != 0 {
		return 0
	}
	return int(r)
}

// handledMaskForABI 返回该 ABI 允许声明的访问位集合。
// 多声明一个内核不认识的位，create_ruleset 会直接 EINVAL——所以必须按版本收敛。
func handledMaskForABI(abi int) uint64 {
	mask := llExecute | llWriteFile | llReadFile | llReadDir | llRemoveDir |
		llRemoveFile | llMakeChar | llMakeDir | llMakeReg | llMakeSock |
		llMakeFifo | llMakeBlock | llMakeSym
	if abi >= 2 {
		mask |= llRefer
	}
	if abi >= 3 {
		mask |= llTruncate
	}
	if abi >= 5 {
		mask |= llIoctlDev
	}
	return mask
}

// 只读目录：可执行 + 可读（文件与目录），不能写。
func roMask() uint64 { return llExecute | llReadFile | llReadDir }

type landlockRulesetAttr struct {
	HandledAccessFS uint64
}

type landlockPathBeneathAttr struct {
	AllowedAccess uint64
	ParentFD      int32
	_             [4]byte
}

// ApplyLandlock 对当前进程（及其后续 exec 的子进程）施加约束：
// 只允许访问 rwDirs（读写）与 roDirs（只读），其余一律拒绝。
//
// 必须在 exec 目标程序之前调用；只能调用一次，且不可撤销。
// 目录不存在会被跳过（调用方常列出可选路径，如 /lib64）。
func ApplyLandlock(rwDirs, roDirs []string) error {
	abi := LandlockABI()
	if abi <= 0 {
		return ErrLandlockUnsupported
	}

	// 只传 handled_access_fs（8 字节）：结构体是前缀兼容的，
	// 传更大的 size 在老内核上会被判 EINVAL。
	attr := landlockRulesetAttr{HandledAccessFS: handledMaskForABI(abi)}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)), unsafe.Sizeof(attr), 0)
	if errno != 0 {
		return fmt.Errorf("landlock create_ruleset: %w", errno)
	}
	rulesetFD := int(fd)
	defer unix.Close(rulesetFD)

	addRule := func(dir string, access uint64) error {
		dirFD, err := unix.Open(dir, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			if err == unix.ENOENT {
				return nil
			}
			return fmt.Errorf("landlock open %s: %w", dir, err)
		}
		defer unix.Close(dirFD)
		rule := landlockPathBeneathAttr{AllowedAccess: access, ParentFD: int32(dirFD)}
		_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(rulesetFD),
			uintptr(landlockRulePathBeneath), uintptr(unsafe.Pointer(&rule)), 0, 0, 0)
		if errno != 0 {
			return fmt.Errorf("landlock add_rule %s: %w", dir, errno)
		}
		return nil
	}

	for _, d := range roDirs {
		if err := addRule(d, roMask()); err != nil {
			return err
		}
	}
	rw := handledMaskForABI(abi)
	for _, d := range rwDirs {
		if err := addRule(d, rw); err != nil {
			return err
		}
	}

	// no_new_privs 是 restrict_self 的前置条件。
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("landlock no_new_privs: %w", err)
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0)
	if errno != 0 {
		return fmt.Errorf("landlock restrict_self: %w", errno)
	}
	return nil
}
