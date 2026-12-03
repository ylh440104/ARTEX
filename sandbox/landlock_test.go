//go:build linux

package sandbox

import "testing"

// 多声明一个内核不认识的位，create_ruleset 直接 EINVAL。
// 所以按 ABI 收敛位集合是硬要求，不能“全都写上”。
func TestHandledMaskForABI(t *testing.T) {
	abase := handledMaskForABI(1)
	if abase&llRefer != 0 {
		t.Fatal("ABI1 must not declare REFER (added in ABI2)")
	}
	if abase&llTruncate != 0 {
		t.Fatal("ABI1 must not declare TRUNCATE (added in ABI3)")
	}
	if abase&llIoctlDev != 0 {
		t.Fatal("ABI1 must not declare IOCTL_DEV (added in ABI5)")
	}

	abi2 := handledMaskForABI(2)
	if abi2&llRefer == 0 {
		t.Fatal("ABI2 must declare REFER")
	}
	if abi2&llTruncate != 0 {
		t.Fatal("ABI2 must not declare TRUNCATE")
	}

	abi3 := handledMaskForABI(3)
	if abi3&llTruncate == 0 {
		t.Fatal("ABI3 must declare TRUNCATE")
	}
	if abi3&llIoctlDev != 0 {
		t.Fatal("ABI3 must not declare IOCTL_DEV")
	}

	abi5 := handledMaskForABI(5)
	if abi5&llIoctlDev == 0 {
		t.Fatal("ABI5 must declare IOCTL_DEV")
	}
	// 高位不能凭空出现
	if abi5>>16 != 0 {
		t.Fatalf("unexpected bits above IOCTL_DEV: %#x", abi5)
	}
}

// 只读掩码只含 执行/读文件/读目录：多了就是给了写权限。
func TestROMask(t *testing.T) {
	m := roMask()
	if m != (llExecute | llReadFile | llReadDir) {
		t.Fatalf("ro mask = %#x", m)
	}
	if m&llWriteFile != 0 || m&llRemoveFile != 0 || m&llMakeReg != 0 {
		t.Fatalf("ro mask grants write-ish access: %#x", m)
	}
}

// 真实内核上的 ABI 探测：不做断言，只记录——CI 内核可能不支持，
// 硬断言会让测试在合法环境里失败。
func TestLandlockABIProbe(t *testing.T) {
	abi := LandlockABI()
	t.Logf("landlock ABI = %d (0 = 内核不支持)", abi)
	if abi < 0 || abi > 32 {
		t.Fatalf("implausible ABI: %d", abi)
	}
}

// 不支持时必须返回明确错误，而不是静默成功——静默成功会让调用方以为已受保护。
func TestApplyLandlockUnsupportedIsExplicit(t *testing.T) {
	if LandlockABI() != 0 {
		t.Skip("内核支持 landlock，跳过不支持路径")
	}
	if err := ApplyLandlock([]string{"/tmp"}, []string{"/usr"}); err != ErrLandlockUnsupported {
		t.Fatalf("expected ErrLandlockUnsupported, got %v", err)
	}
}
