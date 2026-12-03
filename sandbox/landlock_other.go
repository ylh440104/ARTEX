//go:build !linux

package sandbox

import "errors"

// ErrLandlockUnsupported 在非 Linux 平台上始终返回它。
var ErrLandlockUnsupported = errors.New("landlock 仅在 Linux 上可用")

// LandlockABI 在非 Linux 平台恒为 0。
func LandlockABI() int { return 0 }

// ApplyLandlock 在非 Linux 平台是空操作。
func ApplyLandlock(rwDirs, roDirs []string) error { return ErrLandlockUnsupported }
