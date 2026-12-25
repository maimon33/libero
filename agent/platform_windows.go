package main

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	defaultState  = `C:\ProgramData\Libero`
	defaultPolicy = `C:\Program Files\Libero\policy.json`
)

// On Windows, access lists protect these files, and Go's file modes say nothing about them.
// install.ps1 limits the state folder. Only administrators can write to Program Files.
func checkPolicyFile(string, os.FileInfo) error { return nil }
func checkPrivate(string, os.FileInfo) error    { return nil }

var (
	kernel32       = syscall.NewLazyDLL("kernel32.dll")
	memoryStatus   = kernel32.NewProc("GlobalMemoryStatusEx")
	diskFreeSpace  = kernel32.NewProc("GetDiskFreeSpaceExW")
	tickCount64    = kernel32.NewProc("GetTickCount64")
	systemDrivePtr = func() *uint16 {
		drive := os.Getenv("SystemDrive")
		if drive == "" {
			drive = "C:"
		}
		p, _ := syscall.UTF16PtrFromString(drive + `\`)
		return p
	}()
)

// platform fills in what Windows offers. It has no load average.
func (s *status) platform() {
	if ms, _, _ := tickCount64.Call(); ms > 0 {
		up := float64(ms) / 1000
		s.UptimeS = &up
	}
	var m struct {
		length, load                                                             uint32
		total, avail, totalPage, availPage, totalVirtual, availVirtual, extended uint64
	}
	m.length = uint32(unsafe.Sizeof(m))
	if ok, _, _ := memoryStatus.Call(uintptr(unsafe.Pointer(&m))); ok != 0 && m.avail <= m.total {
		used, total := m.total-m.avail, m.total
		s.MemUsed, s.MemTotal = &used, &total
	}
	var free, size uint64
	if ok, _, _ := diskFreeSpace.Call(uintptr(unsafe.Pointer(systemDrivePtr)), 0,
		uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&free))); ok != 0 && free <= size {
		used, total := size-free, size
		s.DiskUsed, s.DiskTotal = &used, &total
	}
}
