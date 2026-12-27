package recovery

import (
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var getSystemTimes = windows.NewLazySystemDLL("kernel32.dll").NewProc("GetSystemTimes")

func fileTicks(f windows.Filetime) uint64 {
	return uint64(f.HighDateTime)<<32 | uint64(f.LowDateTime)
}

func readPauseCPU() cpuSample {
	var idle, kernel, user, born, exit, workerKernel, workerUser windows.Filetime
	ok, _, _ := getSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if ok == 0 || windows.GetProcessTimes(windows.CurrentProcess(), &born, &exit, &workerKernel, &workerUser) != nil {
		return cpuSample{}
	}
	return cpuSample{time.Now(), fileTicks(kernel) + fileTicks(user), fileTicks(idle), fileTicks(workerKernel) + fileTicks(workerUser)}
}
