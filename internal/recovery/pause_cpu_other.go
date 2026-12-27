//go:build !windows

package recovery

func readPauseCPU() cpuSample { return cpuSample{} }
