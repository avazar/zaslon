package netwatch

import (
	"net"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Fingerprint reads the unicast addresses of all adapters in one snapshot.
// On Windows each net.Interface.Addrs call enumerates all adapters again.
func Fingerprint() string {
	fp, err := adapterFingerprint()
	if err != nil {
		return portableFingerprint()
	}
	return fp
}

func adapterFingerprint() (string, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(15000)
	for range 4 {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size > uint32(len(buf)) {
			continue
		}
		if err != nil {
			return "", err
		}
		var addrs []ifaceAddr
		for a := first; size != 0 && a != nil; a = a.Next {
			if a.OperStatus != ifOperUp || a.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
				continue
			}
			name := windows.UTF16PtrToString(a.FriendlyName)
			for u := a.FirstUnicastAddress; u != nil; u = u.Next {
				sa, err := u.Address.Sockaddr.Sockaddr()
				if err != nil {
					return "", err
				}
				switch ip := sa.(type) {
				case *syscall.SockaddrInet4:
					addrs = append(addrs, ifaceAddr{name, net.IP(ip.Addr[:]).String()})
				case *syscall.SockaddrInet6:
					addrs = append(addrs, ifaceAddr{name, net.IP(ip.Addr[:]).String()})
				}
			}
		}
		runtime.KeepAlive(buf)
		return fingerprintOf(addrs, "windows"), nil
	}
	return "", windows.ERROR_BUFFER_OVERFLOW
}
