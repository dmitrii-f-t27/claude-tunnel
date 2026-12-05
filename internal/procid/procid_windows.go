//go:build windows

package procid

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	tcpTableOwnerPIDAll           = 5
	mibTCPStateEstab              = 5
	processCommandLineInformation = 60
	statusInfoLengthMismatch      = 0xc0000004
)

var (
	iphlpapi                      = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable       = iphlpapi.NewProc("GetExtendedTcpTable")
	ntdll                         = windows.NewLazySystemDLL("ntdll.dll")
	procNtQueryInformationProcess = ntdll.NewProc("NtQueryInformationProcess")
)

type mibTCPRowOwnerPID struct {
	state      uint32
	localAddr  uint32
	localPort  uint32
	remoteAddr uint32
	remotePort uint32
	owningPID  uint32
}

type mibTCP6RowOwnerPID struct {
	localAddr     [16]byte
	localScopeID  uint32
	localPort     uint32
	remoteAddr    [16]byte
	remoteScopeID uint32
	remotePort    uint32
	state         uint32
	owningPID     uint32
}

type unicodeString struct {
	length        uint16
	maximumLength uint16
	_             uint32
	buffer        *uint16
}

func newPlatformResolverDefaults(r *Resolver) {
	r.lookupTable = enumTCPOwners
	r.runPS = queryProcessCmdline
}

func ntohs(raw uint32) uint16 {
	return uint16((raw&0xff)<<8) | uint16((raw>>8)&0xff)
}

func isLoopback6(ip [16]byte) bool {
	for i := 0; i < 15; i++ {
		if ip[i] != 0 {
			return false
		}
	}
	return ip[15] == 1
}

func enumTCPOwners(proxyPort uint16) (map[uint16]NetstatPeer, error) {
	out := make(map[uint16]NetstatPeer)
	err4 := collectTCPTable(windows.AF_INET, proxyPort, out)
	err6 := collectTCPTable(windows.AF_INET6, proxyPort, out)
	if err4 != nil && err6 != nil {
		return nil, err4
	}
	return out, nil
}

func collectTCPTable(af uint32, proxyPort uint16, out map[uint16]NetstatPeer) error {
	var size uint32 = 16384
	var buf []byte
	for attempt := 0; attempt < 5; attempt++ {
		buf = make([]byte, size)
		ret, _, _ := procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tcpTableOwnerPIDAll),
			0,
		)
		if ret == 0 {
			break
		}
		if ret == uintptr(windows.ERROR_INSUFFICIENT_BUFFER) {
			if size == 0 || size > 64<<20 {
				return windows.ERROR_INSUFFICIENT_BUFFER
			}
			continue
		}
		return windows.Errno(ret)
	}
	if len(buf) < 4 {
		return errors.New("short tcp table")
	}
	num := int(binary.LittleEndian.Uint32(buf[:4]))
	switch af {
	case windows.AF_INET:
		rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		if maxRows := (len(buf) - 4) / rowSize; num > maxRows {
			num = maxRows
		}
		for i := 0; i < num; i++ {
			row := *(*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
			if row.state != mibTCPStateEstab || row.owningPID == 0 {
				continue
			}
			if byte(row.localAddr) != 127 || byte(row.remoteAddr) != 127 {
				continue
			}
			if ntohs(row.remotePort) != proxyPort {
				continue
			}
			if lp := ntohs(row.localPort); lp != 0 && lp != proxyPort {
				out[lp] = NetstatPeer{PID: int(row.owningPID)}
			}
		}
	case windows.AF_INET6:
		rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
		if maxRows := (len(buf) - 4) / rowSize; num > maxRows {
			num = maxRows
		}
		for i := 0; i < num; i++ {
			row := *(*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4+i*rowSize]))
			if row.state != mibTCPStateEstab || row.owningPID == 0 {
				continue
			}
			if !isLoopback6(row.localAddr) || !isLoopback6(row.remoteAddr) {
				continue
			}
			if ntohs(row.remotePort) != proxyPort {
				continue
			}
			if lp := ntohs(row.localPort); lp != 0 && lp != proxyPort {
				out[lp] = NetstatPeer{PID: int(row.owningPID)}
			}
		}
	}
	return nil
}

func queryProcessCmdline(pid int) (string, error) {
	if pid <= 0 {
		return "", nil
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)

	var exePath string
	for _, bufLen := range []uint32{1024, 32768} {
		exeBuf := make([]uint16, bufLen)
		n := bufLen
		if err := windows.QueryFullProcessImageName(h, 0, &exeBuf[0], &n); err == nil {
			exePath = windows.UTF16ToString(exeBuf[:n])
			break
		} else if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return "", err
		}
	}
	base := strings.ToLower(filepath.Base(exePath))
	if base == "node.exe" || base == "bun.exe" {
		if cmd := queryWinCommandLine(h); cmd != "" {
			return cmd, nil
		}
	}
	return exePath, nil
}

func queryWinCommandLine(h windows.Handle) string {
	var needed uint32 = 4096
	for attempt := 0; attempt < 2; attempt++ {
		if needed < 32 {
			needed = 4096
		}
		if needed > 1<<20 {
			return ""
		}
		buf := make([]byte, needed)
		var retLen uint32
		st, _, _ := procNtQueryInformationProcess.Call(
			uintptr(h),
			uintptr(processCommandLineInformation),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			uintptr(unsafe.Pointer(&retLen)),
		)
		if uint32(st) == statusInfoLengthMismatch && retLen > needed {
			needed = retLen
			continue
		}
		if st != 0 || len(buf) < int(unsafe.Sizeof(unicodeString{})) {
			return ""
		}
		us := (*unicodeString)(unsafe.Pointer(&buf[0]))
		if us.length == 0 || us.length%2 != 0 || us.buffer == nil {
			return ""
		}
		base := uintptr(unsafe.Pointer(&buf[0]))
		end := base + uintptr(len(buf))
		bufPtr := uintptr(unsafe.Pointer(us.buffer))
		if bufPtr < base || bufPtr+uintptr(us.length) > end {
			return ""
		}
		off := int(bufPtr - base)
		n := int(us.length / 2)
		u16 := make([]uint16, n)
		for i := 0; i < n; i++ {
			u16[i] = binary.LittleEndian.Uint16(buf[off+i*2 : off+i*2+2])
		}
		return strings.TrimSpace(windows.UTF16ToString(u16))
	}
	return ""
}
