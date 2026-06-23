//go:build linux || darwin

package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

func isRootCheck() bool {
	return os.Geteuid() == 0
}

func checkNpcapFunc() bool {
	// Npcap is Windows-only
	return false
}

func haveRawSocketPermission() bool {
	return os.Geteuid() == 0
}

func sendUDPProbeFunc(target netip.Addr, port int, payload []byte, timeout time.Duration) ([]byte, error) {
	addr := net.JoinHostPort(target.String(), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	result := make([]byte, n)
	copy(result, buf[:n])
	return result, nil
}

func sendTCPProbeFunc(target netip.Addr, port int, payload []byte, timeout time.Duration) ([]byte, error) {
	addr := net.JoinHostPort(target.String(), fmt.Sprintf("%d", port))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if len(payload) > 0 {
		if _, err := conn.Write(payload); err != nil {
			return nil, err
		}
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		// Return empty but no error for banners that send nothing on connect
		if n == 0 {
			return nil, nil
		}
		return nil, err
	}
	result := make([]byte, n)
	copy(result, buf[:n])
	return result, nil
}
