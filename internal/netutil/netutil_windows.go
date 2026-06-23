//go:build windows

package netutil

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"
)

func isRootCheck() bool {
	_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	return err == nil
}

func checkNpcapFunc() bool {
	dllPath := os.Getenv("SystemRoot") + "\\System32\\Npcap\\wpcap.dll"
	_, err := os.Stat(dllPath)
	if err == nil {
		return true
	}
	altPath := os.Getenv("SystemRoot") + "\\SysWOW64\\Npcap\\wpcap.dll"
	_, err = os.Stat(altPath)
	return err == nil
}

func haveRawSocketPermission() bool {
	return isRootCheck()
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
		if n == 0 {
			return nil, nil
		}
		return nil, err
	}
	result := make([]byte, n)
	copy(result, buf[:n])
	return result, nil
}
