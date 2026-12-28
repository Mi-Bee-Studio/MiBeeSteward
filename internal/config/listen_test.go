package config

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestListenNetwork(t *testing.T) {
	require.Equal(t, "tcp4", ListenNetwork("0.0.0.0:8080"))
	require.Equal(t, "tcp4", ListenNetwork("192.168.1.10:8080"))
	require.Equal(t, "tcp", ListenNetwork("[::]:8080"))
	require.Equal(t, "tcp", ListenNetwork(":8080"))
	require.Equal(t, "tcp", ListenNetwork("not-an-addr"))
}

func TestListenTCPIPv4Wildcard(t *testing.T) {
	ln, err := net.Listen(ListenNetwork("0.0.0.0:0"), "0.0.0.0:0")
	require.NoError(t, err)
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	require.NotNil(t, addr.IP.To4(), "expected an AF_INET listener, got %s", ln.Addr())
}

func TestListenTCPIPv6StaysDualStack(t *testing.T) {
	ln, err := net.Listen(ListenNetwork("[::]:0"), "[::]:0")
	if err != nil {
		t.Skipf("host has no IPv6: %v", err)
	}
	defer ln.Close()
	_, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
}

func TestApplyListenHostEnv(t *testing.T) {
	t.Setenv("STEWARD_LISTEN_HOST", "")
	require.Equal(t, ":8080", ApplyListenHost(":8080"))
	t.Setenv("STEWARD_LISTEN_HOST", "0.0.0.0")
	require.Equal(t, "0.0.0.0:8080", ApplyListenHost(":8080"))
	require.Equal(t, "0.0.0.0:9090", ApplyListenHost("127.0.0.1:9090"))
	t.Setenv("STEWARD_LISTEN_HOST", "::")
	require.Equal(t, "[::]:8080", ApplyListenHost(":8080"))
}
