package http

import (
	"context"
	"crypto/tls"
	"net"
	stdhttp "net/http"
	"time"

	"github.com/Shyntr/shyntr/internal/adapters/iam"
)

// MTLSConfig is the TLS configuration of the opt-in mutual-TLS public listener
// (RFC 8705, slice S4): TLS 1.2 or later, and a client certificate is requested but
// not verified at the handshake. Trust anchors are per client, so the chain is
// verified against the authenticating client's own anchor by
// iam.TLSClientAuthStrategy; the handshake still proves possession of the
// certificate's private key.
func MTLSConfig(serverCert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequestClientCert,
		Certificates: []tls.Certificate{serverCert},
	}
}

// MTLSBaseContext marks every request served by the mutual-TLS listener, so the
// client-authentication strategy can tell it from the plain listener.
func MTLSBaseContext(net.Listener) context.Context {
	return iam.WithMTLSListener(context.Background())
}

// NewMTLSServer is the mutual-TLS public listener: the same handler as the plain
// public listener, served with MTLSConfig and marked by MTLSBaseContext.
func NewMTLSServer(addr string, handler stdhttp.Handler, serverCert tls.Certificate) *stdhttp.Server {
	return &stdhttp.Server{
		Addr:              addr,
		Handler:           handler,
		TLSConfig:         MTLSConfig(serverCert),
		BaseContext:       MTLSBaseContext,
		ReadTimeout:       5 * time.Second,
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
