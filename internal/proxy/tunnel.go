package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/kvx07/baitbox/pkg/types"
)

func (p *InterceptProxy) tunnel(w http.ResponseWriter, r *http.Request, host string) {
	dialer := net.Dialer{Timeout: 5 * time.Second}
	upstream, err := dialer.DialContext(r.Context(), "tcp", host)
	if err != nil {
		http.Error(w, "CONNECT destination unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	client, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	stop := context.AfterFunc(p.ctx, func() { client.Close(); upstream.Close() })
	defer stop()
	client.SetDeadline(time.Time{})
	if _, err = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(client, upstream)
		client.Close()
	}()
	// Include pipelined bytes already buffered by net/http.
	p.observeHello(client, rw.Reader, upstream, host)
	io.Copy(upstream, rw.Reader)
	upstream.(*net.TCPConn).CloseWrite()
	<-done
}

// helloReader passes the initial TLS records straight through to the peer
// while crypto/tls parses the ClientHello. Discard all locally generated TLS
// writes. The real TLS session is always between the client and its peer.
type helloReader struct {
	net.Conn
	reader io.Reader
}

func (c helloReader) Read(b []byte) (int, error)  { return c.reader.Read(b) }
func (c helloReader) Write(b []byte) (int, error) { return len(b), nil }

func (p *InterceptProxy) observeHello(client net.Conn, reader *bufio.Reader, upstream net.Conn, host string) {
	first, err := reader.Peek(1)
	if err != nil || first[0] != 0x16 {
		return
	}
	observer := helloReader{client, io.TeeReader(io.LimitReader(reader, 128<<10), upstream)}
	server := tls.Server(observer, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			sni := hello.ServerName
			e := types.NetworkEvent{Method: http.MethodConnect, Host: host, URL: host + " SNI=" + sni}
			p.inspect(&e, sni, sni)
			if len(e.LeakedCanaries) > 0 {
				p.record(e)
			}
			return nil, errors.New("finished reading ClientHello")
		},
	})
	_ = server.Handshake()
}
