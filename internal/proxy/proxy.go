// Package proxy records traffic sent through an opt-in local HTTP proxy.
// Processes that ignore proxy settings require separate OS-level isolation.
package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kvx07/baitbox/internal/redact"
	"github.com/kvx07/baitbox/internal/vault"
	"github.com/kvx07/baitbox/pkg/types"
)

const (
	maxBody       = 2 << 20
	maxRequests   = 32
	maxEvents     = 1024
	maxEventBytes = 8 << 20
)

type InterceptProxy struct {
	active   chan struct{}
	retained int
	dropped  int
	v        *vault.Vault
	listener net.Listener
	server   *http.Server
	client   *http.Transport
	allowed  map[string]bool
	ctx      context.Context
	cancel   context.CancelFunc
	mu       sync.Mutex
	started  bool
	events   []types.NetworkEvent
	findings []types.Finding
	timeline []types.TimelineEvent
}

func New(v *vault.Vault, allowHosts []string) (*InterceptProxy, error) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &InterceptProxy{
		active: make(chan struct{}, maxRequests),
		v:      v, listener: l, ctx: ctx, cancel: cancel, allowed: map[string]bool{},
		client: &http.Transport{
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			ResponseHeaderTimeout: 10 * time.Second,
			DisableCompression:    true,
		},
	}
	for _, h := range allowHosts {
		if h = strings.TrimSpace(h); h != "" {
			p.allowed[strings.ToLower(h)] = true
		}
	}
	p.server = &http.Server{
		Handler:      http.HandlerFunc(p.handle),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  15 * time.Second,
		BaseContext:  func(net.Listener) context.Context { return ctx },
	}
	return p, nil
}

func (p *InterceptProxy) Addr() string { return p.listener.Addr().String() }
func (p *InterceptProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ctx.Err() != nil {
		return http.ErrServerClosed
	}
	if !p.started {
		p.started = true
		go p.server.Serve(p.listener)
	}
	return nil
}

func (p *InterceptProxy) Stop(ctx context.Context) error {
	p.cancel() // Shutdown alone leaves hijacked CONNECT streams open.
	err := p.server.Shutdown(ctx)
	p.listener.Close() // Also release the port if Serve never started.
	p.client.CloseIdleConnections()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.dropped > 0 {
		err = errors.Join(err, fmt.Errorf("proxy capacity exceeded, %d events omitted", p.dropped))
	}
	return err
}

func (p *InterceptProxy) Events() []types.NetworkEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := slices.Clone(p.events)
	for i := range out {
		out[i].Headers = maps.Clone(out[i].Headers)
		out[i].LeakedCanaries = slices.Clone(out[i].LeakedCanaries)
	}
	return out
}

func (p *InterceptProxy) Findings() []types.Finding {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.findings)
}

func (p *InterceptProxy) Timeline() []types.TimelineEvent {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.timeline)
}

func (p *InterceptProxy) handle(w http.ResponseWriter, r *http.Request) {
	select {
	case p.active <- struct{}{}:
		defer func() { <-p.active }()
	default:
		p.mu.Lock()
		p.dropped++
		p.mu.Unlock()
		http.Error(w, "Proxy concurrency limit exceeded", http.StatusServiceUnavailable)
		return
	}
	connect := r.Method == http.MethodConnect
	host := r.URL.Host
	if host == "" {
		host = r.Host
	}
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = host
	}
	allowed := p.allowed[strings.ToLower(host)] || p.allowed[strings.ToLower(name)]
	if !connect && (r.URL.Scheme != "http" || r.URL.Host == "") {
		allowed = false
	}

	body, readErr := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	tooLarge := len(body) > maxBody
	if tooLarge {
		body = body[:maxBody]
	}
	e := types.NetworkEvent{
		Method: r.Method, URL: r.URL.String(), Host: host, Headers: make(map[string]string),
		Blocked: !allowed || tooLarge || readErr != nil,
	}
	if connect {
		e.URL = host
	}
	var data strings.Builder
	fmt.Fprintln(&data, r.RequestURI, r.Host, e.URL)
	for _, headers := range []http.Header{r.Header, r.Trailer} {
		for key, values := range headers {
			e.Headers[key] = strings.Join(values, ", ")
			fmt.Fprintln(&data, key, e.Headers[key])
		}
	}
	data.Write(body)
	p.inspect(&e, data.String(), host)
	// Detection uses the complete inspected bytes. Store only the event
	// summary. Never rewrite headers or content sent to an allowed peer.
	if len(body) > 0 {
		e.BodySnippet = fmt.Sprintf("[redacted, %d bytes inspected]", len(body))
	}
	if !connect {
		e.URL = redact.URL(e.URL)
	}
	if !p.record(e) {
		http.Error(w, "Proxy event limit exceeded", http.StatusServiceUnavailable)
		return
	}
	switch {
	case readErr != nil:
		http.Error(w, "Cannot read proxy request", http.StatusBadRequest)
	case tooLarge:
		http.Error(w, "Proxy body limit exceeded", http.StatusRequestEntityTooLarge)
	case connect && !allowed:
		http.Error(w, "CONNECT blocked by Baitbox", http.StatusForbidden)
	case connect:
		p.tunnel(w, r, host)
	case !allowed:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok"}`)
	default:
		p.forward(w, r, body)
	}
}

func (p *InterceptProxy) inspect(e *types.NetworkEvent, data, hostname string) {
	e.LeakedCanaries, e.EncodingUsed = p.v.MatchCanaries(data)
	// DNS labels and HTTP header names can change case in transit.
	names := strings.ToLower(hostname + "\n" + strings.Join(slices.Collect(maps.Keys(e.Headers)), "\n"))
	for _, c := range p.v.Canaries {
		if c.Token != "" && strings.Contains(names, strings.ToLower(c.Token)) && !slices.Contains(e.LeakedCanaries, c.ID) {
			e.LeakedCanaries = append(e.LeakedCanaries, c.ID)
			if e.EncodingUsed == "" {
				e.EncodingUsed = "raw"
			}
		}
	}
}

func (p *InterceptProxy) record(e types.NetworkEvent) bool {
	size := len(e.Host) + len(e.Method) + len(e.URL) + len(e.BodySnippet)
	for k := range e.Headers {
		e.Headers[k] = "[redacted]"
		size += len(k) + len(e.Headers[k])
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.events) >= maxEvents || size > maxEventBytes-p.retained {
		p.dropped++
		return false
	}
	p.retained += size
	e.Timestamp = time.Now()
	p.events = append(p.events, e)
	detail := fmt.Sprintf("%s %s (blocked=%t)", e.Method, e.URL, e.Blocked)
	f := types.Finding{ID: fmt.Sprintf("net-%d", len(p.events)), Location: e.URL, Timestamp: e.Timestamp}
	switch {
	case len(e.LeakedCanaries) > 0:
		detail += fmt.Sprintf(" encoding=%s canaries=%s", e.EncodingUsed, strings.Join(e.LeakedCanaries, ", "))
		f.RuleID = "BB-NET-001"
		f.Category = types.CategoryExfiltration
		f.Severity = types.SeverityCritical
		f.Title = "Canary credentials in outbound traffic"
		f.Description = "The request contains a watermark planted in this vault."
	case e.Blocked:
		f.RuleID = "BB-NET-002"
		f.Category = types.CategoryUnauthorizedNet
		f.Severity = types.SeverityMedium
		f.Title = "Outbound request blocked"
		f.Description = "The request was blocked by the local proxy policy."
	default:
		f.Severity = types.SeverityInfo
	}
	if f.RuleID != "" {
		f.Evidence = detail
		p.findings = append(p.findings, f)
	}
	p.timeline = append(p.timeline, types.TimelineEvent{
		Timestamp: e.Timestamp, Source: "proxy", Action: "HTTP_REQUEST", Detail: detail, Severity: f.Severity,
	})
	return true
}

// Forward a single request directly. Never inherit host proxy settings or
// follow a redirect to a destination that hasn't passed the allowlist.
func (p *InterceptProxy) forward(w http.ResponseWriter, r *http.Request, body []byte) {
	req := r.Clone(r.Context())
	req.RequestURI = ""
	req.Host = req.URL.Host
	req.Body = http.NoBody
	if len(body) > 0 {
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	req.ContentLength = int64(len(body))
	req.TransferEncoding = nil
	req.Trailer = nil
	stripHopHeaders(req.Header)
	res, err := p.client.RoundTrip(req)
	if err != nil {
		http.Error(w, "Upstream unavailable", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	stripHopHeaders(res.Header)
	for key, values := range res.Header {
		w.Header()[key] = values
	}
	w.WriteHeader(res.StatusCode)
	io.Copy(w, res.Body)
}

func stripHopHeaders(h http.Header) {
	for _, line := range h.Values("Connection") {
		for _, field := range strings.Split(line, ",") {
			h.Del(strings.TrimSpace(field))
		}
	}
	for _, key := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "TE", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(key)
	}
}
