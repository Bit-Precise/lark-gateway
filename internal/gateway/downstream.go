package gateway

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/coder/websocket"
)

type connectionView struct {
	ID       string     `json:"connection_id"`
	At       time.Time  `json:"connected_at"`
	IP       string     `json:"client_ip"`
	UA       *string    `json:"user_agent"`
	LastPing *time.Time `json:"last_ping_at,omitempty"`
}

type socketView struct {
	App              string          `json:"app_id"`
	Consumer         string          `json:"consumer_id"`
	State            string          `json:"state"`
	Connection       *connectionView `json:"connection,omitempty"`
	LastDisconnected *string         `json:"last_disconnected_at,omitempty"`
}

type downstream struct {
	u          *upstreams
	generation *upstreamConnection
	consumer   consumerView
	meta       connectionView
	ws         *websocket.Conn
	ctx        context.Context
	cancel     context.CancelFunc
	out        chan outbound
}

type outbound struct {
	frames    [][]byte
	completed func(error)
	deadline  time.Time
}

func (u *upstreams) dropLocked(a *appRuntime, d *downstream) {
	if a.clients[d.consumer.ID] != d {
		return
	}
	delete(a.clients, d.consumer.ID)
	d.cancel()
	endedAt := time.Now().UTC().Format("2006-01-02T15:04:05.000000000Z")
	u.wg.Go(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		u.s.db.ExecContext(ctx, `INSERT INTO downstream_disconnects(consumer_id,disconnected_at) VALUES($1,$2)
		ON CONFLICT(consumer_id) DO UPDATE SET disconnected_at=GREATEST(downstream_disconnects.disconnected_at,excluded.disconnected_at)`, d.consumer.ID, endedAt)
	})
}

func (s *Server) acceptWebSocket(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	value, device := q.Get("ticket"), q.Get("device_id")
	service, err := strconv.ParseInt(q.Get("service_id"), 10, 32)
	if err != nil || device == "" {
		writeError(w, r, errInvalid)
		return
	}
	if value == "" {
		writeError(w, r, errUnauthenticated)
		return
	}
	s.policyMu.Lock()
	if s.ctx.Err() != nil {
		s.policyMu.Unlock()
		writeError(w, r, errUnavailable)
		return
	}
	u := s.upstream
	u.mu.Lock()
	t, ok := u.tickets[value]
	if !ok || t.device != device || t.service != int32(service) || !time.Now().Before(t.expires) {
		u.mu.Unlock()
		s.policyMu.Unlock()
		writeError(w, r, errUnauthenticated)
		return
	}
	a := u.apps[t.consumer.AppUUID]
	if a == nil || a.connection != t.generation {
		u.mu.Unlock()
		s.policyMu.Unlock()
		writeError(w, r, errUnavailable)
		return
	}
	u.mu.Unlock()
	c, err := lookupConsumer(r.Context(), s.db, t.consumer.AppID, t.consumer.ID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && c.Version != t.consumer.Version {
		s.policyMu.Unlock()
		writeError(w, r, errUnauthenticated)
		return
	}
	if err != nil {
		s.policyMu.Unlock()
		writeError(w, r, err)
		return
	}
	if c.Status != "enabled" || c.AppStatus != "enabled" {
		s.policyMu.Unlock()
		writeError(w, r, errForbidden)
		return
	}
	u.mu.Lock()
	if a.connection != t.generation {
		u.mu.Unlock()
		s.policyMu.Unlock()
		writeError(w, r, errUnavailable)
		return
	}
	// Keep the generation stable across the upgrade and replace only on success.
	socket, err := websocket.Accept(w, r, nil)
	if err != nil {
		u.mu.Unlock()
		s.policyMu.Unlock()
		return
	}
	u.removeTicketLocked(value)
	if old := a.clients[c.ID]; old != nil {
		u.dropLocked(a, old)
	}
	ctx, cancel := context.WithCancel(t.generation.ctx)
	d := &downstream{u: u, generation: t.generation, consumer: c, meta: connectionView{
		ID: newID(), At: time.Now().UTC(), IP: s.clientIP(r), UA: userAgent(r),
	}, ws: socket, ctx: ctx, cancel: cancel, out: make(chan outbound, 32)}
	a.clients[c.ID] = d
	u.wg.Add(1)
	u.mu.Unlock()
	s.policyMu.Unlock()
	defer u.wg.Done()
	d.run()
}

func (d *downstream) queue(msg outbound) bool {
	select {
	case <-d.ctx.Done():
		return false
	default:
	}
	select {
	case d.out <- msg:
		return true
	default:
		d.cancel()
		return false
	}
}

func (d *downstream) run() {
	var workers sync.WaitGroup
	workers.Go(d.writeLoop)
	defer func() {
		d.cancel()
		d.ws.CloseNow()
		workers.Wait()
		d.u.mu.Lock()
		d.u.dropLocked(d.generation.owner, d)
		d.u.mu.Unlock()
	}()
	d.ws.SetReadLimit(1 << 20)
	interval := time.Duration(downstreamConfig.PingInterval) * time.Second
	until := time.Now().Add(3 * interval)
	for {
		read, cancel := context.WithDeadline(d.ctx, until)
		typ, data, err := d.ws.Read(read)
		cancel()
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := decodeFrame(data)
		if err != nil || f.service != d.generation.service {
			continue
		}
		if f.method == 0 && f.get("type") == "ping" {
			now := time.Now().UTC()
			until = now.Add(3 * interval)
			d.u.mu.Lock()
			d.meta.LastPing = &now
			d.u.mu.Unlock()
			f.headers = []header{{"type", "pong"}}
			f.payload = []byte(jsonText(downstreamConfig))
			d.queue(outbound{frames: [][]byte{f.bytes()}, deadline: now.Add(time.Second)})
			continue
		}
		if f.method == 1 {
			d.generation.reply(d.u, d, f, data)
		}
	}
}

func (d *downstream) writeLoop() {
	for {
		select {
		case <-d.ctx.Done():
			for {
				select {
				case msg := <-d.out:
					if msg.completed != nil {
						msg.completed(d.ctx.Err())
					}
				default:
					return
				}
			}
		case msg := <-d.out:
			ctx, cancel := context.WithDeadline(d.ctx, msg.deadline)
			var err error
			for _, data := range msg.frames {
				err = d.ws.Write(ctx, websocket.MessageBinary, data)
				if err != nil {
					break
				}
			}
			cancel()
			if msg.completed != nil {
				msg.completed(err)
			}
			if err != nil {
				d.cancel()
			}
		}
	}
}

func (u *upstreams) socketStatus(c consumerView) socketView {
	s := socketView{App: c.AppID, Consumer: c.ID, State: "disconnected"}
	if c.Status != "enabled" || c.AppStatus != "enabled" {
		s.State = "disabled"
		return s
	}
	if a := u.apps[c.AppUUID]; a != nil {
		if d := a.clients[c.ID]; d != nil && d.ctx.Err() == nil {
			meta := d.meta
			s.Connection = &meta
			s.State = "connected"
		}
	}
	return s
}

func (s *Server) addLastDisconnect(ctx context.Context, v *socketView) error {
	err := s.db.QueryRowContext(ctx, "SELECT disconnected_at FROM downstream_disconnects WHERE consumer_id=$1", v.Consumer).Scan(&v.LastDisconnected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

func (s *Server) getWebSocket(w http.ResponseWriter, r *http.Request, u user) error {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	c, err := authorizedConsumer(r, s.db, u, false, false)
	if err != nil {
		return err
	}
	s.upstream.mu.Lock()
	result := s.upstream.socketStatus(c)
	s.upstream.mu.Unlock()
	if err := s.addLastDisconnect(r.Context(), &result); err != nil {
		return err
	}
	noCache(w)
	writeJSON(w, 200, result)
	return nil
}

func (s *Server) listWebSockets(w http.ResponseWriter, r *http.Request, _ user) error {
	q := r.URL.Query()
	p, err := pageParams(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	filter := q.Get("state")
	if filter != "" && !amongst(filter, "connected", "disconnected", "disabled") {
		return errInvalid
	}
	from := consumerJoin + "WHERE c.status<>'deleted' AND a.status<>'deleted'"
	args := []any{}
	if app := q.Get("app_id"); app != "" {
		if !appIDPattern.MatchString(app) {
			return errInvalid
		}
		from += " AND a.app_id=" + bind(len(args)+1)
		args = append(args, app)
	}
	if consumer := q.Get("consumer_id"); consumer != "" {
		if !validUUID(consumer) {
			return errInvalid
		}
		from += " AND c.id=lower(" + bind(len(args)+1) + ")"
		args = append(args, consumer)
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	consumers, err := records(ctx, s.db, "SELECT "+consumerColumns+from+" ORDER BY a.app_id,c.id", args, scanConsumer)
	if err != nil {
		return err
	}
	result := make([]socketView, 0, len(consumers))
	s.upstream.mu.Lock()
	for _, c := range consumers {
		entry := s.upstream.socketStatus(c)
		if filter == "" || entry.State == filter {
			result = append(result, entry)
		}
	}
	s.upstream.mu.Unlock()
	out := slicePage(result, p)
	for i := range out.Data {
		if err := s.addLastDisconnect(ctx, &out.Data[i]); err != nil {
			return err
		}
	}
	noCache(w)
	writeJSON(w, 200, out)
	return nil
}
