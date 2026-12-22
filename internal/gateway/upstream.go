package gateway

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type clientConfig struct {
	PingInterval      int
	ReconnectCount    int
	ReconnectInterval int
	ReconnectNonce    int
}

var downstreamConfig = clientConfig{30, -1, 5, 3}

type wsTicket struct {
	token, device string
	consumer      consumerView
	generation    *upstreamConnection
	service       int32
	expires       time.Time
}

type tokenCache struct {
	version int
	value   string
	expires time.Time
}

type upstreams struct {
	s                 *Server
	mu                sync.Mutex
	apps              map[string]*appRuntime
	tails             map[string]chan struct{}
	tickets           map[string]wsTicket
	ticketsByConsumer map[string]map[string]struct{}
	wg                sync.WaitGroup
	tokenMu           sync.Mutex
	tokens            map[string]tokenCache
}

type appRuntime struct {
	a          appRow
	ctx        context.Context
	cancel     context.CancelFunc
	done       chan struct{}
	state      string
	connection *upstreamConnection
	clients    map[string]*downstream
	botID      string
}

type upstreamConnection struct {
	owner         *appRuntime
	ctx           context.Context
	cancel        context.CancelFunc
	ws            *websocket.Conn
	service       int32
	interval      atomic.Int64
	pong          atomic.Int64
	pendingMu     sync.Mutex
	pending       map[string]*delivery
	timers        sync.WaitGroup
	groups        map[string]*fragments // Used by this connection's read loop only.
	fragmentBytes int
}

func newUpstreams(s *Server) *upstreams {
	return &upstreams{s: s, apps: map[string]*appRuntime{}, tails: map[string]chan struct{}{}, tickets: map[string]wsTicket{}, ticketsByConsumer: map[string]map[string]struct{}{}, tokens: map[string]tokenCache{}}
}

func (u *upstreams) load() error {
	rows, err := records(u.s.ctx, u.s.db, "SELECT "+appColumns+" FROM apps a WHERE a.status<>'deleted'", nil, scanApp)
	if err != nil {
		return err
	}
	for _, a := range rows {
		u.reconcile(a)
	}
	return nil
}

func (u *upstreams) reconcile(a appRow) {
	if u.s.ctx.Err() != nil {
		return
	}
	u.mu.Lock()
	old := u.apps[a.ID]
	previous := u.tails[a.ID]
	if old != nil {
		old.cancel()
		u.disconnectAllLocked(old)
		delete(u.apps, a.ID)
	}
	u.mu.Unlock()
	u.tokenMu.Lock()
	delete(u.tokens, a.ID)
	u.tokenMu.Unlock()
	if a.Status == "deleted" {
		return
	}
	ctx, cancel := context.WithCancel(u.s.ctx)
	worker := &appRuntime{a: a, ctx: ctx, cancel: cancel, done: make(chan struct{}), state: "disabled", clients: map[string]*downstream{}}
	if a.Status == "enabled" {
		worker.state = "connecting"
	}
	u.mu.Lock()
	u.apps[a.ID] = worker
	u.tails[a.ID] = worker.done
	u.mu.Unlock()
	u.wg.Go(func() {
		defer func() {
			close(worker.done)
			u.mu.Lock()
			if u.tails[a.ID] == worker.done {
				delete(u.tails, a.ID)
			}
			u.mu.Unlock()
		}()
		// The previous worker closes its connection before the next one can dial.
		if previous != nil {
			<-previous
		}
		if ctx.Err() == nil {
			u.run(worker)
		}
	})
}

func (u *upstreams) state(id string) string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if a := u.apps[id]; a != nil {
		return a.state
	}
	return "disconnected"
}

func (u *upstreams) close() {
	u.mu.Lock()
	for _, a := range u.apps {
		a.cancel()
		u.disconnectAllLocked(a)
	}
	u.mu.Unlock()
	u.wg.Wait()
}

func (u *upstreams) disconnectAllLocked(a *appRuntime) {
	for id, client := range a.clients {
		u.dropLocked(a, client)
		delete(a.clients, id)
	}
	for value, ticket := range u.tickets {
		if ticket.consumer.AppUUID == a.a.ID {
			u.removeTicketLocked(value)
		}
	}
}

func (u *upstreams) invalidateConsumer(appID, consumerID string, disconnect bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if app := u.apps[appID]; app != nil {
		if client := app.clients[consumerID]; client != nil {
			if disconnect {
				u.dropLocked(app, client)
			} else {
				client.responsePolicyVersion.Add(1)
			}
		}
	}
	for ticket := range u.ticketsByConsumer[consumerID] {
		u.removeTicketLocked(ticket)
	}
}

func (u *upstreams) removeTicketLocked(value string) {
	if ticket, ok := u.tickets[value]; ok {
		issued := u.ticketsByConsumer[ticket.consumer.ID]
		delete(issued, value)
		if len(issued) == 0 {
			delete(u.ticketsByConsumer, ticket.consumer.ID)
		}
		delete(u.tickets, value)
	}
}

func (u *upstreams) ticket(c consumerView) (wsTicket, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	a := u.apps[c.AppUUID]
	if a == nil || a.connection == nil {
		return wsTicket{}, false
	}
	now := time.Now()
	for value, t := range u.tickets {
		if now.After(t.expires) {
			u.removeTicketLocked(value)
		}
	}
	issued := u.ticketsByConsumer[c.ID]
	if len(issued) >= 16 || len(u.tickets) >= 10000 {
		return wsTicket{}, false
	}
	if issued == nil {
		issued = map[string]struct{}{}
		u.ticketsByConsumer[c.ID] = issued
	}
	t := wsTicket{token: newSecret(), device: newID(), consumer: c, generation: a.connection, service: a.connection.service, expires: now.Add(time.Minute)}
	u.tickets[t.token] = t
	issued[t.token] = struct{}{}
	return t, true
}

func (u *upstreams) run(a *appRuntime) {
	var profiles sync.WaitGroup
	profiles.Go(func() {
		u.refreshProfile(a)
		if a.a.Status != "enabled" {
			return
		}
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-a.ctx.Done():
				return
			case <-ticker.C:
				u.refreshProfile(a)
			}
		}
	})
	defer profiles.Wait()
	if a.a.Status != "enabled" {
		return
	}
	backoff := 2 * time.Second
	for a.ctx.Err() == nil {
		u.mu.Lock()
		a.state = "connecting"
		u.mu.Unlock()
		conn, config, err := u.dial(a)
		if err == nil {
			u.mu.Lock()
			a.connection, a.state = conn, "connected"
			u.mu.Unlock()
			conn.serve(u, config)
			u.mu.Lock()
			a.connection = nil
			a.state = "disconnected"
			u.disconnectAllLocked(a)
			u.mu.Unlock()
			backoff = 2 * time.Second
		} else {
			u.mu.Lock()
			a.state = "disconnected"
			u.mu.Unlock()
			if a.ctx.Err() == nil {
				slog.Info("Feishu WebSocket unavailable", "app_id", a.a.AppID)
			}
		}
		timer := time.NewTimer(backoff)
		select {
		case <-a.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (u *upstreams) dial(a *appRuntime) (*upstreamConnection, clientConfig, error) {
	var result struct {
		Code *int
		Data struct {
			URL          string
			ClientConfig clientConfig
		}
	}
	ctx, cancel := context.WithTimeout(a.ctx, 10*time.Second)
	defer cancel()
	secret, err := u.s.db.secret(a.a)
	if err != nil {
		return nil, clientConfig{}, err
	}
	err = u.s.feishuJSON(ctx, http.MethodPost, "/callback/ws/endpoint", nil, "", map[string]string{"AppID": a.a.AppID, "AppSecret": secret}, &result)
	if err != nil || result.Code == nil || *result.Code != 0 {
		return nil, result.Data.ClientConfig, errUnavailable
	}
	target, err := url.Parse(result.Data.URL)
	if err != nil || target.Host == "" || target.User != nil || target.Fragment != "" ||
		(target.Scheme != "wss" && !(u.s.config.FeishuURL.Scheme == "http" && target.Scheme == "ws" && target.Host == u.s.config.FeishuURL.Host)) {
		return nil, result.Data.ClientConfig, errors.New("invalid upstream WebSocket address")
	}
	value, err := strconv.ParseInt(target.Query().Get("service_id"), 10, 32)
	if err != nil {
		return nil, result.Data.ClientConfig, err
	}
	ws, resp, err := websocket.Dial(ctx, target.String(), &websocket.DialOptions{HTTPClient: u.s.client})
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		return nil, result.Data.ClientConfig, errors.New("failed to connect upstream WebSocket")
	}
	ws.SetReadLimit(8 << 20)
	live, cancelLive := context.WithCancel(a.ctx)
	c := &upstreamConnection{owner: a, ctx: live, cancel: cancelLive, ws: ws, service: int32(value), pending: map[string]*delivery{}, groups: map[string]*fragments{}}
	return c, result.Data.ClientConfig, nil
}

func (c *upstreamConnection) serve(u *upstreams, config clientConfig) {
	c.setInterval(config.PingInterval)
	c.pong.Store(time.Now().UnixNano())
	var background sync.WaitGroup
	background.Go(c.heartbeat)
	defer func() {
		c.cancel()
		c.ws.CloseNow()
		c.pendingMu.Lock()
		for _, d := range c.pending {
			if d.timer.Stop() {
				c.timers.Done()
			}
		}
		c.pending = map[string]*delivery{}
		c.pendingMu.Unlock()
		background.Wait()
		c.timers.Wait()
	}()
	for {
		typ, body, err := c.ws.Read(c.ctx)
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			continue
		}
		f, err := decodeFrame(body)
		if err != nil {
			continue
		}
		if f.method == 0 && f.get("type") == "pong" {
			c.pong.Store(time.Now().UnixNano())
			var next clientConfig
			if decodeJSON(f.payload, &next) == nil && next.PingInterval > 0 {
				c.setInterval(next.PingInterval)
			}
			continue
		}
		if f.method == 0 && f.get("type") == "ping" {
			f.headers = []header{{"type", "pong"}}
			f.payload = []byte(jsonText(config))
			c.write(f.bytes(), time.Now().Add(time.Second))
			continue
		}
		if f.method == 1 {
			c.receive(u, f, body)
		}
	}
}

func (c *upstreamConnection) setInterval(seconds int) {
	if seconds <= 0 {
		seconds = 30
	}
	c.interval.Store(int64(min(seconds, 600)))
}

func (c *upstreamConnection) heartbeat() {
	for {
		interval := time.Duration(c.interval.Load()) * time.Second
		timer := time.NewTimer(interval)
		select {
		case <-c.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		if time.Since(time.Unix(0, c.pong.Load())) > 2*interval {
			c.cancel()
			return
		}
		ping := frame{service: c.service, headers: []header{{"type", "ping"}}}
		if c.write(ping.bytes(), time.Now().Add(2*time.Second)) != nil {
			c.cancel()
			return
		}
	}
}

func (c *upstreamConnection) write(data []byte, deadline time.Time) error {
	ctx, cancel := context.WithDeadline(c.ctx, deadline)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, data)
}

func (u *upstreams) accessToken(ctx context.Context, a appRow) (string, error) {
	u.tokenMu.Lock()
	cached := u.tokens[a.ID]
	u.tokenMu.Unlock()
	if cached.version == a.Version && time.Now().Before(cached.expires) {
		return cached.value, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	secret, err := u.s.db.secret(a)
	if err != nil {
		return "", err
	}
	var result struct {
		Code   *int
		Token  string `json:"tenant_access_token"`
		Expire int    `json:"expire"`
	}
	err = u.s.feishuJSON(ctx, "POST", "/open-apis/auth/v3/tenant_access_token/internal", nil, "", map[string]string{"app_id": a.AppID, "app_secret": secret}, &result)
	if err != nil || result.Code == nil || *result.Code != 0 || result.Token == "" {
		return "", errUnavailable
	}
	u.tokenMu.Lock()
	if u.tokens[a.ID].version <= a.Version {
		seconds := max(0, min(result.Expire, 7200)-60)
		u.tokens[a.ID] = tokenCache{a.Version, result.Token, time.Now().Add(time.Duration(seconds) * time.Second)}
	}
	u.tokenMu.Unlock()
	return result.Token, nil
}

func (u *upstreams) refreshProfile(a *appRuntime) {
	ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
	defer cancel()
	token, err := u.accessToken(ctx, a.a)
	if err != nil {
		return
	}
	var info struct {
		Code int
		Data struct {
			App struct {
				Name   string `json:"app_name"`
				Avatar string `json:"avatar_url"`
			}
		}
	}
	var bot struct {
		Code int
		Bot  struct {
			ID     string `json:"open_id"`
			Name   string `json:"app_name"`
			Avatar string `json:"avatar_url"`
		}
	}
	if u.s.feishuJSON(ctx, "GET", "/open-apis/bot/v3/info/", nil, token, nil, &bot) == nil && bot.Code == 0 {
		u.mu.Lock()
		a.botID = bot.Bot.ID
		u.mu.Unlock()
	}
	if u.s.feishuJSON(ctx, "GET", "/open-apis/application/v6/applications/"+a.a.AppID, url.Values{"lang": {"zh_cn"}}, token, nil, &info) != nil || info.Code != 0 {
		info.Data.App.Name, info.Data.App.Avatar = bot.Bot.Name, bot.Bot.Avatar
	}
	name, avatar := info.Data.App.Name, info.Data.App.Avatar
	if img, err := url.Parse(avatar); err != nil || img.Host == "" || (img.Scheme != "http" && img.Scheme != "https") {
		avatar = ""
	}
	if name == "" && avatar == "" {
		return
	}
	u.s.db.ExecContext(ctx, `UPDATE apps SET app_name=COALESCE(NULLIF($1,''),app_name),avatar_url=COALESCE(NULLIF($2,''),avatar_url)
	WHERE id=$3 AND credential_version=$4 AND status<>'deleted'`, name, avatar, a.a.ID, a.a.Version)
}
