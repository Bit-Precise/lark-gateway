package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"time"
)

const ackWindow = 3 * time.Second

type fragments struct {
	first       time.Time
	total       int
	parts       [][]byte
	wire        [][]byte
	count, size int
}

type delivery struct {
	event      auditEvent
	frame      frame
	deadline   time.Time
	timer      *time.Timer
	responder  *downstream
	recipients []*downstream
	delivered  chan struct{}
}

type larkEvent struct {
	Header struct {
		AppID string `json:"app_id"`
		Type  string `json:"event_type"`
		ID    string `json:"event_id"`
	} `json:"header"`
	Event struct {
		Type       string `json:"type"`
		ChatID     string `json:"chat_id"`
		OpenChatID string `json:"open_chat_id"`
		Sender     struct {
			Type string `json:"sender_type"`
		} `json:"sender"`
		Message struct {
			ChatID   string `json:"chat_id"`
			ChatType string `json:"chat_type"`
			Mentions []struct {
				ID struct {
					OpenID string `json:"open_id"`
				} `json:"id"`
			} `json:"mentions"`
		} `json:"message"`
		Context struct {
			ChatID string `json:"open_chat_id"`
		} `json:"context"`
	} `json:"event"`
	UUID string `json:"uuid"`
}

func decodeJSON(data []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errFrame
	}
	return nil
}

func (c *upstreamConnection) join(f frame, wire []byte) (*fragments, bool) {
	id := f.get("message_id")
	now := time.Now()
	for key, group := range c.groups {
		if now.Sub(group.first) >= ackWindow {
			delete(c.groups, key)
			c.fragmentBytes -= group.size
		}
	}
	sum, seq := 1, 0
	var err error
	if raw := f.get("sum"); raw != "" {
		sum, err = strconv.Atoi(raw)
		if err != nil {
			return nil, false
		}
	}
	if raw := f.get("seq"); raw != "" {
		seq, err = strconv.Atoi(raw)
		if err != nil {
			return nil, false
		}
	}
	if sum < 1 || sum > 64 || seq < 0 || seq >= sum || id == "" || len(id) > 256 {
		return nil, false
	}
	if sum == 1 {
		return &fragments{first: now, total: 1, parts: [][]byte{f.payload}, wire: [][]byte{wire}}, true
	}
	group := c.groups[id]
	if group == nil {
		if len(c.groups) >= 128 {
			return nil, false
		}
		group = &fragments{first: now, total: sum, parts: make([][]byte, sum), wire: make([][]byte, 0, sum)}
		c.groups[id] = group
	}
	if group.total != sum || group.parts[seq] != nil || len(f.payload) == 0 || group.size+len(wire) > 8<<20 || c.fragmentBytes+len(wire) > 32<<20 {
		return nil, false
	}
	group.size += len(wire)
	c.fragmentBytes += len(wire)
	group.parts[seq] = f.payload
	group.wire = append(group.wire, wire)
	group.count++
	if group.count != sum {
		return nil, false
	}
	delete(c.groups, id)
	c.fragmentBytes -= group.size
	return group, true
}

func subscribed(c consumerView, event string) bool {
	return event != "" && (slices.Contains(c.EventTypes, event) || slices.Contains(c.EventTypes, "*"))
}

func eventAllowed(c consumerView, ev larkEvent, kind, botID string, payload []byte) bool {
	chat := ev.Event.Message.ChatID
	if chat == "" {
		chat = ev.Event.Context.ChatID
	}
	if chat == "" {
		chat = ev.Event.ChatID
	}
	if chat == "" {
		chat = ev.Event.OpenChatID
	}
	if c.ChatIDs != nil && (chat == "" || !slices.Contains(*c.ChatIDs, chat)) {
		return false
	}
	has := func(scope string) bool { return slices.Contains(c.Scopes, scope) }
	if !fieldsAllowed(c.Scopes, payload) {
		return false
	}
	switch kind {
	case "im.message.receive_v1":
		switch ev.Event.Message.ChatType {
		case "p2p":
			return ev.Event.Sender.Type == "user" && (has("im:message.p2p_msg:readonly") || has("im:message.p2p_msg"))
		case "group":
			if ev.Event.Sender.Type != "user" && ev.Event.Sender.Type != "app" && ev.Event.Sender.Type != "bot" {
				return false
			}
			if has("im:message.group_msg.include_bot:read") || ev.Event.Sender.Type == "user" && (has("im:message.group_msg") || has("im:message.group_msg:readonly")) {
				return true
			}
			if botID == "" || !slices.ContainsFunc(ev.Event.Message.Mentions, func(m struct {
				ID struct {
					OpenID string `json:"open_id"`
				} `json:"id"`
			}) bool {
				return m.ID.OpenID == botID
			}) {
				return false
			}
			if ev.Event.Sender.Type == "user" {
				return has("im:message.group_at_msg:readonly") || has("im:message.group_at_msg") || has("im:message.group_at_msg.include_bot:readonly")
			}
			return has("im:message.group_at_msg.include_bot:readonly")
		}
	case "im.message.updated_v1", "im.message.recalled_v1":
		return chat != "" && (has("im:message") || has("im:message:readonly")) && has("im:message.group_msg")
	case "im.message.reaction.created_v1", "im.message.reaction.deleted_v1":
		return has("im:message.reactions:read")
	case "im.chat.member.bot.added_v1", "im.chat.member.bot.deleted_v1":
		return has("im:chat.members:bot_access") || has("im:chat:readonly") || has("im:chat")
	case "im.chat.member.user.added_v1", "im.chat.member.user.deleted_v1":
		return has("im:chat.members:read") || has("im:chat:readonly") || has("im:chat")
	case "card.action.trigger":
		return true
	case "url.preview.get":
		return true
	}
	return false
}

func fieldsAllowed(scopes []string, raw []byte) bool {
	var data any
	if decodeJSON(raw, &data) != nil {
		return false
	}
	return allowFields(scopes, data, 0)
}

func allowFields(scopes []string, value any, depth int) bool {
	if depth > 48 {
		return false
	}
	switch x := value.(type) {
	case map[string]any:
		for key, field := range x {
			scope := ""
			switch key {
			case "user_id", "operator_user_id", "sender_user_id", "employee_id":
				scope = "contact:user.employee_id:readonly"
			case "email", "enterprise_email":
				scope = "contact:user.email:readonly"
			case "mobile", "phone", "mobile_phone":
				scope = "contact:user.phone:readonly"
			}
			if scope != "" && field != nil && field != "" && !slices.Contains(scopes, scope) {
				return false
			}
			if !allowFields(scopes, field, depth+1) {
				return false
			}
		}
	case []any:
		for _, field := range x {
			if !allowFields(scopes, field, depth+1) {
				return false
			}
		}
	}
	return true
}

func (c *upstreamConnection) receive(u *upstreams, f frame, wire []byte) {
	if !amongst(f.get("type"), "event", "card") || f.get("biz_rt") != "" || f.service != c.service {
		return
	}
	group, ok := c.join(f, wire)
	if !ok {
		return
	}
	payload := bytes.Join(group.parts, nil)
	if f.encoding != "" && f.encoding != "identity" {
		return
	}
	var ev larkEvent
	if decodeJSON(payload, &ev) != nil {
		return
	}
	kind := ev.Header.Type
	if kind == "" {
		kind = ev.Event.Type
	}
	if !eventPattern.MatchString(kind) || (ev.Header.AppID != "" && ev.Header.AppID != c.owner.a.AppID) {
		return
	}
	eventID := ev.Header.ID
	if eventID == "" {
		eventID = ev.UUID
	}
	audit := auditEvent{c.owner.a, newID(), kind, eventID, f.get("message_id"), f.get("trace_id")}
	d := &delivery{event: audit, frame: f, deadline: group.first.Add(ackWindow - 70*time.Millisecond), delivered: make(chan struct{})}
	if !time.Now().Before(d.deadline) {
		return
	}
	// Read current configurations while administration is excluded, so a
	// newly revoked connection cannot be queued a frame with its old policy.
	u.s.policyMu.Lock()
	defer u.s.policyMu.Unlock()
	consumers, err := records(c.ctx, u.s.db, "SELECT "+consumerColumns+consumerJoin+"WHERE c.app_uuid=? AND c.status<>'deleted'", []any{c.owner.a.ID}, scanConsumer)
	if err != nil {
		c.localACK(u, d, 500, "policy_unavailable")
		return
	}
	u.mu.Lock()
	if u.apps[c.owner.a.ID] != c.owner || c.owner.connection != c {
		u.mu.Unlock()
		return
	}
	c.pendingMu.Lock()
	if _, exists := c.pending[audit.messageID]; exists || len(c.pending) >= 256 {
		c.pendingMu.Unlock()
		u.mu.Unlock()
		return
	}
	var registeredResponder bool
	u.s.queueEvent(audit, "", "received", "received", "", "", 0)
	for _, consumer := range consumers {
		if !subscribed(consumer, kind) {
			continue
		}
		if consumer.AllowResponse {
			registeredResponder = true
		}
		down := c.owner.clients[consumer.ID]
		reason := ""
		if consumer.Status != "enabled" || consumer.AppStatus != "enabled" {
			reason = "consumer_disabled"
		} else if down == nil || down.ctx.Err() != nil {
			reason = "consumer_offline"
		} else if !eventAllowed(consumer, ev, kind, c.owner.botID, payload) {
			reason = "scope_denied"
		}
		if reason != "" {
			u.s.queueEvent(audit, consumer.ID, "delivery", "skipped", reason, "", 0)
			continue
		}
		d.recipients = append(d.recipients, down)
		if consumer.AllowResponse {
			d.responder = down
		}
	}
	if d.responder != nil {
		c.pending[audit.messageID] = d
		c.timers.Add(1)
		d.timer = time.AfterFunc(time.Until(d.deadline)-75*time.Millisecond, func() {
			defer c.timers.Done()
			if c.removeDelivery(audit.messageID, d) {
				c.localACK(u, d, 500, "ack_timeout")
			}
		})
	}
	for _, down := range d.recipients {
		isResponder := down == d.responder
		consumer := down.consumer.ID
		result := func(err error) {
			if err != nil {
				u.s.queueEvent(audit, consumer, "delivery", "failed", "downstream_write", "", 0)
			} else {
				u.s.queueEvent(audit, consumer, "delivery", "written", "", "", 0)
			}
			if isResponder && err == nil {
				close(d.delivered)
			}
		}
		if !down.queue(outbound{frames: group.wire, completed: result, deadline: d.deadline}) {
			result(errUnavailable)
		}
	}
	c.pendingMu.Unlock()
	u.mu.Unlock()
	if d.responder == nil {
		if registeredResponder || kind == "card.action.trigger" || kind == "url.preview.get" {
			c.localACK(u, d, 500, "no_available_responder")
		} else {
			c.localACK(u, d, 200, "")
		}
	}
}

func (c *upstreamConnection) removeDelivery(id string, d *delivery) bool {
	c.pendingMu.Lock()
	defer c.pendingMu.Unlock()
	if c.pending[id] != d {
		return false
	}
	delete(c.pending, id)
	if d.timer.Stop() {
		c.timers.Done()
	}
	return true
}

func (c *upstreamConnection) localACK(u *upstreams, d *delivery, code int, reason string) {
	f := d.frame
	f.headers = append(append([]header{}, f.headers...), header{"biz_rt", strconv.FormatInt(time.Since(d.deadline.Add(-ackWindow+70*time.Millisecond)).Milliseconds(), 10)})
	f.payload = []byte(jsonText(map[string]int{"code": code}))
	result := "written"
	if err := c.write(f.bytes(), d.deadline); err != nil {
		result = "failed"
		reason = "upstream_write"
	}
	u.s.queueEvent(d.event, "", "upstream_ack", result, reason, "gateway", code)
}

type responsePayload struct {
	Code    int               `json:"code"`
	Headers map[string]string `json:"headers"`
	Data    []byte            `json:"data"`
}

func (c *upstreamConnection) reply(u *upstreams, down *downstream, f frame, wire []byte) {
	id := f.get("message_id")
	c.pendingMu.Lock()
	d := c.pending[id]
	c.pendingMu.Unlock()
	if d == nil {
		return
	}
	var result responsePayload
	_, err := strconv.ParseInt(f.get("biz_rt"), 10, 64)
	if err != nil || decodeJSON(f.payload, &result) != nil || !amongst(strconv.Itoa(result.Code), "200", "400", "403", "500") {
		return
	}
	if d.responder != down || !sameResponseFrame(d.frame, f) || len(result.Data) > 0 && !json.Valid(result.Data) {
		u.s.queueEvent(d.event, down.consumer.ID, "consumer_reply", "rejected", "unexpected_response", "", result.Code)
		return
	}
	select {
	case <-d.delivered:
	case <-down.ctx.Done():
		return
	case <-time.After(max(0, time.Until(d.deadline))):
		return
	}
	u.s.policyMu.Lock()
	defer u.s.policyMu.Unlock()
	u.mu.Lock()
	current := c.owner.clients[down.consumer.ID] == down && c.owner.connection == c && down.ctx.Err() == nil
	u.mu.Unlock()
	if !current || !time.Now().Before(d.deadline) || !c.removeDelivery(id, d) {
		return
	}
	u.s.queueEvent(d.event, down.consumer.ID, "consumer_reply", "accepted", "", "", result.Code)
	if err := c.write(wire, d.deadline); err != nil {
		u.s.queueEvent(d.event, down.consumer.ID, "upstream_ack", "failed", "upstream_write", "consumer", result.Code)
		return
	}
	u.s.queueEvent(d.event, down.consumer.ID, "upstream_ack", "written", "", "consumer", result.Code)
	for _, other := range d.recipients {
		if other == down {
			continue
		}
		if len(result.Headers) != 0 || (len(result.Data) != 0 && !replyDataAllowed(d.event.eventType, other.consumer.Scopes, result.Data)) {
			u.s.queueEvent(d.event, other.consumer.ID, "reply_copy", "skipped", "scope_denied", "", result.Code)
			continue
		}
		complete := func(err error) {
			state := "written"
			if err != nil {
				state = "failed"
			}
			u.s.queueEvent(d.event, other.consumer.ID, "reply_copy", state, "", "", result.Code)
		}
		if !other.queue(outbound{frames: [][]byte{wire}, completed: complete, deadline: time.Now().Add(time.Second)}) {
			complete(errUnavailable)
		}
	}
}

func sameResponseFrame(a, b frame) bool {
	if a.seq != b.seq || a.log != b.log || a.logNew != b.logNew || a.service != b.service || a.method != b.method ||
		a.encoding != b.encoding || a.payloadType != b.payloadType || len(a.headers)+1 != len(b.headers) {
		return false
	}
	for _, h := range a.headers {
		if b.get(h.key) != h.value {
			return false
		}
	}
	return true
}

func replyDataAllowed(event string, scopes []string, raw []byte) bool {
	var obj map[string]json.RawMessage
	if decodeJSON(raw, &obj) != nil || obj == nil || !fieldsAllowed(scopes, raw) {
		return false
	}
	for key, field := range obj {
		var nested map[string]json.RawMessage
		if decodeJSON(field, &nested) != nil || nested == nil {
			return false
		}
		switch {
		case key == "toast" && event == "card.action.trigger":
			for name := range nested {
				if !amongst(name, "type", "content", "i18n") {
					return false
				}
			}
		case key == "card" && amongst(event, "card.action.trigger", "url.preview.get"):
			var kind string
			var data map[string]json.RawMessage
			if len(nested) != 2 || decodeJSON(nested["type"], &kind) != nil || !amongst(kind, "raw", "template") || decodeJSON(nested["data"], &data) != nil || data == nil {
				return false
			}
		case key == "inline" && event == "url.preview.get":
			// The inline preview follows the documented JSON object structure;
			// field authorization above covers its nested data as well.
		default:
			return false
		}
	}
	return true
}
