package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"time"
)

const (
	ackWindow            = 3 * time.Second
	reactionLookupLimit  = time.Second
	reasonFieldsRedacted = "fields_redacted"
)

type fragments struct {
	first       time.Time
	total       int
	parts       [][]byte
	wire        [][]byte
	wireOrder   []int
	count, size int
}

type delivery struct {
	event     auditEvent
	frame     frame
	deadline  time.Time
	timer     *time.Timer
	responder *downstream
	delivered chan struct{}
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
	group.wireOrder = append(group.wireOrder, seq)
	group.count++
	if group.count != sum {
		return nil, false
	}
	delete(c.groups, id)
	c.fragmentBytes -= group.size
	return group, true
}

func (group *fragments) withPayload(payload []byte) [][]byte {
	if group.total == 1 {
		return [][]byte{replaceFramePayload(group.wire[0], payload)}
	}
	// Keep each original fragment and its arrival order so the SDK echoes
	// the same transport headers in its ACK. Whitespace keeps short payloads
	// splittable into nonempty fragments.
	if len(payload) < group.total {
		payload = append(bytes.Clone(payload), bytes.Repeat([]byte{' '}, group.total-len(payload))...)
	}
	wire := make([][]byte, group.total)
	for index, seq := range group.wireOrder {
		start := len(payload) * seq / group.total
		end := len(payload) * (seq + 1) / group.total
		wire[index] = replaceFramePayload(group.wire[index], payload[start:end])
	}
	return wire
}

func subscribed(c consumerView, event string) bool {
	return event != "" && slices.Contains(c.EventTypes, event)
}

type eventChatScope struct {
	restricted bool
	chatID     string
}

func isMessageReactionEvent(kind string) bool {
	return amongst(kind, "im.message.reaction.created_v1", "im.message.reaction.deleted_v1")
}

// Resolve the chat ID for events that are gated by allowed_chat_ids.
func resolveEventChatScope(kind string, event map[string]any) eventChatScope {
	var id string
	switch kind {
	case messageReceiveEvent:
		message := objectField(event, "message")
		switch stringField(message, "chat_type") {
		case "p2p":
			return eventChatScope{}
		case "group":
			id = stringField(message, "chat_id")
		}
	case "im.chat.updated_v1", "im.chat.disbanded_v1",
		botAddedEvent, "im.chat.member.bot.deleted_v1",
		"im.chat.member.user.added_v1", "im.chat.member.user.deleted_v1", "im.chat.member.user.withdrawn_v1",
		"im.message.recalled_v1":
		id = stringField(event, "chat_id")
	default:
		return eventChatScope{restricted: isMessageReactionEvent(kind)}
	}
	if !chatIDPattern.MatchString(id) {
		return eventChatScope{restricted: true}
	}
	return eventChatScope{restricted: true, chatID: id}
}

func (e eventChatScope) allowedFor(c consumerView) bool {
	if c.AllowedChats == nil || !e.restricted {
		return true
	}
	return e.chatID != "" && c.allowsChat(e.chatID)
}

func (s *Server) resolveReactionChatScope(ctx context.Context, app appRow, kind string, event map[string]any, deadline time.Time) eventChatScope {
	unknown := eventChatScope{restricted: true}
	messageID := stringField(event, "message_id")
	if !messageIDPattern.MatchString(messageID) {
		return unknown
	}
	chatID, hasChat := s.chats.messages.Get(app.resourceKey(messageID))
	mode, hasMode := s.chats.modes.Get(app.resourceKey(chatID))
	if !hasChat || !hasMode {
		// Leave time to enqueue the event and write the upstream ACK. The
		// caller does not hold the event or consumer policy locks here.
		ctx, cancel := context.WithDeadline(ctx, time.Now().Add(reactionLookupLimit))
		defer cancel()
		ctx, cancelACK := context.WithDeadline(ctx, deadline.Add(-200*time.Millisecond))
		defer cancelACK()
		var needed bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM consumers
 WHERE app_uuid=$1 AND status='enabled' AND allowed_chat_ids<>'null' AND event_types::jsonb ? $2)`, app.ID, kind).
			Scan(&needed); err != nil || !needed {
			return unknown
		}
		token, err := s.upstream.accessToken(ctx, app)
		if err != nil {
			return unknown
		}
		if !hasChat {
			var failure *apiError
			chatID, failure = s.lookupMessageChatID(ctx, app, messageID, token)
			if failure != nil {
				return unknown
			}
		}
		var failure *apiError
		mode, failure = s.lookupChatMode(ctx, app, chatID, token)
		if failure != nil {
			return unknown
		}
	}
	if mode == "p2p" {
		return eventChatScope{}
	}
	if isGroupChatMode(mode) && chatIDPattern.MatchString(chatID) {
		return eventChatScope{restricted: true, chatID: chatID}
	}
	return unknown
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
	envelope, err := decodeEventEnvelope(payload)
	if err != nil {
		return
	}
	event := objectField(envelope, "event")
	header := objectField(envelope, "header")
	if id := header["app_id"]; id != nil && id != "" && id != c.owner.a.AppID {
		return
	}
	kind := stringField(header, "event_type")
	if kind == "" {
		// Version 1.0 uses the event object for its type and app ID.
		if id := event["app_id"]; id != nil && id != "" && id != c.owner.a.AppID {
			return
		}
		kind = stringField(event, "type")
	}
	if !eventPattern.MatchString(kind) {
		return
	}
	eventID := stringField(header, "event_id")
	if eventID == "" {
		eventID = stringField(envelope, "uuid")
	}
	rule := eventScopeRules[kind]
	deadline := group.first.Add(ackWindow - 70*time.Millisecond)
	if !time.Now().Before(deadline) {
		return
	}
	chatScope := resolveEventChatScope(kind, event)
	reaction := isMessageReactionEvent(kind)
	if reaction {
		chatScope = u.s.resolveReactionChatScope(c.ctx, c.owner.a, kind, event, deadline)
	}
	audit := auditEvent{app: c.owner.a, id: newID(), eventType: kind, eventID: eventID,
		messageID: f.get("message_id"), traceID: f.get("trace_id"), chatID: chatScope.chatID,
		directChat: reaction && !chatScope.restricted}
	d := &delivery{event: audit, frame: f, deadline: deadline, delivered: make(chan struct{})}
	// Read current configurations while administration is excluded, so a
	// newly revoked connection cannot be queued a frame with its old policy.
	u.s.policyMu.Lock()
	defer u.s.policyMu.Unlock()
	consumers, err := records(c.ctx, u.s.db, "SELECT "+consumerColumns+consumerJoin+"WHERE c.app_uuid=$1 AND c.status<>'deleted'", []any{c.owner.a.ID}, scanConsumer)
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
	if kind == messageReceiveEvent {
		message := objectField(event, "message")
		if chatID := stringField(message, "chat_id"); chatIDPattern.MatchString(chatID) {
			switch mode := stringField(message, "chat_type"); mode {
			case "p2p", "group":
				u.s.chats.rememberMessage(c.owner.a, message, chatID)
				u.s.chats.modes.Put(c.owner.a.resourceKey(chatID), mode)
				if threadID := stringField(message, "thread_id"); threadIDPattern.MatchString(threadID) {
					u.s.chats.threads.Put(c.owner.a.resourceKey(threadID), chatID)
				}
			}
		}
	}
	var registeredResponder bool
	u.s.queueReceivedEvent(audit, payload, c.owner.botID)
	type filteredDelivery struct {
		frames         [][]byte
		redactedFields []string
	}
	filteredByConsumer := make(map[*downstream]filteredDelivery)
	framesByPayload := make(map[string][][]byte)
	var recipients []*downstream
	for _, consumer := range consumers {
		if !subscribed(consumer, kind) {
			continue
		}
		if !chatScope.allowedFor(consumer) {
			u.s.queueEvent(audit, consumer.ID, auditDownTX, "skipped", chatScopeDenied, "", 0)
			continue
		}
		if rule.Excluded == "" && consumer.AllowResponse {
			registeredResponder = true
		}
		down := c.owner.clients[consumer.ID]
		reason := ""
		if consumer.Status != "enabled" || consumer.AppStatus != "enabled" {
			reason = "consumer_disabled"
		} else if down == nil || down.ctx.Err() != nil {
			reason = "consumer_offline"
		} else if rule.Excluded != "" {
			reason = "unsupported_event_type"
		} else if !eventAllowed(consumer, rule, event, c.owner.botID) {
			reason = "scope_denied"
		}
		if reason != "" {
			u.s.queueEvent(audit, consumer.ID, auditDownTX, "skipped", reason, "", 0)
			continue
		}
		filtered, redactedFields, err := filterEventPayload(consumer.Scopes, rule, envelope)
		if err != nil {
			u.s.queueEvent(audit, consumer.ID, auditDownTX, "failed", "event_encoding", "", 0)
			continue
		}
		if filtered != nil {
			payloadKey := string(filtered)
			frames := framesByPayload[payloadKey]
			if frames == nil {
				frames = group.withPayload(filtered)
				framesByPayload[payloadKey] = frames
			}
			filteredByConsumer[down] = filteredDelivery{frames: frames, redactedFields: redactedFields}
		}
		recipients = append(recipients, down)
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
	for _, down := range recipients {
		isResponder := down == d.responder
		consumer := down.consumer.ID
		filtered, wasRedacted := filteredByConsumer[down]
		frames := group.wire
		entry := eventAuditEntry{event: audit, consumer: consumer, stage: auditDownTX, result: auditTransmitted}
		if wasRedacted {
			frames = filtered.frames
			entry.reason = reasonFieldsRedacted
			entry.redactedFields = filtered.redactedFields
		}
		result := func(err error) {
			if err != nil {
				entry.result, entry.reason = "failed", "downstream_write"
			}
			u.s.enqueueEventAudit(entry)
			if isResponder && err == nil {
				close(d.delivered)
			}
		}
		if !down.queue(outbound{frames: frames, completed: result, deadline: d.deadline}) {
			result(errUnavailable)
		}
	}
	c.pendingMu.Unlock()
	u.mu.Unlock()
	if d.responder == nil {
		if registeredResponder || rule.Callback {
			c.localACK(u, d, 500, "no_available_responder")
		} else {
			c.localACK(u, d, 200, "")
		}
	}
	if kind == botAddedEvent && f.get("type") == "event" {
		if id := stringField(event, "chat_id"); chatIDPattern.MatchString(id) {
			u.s.queueChatRuleJob(audit, id, consumers)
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
	result := auditTransmitted
	if err := c.write(f.bytes(), d.deadline); err != nil {
		result = "failed"
		reason = "upstream_write"
	}
	u.s.queueEvent(d.event, "", auditUpTX, result, reason, "gateway", code)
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
	if d.responder != down || !matchesResponseFrame(d.frame, f) || len(result.Data) > 0 && !json.Valid(result.Data) {
		u.s.queueEvent(d.event, down.consumer.ID, auditDownRX, "rejected", "unexpected_response", "", result.Code)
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
	u.s.queueEvent(d.event, down.consumer.ID, auditDownRX, "accepted", "", "", result.Code)
	if err := c.write(restoreResponseIDs(wire, d.frame, f), d.deadline); err != nil {
		u.s.queueEvent(d.event, down.consumer.ID, auditUpTX, "failed", "upstream_write", "consumer", result.Code)
		return
	}
	u.s.queueEvent(d.event, down.consumer.ID, auditUpTX, auditTransmitted, "", "consumer", result.Code)
}

func matchesResponseFrame(a, b frame) bool {
	if !matchesResponseID(a.seq, b.seq) || !matchesResponseID(a.log, b.log) ||
		a.logNew != b.logNew || a.service != b.service || a.method != b.method ||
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
