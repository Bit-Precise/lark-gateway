package gateway

import (
	"context"
	"time"

	"github.com/Bit-Precise/lark-gateway/internal/cache"
)

type upstreamResourceKey struct {
	appUUID string
	version int
	id      string
}

type chatCache struct {
	modes    *cache.Cache[upstreamResourceKey, string]
	messages *cache.Cache[upstreamResourceKey, string]
	threads  *cache.Cache[upstreamResourceKey, string]
}

func newChatCache() chatCache {
	return chatCache{
		modes:    cache.New[upstreamResourceKey, string](4096, 5*time.Minute),
		messages: cache.New[upstreamResourceKey, string](32768, 15*time.Minute),
		threads:  cache.New[upstreamResourceKey, string](8192, 15*time.Minute),
	}
}

func (a appRow) resourceKey(id string) upstreamResourceKey {
	return upstreamResourceKey{appUUID: a.ID, version: a.Version, id: id}
}

func loadChatFact(ctx context.Context, facts *cache.Cache[upstreamResourceKey, string], key upstreamResourceKey, load func() (string, *apiError)) (string, *apiError) {
	value, err := facts.GetOrLoad(ctx, key, func() (string, error) {
		value, failure := load()
		if failure != nil {
			return "", failure
		}
		return value, nil
	})
	if err == nil {
		return value, nil
	}
	if failure, ok := err.(*apiError); ok {
		return "", failure
	}
	return "", errUnavailable
}

func (c chatCache) rememberMessage(app appRow, message map[string]any, chatID string) {
	// A forwarded child can have a different chat ID when queried on its own.
	if stringField(message, "upper_message_id") != "" {
		return
	}
	if messageID := stringField(message, "message_id"); messageIDPattern.MatchString(messageID) {
		c.messages.Put(app.resourceKey(messageID), chatID)
	}
}
