package gateway

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/Bit-Precise/lark-gateway/internal/cache"
)

const chatMetadataTTL = time.Hour

type upstreamResourceKey struct {
	appUUID string
	version int
	id      string
}

type chatPageKey struct {
	endpoint upstreamResourceKey
	query    string
	bodyHash [sha256.Size]byte
}

type chatPage struct {
	items     []any
	next      string
	hasMore   bool
	bodyBytes int
}

type chatCache struct {
	modes    *cache.Cache[upstreamResourceKey, string]
	messages *cache.Cache[upstreamResourceKey, string]
	threads  *cache.Cache[upstreamResourceKey, string]
	pages    *cache.Cache[chatPageKey, chatPage]
}

func newChatCache() chatCache {
	return chatCache{
		modes:    cache.New[upstreamResourceKey, string](4096, chatMetadataTTL),
		messages: cache.New[upstreamResourceKey, string](32768, chatMetadataTTL),
		threads:  cache.New[upstreamResourceKey, string](8192, chatMetadataTTL),
		pages: cache.NewWithAdmission[chatPageKey, chatPage](256, time.Minute, func(page chatPage) bool {
			return page.bodyBytes <= 128<<10 && (!page.hasMore || (page.next != "" && len(page.next) <= 4096))
		}),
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
