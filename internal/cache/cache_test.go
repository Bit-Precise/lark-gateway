package cache

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestCacheExpiryAndEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New[string, int](2, time.Minute)
		c.Put("first", 1)
		c.Put("second", 2)
		if got, ok := c.Get("first"); !ok || got != 1 {
			t.Fatalf("leading entry missing: got %d, %v", got, ok)
		}
		c.Put("third", 3)
		if _, ok := c.Get("second"); ok {
			t.Fatal("least recently used entry was retained")
		}
		time.Sleep(time.Minute)
		if _, ok := c.Get("first"); ok {
			t.Fatal("expired entry was retained")
		}
	})
}

func TestCacheAdmission(t *testing.T) {
	c := NewWithAdmission[string, int](2, time.Minute, func(value int) bool { return value <= 10 })
	value, err := c.GetOrLoad(t.Context(), "key", func() (int, error) { return 20, nil })
	if err != nil || value != 20 {
		t.Fatalf("lookup got (%d, %v), want (20, nil)", value, err)
	}
	if _, ok := c.Get("key"); ok {
		t.Fatal("unadmitted value was retained")
	}
	c.Put("key", 5)
	c.Put("key", 20)
	if _, ok := c.Get("key"); ok {
		t.Fatal("superseded value was retained")
	}
}

func TestConcurrentLookupsShareOnlySuccessfulResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := New[string, int](2, time.Minute)
		ctx, cancel := context.WithCancel(t.Context())
		started := make(chan struct{})
		reported := make(chan error, 1)
		go func() {
			_, err := c.GetOrLoad(ctx, "key", func() (int, error) {
				close(started)
				<-ctx.Done()
				return 0, ctx.Err()
			})
			reported <- err
		}()
		<-started
		proceed := make(chan struct{})
		values := make(chan int, 3)
		calls := 0
		for range cap(values) {
			go func() {
				value, err := c.GetOrLoad(t.Context(), "key", func() (int, error) {
					calls++
					<-proceed
					return 42, nil
				})
				if err != nil {
					t.Error(err)
				}
				values <- value
			}()
		}
		synctest.Wait()
		cancel()
		if err := <-reported; !errors.Is(err, context.Canceled) {
			t.Errorf("initiating request: %v", err)
		}
		synctest.Wait()
		close(proceed)
		for range cap(values) {
			if value := <-values; value != 42 {
				t.Errorf("waiter got %d, want 42", value)
			}
		}
		if calls != 1 {
			t.Fatalf("upstream retries: got %d, want one", calls)
		}
		failure := errors.New("upstream unavailable")
		_, err := c.GetOrLoad(t.Context(), "failure", func() (int, error) { return 0, failure })
		if !errors.Is(err, failure) {
			t.Fatalf("lookup: %v", err)
		}
		if _, ok := c.Get("failure"); ok {
			t.Fatal("failed lookup was cached")
		}
	})
}
