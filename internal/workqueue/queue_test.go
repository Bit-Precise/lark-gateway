package workqueue

import (
	"context"
	"testing"
)

func TestQueueBackpressureAndCancellation(t *testing.T) {
	started := make(chan int, 1)
	stopped := make(chan int, 1)
	q := New(t.Context(), 1, 2, func(ctx context.Context, value int) {
		started <- value
		<-ctx.Done()
		stopped <- value
	})
	defer q.Close()

	active, cancelActive := context.WithCancel(t.Context())
	defer cancelActive()
	if !q.TrySubmit(active, 1) {
		t.Fatal("first job was rejected")
	}
	<-started
	pending, cancelPending := context.WithCancel(t.Context())
	defer cancelPending()
	if !q.TrySubmit(pending, 2) {
		t.Fatal("second job was rejected")
	}
	if !q.TrySubmit(t.Context(), 3) {
		t.Fatal("third job was rejected")
	}
	if q.TrySubmit(t.Context(), 4) {
		t.Fatal("job accepted into a full queue")
	}
	cancelPending()
	cancelActive()
	<-stopped
	if value := <-started; value != 3 {
		t.Fatalf("canceled queued job ran: %d", value)
	}
	q.Close()
	<-stopped
	if q.TrySubmit(t.Context(), 5) {
		t.Fatal("job accepted after shutdown")
	}
}
