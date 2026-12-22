package workqueue

import (
	"context"
	"sync"
)

// Queue runs jobs using a fixed number of workers and a bounded backlog.
type Queue[T any] struct {
	ctx       context.Context
	cancel    context.CancelFunc
	jobs      chan job[T]
	submitMu  sync.Mutex
	workers   sync.WaitGroup
	closeOnce sync.Once
}

type job[T any] struct {
	ctx   context.Context
	value T
}

func New[T any](parent context.Context, workers, capacity int, run func(context.Context, T)) *Queue[T] {
	if workers < 1 {
		panic("workqueue needs at least one worker")
	}
	ctx, cancel := context.WithCancel(parent)
	q := &Queue[T]{ctx: ctx, cancel: cancel, jobs: make(chan job[T], capacity)}
	for range workers {
		q.workers.Go(func() {
			for q.ctx.Err() == nil {
				select {
				case <-q.ctx.Done():
					return
				case next, ok := <-q.jobs:
					if !ok {
						return
					}
					q.run(next, run)
				}
			}
		})
	}
	return q
}

func (q *Queue[T]) run(next job[T], run func(context.Context, T)) {
	if next.ctx.Err() != nil || q.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithCancel(next.ctx)
	defer cancel()
	stop := context.AfterFunc(q.ctx, cancel)
	defer stop()
	run(ctx, next.value)
}

// TrySubmit enqueues a job without waiting for space or a worker. Canceling ctx
// cancels the job, including when it is still queued.
func (q *Queue[T]) TrySubmit(ctx context.Context, value T) bool {
	q.submitMu.Lock()
	defer q.submitMu.Unlock()
	if q.ctx.Err() != nil || ctx.Err() != nil {
		return false
	}
	select {
	case q.jobs <- job[T]{ctx: ctx, value: value}:
		return true
	default:
		return false
	}
}

// Close cancels active jobs, discards queued jobs, and waits for the workers.
func (q *Queue[T]) Close() {
	q.closeOnce.Do(func() {
		q.cancel()
		q.submitMu.Lock()
		close(q.jobs)
		q.submitMu.Unlock()
		q.workers.Wait()
		for range q.jobs {
		}
	})
}
