// Copyright 2026 The frp.meta Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package observability

import (
	"sync"
	"sync/atomic"
	"time"
)

// defaultEventQueueSize is the default bounded per-subscriber queue length.
const defaultEventQueueSize = 256

// Observer receives state events asynchronously. Implementations must not
// block; slow observers are dropped (and reported) instead of blocking the
// runtime. An Observer panic is recovered and never propagates.
type Observer interface {
	OnEvent(event StateEvent)
}

// Subscription is the handle returned by Subscribe.
//
// Close initiates shutdown and returns immediately; it never blocks on an
// in-flight callback, so it is safe to call Close from inside OnEvent. After
// Close returns the subscriber is removed from the bus and no new events are
// enqueued to it. A callback that has already started is allowed to finish.
// Any events still queued when Close is observed are discarded.
//
// Wait blocks until the subscriber's dispatch goroutine has fully exited.
// After Wait returns no callback is running and none will ever start again.
// Wait is the deterministic stop signal; Close alone is asynchronous.
type Subscription interface {
	Close()
	Wait()
	// DroppedEvents returns the number of events dropped because the bounded
	// queue was full. A non-zero value indicates the observer is too slow.
	// Events discarded by Close are not counted here.
	DroppedEvents() uint64
}

type subscriber struct {
	obs  Observer
	ch   chan StateEvent
	done chan struct{}

	// once guards Close so that remove + close(done) happen exactly once.
	once sync.Once
	// wg tracks the dispatch goroutine. Add(1) happens in subscribe before the
	// goroutine is started, so it always precedes any caller's Wait.
	wg sync.WaitGroup

	dropped atomic.Uint64
	bus     *eventBus
}

func (s *subscriber) Close() {
	s.once.Do(func() {
		s.bus.remove(s)
		close(s.done)
	})
}

func (s *subscriber) Wait() { s.wg.Wait() }

func (s *subscriber) DroppedEvents() uint64 { return s.dropped.Load() }

// run is the per-subscriber dispatch goroutine. It exits when done is closed.
// The stop signal takes priority over queued events: once done is closed a
// queued event is discarded rather than delivered, so no new callback starts
// after Close.
func (s *subscriber) run() {
	defer s.wg.Done()
	for {
		select {
		case ev := <-s.ch:
			select {
			case <-s.done:
				return
			default:
			}
			s.safeDeliver(ev)
		case <-s.done:
			return
		}
	}
}

// safeDeliver recovers from observer panics so a misbehaving observer can never
// crash the runtime's dispatch goroutine.
func (s *subscriber) safeDeliver(ev StateEvent) {
	defer func() { _ = recover() }()
	s.obs.OnEvent(ev)
}

// eventBus is a non-blocking fan-out. publish never blocks: when a subscriber's
// bounded queue is full the event is dropped and counted.
//
// The bus owns the global event sequence. Sequence assignment and fan-out
// happen under the same mutex, which is the single ordered publish entry: an
// event with sequence N is enqueued before any event with sequence N+1, so
// every subscriber observes strictly increasing sequences (gaps are possible
// only when its queue overflows and events are dropped).
type eventBus struct {
	mu   sync.Mutex
	subs map[*subscriber]struct{}
	seq  uint64
}

func newEventBus() *eventBus {
	return &eventBus{subs: make(map[*subscriber]struct{})}
}

func (b *eventBus) subscribe(obs Observer, buffer int) *subscriber {
	if buffer <= 0 {
		buffer = defaultEventQueueSize
	}
	s := &subscriber{
		obs:  obs,
		ch:   make(chan StateEvent, buffer),
		done: make(chan struct{}),
		bus:  b,
	}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	s.wg.Add(1)
	go s.run()
	return s
}

func (b *eventBus) remove(s *subscriber) {
	b.mu.Lock()
	delete(b.subs, s)
	b.mu.Unlock()
}

// publish assigns the next sequence and fans the event out to every subscriber.
// The critical section only enqueues to bounded channels (never invokes
// observers), keeping the ordered publish entry short.
func (b *eventBus) publish(e StateEvent) {
	b.mu.Lock()
	b.seq++
	e.Sequence = b.seq
	e.Timestamp = time.Now()
	for s := range b.subs {
		select {
		case s.ch <- e:
		default:
			s.dropped.Add(1)
		}
	}
	b.mu.Unlock()
}

func (b *eventBus) subscriberCount() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.subs)
}
