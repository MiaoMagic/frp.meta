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
)

// defaultEventQueueSize is the default bounded per-subscriber queue length.
const defaultEventQueueSize = 256

// Observer receives state events asynchronously. Implementations must not
// block; slow observers are dropped (and reported) instead of blocking the
// runtime. An Observer panic is recovered and never propagates.
type Observer interface {
	OnEvent(event StateEvent)
}

// Subscription is the handle returned by Subscribe. Close stops delivery and
// releases the subscriber's resources. It is safe to call Close more than once.
type Subscription interface {
	Close()
	// DroppedEvents returns the number of events dropped because the bounded
	// queue was full. A non-zero value indicates the observer is too slow.
	DroppedEvents() uint64
}

type subscriber struct {
	obs     Observer
	ch      chan StateEvent
	done    chan struct{}
	once    sync.Once
	dropped atomic.Uint64
	bus     *eventBus
}

func (s *subscriber) Close() {
	s.once.Do(func() {
		s.bus.remove(s)
		close(s.done)
	})
}

func (s *subscriber) DroppedEvents() uint64 { return s.dropped.Load() }

// run is the per-subscriber dispatch goroutine. It exits when done is closed.
func (s *subscriber) run() {
	for {
		select {
		case ev := <-s.ch:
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
type eventBus struct {
	mu   sync.RWMutex
	subs map[*subscriber]struct{}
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
	go s.run()
	return s
}

func (b *eventBus) remove(s *subscriber) {
	b.mu.Lock()
	delete(b.subs, s)
	b.mu.Unlock()
}

func (b *eventBus) publish(ev StateEvent) {
	b.mu.RLock()
	for s := range b.subs {
		select {
		case s.ch <- ev:
		default:
			s.dropped.Add(1)
		}
	}
	b.mu.RUnlock()
}

func (b *eventBus) subscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}
