package monitoring

import (
	"context"
	"encoding/json"
	"sync"
	"time"

	"rag-hub/internal/domain/ports"
)

var _ ports.EventStreamHub = (*EventStreamHub)(nil)

// StreamMessage is the JSON envelope broadcast to SSE subscribers.
type StreamMessage struct {
	Event     string    `json:"event"`
	Timestamp time.Time `json:"timestamp"`
	Payload   any       `json:"payload"`
}

type subscriber struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

// EventStreamHub broadcasts real-time audit, DLP, and alert events to SSE subscribers.
type EventStreamHub struct {
	mu      sync.RWMutex
	subs    map[uint64]*subscriber
	nextID  uint64
	bufSize int
}

// NewEventStreamHub creates an EventStreamHub with bounded per-subscriber buffers.
func NewEventStreamHub(bufferSize int) *EventStreamHub {
	if bufferSize <= 0 {
		bufferSize = 64
	}
	return &EventStreamHub{
		subs:    make(map[uint64]*subscriber),
		bufSize: bufferSize,
	}
}

// Publish serializes eventType and payload and fans out non-blockingly to all subscribers.
func (h *EventStreamHub) Publish(eventType string, payload any) {
	if h == nil {
		return
	}
	msg := StreamMessage{
		Event:     eventType,
		Timestamp: time.Now().UTC(),
		Payload:   payload,
	}
	data, err := json.Marshal(msg)
	if err != nil {
		fallback := StreamMessage{
			Event:     eventType,
			Timestamp: msg.Timestamp,
			Payload:   map[string]string{"error": "unmarshalable payload"},
		}
		data, _ = json.Marshal(fallback)
	}

	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, sub := range h.subs {
		select {
		case sub.ch <- data:
		default:
			// Slow consumer: drop event rather than blocking request handlers.
		}
	}
}

// Subscribe registers a subscriber channel that closes on unsubscribe or ctx cancellation.
func (h *EventStreamHub) Subscribe(ctx context.Context) (<-chan []byte, func()) {
	sub := &subscriber{
		ch:   make(chan []byte, h.bufSize),
		done: make(chan struct{}),
	}

	h.mu.Lock()
	h.nextID++
	id := h.nextID
	h.subs[id] = sub
	h.mu.Unlock()

	unsubscribe := func() {
		sub.once.Do(func() {
			h.mu.Lock()
			delete(h.subs, id)
			close(sub.ch)
			close(sub.done)
			h.mu.Unlock()
		})
	}

	if ctx != nil && ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				unsubscribe()
			case <-sub.done:
			}
		}()
	}

	return sub.ch, unsubscribe
}

// SubscriberCount returns the number of currently active subscribers.
func (h *EventStreamHub) SubscriberCount() int {
	if h == nil {
		return 0
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.subs)
}
