package monitoring

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"
)

func TestEventStreamHubPublishAndSubscribe(t *testing.T) {
	hub := NewEventStreamHub(0) // default buffer size 64
	ch1, unsub1 := hub.Subscribe(context.Background())
	defer unsub1()
	ch2, unsub2 := hub.Subscribe(context.Background())
	defer unsub2()

	if got := hub.SubscriberCount(); got != 2 {
		t.Fatalf("expected 2 subscribers, got %d", got)
	}

	hub.Publish("audit_request", map[string]any{"request_id": "req-1", "decision": "allow"})

	for i, ch := range []<-chan []byte{ch1, ch2} {
		select {
		case raw := <-ch:
			var msg StreamMessage
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatalf("sub %d invalid json: %v", i, err)
			}
			if msg.Event != "audit_request" || msg.Timestamp.IsZero() {
				t.Fatalf("sub %d unexpected envelope: %+v", i, msg)
			}
		case <-time.After(time.Second):
			t.Fatalf("sub %d timed out waiting for event", i)
		}
	}
}

func TestEventStreamHubSlowSubscriberDoesNotBlock(t *testing.T) {
	hub := NewEventStreamHub(1)
	slowCh, unsubSlow := hub.Subscribe(context.Background())
	defer unsubSlow()
	fastCh, unsubFast := hub.Subscribe(context.Background())
	defer unsubFast()

	for i := range 10 {
		hub.Publish("dlp_match", map[string]int{"seq": i})
	}

	// Slow subscriber keeps only the first buffered item and never blocked Publish.
	first := <-slowCh
	if len(first) == 0 {
		t.Fatal("expected first event in slow channel")
	}
	select {
	case extra := <-slowCh:
		t.Fatalf("expected buffer size 1 to drop subsequent events, got %s", string(extra))
	default:
	}

	if len(fastCh) != 1 {
		t.Fatalf("expected 1 buffered event in unread channel, got %d", len(fastCh))
	}
}

func TestEventStreamHubContextCancelAndIdempotentUnsubscribe(t *testing.T) {
	hub := NewEventStreamHub(4)
	ctx, cancel := context.WithCancel(context.Background())
	ch, unsub := hub.Subscribe(ctx)

	if hub.SubscriberCount() != 1 {
		t.Fatalf("expected 1 subscriber, got %d", hub.SubscriberCount())
	}

	cancel()

	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("expected channel to be closed on ctx cancel")
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for channel close after context cancellation")
	}

	// Idempotent manual unsubscribe must not panic.
	unsub()
	unsub()

	if hub.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after cancel, got %d", hub.SubscriberCount())
	}
}

func TestEventStreamHubUnmarshalableFallbackAndConcurrentRace(t *testing.T) {
	hub := NewEventStreamHub(8)

	// Unmarshalable payload (chan int) falls back to valid JSON envelope.
	ch, unsub := hub.Subscribe(context.Background())
	hub.Publish("bad_payload", make(chan int))
	raw := <-ch
	var msg StreamMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		t.Fatalf("expected valid fallback json, got err=%v raw=%s", err, string(raw))
	}
	if msg.Event != "bad_payload" {
		t.Fatalf("expected bad_payload event, got %q", msg.Event)
	}
	unsub()

	// Concurrent publish/subscribe/unsubscribe under -race.
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 50 {
				c, u := hub.Subscribe(context.Background())
				hub.Publish("tick", map[string]int{"w": id, "i": i})
				select {
				case <-c:
				default:
				}
				u()
			}
		}(w)
	}
	wg.Wait()

	if hub.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after concurrent test, got %d", hub.SubscriberCount())
	}

	// Nil receiver safety.
	var nilHub *EventStreamHub
	nilHub.Publish("noop", nil)
	if nilHub.SubscriberCount() != 0 {
		t.Fatal("expected 0 subscriber count for nil hub")
	}
}
