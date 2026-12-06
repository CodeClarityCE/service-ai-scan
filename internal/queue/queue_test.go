package queue

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/CodeClarityCE/utility-boilerplates/testdeps"
	"github.com/google/uuid"
	"github.com/sirupsen/logrus"

	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
)

func TestPublishConsumeAndCount(t *testing.T) {
	url := testdeps.RabbitMQ(t)
	log := logrus.New()
	log.SetOutput(io.Discard)
	b := &Broker{URL: url, Log: log}
	defer b.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	want := scan.Message{ScanID: uuid.New(), Seq: 7}
	got := make(chan scan.Message, 10)
	go Consume(ctx, url, log, func(_ context.Context, m scan.Message) error {
		if m.ScanID == want.ScanID {
			got <- m
		}
		return nil
	})

	deadline := time.After(10 * time.Second)
	for {
		n, err := b.Consumers()
		if err == nil && n >= 1 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("consumer never registered: %d, %v", n, err)
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err := b.Publish(want); err != nil {
		t.Fatal(err)
	}
	select {
	case m := <-got:
		if m != want {
			t.Fatalf("got %+v", m)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("message never arrived")
	}
}
