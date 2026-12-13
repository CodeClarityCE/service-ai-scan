package scan

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

type noStore struct{ Store }

func (noStore) Admit(context.Context, int, func(*uuid.UUID) bool, func(Message) error) ([]uuid.UUID, error) {
	return nil, nil
}

func TestAdmitterWarnsWhenReplicasDifferFromConsumers(t *testing.T) {
	log, hook := logtest.NewNullLogger()
	consumers := 2
	a := &Admitter{
		Store: noStore{}, Publish: func(Message) error { return nil }, Log: log, Replicas: 1,
		Consumers: func() (int, error) { return consumers, nil },
	}
	warnings := func() (n int, last *logrus.Entry) {
		for _, e := range hook.AllEntries() {
			if e.Level == logrus.WarnLevel {
				n++
				last = e
			}
		}
		return n, last
	}

	a.Once(context.Background())
	a.Once(context.Background())
	n, e := warnings()
	if n != 1 || e.Data["replicas"] != 1 || e.Data["consumers"] != 2 {
		t.Fatalf("want one warning naming both numbers, got %d %v", n, e)
	}

	consumers = 1
	a.Once(context.Background())
	if n, _ := warnings(); n != 1 {
		t.Fatalf("matching numbers warned again: %d", n)
	}
	consumers = 3
	a.Once(context.Background())
	if n, e := warnings(); n != 2 || e.Data["consumers"] != 3 {
		t.Fatalf("a changed mismatch was not reported: %d %v", n, e)
	}
}
