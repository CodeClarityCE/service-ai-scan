// Package queue carries AI scan step messages over RabbitMQ.
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	amqp_helper "github.com/CodeClarityCE/utility-amqp-helper"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/sirupsen/logrus"

	"github.com/CodeClarityCE/service-ai-scan/internal/scan"
)

// Name is the step queue.
const Name = "ai_scan_steps"

// ConsumerTimeout lets one step run for up to two hours before RabbitMQ gives its message back.
const ConsumerTimeout = 2 * time.Hour

// Args must match the API's and deployment's rabbitmq-definitions.json exactly.
// RabbitMQ 4.3 supports a consumer timeout only on quorum queues.
func Args() amqp.Table {
	return amqp.Table{
		"x-queue-type":       "quorum",
		"x-consumer-timeout": int64(ConsumerTimeout / time.Millisecond),
	}
}

// Broker owns one connection for publishing and counting, reconnecting when it drops.
type Broker struct {
	URL string
	Log logrus.FieldLogger

	mu   sync.Mutex
	conn *amqp.Connection
	pub  *amqp.Channel
}

func (b *Broker) channel() (*amqp.Channel, error) {
	if b.conn == nil || b.conn.IsClosed() {
		conn, err := amqp_helper.Dial(b.URL)
		if err != nil {
			return nil, err
		}
		b.conn, b.pub = conn, nil
	}
	if b.pub == nil || b.pub.IsClosed() {
		ch, err := b.conn.Channel()
		if err != nil {
			return nil, err
		}
		if err := ch.Confirm(false); err != nil {
			_ = ch.Close()
			return nil, err
		}
		if _, err := ch.QueueDeclare(Name, true, false, false, false, Args()); err != nil {
			_ = ch.Close()
			return nil, err
		}
		b.pub = ch
	}
	return b.pub, nil
}

// Publish sends a step message and waits for the broker to confirm it.
func (b *Broker) Publish(m scan.Message) error {
	body, err := json.Marshal(m)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	ch, err := b.channel()
	if err != nil {
		return fmt.Errorf("publish step: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conf, err := ch.PublishWithDeferredConfirmWithContext(ctx, "", Name, false, false, amqp.Publishing{
		ContentType: "application/json", DeliveryMode: amqp.Persistent, Body: body,
	})
	if err == nil {
		var ok bool
		if ok, err = conf.WaitContext(ctx); err == nil && !ok {
			err = errors.New("broker refused the message")
		}
	}
	if err != nil {
		_ = ch.Close()
		b.pub = nil
		return fmt.Errorf("publish step: %w", err)
	}
	return nil
}

// Consumers counts the workers listening on the step queue.
func (b *Broker) Consumers() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, err := b.channel(); err != nil {
		return 0, err
	}
	ch, err := b.conn.Channel()
	if err != nil {
		return 0, err
	}
	defer func() { _ = ch.Close() }()
	q, err := ch.QueueDeclarePassive(Name, true, false, false, false, Args())
	if err != nil {
		return 0, err
	}
	return q.Consumers, nil
}

// Close closes the connection.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.conn != nil {
		_ = b.conn.Close()
	}
}

// Consume handles one step message at a time until ctx ends, reconnecting with backoff.
// A message is acked after its handler returns; a handler that panics gets its message back once.
func Consume(ctx context.Context, url string, log logrus.FieldLogger, handle func(context.Context, scan.Message) error) {
	backoff := time.Second
	for ctx.Err() == nil {
		err := consumeOnce(ctx, url, log, handle)
		if ctx.Err() != nil {
			return
		}
		log.WithError(err).Warn("step consumer stopped; reconnecting")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func consumeOnce(ctx context.Context, url string, log logrus.FieldLogger, handle func(context.Context, scan.Message) error) error {
	conn, err := amqp_helper.Dial(url)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ch, err := conn.Channel()
	if err != nil {
		return err
	}
	if err := ch.Qos(1, 0, false); err != nil {
		return err
	}
	if _, err := ch.QueueDeclare(Name, true, false, false, false, Args()); err != nil {
		return err
	}
	deliveries, err := ch.Consume(Name, "", false, false, false, false, nil)
	if err != nil {
		return err
	}
	log.Info("listening for step messages")
	for {
		select {
		case <-ctx.Done():
			return nil
		case d, ok := <-deliveries:
			if !ok {
				return errors.New("delivery channel closed")
			}
			deliver(ctx, d, log, handle)
		}
	}
}

func deliver(ctx context.Context, d amqp.Delivery, log logrus.FieldLogger, handle func(context.Context, scan.Message) error) {
	defer func() {
		if p := recover(); p != nil {
			log.WithField("panic", fmt.Sprint(p)).Error("step handler panicked")
			_ = d.Nack(false, !d.Redelivered)
		}
	}()
	var m scan.Message
	if err := json.Unmarshal(d.Body, &m); err != nil {
		log.Warn("dropped an unreadable step message")
		_ = d.Ack(false)
		return
	}
	if err := handle(ctx, m); err != nil {
		log.WithError(err).WithField("scan_id", m.ScanID).Warn("step handler failed")
	}
	_ = d.Ack(false)
}
