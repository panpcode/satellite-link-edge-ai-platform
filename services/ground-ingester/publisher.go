package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/twmb/franz-go/pkg/kgo"
)

type DownlinkEvent struct {
	SatID           string `json:"sat_id"`
	Seq             uint64 `json:"seq"`
	CaptureTsMs     int64  `json:"capture_ts_ms"`
	ReceivedTsMs    int64  `json:"received_ts_ms"`
	SHA256          string `json:"sha256"`
	Bytes           int    `json:"bytes"`
	CompressedBytes int64  `json:"compressed_bytes"`
	ObjectURI       string `json:"object_uri"`
	ClientCertCN    string `json:"client_cert_cn"`
}

type Publisher interface {
	Publish(ctx context.Context, ev *DownlinkEvent) error
	Close()
}

func NewPublisher(brokers, topic string) (Publisher, error) {
	if brokers == "" {
		return stdoutPublisher{}, nil
	}
	cl, err := kgo.NewClient(
		kgo.SeedBrokers(strings.Split(brokers, ",")...),
		kgo.DefaultProduceTopic(topic),
		kgo.AllowAutoTopicCreation(),
		kgo.RequiredAcks(kgo.AllISRAcks()),
	)
	if err != nil {
		return nil, err
	}
	return &kafkaPublisher{cl: cl}, nil
}

type kafkaPublisher struct{ cl *kgo.Client }

func (p *kafkaPublisher) Publish(ctx context.Context, ev *DownlinkEvent) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return p.cl.ProduceSync(ctx, &kgo.Record{Key: []byte(ev.SatID), Value: b}).FirstErr()
}

func (p *kafkaPublisher) Close() { p.cl.Close() }

type stdoutPublisher struct{}

func (stdoutPublisher) Publish(_ context.Context, ev *DownlinkEvent) error {
	b, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(os.Stdout, string(b))
	return err
}

func (stdoutPublisher) Close() {}
