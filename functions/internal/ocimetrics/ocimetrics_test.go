package ocimetrics

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/monitoring"
)

type fakeAPI struct {
	req  monitoring.PostMetricDataRequest
	resp monitoring.PostMetricDataResponse
	err  error
}

func (f *fakeAPI) PostMetricData(_ context.Context, r monitoring.PostMetricDataRequest) (monitoring.PostMetricDataResponse, error) {
	f.req = r
	return f.resp, f.err
}

func publisher(f *fakeAPI, compartment string) *Publisher {
	return New(func() (API, error) { return f, nil }, compartment)
}

func TestTokenAgePostsHours(t *testing.T) {
	f := &fakeAPI{}
	now := time.Date(2026, 1, 9, 0, 0, 0, 0, time.UTC)
	if err := publisher(f, "comp-1").TokenAge(context.Background(), 36*time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if len(f.req.MetricData) != 1 {
		t.Fatalf("request %+v", f.req)
	}
	m := f.req.MetricData[0]
	if *m.Namespace != "tunnel_token" || *m.Name != "TunnelTokenAgeHours" || *m.CompartmentId != "comp-1" || len(m.Dimensions) == 0 {
		t.Fatalf("metric %+v", m)
	}
	if len(m.Datapoints) != 1 || *m.Datapoints[0].Value != 36 || !m.Datapoints[0].Timestamp.Equal(now) {
		t.Fatalf("datapoints %+v", m.Datapoints)
	}
}

func TestTokenAgeErrors(t *testing.T) {
	ctx, now := context.Background(), time.Now()
	if publisher(&fakeAPI{}, "").TokenAge(ctx, 0, now) == nil {
		t.Fatal("no compartment should be an error")
	}
	if publisher(&fakeAPI{err: errors.New("boom")}, "c").TokenAge(ctx, 0, now) == nil {
		t.Fatal("a failed call should be an error")
	}
	rejected := &fakeAPI{}
	rejected.resp.FailedMetricsCount = common.Int(1)
	if publisher(rejected, "c").TokenAge(ctx, 0, now) == nil {
		t.Fatal("a rejected data point should be an error")
	}
}

func TestReconnectsAfterAFailure(t *testing.T) {
	calls := 0
	p := New(func() (API, error) {
		if calls++; calls == 1 {
			return nil, errors.New("not yet")
		}
		return &fakeAPI{}, nil
	}, "c")
	if p.TokenAge(context.Background(), 0, time.Now()) == nil {
		t.Fatal("the first connect should fail")
	}
	if err := p.TokenAge(context.Background(), 0, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestIngestionHost(t *testing.T) {
	if got := ingestionHost("https://telemetry.us-chicago-1.oraclecloud.com"); got != "https://telemetry-ingestion.us-chicago-1.oraclecloud.com" {
		t.Fatal(got)
	}
}
