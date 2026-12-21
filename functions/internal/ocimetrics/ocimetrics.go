// Package ocimetrics publishes the tunnel token's age as an OCI Monitoring custom metric.
//
// The tunnel-token stack's alarms read it: an age over the rotation interval means a rotation
// failed or never ran, and no data at all means nothing is watching.
package ocimetrics

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/common/auth"
	"github.com/oracle/oci-go-sdk/v65/monitoring"

	"github.com/idanycb/portfolio-infra/functions/internal/secret"
)

// The metric's names, shared with alerts.tf in the tunnel-token stack and the bootstrap policy.
const (
	Namespace = "tunnel_token"
	AgeMetric = "TunnelTokenAgeHours"
)

// API is the part of monitoring.MonitoringClient used here.
type API interface {
	PostMetricData(context.Context, monitoring.PostMetricDataRequest) (monitoring.PostMetricDataResponse, error)
}

// Publisher posts to one compartment. It connects on first use, and again after a failure.
type Publisher struct {
	connect       func() (API, error)
	compartmentID string

	mu  sync.Mutex
	api API
}

// New returns a Publisher that calls connect on first use.
func New(connect func() (API, error), compartmentID string) *Publisher {
	return &Publisher{connect: connect, compartmentID: compartmentID}
}

// NewResourcePrincipal returns a Publisher that authenticates as the running function.
func NewResourcePrincipal(compartmentID string) *Publisher {
	return New(func() (API, error) {
		provider, err := auth.ResourcePrincipalConfigurationProvider()
		if err != nil {
			return nil, err
		}
		c, err := monitoring.NewMonitoringClientWithConfigurationProvider(provider)
		if err != nil {
			return nil, err
		}
		c.Host = ingestionHost(c.Host)
		return c, nil
	}, compartmentID)
}

// ingestionHost turns the SDK's default endpoint into the one PostMetricData needs.
func ingestionHost(host string) string {
	return strings.Replace(host, "telemetry.", "telemetry-ingestion.", 1)
}

func (p *Publisher) client() (API, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.api == nil {
		api, err := p.connect()
		if err != nil {
			return nil, errors.New("connect to OCI Monitoring failed")
		}
		p.api = api
	}
	return p.api, nil
}

// TokenAge posts the tunnel token's age, observed at now.
func (p *Publisher) TokenAge(ctx context.Context, age time.Duration, now time.Time) error {
	if p.compartmentID == "" {
		return errors.New("METRIC_COMPARTMENT_ID is not set")
	}
	api, err := p.client()
	if err != nil {
		return err
	}
	resp, err := api.PostMetricData(ctx, monitoring.PostMetricDataRequest{
		PostMetricDataDetails: monitoring.PostMetricDataDetails{
			MetricData: []monitoring.MetricDataDetails{{
				Namespace:     common.String(Namespace),
				CompartmentId: common.String(p.compartmentID),
				Name:          common.String(AgeMetric),
				Dimensions:    map[string]string{"secretName": secret.TunnelTokenName},
				Datapoints: []monitoring.Datapoint{{
					Timestamp: &common.SDKTime{Time: now},
					Value:     common.Float64(age.Hours()),
				}},
			}},
		},
	})
	if err != nil {
		var se common.ServiceError
		if errors.As(err, &se) {
			return fmt.Errorf("post metric: HTTP %d %s (opc-request-id %s)", se.GetHTTPStatusCode(), se.GetCode(), se.GetOpcRequestID())
		}
		return errors.New("post metric: request failed")
	}
	if n := resp.FailedMetricsCount; n != nil && *n > 0 {
		return errors.New("post metric: OCI Monitoring rejected the data point")
	}
	return nil
}
