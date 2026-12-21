// Command tunnel-token is the delivery function: it hands the current tunnel token to cloudflared.
package main

import (
	"log/slog"
	"os"

	fdk "github.com/fnproject/fdk-go"

	"github.com/idanycb/portfolio-infra/functions/internal/delivery"
	"github.com/idanycb/portfolio-infra/functions/internal/ocimetrics"
	"github.com/idanycb/portfolio-infra/functions/internal/ocivault"
)

func main() {
	// Reading a bundle by name needs the vault ID only. SECRET_COMPARTMENT_ID is accepted and unused.
	// The store connects on the first request, so a credential or config error is that request's 502.
	store := ocivault.NewResourcePrincipal(os.Getenv("VAULT_ID"), os.Getenv("SECRET_COMPARTMENT_ID"))
	metrics := ocimetrics.NewResourcePrincipal(os.Getenv("METRIC_COMPARTMENT_ID"))
	fdk.Handle(fdk.HTTPHandler(delivery.New(store, metrics, slog.New(slog.NewJSONHandler(os.Stderr, nil)))))
}
