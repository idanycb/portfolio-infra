// Command tunnel-token is the delivery function: it hands the current tunnel token to cloudflared.
package main

import (
	"log"
	"log/slog"
	"os"

	fdk "github.com/fnproject/fdk-go"

	"github.com/idanycb/portfolio-infra/functions/internal/delivery"
	"github.com/idanycb/portfolio-infra/functions/internal/ocivault"
)

func main() {
	vaultID := os.Getenv("VAULT_ID")
	if vaultID == "" {
		log.Fatal("VAULT_ID is not set")
	}
	// Reading a bundle by name needs the vault ID only. SECRET_COMPARTMENT_ID is accepted and unused.
	store, err := ocivault.NewResourcePrincipal(vaultID, os.Getenv("SECRET_COMPARTMENT_ID"))
	if err != nil {
		log.Fatal(err)
	}
	fdk.Handle(fdk.HTTPHandler(delivery.New(store, slog.New(slog.NewJSONHandler(os.Stderr, nil)))))
}
