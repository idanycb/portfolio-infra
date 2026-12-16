// Command tunnel-rotate is the rotation function Vault calls to rotate the tunnel token.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log"
	"log/slog"
	"os"

	fdk "github.com/fnproject/fdk-go"

	"github.com/idanycb/portfolio-infra/functions/internal/cloudflare"
	"github.com/idanycb/portfolio-infra/functions/internal/ocivault"
	"github.com/idanycb/portfolio-infra/functions/internal/rotation"
)

func main() {
	vaultID, compartmentID := os.Getenv("VAULT_ID"), os.Getenv("SECRET_COMPARTMENT_ID")
	if vaultID == "" || compartmentID == "" {
		log.Fatal("VAULT_ID and SECRET_COMPARTMENT_ID must be set")
	}
	store, err := ocivault.NewResourcePrincipal(vaultID, compartmentID)
	if err != nil {
		log.Fatal(err)
	}
	svc := rotation.New(store,
		func(c cloudflare.Credentials) rotation.Cloudflare { return cloudflare.New(c) },
		rand.Reader,
		slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	fdk.Handle(fdk.HandlerFunc(func(ctx context.Context, in io.Reader, out io.Writer) {
		body, err := io.ReadAll(io.LimitReader(in, 64<<10))
		var resp rotation.Response
		if err != nil {
			resp = rotation.Response{ResponseCode: 400, ReturnMessage: "could not read the request"}
		} else {
			resp = svc.Invoke(ctx, body)
		}
		fdk.SetHeader(out, "Content-Type", "application/json")
		_ = json.NewEncoder(out).Encode(resp)
	}))
}
