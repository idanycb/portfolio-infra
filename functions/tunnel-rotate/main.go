// Command tunnel-rotate is the rotation function Vault calls to rotate the tunnel token.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"log/slog"
	"os"

	fdk "github.com/fnproject/fdk-go"

	"github.com/idanycb/portfolio-infra/functions/internal/cloudflare"
	"github.com/idanycb/portfolio-infra/functions/internal/ocivault"
	"github.com/idanycb/portfolio-infra/functions/internal/rotation"
)

func main() {
	// The store connects on the first request, so a credential or config error is that request's 500.
	store := ocivault.NewResourcePrincipal(os.Getenv("VAULT_ID"), os.Getenv("SECRET_COMPARTMENT_ID"))
	svc := rotation.New(store,
		func(c cloudflare.Credentials) rotation.Cloudflare { return cloudflare.New(c) },
		rand.Reader,
		slog.New(slog.NewJSONHandler(os.Stderr, nil)),
		os.Getenv("CLUSTER_EGRESS_IP"))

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
