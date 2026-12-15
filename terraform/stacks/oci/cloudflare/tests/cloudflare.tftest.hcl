# Offline invariants for the cloudflare stack: the cloudflare and random providers
# are mocked, so no credentials or API calls are involved.

mock_provider "cloudflare" {
  override_data {
    target = data.cloudflare_zone.this
    values = { zone_id = "11111111111111111111111111111111" }
  }

  override_data {
    target = data.cloudflare_zero_trust_tunnel_cloudflared_token.this
    values = { token = "mock-tunnel-token" }
  }
}

mock_provider "random" {
  override_resource {
    target = random_bytes.tunnel_secret
    values = { base64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" }
  }
}

variables {
  account_id = "00000000000000000000000000000000"
}

run "tunnel_is_remotely_managed" {
  command = apply

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared.this.config_src == "cloudflare"
    error_message = "The tunnel must be remotely managed (config_src = cloudflare)."
  }
}

run "only_ingress_is_the_edge_gateway" {
  command = apply

  assert {
    condition     = length(cloudflare_zero_trust_tunnel_cloudflared_config.this.config.ingress) == 1
    error_message = "Ingress must be a single catch-all rule."
  }

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this.config.ingress[0].service == "http://edge-gateway.envoy-gateway-system.svc.cluster.local:80"
    error_message = "The only ingress service must be the edge-gateway ClusterIP URL."
  }

  assert {
    condition     = cloudflare_zero_trust_tunnel_cloudflared_config.this.config.ingress[0].hostname == null
    error_message = "The ingress rule must be a catch-all with no hostname."
  }
}

run "nothing_exposes_a_public_ip" {
  command = apply

  # The stack holds no DNS record: the only public name is the tunnel's CNAME target,
  # and the tunnel dials out to a cluster-internal Service, never to an IP.
  assert {
    condition     = endswith(output.tunnel_cname, ".cfargotunnel.com")
    error_message = "The only public name must be the tunnel's cfargotunnel.com CNAME target."
  }

  assert {
    condition     = !can(regex("^https?://[0-9.]+[:/]", cloudflare_zero_trust_tunnel_cloudflared_config.this.config.ingress[0].service))
    error_message = "Ingress must not target a literal IP address."
  }
}

run "outputs_match_the_contract" {
  command = apply

  assert {
    condition     = output.zone_name == "danycb.com" && output.zone_id == "11111111111111111111111111111111"
    error_message = "zone outputs are wrong."
  }

  assert {
    condition     = output.tunnel_cname == "${output.tunnel_id}.cfargotunnel.com"
    error_message = "tunnel_cname must be <tunnel_id>.cfargotunnel.com."
  }
}
