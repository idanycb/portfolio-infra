# Offline invariants for the CI-managed app routing. The cloudflare provider is mocked.

mock_provider "cloudflare" {
  override_data {
    target = data.cloudflare_zone.this
    values = { name = "example.com" }
  }
}

variables {
  account_id = "00000000000000000000000000000000"
  zone_id    = "11111111111111111111111111111111"
  tunnel_id  = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
  apps = {
    blog  = {}
    admin = { access_emails = ["me@example.com"] }
  }
}

run "every_app_is_a_proxied_cname_to_the_tunnel" {
  command = apply

  assert {
    condition = alltrue([
      for r in cloudflare_dns_record.app :
      r.type == "CNAME" && r.proxied == true && r.content == "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.cfargotunnel.com"
    ]) && length(cloudflare_dns_record.app) == 2
    error_message = "Each app must be one proxied CNAME to <tunnel_id>.cfargotunnel.com, so no origin IP is ever published."
  }

  assert {
    condition     = cloudflare_dns_record.app["blog"].name == "blog.example.com"
    error_message = "Record names must be <label>.<zone>."
  }
}

run "only_apps_with_emails_get_access" {
  command = apply

  assert {
    condition     = keys(cloudflare_zero_trust_access_application.app) == ["admin"] && cloudflare_zero_trust_access_application.app["admin"].domain == "admin.example.com"
    error_message = "Only apps with access_emails get an Access application, on their own hostname."
  }

  assert {
    condition = (
      cloudflare_zero_trust_access_policy.app["admin"].decision == "allow" &&
      [for rule in cloudflare_zero_trust_access_policy.app["admin"].include : rule.email.email] == ["me@example.com"]
    )
    error_message = "The Access policy must allow exactly the listed emails."
  }

  assert {
    condition     = output.hostnames == { "admin.example.com" = true, "blog.example.com" = false }
    error_message = "hostnames output must flag which apps Access protects."
  }
}

run "rejects_multi_label_keys" {
  command = plan

  variables {
    apps = { "a.b" = {} }
  }

  expect_failures = [var.apps]
}
