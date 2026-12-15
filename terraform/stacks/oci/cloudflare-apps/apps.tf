# Every public hostname is listed here explicitly; the tunnel's wildcard route only forwards
# what has a DNS record. Routing inside the cluster is an HTTPRoute that Argo CD deploys.
variable "apps" {
  description = "Public apps keyed by their label under the zone (\"blog\" is blog.<zone>). access_emails puts the app behind Cloudflare Access for exactly those emails; leave it empty for a public app."
  type = map(object({
    access_emails = optional(list(string), [])
  }))
  default = {}

  validation {
    condition     = alltrue([for label in keys(var.apps) : can(regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", label))])
    error_message = "Each app key must be a single DNS label (lowercase letters, digits and hyphens)."
  }
}

data "cloudflare_zone" "this" {
  zone_id = var.zone_id
}

locals {
  zone_name = data.cloudflare_zone.this.name
  private   = { for label, app in var.apps : label => app if length(app.access_emails) > 0 }
}

resource "cloudflare_dns_record" "app" {
  for_each = var.apps

  zone_id = var.zone_id
  name    = "${each.key}.${local.zone_name}"
  type    = "CNAME"
  content = "${var.tunnel_id}.cfargotunnel.com"
  proxied = true
  ttl     = 1
}

resource "cloudflare_zero_trust_access_policy" "app" {
  for_each = local.private

  account_id = var.account_id
  name       = "${each.key} allowed emails"
  decision   = "allow"
  include    = [for email in each.value.access_emails : { email = { email = email } }]
}

resource "cloudflare_zero_trust_access_application" "app" {
  for_each = local.private

  account_id = var.account_id
  name       = each.key
  type       = "self_hosted"
  domain     = "${each.key}.${local.zone_name}"
  policies   = [{ id = cloudflare_zero_trust_access_policy.app[each.key].id, precedence = 1 }]
}
