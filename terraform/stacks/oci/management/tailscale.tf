locals {
  router_tag = "tag:portfolio-router"
  routes     = [local.subnet_cidrs.control_plane, local.subnet_cidrs.pods]

  # The laptop only needs the API server and SSH to the router. The smoke test's
  # private path runs curl on the VM itself, so no pod access is granted.
  policy = {
    tagOwners = {
      (local.router_tag) = var.admin_logins
    }
    acls = [
      {
        action = "accept"
        src    = var.admin_logins
        dst    = ["${local.subnet_cidrs.control_plane}:6443", "${local.router_tag}:22"]
      },
    ]
    ssh = [
      {
        action = "accept"
        src    = var.admin_logins
        dst    = [local.router_tag]
        users  = ["autogroup:nonroot", "root"]
      },
    ]
    autoApprovers = {
      routes = { for cidr in local.routes : cidr => [local.router_tag] }
    }
  }
}

# Replaces the whole tailnet policy file. Anything not written here is gone after apply.
resource "tailscale_acl" "this" {
  acl = jsonencode(local.policy)
}

resource "tailscale_tailnet_key" "router" {
  description   = "${local.hostname} first boot"
  reusable      = false
  ephemeral     = false
  preauthorized = true
  expiry        = 3600
  tags          = [local.router_tag]

  # The tag must exist in tagOwners before a key can carry it.
  depends_on = [tailscale_acl.this]
}
