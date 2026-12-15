locals {
  router_tag = local.router.tag
  # Only the Kubernetes API subnet. The laptop never needs pods, workers or data.
  routes = [local.subnet_cidrs.control_plane]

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
