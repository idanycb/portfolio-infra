# Management VM invariants. Runs offline: oci, tailscale and the network remote state
# are mocked, so no credentials, state or cloud calls are involved.

mock_provider "oci" {
  override_data {
    target = data.oci_objectstorage_namespace.this
    values = { namespace = "mocknamespace" }
  }

  override_data {
    target = data.oci_identity_availability_domains.this
    values = {
      availability_domains = [
        { name = "mock:US-CHICAGO-1-AD-1" },
        { name = "mock:US-CHICAGO-1-AD-2" },
      ]
    }
  }

  override_data {
    target = data.oci_core_images.ubuntu
    values = {
      images = [{ id = "ocid1.image.oc1..ubuntu2404min" }, { id = "ocid1.image.oc1..older" }]
    }
  }
}

mock_provider "tailscale" {}

override_data {
  target = data.terraform_remote_state.network
  values = {
    outputs = {
      compartment_ids = { network = "ocid1.compartment.oc1..network", app = "ocid1.compartment.oc1..app" }
      subnet_ids      = { edge = "ocid1.subnet.oc1..edge" }
      nsg_ids         = { edge = "ocid1.networksecuritygroup.oc1..edge" }
      subnet_cidrs = {
        edge          = "10.10.0.0/24"
        control_plane = "10.10.1.0/24"
        workers       = "10.10.4.0/22"
        management    = "10.10.9.0/24"
        pods          = "10.10.32.0/19"
      }
    }
  }
}

variables {
  region       = "us-chicago-1"
  oci_profile  = "MOCK"
  tenancy_ocid = "ocid1.tenancy.oc1..mock"
  admin_logins = ["admin@example.com"]

  tailscale_auth_key = "tskey-auth-first"
}

run "router" {
  command = apply

  variables {
    availability_domain_number = 2
  }

  assert {
    condition     = oci_core_instance.router.shape == "VM.Standard.E4.Flex"
    error_message = "The router must be a VM.Standard.E4.Flex."
  }

  assert {
    condition = (
      oci_core_instance.router.shape_config[0].ocpus == 1 &&
      oci_core_instance.router.shape_config[0].memory_in_gbs == 1 &&
      oci_core_instance.router.shape_config[0].baseline_ocpu_utilization == "BASELINE_1_8"
    )
    error_message = "The router must stay at 1 OCPU, 1 GB and a 12.5% burstable baseline, the cheapest E4 size."
  }

  assert {
    condition     = oci_core_instance.router.availability_domain == "mock:US-CHICAGO-1-AD-2"
    error_message = "availability_domain_number must pick the matching availability domain."
  }

  assert {
    condition     = oci_core_instance.router.create_vnic_details[0].assign_public_ip == "false"
    error_message = "The router must have no public IPv4 address."
  }

  assert {
    condition     = oci_core_instance.router.create_vnic_details[0].assign_ipv6ip == true
    error_message = "The router needs an IPv6 address for direct Tailscale connections."
  }

  assert {
    condition     = oci_core_instance.router.create_vnic_details[0].skip_source_dest_check == true
    error_message = "Source/destination check must be off for subnet routing."
  }

  assert {
    condition = (
      oci_core_instance.router.create_vnic_details[0].subnet_id == "ocid1.subnet.oc1..edge" &&
      oci_core_instance.router.create_vnic_details[0].nsg_ids == toset(["ocid1.networksecuritygroup.oc1..edge"]) &&
      oci_core_instance.router.compartment_id == "ocid1.compartment.oc1..app"
    )
    error_message = "The router belongs in the app compartment, in the edge subnet with the edge NSG."
  }

  assert {
    condition = (
      oci_core_instance.router.source_details[0].source_id == "ocid1.image.oc1..ubuntu2404min" &&
      oci_core_instance.router.source_details[0].boot_volume_size_in_gbs == "50"
    )
    error_message = "Expected the newest Ubuntu image on a 50 GB boot volume."
  }

  assert {
    condition     = !contains(keys(oci_core_instance.router.metadata), "ssh_authorized_keys")
    error_message = "No OpenSSH keys: access is Tailscale SSH only."
  }

  assert {
    condition     = strcontains(base64decode(oci_core_instance.router.metadata.user_data), jsonencode("tskey-auth-first"))
    error_message = "user_data must carry the auth key passed in tailscale_auth_key."
  }

  assert {
    condition = (
      length(jsondecode(tailscale_acl.this.acl).acls) > 0 &&
      alltrue([
        for rule in concat(jsondecode(tailscale_acl.this.acl).acls, jsondecode(tailscale_acl.this.acl).ssh) :
        length(rule.src) > 0 && alltrue([for s in rule.src : s == "admin@example.com"])
      ])
    )
    error_message = "Every ACL and SSH rule must have only admin_logins as sources (no *, no autogroup:member, no tags)."
  }

  assert {
    condition = alltrue([
      for rule in jsondecode(tailscale_acl.this.acl).acls :
      !contains(rule.src, "*") && !contains(rule.src, "autogroup:member") && !contains(rule.dst, "*") && alltrue([for d in rule.dst : d != "*:*"])
    ])
    error_message = "ACL must not use * or autogroup:member."
  }

  assert {
    condition = (
      toset(jsondecode(tailscale_acl.this.acl).acls[0].dst) == toset(["10.10.1.0/24:6443", "tag:portfolio-router:22"]) &&
      keys(jsondecode(tailscale_acl.this.acl).autoApprovers.routes) == ["10.10.1.0/24"] &&
      jsondecode(tailscale_acl.this.acl).tagOwners["tag:portfolio-router"] == ["admin@example.com"]
    )
    error_message = "ACL must open only 6443 on the control-plane subnet and port 22 on the router, and auto-approve only the control-plane route."
  }

  assert {
    condition = (
      yamldecode(base64decode(oci_core_instance.router.metadata.user_data)).runcmd != null &&
      length([for c in yamldecode(base64decode(oci_core_instance.router.metadata.user_data)).runcmd : c if length(regexall("--advertise-routes=10\\.10\\.1\\.0/24\"", jsonencode(c))) > 0 && length(regexall("--advertise-tags=tag:portfolio-router", jsonencode(c))) > 0 && length(regexall("--ssh", jsonencode(c))) > 0 && length(regexall("--hostname=portfolio-router", jsonencode(c))) > 0]) == 1
    )
    error_message = "user_data must be valid cloud-config whose single tailscale up line carries the routes, tag, hostname and --ssh."
  }

  assert {
    condition     = output.tailscale_hostname == "portfolio-router" && output.router_tag == "tag:portfolio-router"
    error_message = "Output contract changed."
  }
}

# Every infra plan mints a fresh key. That alone must not replace the router.
run "new_auth_key_keeps_router" {
  command = plan

  variables {
    availability_domain_number = 2
    tailscale_auth_key         = "tskey-auth-second"
  }

  assert {
    condition     = oci_core_instance.router.id == run.router.instance_id
    error_message = "A new auth key must not replace the router."
  }
}

run "template_change_replaces_router" {
  command = apply

  variables {
    availability_domain_number = 2
    admin_logins               = ["admin@example.com"]
  }

  override_data {
    target = data.terraform_remote_state.network
    values = {
      outputs = {
        compartment_ids = { network = "ocid1.compartment.oc1..network", app = "ocid1.compartment.oc1..app" }
        subnet_ids      = { edge = "ocid1.subnet.oc1..edge" }
        nsg_ids         = { edge = "ocid1.networksecuritygroup.oc1..edge" }
        subnet_cidrs = {
          edge          = "10.10.0.0/24"
          control_plane = "10.10.2.0/24"
          workers       = "10.10.4.0/22"
          management    = "10.10.9.0/24"
          pods          = "10.10.32.0/19"
        }
      }
    }
  }

  assert {
    condition     = oci_core_instance.router.id != run.router.instance_id
    error_message = "A change to the rendered cloud-init (here, the advertised control-plane route) must change the replacement trigger."
  }
}

run "rejects_non_auth_key" {
  command = plan

  variables {
    tailscale_auth_key = "tskey-api-wrongkind"
  }

  expect_failures = [var.tailscale_auth_key]
}

run "rejects_wildcard_login" {
  command = plan

  variables {
    admin_logins = ["*"]
  }

  expect_failures = [var.admin_logins]
}
