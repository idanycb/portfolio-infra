# Key properties of the oke stack, offline: the oci provider and the network
# stack's remote state are mocked, so no credentials, state or cloud calls.
#
# Run:  .claude/skills/verify-terraform/scripts/verify.sh offline stacks/oci/oke

mock_provider "oci" {
  override_data {
    target = data.oci_identity_availability_domains.this
    values = {
      availability_domains = [
        { id = "ocid1.availabilitydomain.oc1..1", name = "mock:US-CHICAGO-1-AD-1", compartment_id = "ocid1.tenancy.oc1..mock" },
        { id = "ocid1.availabilitydomain.oc1..2", name = "mock:US-CHICAGO-1-AD-2", compartment_id = "ocid1.tenancy.oc1..mock" },
        { id = "ocid1.availabilitydomain.oc1..3", name = "mock:US-CHICAGO-1-AD-3", compartment_id = "ocid1.tenancy.oc1..mock" },
      ]
    }
  }

  override_data {
    target = data.oci_containerengine_cluster_option.this
    values = {
      kubernetes_versions = ["v1.34.2", "v1.35.2", "v1.36.4"]
    }
  }

  override_data {
    target = data.oci_containerengine_node_pool_option.this
    values = {
      sources = [
        { source_type = "IMAGE", source_name = "Oracle-Linux-9.8-2025.09.16-0-OKE-1.35.2-1100", image_id = "ocid1.image.oc1..x86-new" },
        { source_type = "IMAGE", source_name = "Oracle-Linux-9.7-aarch64-2025.08.01-0-OKE-1.35.2-1000", image_id = "ocid1.image.oc1..arm-old" },
        { source_type = "IMAGE", source_name = "Oracle-Linux-9.8-aarch64-2025.09.16-0-OKE-1.35.2-1100", image_id = "ocid1.image.oc1..arm-new" },
        { source_type = "IMAGE", source_name = "Oracle-Linux-8.10-aarch64-2025.10.20-0-OKE-1.35.2-1300", image_id = "ocid1.image.oc1..ol8-newer" },
        { source_type = "IMAGE", source_name = "Oracle-Linux-9.8-Gen2-GPU-aarch64-2025.09.30-0-OKE-1.35.2-1200", image_id = "ocid1.image.oc1..arm-gpu" },
        { source_type = "IMAGE", source_name = "Oracle-Linux-9.8-aarch64-2025.09.30-0-OKE-1.36.4-1200", image_id = "ocid1.image.oc1..arm-other-version" },
      ]
    }
  }

  override_data {
    target = data.oci_kms_vaults.secrets
    values = {
      vaults = [
        { id = "ocid1.vault.oc1..oke", display_name = "oke-vault", state = "ACTIVE", management_endpoint = "https://mock-management.kms.us-chicago-1.oraclecloud.com" },
      ]
    }
  }

  override_data {
    target = data.oci_kms_keys.secrets
    values = {
      keys = [
        { id = "ocid1.key.oc1..oke-secrets", display_name = "oke-secrets-key", state = "ENABLED", vault_id = "ocid1.vault.oc1..oke" },
      ]
    }
  }

  override_resource {
    target = oci_containerengine_cluster.this
    values = {
      id        = "ocid1.cluster.oc1..mock"
      endpoints = [{ private_endpoint = "10.10.1.10:6443", public_endpoint = "", kubernetes = "", ipv6endpoint = "", vcn_hostname_endpoint = "" }]
    }
  }
}

override_data {
  target = data.terraform_remote_state.network
  values = {
    outputs = {
      compartment_ids         = { network = "ocid1.compartment.oc1..network", app = "ocid1.compartment.oc1..app" }
      vcn_id                  = "ocid1.vcn.oc1..mock"
      vcn_cidr                = "10.10.0.0/16"
      kubernetes_service_cidr = "10.240.0.0/16"
      subnet_ids = {
        control_plane = "ocid1.subnet.oc1..cp"
        workers       = "ocid1.subnet.oc1..workers"
        pods          = "ocid1.subnet.oc1..pods"
        management    = "ocid1.subnet.oc1..mgmt"
      }
      nsg_ids = {
        control_plane = "ocid1.networksecuritygroup.oc1..cp"
        workers       = "ocid1.networksecuritygroup.oc1..workers"
        pods          = "ocid1.networksecuritygroup.oc1..pods"
        management    = "ocid1.networksecuritygroup.oc1..mgmt"
      }
    }
  }
}

variables {
  region             = "us-chicago-1"
  oci_profile        = "MOCK"
  tenancy_ocid       = "ocid1.tenancy.oc1..mock"
  kubernetes_version = "v1.35.2"
}

run "cluster_is_private_basic_vcn_native" {
  command = apply

  assert {
    condition     = oci_containerengine_cluster.this.type == "BASIC_CLUSTER"
    error_message = "The cluster must be OKE Basic (free control plane)."
  }

  assert {
    condition     = oci_containerengine_cluster.this.endpoint_config[0].is_public_ip_enabled == false
    error_message = "EXPOSURE: the Kubernetes API endpoint must not get a public IP."
  }

  assert {
    condition = (
      oci_containerengine_cluster.this.endpoint_config[0].subnet_id == "ocid1.subnet.oc1..cp" &&
      oci_containerengine_cluster.this.endpoint_config[0].nsg_ids == toset(["ocid1.networksecuritygroup.oc1..cp"])
    )
    error_message = "The API endpoint must sit in the control-plane subnet behind the control-plane NSG."
  }

  assert {
    condition     = oci_containerengine_cluster.this.compartment_id == "ocid1.compartment.oc1..app"
    error_message = "The cluster belongs in the app compartment."
  }

  assert {
    condition     = oci_containerengine_cluster.this.cluster_pod_network_options[0].cni_type == "OCI_VCN_IP_NATIVE"
    error_message = "The cluster must use VCN-Native pod networking."
  }

  assert {
    condition     = oci_containerengine_cluster.this.options[0].kubernetes_network_config[0].services_cidr == "10.240.0.0/16"
    error_message = "services_cidr must come from the network stack's kubernetes_service_cidr."
  }

  assert {
    condition     = length(oci_containerengine_cluster.this.options[0].service_lb_subnet_ids) == 0
    error_message = "No service load balancer subnets: a Service of type LoadBalancer must have nowhere to land."
  }

  assert {
    condition     = output.private_endpoint == "10.10.1.10:6443" && output.cluster_id == "ocid1.cluster.oc1..mock" && output.kubernetes_version == "v1.35.2"
    error_message = "Outputs must expose cluster_id, kubernetes_version and private_endpoint."
  }
}

run "secrets_are_encrypted_with_our_key" {
  command = apply

  assert {
    condition     = oci_containerengine_cluster.this.kms_key_id == "ocid1.key.oc1..oke-secrets"
    error_message = "SECRETS: kms_key_id must be the OCID of the key found in the app compartment's vault, so Kubernetes Secrets are encrypted with our own key."
  }
}

run "rejects_missing_key" {
  command = plan

  override_data {
    target = data.oci_kms_keys.secrets
    values = {
      keys = []
    }
  }

  expect_failures = [data.oci_kms_keys.secrets]
}

run "nodes_fit_always_free_a1" {
  command = apply

  assert {
    condition     = oci_containerengine_node_pool.this.node_shape == "VM.Standard.A1.Flex"
    error_message = "Workers must use the Always Free A1 shape."
  }

  assert {
    condition = (
      oci_containerengine_node_pool.this.node_config_details[0].size * oci_containerengine_node_pool.this.node_shape_config[0].ocpus <= 4 &&
      oci_containerengine_node_pool.this.node_config_details[0].size * oci_containerengine_node_pool.this.node_shape_config[0].memory_in_gbs <= 24
    )
    error_message = "COST: total worker OCPU or memory exceeds the Always Free A1 allowance (4 OCPU / 24 GB)."
  }

  assert {
    condition = (
      oci_containerengine_node_pool.this.node_config_details[0].size == 2 &&
      oci_containerengine_node_pool.this.node_shape_config[0].ocpus == 2 &&
      oci_containerengine_node_pool.this.node_shape_config[0].memory_in_gbs == 12
    )
    error_message = "The pool is 2 nodes of 2 OCPU / 12 GB."
  }

  assert {
    condition     = oci_containerengine_node_pool.this.node_source_details[0].boot_volume_size_in_gbs == "50"
    error_message = "Boot volumes are 50 GB."
  }
}

run "nodes_are_private_and_spread" {
  command = apply

  assert {
    condition = (
      length(oci_containerengine_node_pool.this.node_config_details[0].placement_configs) == 3 &&
      toset([for p in oci_containerengine_node_pool.this.node_config_details[0].placement_configs : p.availability_domain]) == toset(["mock:US-CHICAGO-1-AD-1", "mock:US-CHICAGO-1-AD-2", "mock:US-CHICAGO-1-AD-3"]) &&
      alltrue([for p in oci_containerengine_node_pool.this.node_config_details[0].placement_configs : p.subnet_id == "ocid1.subnet.oc1..workers"])
    )
    error_message = "Nodes must be placed in every availability domain, in the workers subnet."
  }

  assert {
    condition     = oci_containerengine_node_pool.this.node_config_details[0].nsg_ids == toset(["ocid1.networksecuritygroup.oc1..workers"])
    error_message = "Workers must use the workers NSG."
  }

  assert {
    condition = (
      oci_containerengine_node_pool.this.node_config_details[0].node_pool_pod_network_option_details[0].cni_type == "OCI_VCN_IP_NATIVE" &&
      oci_containerengine_node_pool.this.node_config_details[0].node_pool_pod_network_option_details[0].max_pods_per_node == 31 &&
      oci_containerengine_node_pool.this.node_config_details[0].node_pool_pod_network_option_details[0].pod_subnet_ids == tolist(["ocid1.subnet.oc1..pods"]) &&
      oci_containerengine_node_pool.this.node_config_details[0].node_pool_pod_network_option_details[0].pod_nsg_ids == tolist(["ocid1.networksecuritygroup.oc1..pods"])
    )
    error_message = "Pods must be VCN-Native with 31 pods per node in the pods subnet and NSG."
  }

  assert {
    condition     = oci_containerengine_node_pool.this.node_source_details[0].image_id == "ocid1.image.oc1..arm-new"
    error_message = "The image must be the newest Oracle Linux 9 aarch64 OKE image (by build date) for the cluster's Kubernetes version."
  }
}

# Runs on the state the earlier runs applied at v1.35.2.
run "an_upgrade_moves_the_control_plane_and_leaves_the_node_pool" {
  command = plan

  variables {
    kubernetes_version = "v1.36.4"
  }

  assert {
    condition     = oci_containerengine_cluster.this.kubernetes_version == "v1.36.4"
    error_message = "The control plane must follow kubernetes_version."
  }

  assert {
    condition = (
      oci_containerengine_node_pool.this.kubernetes_version == "v1.35.2" &&
      oci_containerengine_node_pool.this.node_source_details[0].image_id == "ocid1.image.oc1..arm-new"
    )
    error_message = "Terraform must not change the node pool's version or image: OKE refuses the version alone, and infra nodes-update owns both."
  }
}

run "never_forces_a_node_down" {
  command = apply

  assert {
    condition = (
      !oci_containerengine_node_pool.this.node_eviction_node_pool_settings[0].is_force_action_after_grace_duration &&
      !oci_containerengine_node_pool.this.node_eviction_node_pool_settings[0].is_force_delete_after_grace_duration
    )
    error_message = "A drain blocked by a PodDisruptionBudget must stall, never force the node down."
  }
}

run "rejects_version_oke_does_not_offer" {
  command = plan

  variables {
    kubernetes_version = "v1.99.0"
  }

  expect_failures = [oci_containerengine_cluster.this]
}
