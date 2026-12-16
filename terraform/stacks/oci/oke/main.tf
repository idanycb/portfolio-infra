locals {
  name = "portfolio-oke"

  tags = {
    "project"     = "portfolio"
    "environment" = "prod"
    "managed-by"  = "terraform"
    "stack"       = "oke"
  }

  network = data.terraform_remote_state.network.outputs

  node_count = 2
  node_ocpus = 2
  node_ram   = 12
  cni_type   = "OCI_VCN_IP_NATIVE"

  # A 2-OCPU A1 node has two VNICs, so (2 - 1) * 31 pods; see docs/ARCHITECTURE.md "Pod budget".
  max_pods_per_node = 31

  # Created by bootstrap/oci (kms.tf), whose state this stack cannot read, so the key is found by name.
  kms_vault_name = "oke-vault"
  kms_key_name   = "oke-secrets-key"

  availability_domains = sort(data.oci_identity_availability_domains.this.availability_domains[*].name)

  # Read only when the node pool is created: image_id is ignored afterwards and `infra nodes-update` rolls new images.
  # Names look like Oracle-Linux-9.8-aarch64-2026.11.20-0-OKE-1.37.1-2322. Keys start with the build date so the
  # newest build sorts last; only Oracle Linux 9 (aarch64, no GPU) for the cluster's Kubernetes version qualifies.
  node_images = {
    for source in data.oci_containerengine_node_pool_option.this.sources :
    "${regex("-(\\d{4}\\.\\d{2}\\.\\d{2})-", source.source_name)[0]} ${source.source_name}" => source.image_id
    if can(regex("^Oracle-Linux-9\\.\\d+-aarch64-\\d{4}\\.\\d{2}\\.\\d{2}-\\d+-OKE-${replace(trimprefix(var.kubernetes_version, "v"), ".", "\\.")}-\\d+$", source.source_name))
  }
  node_image_id = length(local.node_images) == 0 ? null : local.node_images[reverse(sort(keys(local.node_images)))[0]]
}

data "terraform_remote_state" "network" {
  backend = "oci"
  config = {
    bucket              = "tf-state"
    namespace           = data.oci_objectstorage_namespace.this.namespace
    key                 = "network/oci/terraform.tfstate"
    region              = var.region
    config_file_profile = var.oci_profile
    auth                = "SecurityToken"
  }
}

data "oci_objectstorage_namespace" "this" {}

data "oci_identity_availability_domains" "this" {
  compartment_id = var.tenancy_ocid
}

data "oci_containerengine_cluster_option" "this" {
  cluster_option_id              = "all"
  should_list_all_patch_versions = true
}

# Scoped to app: without a compartment OKE checks tenancy-level rights the runner doesn't have.
data "oci_containerengine_node_pool_option" "this" {
  compartment_id                 = local.network.compartment_ids.app
  node_pool_option_id            = "all"
  node_pool_k8s_version          = var.kubernetes_version
  should_list_all_patch_versions = true
}

# Needs the runner's `inspect vaults` and `inspect keys` in app. Exactly one active vault and one enabled key,
# or the plan stops here rather than creating a cluster whose Secrets are encrypted with the wrong key or not at all.
data "oci_kms_vaults" "secrets" {
  compartment_id = local.network.compartment_ids.app

  filter {
    name   = "display_name"
    values = [local.kms_vault_name]
  }
  filter {
    name   = "state"
    values = ["ACTIVE"]
  }

  lifecycle {
    postcondition {
      condition     = length(self.vaults) == 1
      error_message = "Expected exactly one active vault named ${local.kms_vault_name} in the app compartment. Apply bootstrap/oci first (it creates the vault and key)."
    }
  }
}

data "oci_kms_keys" "secrets" {
  compartment_id      = local.network.compartment_ids.app
  management_endpoint = data.oci_kms_vaults.secrets.vaults[0].management_endpoint

  filter {
    name   = "display_name"
    values = [local.kms_key_name]
  }
  filter {
    name   = "state"
    values = ["ENABLED"]
  }

  lifecycle {
    postcondition {
      condition     = length(self.keys) == 1
      error_message = "Expected exactly one enabled key named ${local.kms_key_name} in vault ${local.kms_vault_name}. Apply bootstrap/oci first, and do not disable the key."
    }
  }
}

resource "oci_containerengine_cluster" "this" {
  compartment_id     = local.network.compartment_ids.app
  name               = local.name
  type               = "BASIC_CLUSTER"
  kubernetes_version = var.kubernetes_version
  vcn_id             = local.network.vcn_id

  # Kubernetes Secrets in etcd are encrypted with our own key; the cluster principal's grant is in bootstrap/oci.
  # Deleting the key makes the Secrets unreadable and the cluster unrecoverable. Set at creation only.
  kms_key_id = data.oci_kms_keys.secrets.keys[0].id

  endpoint_config {
    subnet_id            = local.network.subnet_ids.control_plane
    nsg_ids              = [local.network.nsg_ids.control_plane]
    is_public_ip_enabled = false
  }

  cluster_pod_network_options {
    cni_type = local.cni_type
  }

  options {
    kubernetes_network_config {
      services_cidr = local.network.kubernetes_service_cidr
    }
  }

  freeform_tags = local.tags

  lifecycle {
    precondition {
      condition     = contains(data.oci_containerengine_cluster_option.this.kubernetes_versions, var.kubernetes_version)
      error_message = "kubernetes_version ${var.kubernetes_version} is not offered by OKE in ${var.region}. Offered: ${join(", ", data.oci_containerengine_cluster_option.this.kubernetes_versions)}."
    }
  }
}

resource "oci_containerengine_node_pool" "this" {
  compartment_id     = local.network.compartment_ids.app
  cluster_id         = oci_containerengine_cluster.this.id
  name               = "${local.name}-a1"
  kubernetes_version = var.kubernetes_version
  node_shape         = "VM.Standard.A1.Flex"

  node_shape_config {
    ocpus         = local.node_ocpus
    memory_in_gbs = local.node_ram
  }

  node_source_details {
    source_type             = "IMAGE"
    image_id                = local.node_image_id
    boot_volume_size_in_gbs = "50"
  }

  node_config_details {
    size          = local.node_count
    nsg_ids       = [local.network.nsg_ids.workers]
    freeform_tags = local.tags

    dynamic "placement_configs" {
      for_each = local.availability_domains
      content {
        availability_domain = placement_configs.value
        subnet_id           = local.network.subnet_ids.workers
      }
    }

    node_pool_pod_network_option_details {
      cni_type          = local.cni_type
      max_pods_per_node = local.max_pods_per_node
      pod_subnet_ids    = [local.network.subnet_ids.pods]
      pod_nsg_ids       = [local.network.nsg_ids.pods]
    }
  }

  # A drain blocked by a PodDisruptionBudget stalls the cycle instead of forcing the node down.
  node_eviction_node_pool_settings {
    eviction_grace_duration              = "PT1H"
    is_force_action_after_grace_duration = false
    is_force_delete_after_grace_duration = false
  }

  # Swap boot volumes in place: the A1 instance is kept, so an update never has to win back free capacity.
  node_pool_cycling_details {
    is_node_cycling_enabled = true
    cycle_modes             = ["BOOT_VOLUME_REPLACE"]
    maximum_surge           = "0"
    maximum_unavailable     = "1"
  }

  freeform_tags = local.tags

  lifecycle {
    ignore_changes = [node_source_details[0].image_id]

    precondition {
      condition     = local.node_image_id != null
      error_message = "OKE lists no Oracle Linux 9 aarch64 node image for Kubernetes ${var.kubernetes_version}."
    }
  }
}
