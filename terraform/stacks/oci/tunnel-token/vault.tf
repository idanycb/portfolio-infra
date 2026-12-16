# The DEFAULT vault is free; the quota in bootstrap allows one in the tunnel compartment and none anywhere else.
resource "oci_kms_vault" "this" {
  compartment_id = local.tunnel_compartment_id
  display_name   = "tunnel-vault"
  vault_type     = "DEFAULT"
  freeform_tags  = local.tags
}

resource "oci_kms_key" "this" {
  compartment_id      = local.tunnel_compartment_id
  display_name        = "tunnel-key"
  management_endpoint = oci_kms_vault.this.management_endpoint
  protection_mode     = "SOFTWARE"
  freeform_tags       = local.tags

  key_shape {
    algorithm = "AES"
    length    = 32 # bytes: AES-256
  }
}

# Both secrets are created with placeholder content and Terraform never reads or writes the content again,
# so no state holds a credential. `infra cloudflare-token` writes the API token, the rotation function the tunnel token.
resource "oci_vault_secret" "api_token" {
  compartment_id = local.tunnel_compartment_id
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.this.id
  secret_name    = "cloudflare-api-token"
  description    = "Account API token limited to Cloudflare Tunnel, with the account and tunnel IDs. Written by infra cloudflare-token."
  freeform_tags  = local.tags

  secret_content {
    content_type = "BASE64"
    content      = base64encode("placeholder")
  }

  lifecycle {
    ignore_changes = [secret_content]
  }
}

resource "oci_vault_secret" "tunnel_token" {
  compartment_id = local.tunnel_compartment_id
  vault_id       = oci_kms_vault.this.id
  key_id         = oci_kms_key.this.id
  secret_name    = "cloudflare-tunnel-token"
  description    = "The current tunnel token, rotated every 30 days by the tunnel-rotate function."
  freeform_tags  = local.tags

  secret_content {
    content_type = "BASE64"
    content      = base64encode("placeholder")
  }

  rotation_config {
    is_scheduled_rotation_enabled = true
    rotation_interval             = "P30D"

    target_system_details {
      target_system_type = "FUNCTION"
      function_id        = oci_functions_function.rotate.id
    }
  }

  lifecycle {
    ignore_changes = [secret_content]
  }
}
