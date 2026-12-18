locals {
  # One deployment per route, because a gateway checks the token for the whole deployment: the `sub` check
  # is what lets /token accept cloudflared only and /version the watcher only.
  deployments = {
    token = {
      path_prefix = "/token"
      subject     = "system:serviceaccount:cloudflared:cloudflared"
    }
    version = {
      path_prefix = "/version"
      subject     = "system:serviceaccount:cloudflared:tunnel-token-watcher"
    }
  }

  jwt_audience = "tunnel-token"
}

# The gateway starts with one key nobody holds the private half of (the private key stays in state, which only
# the laptop reads). `infra cluster-keys` replaces the keys with the cluster's, so Terraform ignores them.
resource "tls_private_key" "placeholder" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

# PRIVATE: the endpoint gets a VCN-only address in the functions subnet, behind the tunnel-gateway NSG,
# which accepts TCP 443 from the pods subnet only.
resource "oci_apigateway_gateway" "this" {
  compartment_id             = local.delivery_compartment_id
  display_name               = "tunnel-token-gateway"
  endpoint_type              = "PRIVATE"
  subnet_id                  = data.oci_core_subnet.functions.id
  network_security_group_ids = [data.oci_core_network_security_group.tunnel_gateway.id]
  freeform_tags              = local.tags
}

resource "oci_apigateway_deployment" "this" {
  for_each = local.deployments

  compartment_id = local.delivery_compartment_id
  gateway_id     = oci_apigateway_gateway.this.id
  display_name   = "tunnel-token-${each.key}"
  path_prefix    = each.value.path_prefix
  freeform_tags  = local.tags

  specification {
    request_policies {
      authentication {
        type                        = "TOKEN_AUTHENTICATION"
        token_header                = "Authorization"
        token_auth_scheme           = "Bearer"
        is_anonymous_access_allowed = false

        validation_policy {
          type = "STATIC_KEYS"

          keys {
            format = "PEM"
            kid    = "placeholder"
            key    = tls_private_key.placeholder.public_key_pem
          }

          additional_validation_policy {
            issuers   = [var.cluster_issuer]
            audiences = [local.jwt_audience]

            verify_claims {
              key         = "sub"
              values      = [each.value.subject]
              is_required = true
            }
          }
        }
      }
    }

    routes {
      path    = "/"
      methods = ["GET"]

      backend {
        type        = "ORACLE_FUNCTIONS_BACKEND"
        function_id = oci_functions_function.token.id
      }

      # The delivery function re-checks the subject from the Authorization header. Setting the header from the
      # incoming request means it reaches the function whatever the gateway does with the token it validated.
      request_policies {
        header_transformations {
          set_headers {
            items {
              name      = "Authorization"
              values    = ["$${request.headers[Authorization]}"]
              if_exists = "OVERWRITE"
            }
          }
        }
      }
    }
  }

  lifecycle {
    ignore_changes = [specification[0].request_policies[0].authentication[0].validation_policy[0].keys]
  }
}
