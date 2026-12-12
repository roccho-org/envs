terraform {
  required_version = ">= 1.6"

  backend "http" {}

  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "5.21.1"
    }
  }
}

# The fleet's apply token, declared here and issued by this root's apply. It may do what the fleet root and its sweep
# send, and nothing else:
#   the Tunnels, their configuration and their tokens  -> Cloudflare Tunnel Write, account scope
#   the Access applications and the fleet's policy     -> Access: Apps and Policies Write, account scope
#   the terminals' Access service tokens               -> Access: Service Tokens Write, account scope
#   the entrances' records                             -> DNS Write, zone scope
# The root is separate from the fleet root because the permission groups are resolved from the provider at plan time (a
# data-source read), and the fleet root is proved by a plan with the network closed; this root is planned and applied
# online by the fleet's dispatch while the issuer is placed, and CI only validates it.
data "cloudflare_api_token_permission_groups_list" "all" {}

locals {
  # A permission group is chosen by its name AND its scope: a name alone can be in the account's table and the zone's.
  # These scope strings are Cloudflare's resource prefixes, and the same ones the policies below name.
  account_scope = "com.cloudflare.api.account"
  zone_scope    = "com.cloudflare.api.account.zone"
  groups        = data.cloudflare_api_token_permission_groups_list.all.result
  # No hand-copied id: the declaration says what the token may do in words, and the ids come from the API.
  account_names  = ["Cloudflare Tunnel Write", "Access: Apps and Policies Write", "Access: Service Tokens Write"]
  zone_names     = ["DNS Write"]
  account_groups = [for name in local.account_names : one([for group in local.groups : group.id if group.name == name && contains(group.scopes, local.account_scope)])]
  zone_groups    = [for name in local.zone_names : one([for group in local.groups : group.id if group.name == name && contains(group.scopes, local.zone_scope)])]
  # The declaration in words, kept in the state beside the token: a later run that holds no issuer reads it and knows
  # whether the token it finds was issued for this tree's declaration or for an older one.
  declared = concat([for name in local.account_names : "${name}@${local.account_scope}"], [for name in local.zone_names : "${name}@${local.zone_scope}"])
}

resource "cloudflare_api_token" "fleet_apply" {
  name = "versa-fleet-apply"
  policies = [
    {
      effect            = "allow"
      permission_groups = [for id in local.account_groups : { id = id }]
      resources         = jsonencode({ "${local.account_scope}.${var.account_id}" = "*" })
    },
    {
      effect            = "allow"
      permission_groups = [for id in local.zone_groups : { id = id }]
      resources         = jsonencode({ "${local.zone_scope}.${var.zone_id}" = "*" })
    },
  ]
  # A declaration that resolves no group — a name or a scope the API does not have — stops before anything is issued.
  lifecycle {
    precondition {
      condition     = alltrue([for id in concat(local.account_groups, local.zone_groups) : id != null])
      error_message = "the fleet apply token's permission groups are not all resolvable by name and scope"
    }
  }
}

variable "account_id" {
  type = string
}

variable "zone_id" {
  type = string
}

# The token, which the entry reads from the state and never prints, and the declaration it was issued for.
output "fleet_apply" {
  sensitive = true
  value     = { token = cloudflare_api_token.fleet_apply.value, declared = local.declared }
}
