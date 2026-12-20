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

# The read's token, declared here and issued by this root's apply (design plan §3 段 0, (0b) (e1)). It may do exactly what
# the read actually GETs, and nothing that writes:
#   GET /accounts/{account}/access/apps   -> Access: Apps and Policies Read, account scope
#   GET /zones/{zone}/dns_records         -> DNS Read, zone scope
#   GET /accounts/{account}/cfd_tunnel and /cfd_tunnel/{id}/configurations -> Cloudflare Tunnel Read, account scope
#   (versa-base's edge, the gate's [edge_drift] ③; the policies of its application are Access: Apps and Policies Read)
# The root is separate from the versa root because the permission groups are resolved from the provider at plan time (a
# data-source read), and the versa root is proved by a plan with the network closed; this root is planned and applied
# online by the issuing dispatch, and CI only validates it (design plan §3 段 0, (i)).
data "cloudflare_api_token_permission_groups_list" "all" {}

locals {
  # A permission group is chosen by its name AND its scope: `Access: Apps and Policies Read` exists in the account's table
  # and the zone's, so a name alone is ambiguous (two hits) or picks the wrong scope. These scope strings are Cloudflare's
  # resource prefixes, and the same ones the policies below name.
  account_scope = "com.cloudflare.api.account"
  zone_scope    = "com.cloudflare.api.account.zone"
  groups        = data.cloudflare_api_token_permission_groups_list.all.result
  # No hand-copied id: the declaration says what the token may do in words, and the ids come from the API.
  permission_groups = {
    dns    = one([for group in local.groups : group.id if group.name == "DNS Read" && contains(group.scopes, local.zone_scope)])
    access = one([for group in local.groups : group.id if group.name == "Access: Apps and Policies Read" && contains(group.scopes, local.account_scope)])
    tunnel = one([for group in local.groups : group.id if group.name == "Cloudflare Tunnel Read" && contains(group.scopes, local.account_scope)])
  }
}

resource "cloudflare_api_token" "zone_read" {
  name = "versa-zone-read"
  policies = [
    {
      effect            = "allow"
      permission_groups = [{ id = local.permission_groups.dns }]
      resources         = jsonencode({ "${local.zone_scope}.${var.zone_id}" = "*" })
    },
    {
      effect            = "allow"
      permission_groups = [{ id = local.permission_groups.access }, { id = local.permission_groups.tunnel }]
      resources         = jsonencode({ "${local.account_scope}.${var.account_id}" = "*" })
    },
  ]
  # A declaration that resolves no group — a name or a scope the API does not have — stops before anything is issued.
  lifecycle {
    precondition {
      condition     = local.permission_groups.dns != null && local.permission_groups.access != null && local.permission_groups.tunnel != null
      error_message = "the read's permission groups are not all resolvable by name and scope"
    }
  }
}

variable "account_id" {
  type = string
}

variable "zone_id" {
  type = string
}

# What the declaration says the token may do (the ids the resource was given), so the entry can compare the token the API
# returned against it; and the token itself, which the entry seals and never prints.
output "declared_permission_groups" {
  value = [local.permission_groups.dns, local.permission_groups.access, local.permission_groups.tunnel]
}

output "zone_read" {
  sensitive = true
  value     = { token = cloudflare_api_token.zone_read.value }
}
