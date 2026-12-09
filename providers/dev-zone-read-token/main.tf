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

# The read's token, declared here and issued by this root's apply (design plan §3 段 0, (0b) (e1)): DNS Read on this zone
# and Access: Apps and Policies Read, the two GETs the ingress read takes, and nothing that writes. The root is separate
# from the versa root because the permission groups are resolved from the provider at plan time — a data source read — and
# the versa root is proved by a plan with the network closed; this root is planned and applied by the issuing dispatch,
# online, and CI only validates it (design plan §3 段 0, (i)).
data "cloudflare_api_token_permission_groups_list" "all" {}

locals {
  # By name, never a hand-copied id: the declaration says what the token may do, and the ids come from the provider.
  zone_read_permission_groups = {
    dns    = one([for group in data.cloudflare_api_token_permission_groups_list.all.result : group.id if group.name == "DNS Read"])
    access = one([for group in data.cloudflare_api_token_permission_groups_list.all.result : group.id if group.name == "Access: Apps and Policies Read"])
  }
}

resource "cloudflare_api_token" "zone_read" {
  name = "versa-zone-read"
  policies = [
    {
      effect            = "allow"
      permission_groups = [{ id = local.zone_read_permission_groups.dns }]
      resources         = jsonencode({ "com.cloudflare.api.account.zone.${var.zone_id}" = "*" })
    },
    {
      effect            = "allow"
      permission_groups = [{ id = local.zone_read_permission_groups.access }]
      resources         = jsonencode({ "com.cloudflare.api.account.zone.${var.zone_id}" = "*" })
    },
  ]
}

variable "zone_id" {
  type = string
}

# What the declaration says the token may do (the ids the resource was given), so the entry can compare the token the API
# returned against it; and the token itself, which the entry seals and never prints.
output "declared_permission_groups" {
  value = [local.zone_read_permission_groups.dns, local.zone_read_permission_groups.access]
}

output "zone_read" {
  sensitive = true
  value     = { token = cloudflare_api_token.zone_read.value }
}
