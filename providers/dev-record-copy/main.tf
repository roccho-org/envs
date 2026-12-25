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

# Where versa's daily copy of the agents base's record goes (roccho-dev/mono#998): one private R2 bucket, and the token
# whose id and value are the S3 key of that bucket's objects and of nothing else. The issuer can only make tokens, so it
# makes the bucket's own token too: R2 has no permission for one bucket's making, so that one is the account's, and it is
# used by this root's apply alone and stays in this root's encrypted state.
data "cloudflare_api_token_permission_groups_list" "all" {}

locals {
  # A permission group is chosen by its name AND its scope, and the ids come from the API.
  account_scope = "com.cloudflare.api.account"
  bucket_scope  = "com.cloudflare.edge.r2.bucket"
  groups        = data.cloudflare_api_token_permission_groups_list.all.result
  storage       = one([for group in local.groups : group.id if group.name == "Workers R2 Storage Write" && contains(group.scopes, local.account_scope)])
  objects       = one([for group in local.groups : group.id if group.name == "Workers R2 Storage Bucket Item Write" && contains(group.scopes, local.bucket_scope)])
}

resource "cloudflare_api_token" "bucket" {
  name = "versa-record-copy-bucket"
  policies = [{
    effect            = "allow"
    permission_groups = [{ id = local.storage }]
    resources         = jsonencode({ "${local.account_scope}.${var.account_id}" = "*" })
  }]
  # A declaration that resolves no group — a name or a scope the API does not have — stops before anything is issued.
  lifecycle {
    precondition {
      condition     = local.storage != null && local.objects != null
      error_message = "the record copy's permission groups are not all resolvable by name and scope"
    }
  }
}

provider "cloudflare" {
  alias     = "bucket"
  api_token = cloudflare_api_token.bucket.value
}

# The copies themselves: no apply of this root removes or replaces the bucket.
resource "cloudflare_r2_bucket" "record_copy" {
  provider   = cloudflare.bucket
  account_id = var.account_id
  name       = "versa-record-copy"
  location   = "apac"
  lifecycle {
    prevent_destroy = true
  }
}

resource "cloudflare_api_token" "objects" {
  name = "versa-record-copy"
  policies = [{
    effect            = "allow"
    permission_groups = [{ id = local.objects }]
    resources         = jsonencode({ "${local.bucket_scope}.${var.account_id}_${cloudflare_r2_bucket.record_copy.jurisdiction}_${cloudflare_r2_bucket.record_copy.name}" = "*" })
  }]
}

variable "account_id" {
  type = string
}

# The objects' token, which the entry seals and never prints.
output "record_copy" {
  sensitive = true
  value     = { id = cloudflare_api_token.objects.id, token = cloudflare_api_token.objects.value }
}
