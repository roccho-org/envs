# The fleet Cloudflare root: everything a terminal of the fleet needs from Cloudflare, derived from its one row in
# contracts/fleet.jsonl. Every row gets one Access service token. A row that offers an entrance also gets one named
# Tunnel, and for each entrance one public name (`<id>-<entrance>.<zone>`, a dot in the id written as a hyphen — the
# derivation adapters/fleet.py holds), its DNS record and a self-hosted Access application. One reusable Service Auth
# policy admits exactly the fleet's tokens: a terminal of the fleet reaches every entrance of the fleet, and what it may
# do behind one is the entered terminal's own decision.
#
# Adding a terminal is adding one row; nothing in this file names a terminal or a zone. The values the fleet has decided
# (which entrance words there are and the port each listens on) are contracts/fleet-settings.json's, read here and not
# written here. With no row this root holds no resource. It reads nothing at plan time, so a plan with every network route closed shows exactly what the rows make.
#
# CI only validates it. Its state holds the Tunnel tokens and the service-token secrets, encrypted. Nothing here adopts,
# imports or moves an existing resource.

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "5.21.1"
    }
  }

  # Partial standard HTTP backend: the state and lock addresses are given at init and point at a transient loopback
  # terraform-backend-git child that keeps this state on an envs GitHub ref.
  backend "http" {}

  # Methods and keys come only from TF_ENCRYPTION; enforced state and plan encryption refuses plaintext without it.
  encryption {
    state {
      enforced = true
    }
    plan {
      enforced = true
    }
  }
}

variable "account_id" {
  type = string
}

variable "zone_id" {
  type = string
}

# The service token's lifetime is a deployment decision (rotation and delivery are later gates); no default.
variable "service_token_duration" {
  type = string
}

# The zone's name, bound at apply from the one place it is written (contracts/fleet-settings.json, held to the suffix the
# roots' names share); it is not written in this root and not read from the zone, so a plan needs no network.
variable "zone" {
  type = string
}

locals {
  rows = [
    for line in split("\n", file("${path.module}/../../contracts/fleet.jsonl")) : jsondecode(line)
    if trimspace(line) != ""
  ]
  terminals = { for row in local.rows : row.id => row }
  places    = { for row in local.rows : row.id => row if length(row.entrances) > 0 }
  # The label a row publishes for an entrance. It is adapters/fleet.py's — `<id>-<entrance>`, a dot in the id as a
  # hyphen — and it is derived here and nowhere else in this root.
  labels = {
    for row in local.rows : row.id => {
      for entrance in row.entrances : entrance => "${replace(row.id, ".", "-")}-${entrance}"
    }
  }
  # One entry per published label.
  entrances = merge([
    for row in local.rows : {
      for entrance in row.entrances : local.labels[row.id][entrance] => {
        id       = row.id
        entrance = entrance
        os       = row.os
      }
    }
  ]...)
  settings = jsondecode(file("${path.module}/../../contracts/fleet-settings.json"))
  # Where an entrance's service listens on the terminal itself, by entrance word and operating system: the word is the
  # scheme, the port is the settings', and the host is this terminal's loopback by construction.
  origins = {
    for entrance, ports in local.settings.origins : entrance => {
      for os, port in ports : os => "${entrance}://127.0.0.1:${port}"
    }
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "place" {
  for_each   = local.places
  account_id = var.account_id
  name       = "fleet-${each.key}"
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "place" {
  for_each   = local.places
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.place[each.key].id
  config = {
    ingress = concat(
      [
        for entrance in each.value.entrances : {
          hostname = "${local.labels[each.key][entrance]}.${var.zone}"
          service  = local.origins[entrance][each.value.os]
        }
      ],
      [{ service = "http_status:404" }],
    )
  }
}

# A name is published only behind its gate: the record waits for the Access application, and on removal goes first.
resource "cloudflare_dns_record" "entrance" {
  for_each   = local.entrances
  depends_on = [cloudflare_zero_trust_access_application.entrance]
  zone_id    = var.zone_id
  name       = "${each.key}.${var.zone}"
  type       = "CNAME"
  content    = "${cloudflare_zero_trust_tunnel_cloudflared.place[each.value.id].id}.cfargotunnel.com"
  proxied    = true
  ttl        = 1
}

resource "cloudflare_zero_trust_access_service_token" "terminal" {
  for_each   = local.terminals
  account_id = var.account_id
  name       = "fleet-${each.key}"
  duration   = var.service_token_duration
}

# Service Auth for exactly the fleet's tokens; no identity, bypass or any-token rule. A policy with no include rule is
# not a policy, so a fleet of no terminal has none.
resource "cloudflare_zero_trust_access_policy" "fleet" {
  for_each   = length(local.terminals) > 0 ? toset(["fleet"]) : toset([])
  account_id = var.account_id
  name       = "fleet"
  decision   = "non_identity"
  include = [
    for id in sort(keys(local.terminals)) : {
      service_token = { token_id = cloudflare_zero_trust_access_service_token.terminal[id].id }
    }
  ]
}

resource "cloudflare_zero_trust_access_application" "entrance" {
  for_each   = local.entrances
  account_id = var.account_id
  name       = "fleet-${each.key}"
  domain     = "${each.key}.${var.zone}"
  type       = "self_hosted"
  policies   = [{ id = cloudflare_zero_trust_access_policy.fleet["fleet"].id, precedence = 1 }]
}

data "cloudflare_zero_trust_tunnel_cloudflared_token" "place" {
  for_each   = local.places
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.place[each.key].id
}

# What a reader may know of each terminal without opening anything: the names it publishes and its Tunnel's id.
output "terminals" {
  value = {
    for id, row in local.terminals : id => {
      names     = [for entrance in row.entrances : "${local.labels[id][entrance]}.${var.zone}"]
      tunnel_id = contains(keys(local.places), id) ? cloudflare_zero_trust_tunnel_cloudflared.place[id].id : null
    }
  }
}

# One entry per terminal, each sealed for that terminal's own recipient and for no one else.
output "credentials" {
  sensitive = true
  value = {
    for id, row in local.terminals : id => {
      service_token_id    = cloudflare_zero_trust_access_service_token.terminal[id].client_id
      service_token_value = cloudflare_zero_trust_access_service_token.terminal[id].client_secret
      tunnel_token        = contains(keys(local.places), id) ? data.cloudflare_zero_trust_tunnel_cloudflared_token.place[id].token : null
    }
  }
}
