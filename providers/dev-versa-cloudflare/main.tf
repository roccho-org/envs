# The versa Cloudflare root: one named Tunnel for versa with its four public names, their DNS records, a self-hosted
# Access application for each name; muse's service token is an input, not managed. versa-ssh and the two rent SSH names
# (rent-oci, rent-sandbox) share one reusable Service Auth policy that admits that token; versa-base admits
# the bound email list and, by one policy each, dots' service token (an input as well, made by the User and never
# managed) and muse's (named `tmp-muse`), and cloudflared also requires that application's Access JWT. The rent names
# reach rent's two LAN relays through versa; rent itself runs no connector.
#
# Applied only by the effect entry `versa-root` from the manual project-dev-versa-tunnel workflow; CI only validates it.
# Its state holds the Tunnel token, encrypted (muse's token is not managed, so its secret is not in it). The first state of
# this root was sealed under a passphrase nobody holds; it is retained, never read, and the objects it recorded were
# adopted into a new state (README, "Adopted"). Nothing here moves a resource.

terraform {
  required_providers {
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "5.21.1"
    }
  }

  # Partial standard HTTP backend: the state and lock addresses are given at init and point at a transient loopback
  # terraform-backend-git child that keeps this state on the envs GitHub ref declared in contracts/environments.jsonl.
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

# The emails the versa HTTP application admits through SSO for read/write: the owner and the people they invite. Bound
# at deployment from one Secret, never written in source; at least one, and no empty entry.
variable "access_emails" {
  type      = list(string)
  sensitive = true

  validation {
    condition     = length(var.access_emails) > 0 && alltrue([for e in var.access_emails : trimspace(e) != ""])
    error_message = "access_emails must hold at least one email and no empty entry."
  }
}

# The service token's lifetime is a deployment decision (rotation and delivery are later gates); no default. Unused while
# muse's token is an input: the muse rotation gate declares the token again with this lifetime.
variable "service_token_duration" {
  type = string
}

# muse's service token id, found by name (exactly one) by the entry and bound at deployment. The token is never managed
# here: managing it would set a secret version it has never had in state, which rotates its secret and cuts muse's SSH;
# the muse rotation gate declares it again.
variable "muse_token_id" {
  type      = string
  sensitive = true
}

# dots' service token id (the Dots VM's), found by name (exactly one) by the entry and bound at deployment. The User
# made it in the dashboard and placed its secret on the VM; it is never managed here, so its secret is in no state.
variable "dots_token_id" {
  type      = string
  sensitive = true
}

# The id of the token muse uses, named `tmp-muse` in the account (the older `muse` token above is another one), found by
# name (exactly one) by the entry and bound at deployment. It is never managed here.
variable "tmp_muse_token_id" {
  type      = string
  sensitive = true
}

locals {
  ssh       = "versa-ssh.roccho.com"
  ssh_relay = "ssh-relay.roccho.com"
  http      = "versa-base.roccho.com"
  rent = {
    oci     = "rent-oci.roccho.com"
    sandbox = "rent-sandbox.roccho.com"
  }
}

resource "cloudflare_zero_trust_tunnel_cloudflared" "versa" {
  account_id = var.account_id
  name       = "versa"
  config_src = "cloudflare"
}

resource "cloudflare_zero_trust_tunnel_cloudflared_config" "versa" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.versa.id
  config = {
    # In the order the world serves them (ssh-relay was added after the others); hostnames do not overlap, so the order
    # changes no route, and the catch-all stays last.
    ingress = [
      { hostname = local.ssh, service = "ssh://127.0.0.1:22" },
      {
        hostname = local.http
        service  = "unix:/run/atlas-tunnel/tunnel.sock"
        origin_request = {
          access = {
            required  = true
            team_name = "roccho"
            aud_tag   = [cloudflare_zero_trust_access_application.http.aud]
          }
        }
      },
      # rent.home.arpa is resolved on versa by the /etc/hosts entry declared in mono's versapro.nix, so no LAN address
      # appears here. Each port is a relay on rent: 2224 to rent.oci's sshd, 2223 to rent.sandbox's sshd.
      { hostname = local.rent.oci, service = "ssh://rent.home.arpa:2224" },
      { hostname = local.rent.sandbox, service = "ssh://rent.home.arpa:2223" },
      { hostname = local.ssh_relay, service = "http://127.0.0.1:2280" },
      { service = "http_status:404" },
    ]
  }
}

resource "cloudflare_dns_record" "versa" {
  for_each = toset(concat([local.ssh, local.ssh_relay, local.http], values(local.rent)))
  zone_id  = var.zone_id
  name     = each.value
  type     = "CNAME"
  content  = "${cloudflare_zero_trust_tunnel_cloudflared.versa.id}.cfargotunnel.com"
  proxied  = true
  ttl      = 1
}

# Service Auth for the muse token; no identity, bypass or any-token rule (the world's list is kept, below).
resource "cloudflare_zero_trust_access_policy" "ssh" {
  account_id = var.account_id
  name       = "versa-ssh"
  decision   = "non_identity"
  include    = [{ service_token = { token_id = var.muse_token_id } }]

  # The world's policy also admits one undeclared token besides muse's (the adopt read it). It is kept as it
  # is until its owner is known; then one change declares or removes it and removes this.
  lifecycle {
    ignore_changes = [include]
  }
}

# Exactly the bound emails, one include rule each (Access ORs include rules: any listed email is admitted); no group,
# domain or everyone rule.
resource "cloudflare_zero_trust_access_policy" "http" {
  account_id = var.account_id
  name       = "versa-base"
  decision   = "allow"
  include    = [for e in var.access_emails : { email = { email = e } }]
}

# versa-base for the Dots VM: its one service token, no identity (#924 ②). The page lets it read and place requests.
resource "cloudflare_zero_trust_access_policy" "dots" {
  account_id = var.account_id
  name       = "versa-base-dots"
  decision   = "non_identity"
  include    = [{ service_token = { token_id = var.dots_token_id } }]
}

# versa-base for muse, as for the Dots VM: the one service token it uses (`tmp-muse`), no identity.
resource "cloudflare_zero_trust_access_policy" "muse" {
  account_id = var.account_id
  name       = "versa-base-muse"
  decision   = "non_identity"
  include    = [{ service_token = { token_id = var.tmp_muse_token_id } }]
}

resource "cloudflare_zero_trust_access_application" "ssh" {
  account_id = var.account_id
  name       = "versa-ssh"
  domain     = local.ssh
  type       = "self_hosted"
  policies   = [{ id = cloudflare_zero_trust_access_policy.ssh.id, precedence = 1 }]

  # Cloudflare's own defaults, declared so an adopted application plans no change.
  auto_redirect_to_identity = false
  enable_binding_cookie     = false
  options_preflight_bypass  = false
}

# Pure-HTTP (GET/POST) SSH relay for clients behind gateways that block WebSocket Upgrade; reuses the muse-only ssh policy.
resource "cloudflare_zero_trust_access_application" "ssh_relay" {
  account_id = var.account_id
  name       = "versa-ssh-relay"
  domain     = local.ssh_relay
  type       = "self_hosted"
  policies   = [{ id = cloudflare_zero_trust_access_policy.ssh.id, precedence = 1 }]

  # Cloudflare's own defaults, declared so an adopted application plans no change.
  auto_redirect_to_identity = false
  enable_binding_cookie     = false
  options_preflight_bypass  = false
}

# The rent SSH names reuse the versa-ssh Service Auth policy: the same single muse token, no new policy or token.
resource "cloudflare_zero_trust_access_application" "rent" {
  for_each   = local.rent
  account_id = var.account_id
  name       = "rent-${each.key}"
  domain     = each.value
  type       = "self_hosted"
  policies   = [{ id = cloudflare_zero_trust_access_policy.ssh.id, precedence = 1 }]

  # Cloudflare's own defaults, declared so an adopted application plans no change.
  auto_redirect_to_identity = false
  enable_binding_cookie     = false
  options_preflight_bypass  = false
}

resource "cloudflare_zero_trust_access_application" "http" {
  account_id = var.account_id
  name       = "versa-base"
  domain     = local.http
  type       = "self_hosted"
  policies = [
    { id = cloudflare_zero_trust_access_policy.http.id, precedence = 1 },
    { id = cloudflare_zero_trust_access_policy.dots.id, precedence = 2 },
    { id = cloudflare_zero_trust_access_policy.muse.id, precedence = 3 },
  ]

  # Cloudflare's own defaults, declared so an adopted application plans no change.
  auto_redirect_to_identity = false
  enable_binding_cookie     = false
  options_preflight_bypass  = false
}

data "cloudflare_zero_trust_tunnel_cloudflared_token" "versa" {
  account_id = var.account_id
  tunnel_id  = cloudflare_zero_trust_tunnel_cloudflared.versa.id
}

output "credentials" {
  sensitive = true
  value = {
    tunnel_token        = data.cloudflare_zero_trust_tunnel_cloudflared_token.versa.token
    service_token_id    = null
    service_token_value = null
  }
}
