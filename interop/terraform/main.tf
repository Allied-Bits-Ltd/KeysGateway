# Terraform Vault provider against KeysGateway: reads a KV v2 secret, writes one, and rewrites it.
variable "token" {
  type      = string
  sensitive = true
}
variable "address" { type = string }
variable "skip_child_token" { type = bool }
variable "revision" {
  type    = string
  default = "one"
}

terraform {
  required_providers {
    vault = { source = "hashicorp/vault" }
  }
}

provider "vault" {
  address          = var.address
  token            = var.token
  ca_cert_file     = "/work/ca.pem"
  skip_child_token = var.skip_child_token
}

data "vault_kv_secret_v2" "app" {
  mount = "kv"
  name  = "app"
}

resource "vault_kv_secret_v2" "written" {
  mount = "kv"
  name  = "written-by-terraform"
  data_json = jsonencode({
    copied   = data.vault_kv_secret_v2.app.data["username"]
    revision = var.revision
  })
}

output "username" {
  sensitive = true
  value = data.vault_kv_secret_v2.app.data["username"]
}
