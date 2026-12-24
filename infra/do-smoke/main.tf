terraform {
  required_version = ">= 1.6.0"

  required_providers {
    digitalocean = {
      source  = "digitalocean/digitalocean"
      version = "~> 2.93"
    }
  }
}

variable "name" {
  type = string
  validation {
    condition     = can(regex("^session-smoke-[a-f0-9]{16}$", var.name))
    error_message = "Use a fresh smoke run name."
  }
}

variable "operator_ip" {
  type = string
  validation {
    condition     = can(cidrnetmask("${var.operator_ip}/32"))
    error_message = "Supply a single operator IPv4 address."
  }
}

variable "public_key" {
  type = string
}

variable "boot_marker" {
  type      = string
  sensitive = true
  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.boot_marker))
    error_message = "Expected a fresh per-run marker."
  }
}

resource "digitalocean_droplet" "peer" {
  name    = var.name
  region  = "nyc3"
  image   = "ubuntu-24-04-x64"
  size    = "s-1vcpu-1gb"
  backups = false

  # Install the one-use login key only on this host, without writing
  # to the DigitalOcean account's shared SSH key registry.
  user_data = "#cloud-config\n${yamlencode({
    ssh_pwauth   = false
    disable_root = true
    write_files = [{
      path        = "/run/session-smoke-ready"
      owner       = "smoke:smoke"
      permissions = "0400"
      defer       = true
      content     = var.boot_marker
    }]
    users = ["default", {
      name                = "smoke"
      shell               = "/bin/bash"
      lock_passwd         = true
      ssh_authorized_keys = [var.public_key]
    }]
  })}"
}

resource "digitalocean_firewall" "peer" {
  name        = var.name
  droplet_ids = [digitalocean_droplet.peer.id]

  inbound_rule {
    protocol         = "tcp"
    port_range       = "22"
    source_addresses = ["${var.operator_ip}/32"]
  }

  dynamic "outbound_rule" {
    for_each = ["tcp", "udp"]
    content {
      protocol              = outbound_rule.value
      port_range            = "1-65535"
      destination_addresses = ["0.0.0.0/0"]
    }
  }
}

output "ipv4" {
  value = digitalocean_droplet.peer.ipv4_address
}
