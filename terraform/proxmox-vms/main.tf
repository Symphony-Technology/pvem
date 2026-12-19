terraform {
  required_version = "= 1.14.8"
  backend "s3" {}
  required_providers {
    proxmox = {
      source  = "bpg/proxmox"
      version = "~> 0.111.0"
    }
  }
}

# The private worker supplies PROXMOX_VE_ENDPOINT and a scoped read-only token.
provider "proxmox" {
  insecure = false
}

variable "node" { type = string }
variable "pool" { type = string }
variable "datastore" { type = string }
variable "bridge" { type = string }

variable "vms" {
  description = "Stable hostnames map to the purpose and resources of each guest in this environment."
  type = map(object({
    purpose   = string
    vm_id     = number
    template  = number
    cores     = number
    memory_mb = number
    disk_gb   = number
  }))
  validation {
    condition = (
      length(var.vms) >= 1 && length(var.vms) <= 12 &&
      length(distinct([for vm in var.vms : vm.vm_id])) == length(var.vms) &&
      alltrue([for name, vm in var.vms :
        can(regex("^[a-z0-9]([a-z0-9-]{0,46}[a-z0-9])?$", name)) &&
        can(regex("^[a-z][a-z0-9-]{0,47}$", vm.purpose)) &&
        alltrue([for id in [vm.vm_id, vm.template] : id >= 100 && id <= 999999999 && floor(id) == id]) &&
        !contains([for source in var.vms : source.template], vm.vm_id) &&
        vm.cores >= 1 && vm.cores <= 256 && floor(vm.cores) == vm.cores &&
        vm.memory_mb >= 512 && vm.memory_mb <= 1048576 && vm.memory_mb % 128 == 0 &&
        vm.disk_gb >= 1 && vm.disk_gb <= 65536 && floor(vm.disk_gb) == vm.disk_gb
      ])
    )
    error_message = "Define 1–12 named VMs with purpose labels, distinct VMIDs outside the templates, whole cores, memory in multiples of 128 MiB and whole GiB disks."
  }
}

resource "proxmox_virtual_environment_vm" "guest" {
  for_each    = var.vms
  name        = each.key
  description = each.value.purpose
  tags        = ["terraform", each.value.purpose]
  node_name   = var.node
  pool_id     = var.pool
  vm_id       = each.value.vm_id
  started     = false
  on_boot     = false

  clone {
    vm_id        = each.value.template
    node_name    = var.node
    datastore_id = var.datastore
    full         = true
  }
  cpu {
    cores = each.value.cores
  }
  memory {
    dedicated = each.value.memory_mb
  }
  disk {
    datastore_id = var.datastore
    interface    = "scsi0"
    size         = each.value.disk_gb
  }
  network_device {
    bridge = var.bridge
    model  = "virtio"
  }
  lifecycle {
    prevent_destroy = true
  }
}
