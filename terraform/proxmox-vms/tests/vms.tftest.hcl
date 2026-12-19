mock_provider "proxmox" {}

variables {
  node      = "edge"
  pool      = "infra-lab"
  datastore = "ssd"
  bridge    = "vmbr0"
  vms = {
    api-01 = {
      purpose   = "api"
      vm_id     = 401
      template  = 9000
      cores     = 2
      memory_mb = 4096
      disk_gb   = 40
    }
    queue-01 = {
      purpose   = "message-broker"
      vm_id     = 402
      template  = 9000
      cores     = 4
      memory_mb = 8192
      disk_gb   = 100
    }
  }
}

run "two_distinct_guests" {
  command = plan
  assert {
    condition = (
      length(proxmox_virtual_environment_vm.guest) == 2 &&
      proxmox_virtual_environment_vm.guest["api-01"].description == "api" &&
      proxmox_virtual_environment_vm.guest["queue-01"].description == "message-broker" &&
      proxmox_virtual_environment_vm.guest["queue-01"].memory[0].dedicated == 8192 &&
      proxmox_virtual_environment_vm.guest["api-01"].cpu[0].cores == 2 &&
      proxmox_virtual_environment_vm.guest["api-01"].disk[0].size == 40 &&
      proxmox_virtual_environment_vm.guest["api-01"].clone[0].full &&
      proxmox_virtual_environment_vm.guest["api-01"].clone[0].vm_id == 9000 &&
      proxmox_virtual_environment_vm.guest["api-01"].network_device[0].bridge == "vmbr0" &&
      proxmox_virtual_environment_vm.guest["api-01"].pool_id == "infra-lab" &&
      alltrue([for vm in proxmox_virtual_environment_vm.guest : vm.node_name == "edge" && !vm.started && !vm.on_boot])
    )
    error_message = "Each guest needs its own stable identity, placement, purpose and sizing."
  }
}

run "duplicate_vmids" {
  command = plan
  variables {
    vms = {
      a = { purpose = "api", vm_id = 410, template = 9000, cores = 2, memory_mb = 4096, disk_gb = 40 }
      b = { purpose = "cache", vm_id = 410, template = 9000, cores = 2, memory_mb = 4096, disk_gb = 40 }
    }
  }
  expect_failures = [var.vms]
}

run "invalid_target" {
  command = plan
  variables {
    vms = { a = { purpose = "app", vm_id = 901, template = 901, cores = 0, memory_mb = 0, disk_gb = 0 } }
  }
  expect_failures = [var.vms]
}

run "resize_only_api" {
  command = plan
  variables {
    vms = {
      api-01   = { purpose = "api", vm_id = 401, template = 9000, cores = 6, memory_mb = 6144, disk_gb = 40 }
      queue-01 = { purpose = "message-broker", vm_id = 402, template = 9000, cores = 4, memory_mb = 8192, disk_gb = 100 }
    }
  }
  assert {
    condition = (
      proxmox_virtual_environment_vm.guest["api-01"].cpu[0].cores == 6 &&
      proxmox_virtual_environment_vm.guest["queue-01"].vm_id == 402 &&
      proxmox_virtual_environment_vm.guest["queue-01"].description == "message-broker" &&
      proxmox_virtual_environment_vm.guest["queue-01"].disk[0].size == 100
    )
    error_message = "Sizing the API server must leave the queue guest at its own address."
  }
}
