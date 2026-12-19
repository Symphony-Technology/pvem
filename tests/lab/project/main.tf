variable "run_id" {
  type = string
  validation {
    condition     = can(regex("^[a-f0-9]{12}$", var.run_id))
    error_message = "Supply a unique 12 character hexadecimal lab ID."
  }
}

locals {
  namespace = "cw-vm-${var.run_id}-dev"
  labels = {
    crescendo-workspaces = "runbooks-dev"
    crescendo-lab        = var.run_id
  }
  containers = {
    guest      = { uid = 65534, image = "cw-vm-lab", cpu = "1", memory = "1100Mi", tmp = "768Mi" }
    controller = { uid = 10001, image = "cw-ansible-lab", cpu = "400m", memory = "384Mi", tmp = "128Mi" }
  }
}

resource "kubernetes_namespace_v1" "lab" {
  metadata {
    name = local.namespace
    labels = merge(local.labels, {
      "pod-security.kubernetes.io/enforce" = "restricted"
      "istio-injection"                    = "disabled"
    })
  }
}

resource "kubernetes_network_policy_v1" "isolate" {
  metadata {
    name      = "deny-all"
    namespace = kubernetes_namespace_v1.lab.metadata[0].name
    labels    = local.labels
  }
  spec {
    pod_selector {}
    policy_types = ["Ingress", "Egress"]
  }
}

resource "kubernetes_pod_v1" "rehearsal" {
  depends_on = [kubernetes_network_policy_v1.isolate]
  metadata {
    name      = "rehearsal"
    namespace = kubernetes_namespace_v1.lab.metadata[0].name
    labels    = local.labels
  }
  spec {
    node_selector                    = { "kubernetes.io/hostname" = "sts-main-k3s" }
    automount_service_account_token  = false
    enable_service_links             = false
    active_deadline_seconds          = 1200
    restart_policy                   = "Never"
    termination_grace_period_seconds = 10
    security_context {
      fs_group        = 65534
      run_as_non_root = true
      seccomp_profile {
        type = "RuntimeDefault"
      }
    }
    volume {
      name = "public"
      empty_dir {
        size_limit = "4Mi"
      }
    }
    dynamic "volume" {
      for_each = local.containers
      content {
        name = volume.key
        empty_dir {
          size_limit = volume.value.tmp
        }
      }
    }
    dynamic "container" {
      for_each = local.containers
      content {
        name              = container.key
        image             = "docker.io/library/${container.value.image}:run-${var.run_id}"
        image_pull_policy = "Never"
        env {
          name  = "HOME"
          value = "/tmp"
        }
        security_context {
          run_as_user                = container.value.uid
          run_as_group               = container.value.uid
          run_as_non_root            = true
          allow_privilege_escalation = false
          read_only_root_filesystem  = true
          capabilities {
            drop = ["ALL"]
          }
        }
        resources {
          requests = { cpu = container.value.cpu, memory = container.value.memory }
          limits   = { cpu = container.value.cpu, memory = container.value.memory }
        }
        volume_mount {
          name       = "public"
          mount_path = "/work"
        }
        volume_mount {
          name       = container.key
          mount_path = "/tmp"
        }
        # QEMU creates temporary disk overlays in /var/tmp even when TMPDIR is set.
        dynamic "volume_mount" {
          for_each = container.key == "guest" ? [true] : []
          content {
            name       = container.key
            mount_path = "/var/tmp"
          }
        }
      }
    }
  }
  timeouts {
    create = "2m"
    delete = "2m"
  }
}
