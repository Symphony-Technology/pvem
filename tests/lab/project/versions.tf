terraform {
  required_version = "= 1.14.8"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "= 2.38.0"
    }
  }
}
variable "config_path" { type = string }
provider "kubernetes" {
  config_path    = var.config_path
  config_context = "default"
}
