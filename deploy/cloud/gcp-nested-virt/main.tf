# A GCP VM with nested virtualization, for Kata (and urunc) benchmarks that
# are worth quoting. It runs the exact same hack/kind-up.sh as CI; the VM only
# contributes /dev/kvm and dedicated vCPUs.
#
#   terraform init && terraform apply -var project=my-project
#   gcloud compute ssh agent-sandbox-bench --zone europe-west6-a   # Zürich
#   cd agent-sandbox && KATA=1 VALUES=deploy/ci/values-bench.yaml ./hack/kind-up.sh
#   terraform destroy   # it costs money while it runs

terraform {
  required_version = ">= 1.6"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 6.0" }
  }
}

variable "project" { type = string }
variable "zone" {
  type    = string
  default = "europe-west6-a"
}
variable "machine_type" {
  type    = string
  default = "n2-standard-8" # Intel: nested virtualization is supported on N2/C3, not on Arm or AMD shapes
}
variable "repo" {
  type    = string
  default = "https://github.com/mella7/agent-sandbox"
}

provider "google" {
  project = var.project
  zone    = var.zone
}

resource "google_compute_instance" "bench" {
  name             = "agent-sandbox-bench"
  machine_type     = var.machine_type
  min_cpu_platform = "Intel Cascade Lake"

  advanced_machine_features {
    enable_nested_virtualization = true
    threads_per_core             = 1 # no SMT siblings: steadier numbers
  }

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = 100
      type  = "pd-ssd"
    }
  }

  network_interface {
    network = "default"
    access_config {}
  }

  shielded_instance_config {
    enable_secure_boot = true
  }

  metadata = {
    enable-oslogin = "TRUE"
    startup-script = templatefile("${path.module}/startup.sh", { repo = var.repo })
  }

  scheduling {
    # Spot is fine for benchmarks and a fraction of the price.
    provisioning_model          = "SPOT"
    preemptible                 = true
    automatic_restart           = false
    instance_termination_action = "DELETE"
  }
}

output "ssh" {
  value = "gcloud compute ssh ${google_compute_instance.bench.name} --zone ${var.zone}"
}
