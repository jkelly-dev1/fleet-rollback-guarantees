variable "region" {
  description = "AWS region for every resource in this stack."
  type        = string
  default     = "us-east-2"
}

variable "name" {
  description = "Name prefix. Short, because some resource names are capped."
  type        = string
  default     = "fleetrb"
}

variable "vpc_cidr" {
  type    = string
  default = "10.42.0.0/16"
}

variable "kubernetes_version" {
  description = <<-EOT
    The EKS control plane version, pinned so that an apply does not take
    whatever version AWS defaults to on the day. Check it is still in
    standard support before an apply.
  EOT
  type        = string
  default     = "1.34"
}

variable "node_instance_type" {
  description = "Small on purpose. The workload is a simulation, not training."
  type        = string
  default     = "t3.large"
}

variable "node_desired_size" {
  type    = number
  default = 2
}

variable "capacity_type" {
  description = "SPOT keeps the standing cost down. The workload is restartable."
  type        = string
  default     = "SPOT"

  validation {
    condition     = contains(["SPOT", "ON_DEMAND"], var.capacity_type)
    error_message = "capacity_type must be SPOT or ON_DEMAND."
  }
}

variable "artifact_retention_days" {
  description = "Days a superseded artifact version is kept before it expires. The current version of an object does not expire."
  type        = number
  default     = 14
}

variable "create_overpermissive_role" {
  description = <<-EOT
    Creates a role with write access to the registry table that does NOT go
    through the approval gate. It exists so that M5 has something real to
    measure. Defaults to false; a stack that leaves it on is misconfigured.
  EOT
  type        = bool
  default     = false
}

variable "public_access_cidrs" {
  description = <<-EOT
    CIDRs allowed to reach the EKS public endpoint. THE DEFAULT IS EMPTY, which
    turns the public endpoint off and leaves only private access. Opening it to
    0.0.0.0/0 puts the API server on the internet, so the value has to be
    chosen rather than inherited.
  EOT
  type        = list(string)
  default     = []
}
