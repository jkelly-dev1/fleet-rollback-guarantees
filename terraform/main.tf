# Root stack. scripts/tf_check.sh runs fmt, init and validate against this
# configuration and NOTHING ELSE. It does not plan, it does not apply, and it
# does not plan a destroy. Nothing here has been applied to an account, so
# whether these modules destroy cleanly is unknown rather than checked.
#
# Multiplied blocks: the subnets and their route table associations, one per
# zone; the node role's managed policies; the workload trust documents; and
# the opt-in overpermissive role and its policy. Every other resource and data
# source is declared exactly once, with no count or for_each.

module "network" {
  source   = "./modules/network"
  name     = var.name
  vpc_cidr = var.vpc_cidr
}

module "storage" {
  source                  = "./modules/storage"
  name                    = var.name
  artifact_retention_days = var.artifact_retention_days
}

module "cluster" {
  source              = "./modules/cluster"
  name                = var.name
  subnet_ids          = module.network.private_subnet_ids
  node_instance_type  = var.node_instance_type
  node_desired_size   = var.node_desired_size
  capacity_type       = var.capacity_type
  public_access_cidrs = var.public_access_cidrs
  kms_key_arn         = module.storage.kms_key_arn
  kubernetes_version  = var.kubernetes_version
}

module "identity" {
  source                     = "./modules/identity"
  name                       = var.name
  oidc_provider_arn          = module.cluster.oidc_provider_arn
  oidc_provider_url          = module.cluster.oidc_provider_url
  artifacts_bucket_arn       = module.storage.artifacts_bucket_arn
  registry_table_arn         = module.storage.registry_table_arn
  audit_table_arn            = module.storage.audit_table_arn
  kms_key_arn                = module.storage.kms_key_arn
  create_overpermissive_role = var.create_overpermissive_role
  # Both toggles above are PASSED THROUGH and not decided here. A literal
  # in this file would override the safe default in variables.tf while the
  # default still read false, which is the file a reader checks.
}
