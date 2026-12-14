# EVERY ROLE OUTPUT'S DESCRIPTION IS CHECKED AGAINST THE POLICY IT NAMES.
# The three role descriptions below are the only place this stack states, in
# prose, what an identity is allowed to do. The predicates that walk this tree
# look at aws_iam_role_policy resources and there are none in this file, so a
# description is checked separately: one that names a write is checked against
# a policy that grants one, and one that says read-only against a policy that
# grants none.

output "cluster_name" {
  value = module.cluster.cluster_name
}

output "cluster_endpoint" {
  value = module.cluster.cluster_endpoint
}

output "artifacts_bucket" {
  value = module.storage.artifacts_bucket
}

output "registry_table" {
  value = module.storage.registry_table
}

output "audit_table" {
  value = module.storage.audit_table
}

output "trainer_role_arn" {
  description = "Writes artifacts and registry, appends audit. Not the pointer."
  value       = module.identity.trainer_role_arn
}

output "release_role_arn" {
  description = "The only identity permitted to write the desired pointer while create_overpermissive_role is false (the default)."
  value       = module.identity.release_role_arn
}

# Read-only, and read is table-wide. The robot reads the desired pointer, but
# the policy allows more: there is no LeadingKeys or Attributes condition on
# it.
output "robot_role_arn" {
  description = "Read-only, across the whole registry table and the artifacts."
  value       = module.identity.robot_role_arn
}
