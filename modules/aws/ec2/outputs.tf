output "known_port_sg_count" {
  value = length(aws_security_group.known_port_to_all)
}

output "known_port_sg_tags_all" {
  value = try(aws_security_group.known_port_to_all[0].tags_all, {})
}
