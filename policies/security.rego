package security

deny contains msg if {
    input.spec.template.spec.containers[_].securityContext.runAsNonRoot == false
    msg := "Container must not run as root"
}