package nas

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud/nas"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/terraform"
)

func Adapt(modules terraform.Modules) nas.NAS {
	return nas.NAS{
		NASSecurityGroups: adaptNASSecurityGroups(modules),
		NASInstances:      adaptNASInstances(modules),
	}
}
