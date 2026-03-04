package cloudstack

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/adapters/terraform/cloudstack/compute"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/cloudstack"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/terraform"
)

func Adapt(modules terraform.Modules) cloudstack.CloudStack {
	return cloudstack.CloudStack{
		Compute: compute.Adapt(modules),
	}
}
