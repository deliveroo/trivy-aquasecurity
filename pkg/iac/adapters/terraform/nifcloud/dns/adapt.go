package dns

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud/dns"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/terraform"
)

func Adapt(modules terraform.Modules) dns.DNS {
	return dns.DNS{
		Records: adaptRecords(modules),
	}
}
