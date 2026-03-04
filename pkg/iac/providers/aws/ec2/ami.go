package ec2

import iacTypes "github.com/deliveroo/trivy-aquasecurity/pkg/iac/types"

type RequestedAMI struct {
	Metadata iacTypes.Metadata
	Owners   iacTypes.StringValueList
}
