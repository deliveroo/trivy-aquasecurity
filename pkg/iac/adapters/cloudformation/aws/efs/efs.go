package efs

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/aws/efs"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/scanners/cloudformation/parser"
)

// Adapt adapts an EFS instance
func Adapt(cfFile parser.FileContext) efs.EFS {
	return efs.EFS{
		FileSystems: getFileSystems(cfFile),
	}
}
