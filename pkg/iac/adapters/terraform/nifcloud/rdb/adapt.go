package rdb

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud/rdb"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/terraform"
)

func Adapt(modules terraform.Modules) rdb.RDB {
	return rdb.RDB{
		DBSecurityGroups: adaptDBSecurityGroups(modules),
		DBInstances:      adaptDBInstances(modules),
	}
}
