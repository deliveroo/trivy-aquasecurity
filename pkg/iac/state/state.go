package state

import (
	"reflect"

	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/aws"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/azure"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/cloudstack"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/digitalocean"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/github"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/google"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/kubernetes"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/openstack"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/oracle"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/rego/convert"
)

type State struct {
	AWS          aws.AWS
	Azure        azure.Azure
	CloudStack   cloudstack.CloudStack
	DigitalOcean digitalocean.DigitalOcean
	GitHub       github.GitHub
	Google       google.Google
	Kubernetes   kubernetes.Kubernetes
	OpenStack    openstack.OpenStack
	Oracle       oracle.Oracle
	Nifcloud     nifcloud.Nifcloud
}

func (a *State) ToRego() any {
	return convert.StructToRego(reflect.ValueOf(a))
}
