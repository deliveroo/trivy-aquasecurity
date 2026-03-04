package nas

import (
	"testing"

	"github.com/deliveroo/trivy-aquasecurity/internal/testutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/adapters/terraform/tftestutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud/nas"
	iacTypes "github.com/deliveroo/trivy-aquasecurity/pkg/iac/types"
)

func Test_adaptNASInstances(t *testing.T) {
	tests := []struct {
		name      string
		terraform string
		expected  []nas.NASInstance
	}{
		{
			name: "configured",
			terraform: `
			resource "nifcloud_nas_instance" "example" {
				network_id = "example-network"
			}
`,
			expected: []nas.NASInstance{{
				NetworkID: iacTypes.StringTest("example-network"),
			}},
		},
		{
			name: "defaults",
			terraform: `
			resource "nifcloud_nas_instance" "example" {
			}
`,

			expected: []nas.NASInstance{{
				NetworkID: iacTypes.StringTest("net-COMMON_PRIVATE"),
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			modules := tftestutil.CreateModulesFromSource(t, test.terraform, ".tf")
			adapted := adaptNASInstances(modules)
			testutil.AssertDefsecEqual(t, test.expected, adapted)
		})
	}
}
