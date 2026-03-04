package network

import (
	"testing"

	"github.com/deliveroo/trivy-aquasecurity/internal/testutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/adapters/terraform/tftestutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/nifcloud/network"
	iacTypes "github.com/deliveroo/trivy-aquasecurity/pkg/iac/types"
)

func Test_adaptRouters(t *testing.T) {
	tests := []struct {
		name      string
		terraform string
		expected  []network.Router
	}{
		{
			name: "configured",
			terraform: `
			resource "nifcloud_router" "example" {
				security_group  = "example-security-group"
				network_interface  {
					network_id    = "net-COMMON_PRIVATE"
				}
			}
`,
			expected: []network.Router{{
				SecurityGroup: iacTypes.StringTest("example-security-group"),
				NetworkInterfaces: []network.NetworkInterface{
					{
						NetworkID: iacTypes.StringTest("net-COMMON_PRIVATE"),
					},
				},
			}},
		},
		{
			name: "defaults",
			terraform: `
			resource "nifcloud_router" "example" {
				network_interface  {
				}
			}
`,

			expected: []network.Router{{
				NetworkInterfaces: []network.NetworkInterface{
					{},
				},
			}},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			modules := tftestutil.CreateModulesFromSource(t, test.terraform, ".tf")
			adapted := adaptRouters(modules)
			testutil.AssertDefsecEqual(t, test.expected, adapted)
		})
	}
}
