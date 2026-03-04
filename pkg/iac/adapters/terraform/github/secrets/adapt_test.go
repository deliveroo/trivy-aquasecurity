package secrets

import (
	"testing"

	"github.com/deliveroo/trivy-aquasecurity/internal/testutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/adapters/terraform/tftestutil"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/github"
	iacTypes "github.com/deliveroo/trivy-aquasecurity/pkg/iac/types"
)

func Test_Adapt(t *testing.T) {
	tests := []struct {
		name      string
		terraform string
		expected  []github.EnvironmentSecret
	}{
		{
			name: "basic",
			terraform: `
resource "github_actions_environment_secret" "example" {
}
`,
			expected: []github.EnvironmentSecret{
				{},
			},
		},
		{
			name: "basic",
			terraform: `
resource "github_actions_environment_secret" "example" {
    secret_name     = "a"
	plaintext_value = "b"
	environment     = "c"
	encrypted_value = "d"
	repository      = "e"
}
`,
			expected: []github.EnvironmentSecret{
				{
					SecretName:     iacTypes.StringTest("a"),
					PlainTextValue: iacTypes.StringTest("b"),
					Environment:    iacTypes.StringTest("c"),
					EncryptedValue: iacTypes.StringTest("d"),
					Repository:     iacTypes.StringTest("e"),
				},
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			modules := tftestutil.CreateModulesFromSource(t, test.terraform, ".tf")
			adapted := Adapt(modules)
			testutil.AssertDefsecEqual(t, test.expected, adapted)
		})
	}
}
