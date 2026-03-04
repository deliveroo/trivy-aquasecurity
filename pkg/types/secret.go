package types

import (
	ftypes "github.com/deliveroo/trivy-aquasecurity/pkg/fanal/types"
)

type DetectedSecret ftypes.SecretFinding

func (DetectedSecret) FindingType() FindingType { return FindingTypeSecret }
