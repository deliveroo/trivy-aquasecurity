package dynamodb

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/aws/dynamodb"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/scanners/cloudformation/parser"
	xslices "github.com/deliveroo/trivy-aquasecurity/pkg/x/slices"
)

func getTables(fctx parser.FileContext) []dynamodb.Table {
	return xslices.Map(fctx.GetResourcesByType("AWS::DynamoDB::Table"), func(
		resource *parser.Resource,
	) dynamodb.Table {
		sseSpec := resource.GetProperty("SSESpecification")
		return dynamodb.Table{
			Metadata: resource.Metadata(),
			ServerSideEncryption: dynamodb.ServerSideEncryption{
				Metadata: sseSpec.Metadata(),
				Enabled:  sseSpec.GetBoolProperty("SSEEnabled"),
				KMSKeyID: sseSpec.GetStringProperty("KMSMasterKeyId", dynamodb.DefaultKMSKeyID),
			},
			PointInTimeRecovery: resource.GetBoolProperty("PointInTimeRecoverySpecification.PointInTimeRecoveryEnabled"),
		}
	})
}
