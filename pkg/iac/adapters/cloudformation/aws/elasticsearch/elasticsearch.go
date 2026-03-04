package elasticsearch

import (
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/providers/aws/elasticsearch"
	"github.com/deliveroo/trivy-aquasecurity/pkg/iac/scanners/cloudformation/parser"
)

// Adapt adapts an ElasticSearch instance
func Adapt(cfFile parser.FileContext) elasticsearch.Elasticsearch {
	return elasticsearch.Elasticsearch{
		Domains: getDomains(cfFile),
	}
}
