package gemspec

import (
	"context"
	"os"
	"path/filepath"
	"regexp"

	"github.com/deliveroo/trivy-aquasecurity/pkg/dependency/parser/ruby/gemspec"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/analyzer"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/analyzer/language"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/types"
)

func init() {
	analyzer.RegisterAnalyzer(&gemspecLibraryAnalyzer{})
}

const version = 1

var fileRegex = regexp.MustCompile(`.*/specifications/.+\.gemspec`)

type gemspecLibraryAnalyzer struct{}

func (a gemspecLibraryAnalyzer) Analyze(ctx context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	return language.AnalyzePackage(ctx, types.GemSpec, input.FilePath, input.Content,
		gemspec.NewParser(), input.Options.FileChecksum)
}

func (a gemspecLibraryAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return fileRegex.MatchString(filepath.ToSlash(filePath))
}

func (a gemspecLibraryAnalyzer) Type() analyzer.Type {
	return analyzer.TypeGemSpec
}

func (a gemspecLibraryAnalyzer) Version() int {
	return version
}
