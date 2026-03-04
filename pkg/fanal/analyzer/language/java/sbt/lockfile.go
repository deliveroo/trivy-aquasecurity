package sbt

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/xerrors"

	"github.com/deliveroo/trivy-aquasecurity/pkg/dependency/parser/sbt/lockfile"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/analyzer"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/analyzer/language"
	"github.com/deliveroo/trivy-aquasecurity/pkg/fanal/types"
)

func init() {
	analyzer.RegisterAnalyzer(&sbtDependencyLockAnalyzer{})
}

const version = 1

// sbtDependencyLockAnalyzer analyzes '*.sbt.lock'
type sbtDependencyLockAnalyzer struct{}

func (a sbtDependencyLockAnalyzer) Analyze(ctx context.Context, input analyzer.AnalysisInput) (*analyzer.AnalysisResult, error) {
	parser := lockfile.NewParser()

	res, err := language.Analyze(ctx, types.Sbt, input.FilePath, input.Content, parser)

	if err != nil {
		return nil, xerrors.Errorf("%s parse error: %w", input.FilePath, err)
	}

	return res, nil
}

func (a sbtDependencyLockAnalyzer) Required(filePath string, _ os.FileInfo) bool {
	return types.SbtLock == filepath.Base(filePath)
}

func (a sbtDependencyLockAnalyzer) Type() analyzer.Type {
	return analyzer.TypeSbtLock
}

func (a sbtDependencyLockAnalyzer) Version() int {
	return version
}
