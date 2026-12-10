package autostart

import "context"

type unsupportedBackend struct{}

func newUnsupportedBackend() *unsupportedBackend {
	return &unsupportedBackend{}
}

func (*unsupportedBackend) supported() bool { return false }

func (*unsupportedBackend) defaultLinkFilePath() (string, error) {
	return "", ErrUnsupported
}

func (*unsupportedBackend) candidateLinkFilePaths() []string {
	return nil
}

func (*unsupportedBackend) status(context.Context) (Status, error) {
	return Status{Supported: false}, nil
}

func (*unsupportedBackend) enable(context.Context, resolvedEnableConfig) (Status, error) {
	return Status{Supported: false}, ErrUnsupported
}

func (*unsupportedBackend) start(context.Context, Status) error {
	return ErrUnsupported
}

func (*unsupportedBackend) disable(context.Context) (Status, error) {
	return Status{Supported: false}, ErrUnsupported
}
