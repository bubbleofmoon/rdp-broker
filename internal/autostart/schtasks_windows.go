//go:build windows

package autostart

import "context"

func (b *schtasksBackend) queryTaskXMLPlatform(ctx context.Context) (exists bool, enabled bool, xmlText string, err error) {
	raw, err := b.queryTask(ctx, taskXML)
	if err != nil {
		return false, false, "", err
	}
	if raw == string(taskMissing) {
		return false, false, "", nil
	}
	return true, !isSchtasksDisabledXML(raw), raw, nil
}
