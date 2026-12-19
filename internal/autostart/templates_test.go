package autostart

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateServiceTemplates = flag.Bool("update-service-templates", false, "regenerate contrib/services client templates from autostart adapters")

func TestClientServiceTemplatesMatchAdapters(t *testing.T) {
	specs := []struct {
		filename string
		render   func() (string, error)
	}{
		{
			filename: "rdp-broker-client.service",
			render: func() (string, error) {
				return renderSystemdUnit(resolvedEnableConfig{
					execPath:  "/home/REPLACE_WITH_USERNAME/.local/bin/rdp-broker",
					linkFile:  "/home/REPLACE_WITH_USERNAME/.config/rdp-broker/client.link",
					socksAddr: DefaultSOCKSAddr,
				}), nil
			},
		},
		{
			filename: "com.bubbleofmoon.rdp-broker-client.plist",
			render: func() (string, error) {
				return renderLaunchdPlist(resolvedEnableConfig{
					execPath:  "/usr/local/bin/rdp-broker",
					linkFile:  "/Users/REPLACE_WITH_USERNAME/.config/rdp-broker/client.link",
					socksAddr: DefaultSOCKSAddr,
				}, "/Users/REPLACE_WITH_USERNAME/Library/Logs")
			},
		},
		{
			filename: "rdp-broker-client-task.xml",
			render: func() (string, error) {
				return renderWindowsTaskXML(resolvedEnableConfig{
					execPath:  `%LOCALAPPDATA%\rdp-broker\rdp-broker-background.exe`,
					linkFile:  `%APPDATA%\rdp-broker\client.link`,
					socksAddr: DefaultSOCKSAddr,
				}, "REPLACE_WITH_USER_SID")
			},
		},
	}

	templatesDir := filepath.Join("..", "..", "contrib", "services")
	for _, spec := range specs {
		spec := spec
		t.Run(spec.filename, func(t *testing.T) {
			want, err := spec.render()
			if err != nil {
				t.Fatalf("render %s: %v", spec.filename, err)
			}
			wantNorm := strings.ReplaceAll(want, "\r\n", "\n")

			targetPath := filepath.Join(templatesDir, spec.filename)
			if *updateServiceTemplates {
				if err := os.WriteFile(targetPath, []byte(wantNorm), 0o644); err != nil {
					t.Fatalf("write generated template %s: %v", targetPath, err)
				}
			}

			raw, err := os.ReadFile(targetPath)
			if err != nil {
				t.Fatalf("read template %s: %v (run: cd rdp-broker && go generate ./internal/autostart)", targetPath, err)
			}
			gotNorm := strings.ReplaceAll(string(raw), "\r\n", "\n")
			if gotNorm != wantNorm {
				t.Fatalf("service template %s drifted from autostart adapter output.\nRegenerate with:\n  cd rdp-broker && go generate ./internal/autostart\n\nwant:\n%s\ngot:\n%s",
					spec.filename, wantNorm, gotNorm)
			}
		})
	}
}
