package client

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func systemRelease() string {
	v := windows.RtlGetVersion()
	if v.ProductType != 1 {
		return fmt.Sprintf("Windows Server %d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
	}
	if v.MajorVersion == 10 && v.MinorVersion == 0 {
		if v.BuildNumber >= 22000 {
			return fmt.Sprintf("Windows 11 %d", v.BuildNumber)
		}
		return fmt.Sprintf("Windows 10 %d", v.BuildNumber)
	}
	return fmt.Sprintf("Windows NT %d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}
