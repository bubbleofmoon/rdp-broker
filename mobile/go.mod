module github.com/bubbleofmoon/rdp-broker/mobile

go 1.27.5

require (
	github.com/bubbleofmoon/rdp-broker v0.0.0
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca
	golang.org/x/net v0.65.0
	gvisor.dev/gvisor v0.0.0-20261222011044-88582369ec79
)

require golang.org/x/text v0.45.0 // indirect

replace github.com/bubbleofmoon/rdp-broker => ..
