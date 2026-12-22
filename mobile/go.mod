module github.com/bubbleofmoon/rdp-broker/mobile

go 1.27.5

require (
	github.com/bubbleofmoon/rdp-broker v0.0.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	gvisor.dev/gvisor v0.0.0-20261222011044-88582369ec79
)

require (
	github.com/google/btree v1.1.2 // indirect
	github.com/klauspost/compress v1.20.5 // indirect
	github.com/molecule-man/go-brrr v1.2.0 // indirect
	github.com/pion/transport/v5 v5.1.7 // indirect
	github.com/puzpuzpuz/xsync/v4 v4.5.1 // indirect
	github.com/refraction-networking/utls v1.8.3-0.20261118233537-360383f893fb // indirect
	github.com/xtaci/smux v1.5.63 // indirect
	github.com/xtaci/xlib-go v1.0.7 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/exp v0.0.0-20250711185948-6ae5c78190dc // indirect
	golang.org/x/mobile v0.0.0-20261210021432-8278c22f72ca // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.15.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
)

replace github.com/bubbleofmoon/rdp-broker => ..

tool (
	golang.org/x/mobile/cmd/gobind
	golang.org/x/mobile/cmd/gomobile
)
