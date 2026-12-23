module github.com/peage-dev/peage/go/redisstore

go 1.26.0

require (
	github.com/peage-dev/peage/go v0.1.0
	github.com/redis/go-redis/v9 v9.24.1
)

require (
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

// For development in this repository. Modules that import this one ignore it.
replace github.com/peage-dev/peage/go => ../
