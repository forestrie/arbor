module github.com/forestrie/arbor/services/pkgs/s3storage

go 1.24.0

toolchain go1.24.4

require (
	github.com/forestrie/go-merklelog/massifs v0.9.0
	github.com/forestrie/go-sigv4 v0.0.0-00010101000000-000000000000
	github.com/google/uuid v1.6.0
)

require (
	github.com/forestrie/go-merklelog/bloom v0.0.0-00010101000000-000000000000 // indirect
	github.com/forestrie/go-merklelog/mmr v0.6.0 // indirect
	github.com/forestrie/go-merklelog/urkle v0.0.0-00010101000000-000000000000 // indirect
	github.com/fxamacker/cbor/v2 v2.7.0 // indirect
	github.com/veraison/go-cose v1.1.0 // indirect
	github.com/x448/float16 v0.8.4 // indirect
)

replace (
	github.com/forestrie/go-merklelog/bloom => ../../_deps/go-merklelog/bloom
	github.com/forestrie/go-merklelog/massifs => ../../_deps/go-merklelog/massifs
	github.com/forestrie/go-merklelog/mmr => ../../_deps/go-merklelog/mmr
	github.com/forestrie/go-merklelog/urkle => ../../_deps/go-merklelog/urkle
	github.com/forestrie/go-sigv4 => ../../_deps/go-sigv4
)
