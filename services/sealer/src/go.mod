module github.com/forestrie/arbor/services/sealer

go 1.24.0

toolchain go1.24.4

require (
	github.com/ethereum/go-ethereum v1.17.1
	github.com/forestrie/arbor/services/pkgs/delegatekeys v0.0.0
	github.com/forestrie/arbor/services/pkgs/delegationcert v0.0.0
	github.com/forestrie/arbor/services/pkgs/logid v0.0.0
	github.com/forestrie/arbor/services/pkgs/logredact v0.0.0
	github.com/forestrie/arbor/services/pkgs/s3storage v0.0.0-00010101000000-000000000000
	github.com/forestrie/go-merklelog/massifs v0.9.0
	github.com/forestrie/go-merklelog/mmr v0.6.0
	github.com/fxamacker/cbor/v2 v2.9.0
	github.com/google/uuid v1.6.0
	github.com/prometheus/client_golang v1.23.2
	github.com/stretchr/testify v1.11.1
	github.com/veraison/go-cose v1.3.0
	golang.org/x/crypto v0.45.0
)

replace github.com/forestrie/arbor/services/pkgs/delegatekeys => ../../pkgs/delegatekeys

replace github.com/forestrie/arbor/services/pkgs/delegationcert => ../../pkgs/delegationcert

replace github.com/forestrie/arbor/services/pkgs/logid => ../../pkgs/logid

replace github.com/forestrie/arbor/services/pkgs/logredact => ../../pkgs/logredact

replace github.com/forestrie/arbor/services/pkgs/s3storage => ../../pkgs/s3storage

replace github.com/forestrie/go-merklelog/bloom => ../../_deps/go-merklelog/bloom

replace github.com/forestrie/go-merklelog/massifs => ../../_deps/go-merklelog/massifs

replace github.com/forestrie/go-merklelog/mmr => ../../_deps/go-merklelog/mmr

replace github.com/forestrie/go-merklelog/urkle => ../../_deps/go-merklelog/urkle

replace github.com/forestrie/go-sigv4 => ../../_deps/go-sigv4

require (
	github.com/Microsoft/go-winio v0.6.2 // indirect
	github.com/ProjectZKM/Ziren/crates/go-runtime/zkvm_runtime v0.0.0-20251001021608-1fe7b43fc4d6 // indirect
	github.com/StackExchange/wmi v1.2.1 // indirect
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/bits-and-blooms/bitset v1.20.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/consensys/gnark-crypto v0.18.1 // indirect
	github.com/crate-crypto/go-eth-kzg v1.4.0 // indirect
	github.com/davecgh/go-spew v1.1.2-0.20180830191138-d8f796af33cc // indirect
	github.com/deckarep/golang-set/v2 v2.6.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.0 // indirect
	github.com/ethereum/c-kzg-4844/v2 v2.1.6 // indirect
	github.com/forestrie/go-merklelog/bloom v0.0.0-00010101000000-000000000000 // indirect
	github.com/forestrie/go-merklelog/urkle v0.0.0-00010101000000-000000000000 // indirect
	github.com/forestrie/go-sigv4 v0.0.0-00010101000000-000000000000 // indirect
	github.com/go-logr/logr v1.4.3 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/gorilla/websocket v1.4.2 // indirect
	github.com/holiman/uint256 v1.3.2 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pmezard/go-difflib v1.0.1-0.20181226105442-5d4384ee4fb2 // indirect
	github.com/prometheus/client_model v0.6.2 // indirect
	github.com/prometheus/common v0.66.1 // indirect
	github.com/prometheus/procfs v0.16.1 // indirect
	github.com/shirou/gopsutil v3.21.4-0.20210419000835-c7a38de76ee5+incompatible // indirect
	github.com/supranational/blst v0.3.16 // indirect
	github.com/tklauser/go-sysconf v0.3.12 // indirect
	github.com/tklauser/numcpus v0.6.1 // indirect
	github.com/x448/float16 v0.8.4 // indirect
	go.opentelemetry.io/auto/sdk v1.2.1 // indirect
	go.opentelemetry.io/otel v1.39.0 // indirect
	go.opentelemetry.io/otel/metric v1.39.0 // indirect
	go.opentelemetry.io/otel/trace v1.39.0 // indirect
	go.yaml.in/yaml/v2 v2.4.2 // indirect
	golang.org/x/sync v0.18.0 // indirect
	golang.org/x/sys v0.39.0 // indirect
	golang.org/x/time v0.14.0 // indirect
	google.golang.org/protobuf v1.36.11 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
