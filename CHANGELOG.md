# Changelog

## [1.2.0](https://github.com/libdns/oraclecloud/compare/v1.1.2...v1.2.0) (2026-12-26)


### Features

* update the OCI SDK and fix concurrent ACME challenges and TXT encoding ([9aaddc0](https://github.com/libdns/oraclecloud/commit/9aaddc03aacd80197070c1a4c8e1ca21ab815532))
* upgrade the OCI SDK to v65.134.1 and require Go 1.26 ([0807588](https://github.com/libdns/oraclecloud/commit/080758804c75f97e3aa3cc4babb6fa677c6e14a8))


### Bug Fixes

* encode and decode TXT data as DNS character strings ([a5a53de](https://github.com/libdns/oraclecloud/commit/a5a53de3bf1da817647df0fda0bb26d4ba30e37a))
* keep the data of records that libdns can't parse ([868c813](https://github.com/libdns/oraclecloud/commit/868c8138813fed25e219441ac6ce5833e0e61ba5))
* let auth recover from failures and accept a region override ([dd2a965](https://github.com/libdns/oraclecloud/commit/dd2a965298bc2b8dfe9ea18fa41f1aaa66c321d0))
* return only the caller's own records from AppendRecords ([32812d9](https://github.com/libdns/oraclecloud/commit/32812d9edeee49caad0f310999ff38be80aea07e))

## [1.1.2](https://github.com/libdns/oraclecloud/compare/v1.1.1...v1.1.2) (2026-03-23)


### Bug Fixes

* update Go module path to github.com/libdns/oraclecloud ([#2](https://github.com/libdns/oraclecloud/issues/2)) ([5dcfc09](https://github.com/libdns/oraclecloud/commit/5dcfc0929c65e0c33774786aeafba076493ccc30))

## 1.1.1 (2026-03-23)


### Features

* add OCI smoke test utility ([#3](https://github.com/libdns/oraclecloud/issues/3)) ([a8d7733](https://github.com/libdns/oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))
* support OCI CLI env vars and release automation ([f14cbd0](https://github.com/libdns/oraclecloud/commit/f14cbd0928c5571683a3f328b267cfd5bf29c7b3))


### Bug Fixes

* document Go 1.25 requirement ([#6](https://github.com/libdns/oraclecloud/issues/6)) ([2c4724b](https://github.com/libdns/oraclecloud/commit/2c4724b02755e1caca5fd85d3ec350a77ac13f36))
* fail CI when go mod tidy changes module files ([be077d0](https://github.com/libdns/oraclecloud/commit/be077d0c32a2526bfd1927363c553d94d71c2593))
* **provider:** normalize TXT RDATA returned by OCI ([a8d7733](https://github.com/libdns/oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))
* **provider:** quote TXT RDATA for OCI TXT create and delete operations ([a8d7733](https://github.com/libdns/oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))
* **provider:** respect OCI DNS record pagination limits ([a8d7733](https://github.com/libdns/oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))

## [1.1.1](https://github.com/Djelibeybi/libdns-oraclecloud/compare/v1.1.0...v1.1.1) (2026-03-22)


### Bug Fixes

* document Go 1.25 requirement ([#6](https://github.com/Djelibeybi/libdns-oraclecloud/issues/6)) ([2c4724b](https://github.com/Djelibeybi/libdns-oraclecloud/commit/2c4724b02755e1caca5fd85d3ec350a77ac13f36))

## [1.1.0](https://github.com/Djelibeybi/libdns-oraclecloud/compare/v1.0.0...v1.1.0) (2026-03-22)


### Features

* add OCI smoke test utility ([#3](https://github.com/Djelibeybi/libdns-oraclecloud/issues/3)) ([a8d7733](https://github.com/Djelibeybi/libdns-oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))


### Bug Fixes

* **provider:** normalize TXT RDATA returned by OCI ([a8d7733](https://github.com/Djelibeybi/libdns-oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))
* **provider:** quote TXT RDATA for OCI TXT create and delete operations ([a8d7733](https://github.com/Djelibeybi/libdns-oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))
* **provider:** respect OCI DNS record pagination limits ([a8d7733](https://github.com/Djelibeybi/libdns-oraclecloud/commit/a8d7733e39839f7aaff8c740b92e279dbd59bc8a))

## 1.0.0 (2026-03-22)


### Features

* support OCI CLI env vars and release automation ([f14cbd0](https://github.com/Djelibeybi/libdns-oraclecloud/commit/f14cbd0928c5571683a3f328b267cfd5bf29c7b3))


### Bug Fixes

* fail CI when go mod tidy changes module files ([be077d0](https://github.com/Djelibeybi/libdns-oraclecloud/commit/be077d0c32a2526bfd1927363c553d94d71c2593))

## Changelog

All notable changes to this project will be documented in this file.

This project follows [Semantic Versioning](https://semver.org/).
