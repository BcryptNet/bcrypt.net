#!/usr/bin/make -f
#SHELL:=/bin/bash

# Works with GNU make on Linux and Windows (cmd.exe or sh). Recipes only call dotnet,
# so they don't need any Unix tools. `help` is the exception: it needs grep/sort (Git Bash).
#
# Examples:
#   make pack                                    # version from version.json via nbgv
#   make pack VERSION=5.0.0-beta.1               # explicit package version
#   make sign VERSION=5.0.0                      # pack + sign + verify with the SimplySign certificate
#   make sign VERSION=5.0.0 CERT_FINGERPRINT=AB12...
#   make sign VERSION=5.0.0 CERT_PATH=cert.pfx CERT_PASSWORD=...
#
# Signing with SimplySign: SimplySign Desktop must be running and logged in, so the certificate
# is in the Windows certificate store. On Linux, dotnet nuget sign can't use SimplySign;
# use CERT_PATH with an exportable certificate instead.

CONFIGURATION ?= Release
ARTIFACTS ?= artifacts
VERSION ?=

CERT_SUBJECT ?= Open Source Developer Christopher McKee
CERT_FINGERPRINT ?=
CERT_PATH ?=
CERT_PASSWORD ?=
TIMESTAMPER ?= http://time.certum.pl

CORE_PROJECT := src/BCrypt.Net/BCrypt.Net.csproj
IDENTITY_PROJECT := src/BCrypt.Net.IdentityExtensions/BCrypt.Net.IdentityExtensions.csproj
CORE_PACKAGE_ID := BCrypt.Net-Next
IDENTITY_PACKAGE_ID := BCrypt.Net.IdentityExtensions

# PackageVersionOverride is applied after nbgv runs (see src/Directory.Build.props). As a global
# property it also reaches the BCrypt.Net project reference, so the identity package depends on
# the same BCrypt-Net-Next version. Assembly versions still come from nbgv (version.json).
VERSION_ARGS := $(if $(VERSION),-p:PackageVersionOverride=$(VERSION))
PACK_ARGS = --configuration $(CONFIGURATION) --output $(ARTIFACTS) -p:IncludeSymbols=true -p:SymbolPackageFormat=snupkg -p:ContinuousIntegrationBuild=true $(VERSION_ARGS)

# The package version: VERSION if set, otherwise what nbgv computes. Evaluated lazily, once.
PACKAGE_VERSION = $(eval PACKAGE_VERSION := $(if $(VERSION),$(VERSION),$(strip $(shell dotnet msbuild $(CORE_PROJECT) -nologo -t:GetBuildVersion -getProperty:NuGetPackageVersion -p:Configuration=$(CONFIGURATION)))))$(PACKAGE_VERSION)
PACKAGES = $(ARTIFACTS)/$(CORE_PACKAGE_ID).$(PACKAGE_VERSION).nupkg $(ARTIFACTS)/$(IDENTITY_PACKAGE_ID).$(PACKAGE_VERSION).nupkg

CERT_ARGS = $(if $(CERT_PATH),--certificate-path "$(CERT_PATH)" $(if $(CERT_PASSWORD),--certificate-password "$(CERT_PASSWORD)"),$(if $(CERT_FINGERPRINT),--certificate-fingerprint $(CERT_FINGERPRINT),--certificate-subject-name "$(CERT_SUBJECT)"))

default: help
help: # Show help for each of the Makefile recipes.
	@grep -E '^[a-zA-Z0-9 -]+:.*#'  Makefile | sort | while read -r l; do printf "\033[1;32m$$(echo $$l | cut -f 1 -d':')\033[00m:$$(echo $$l | cut -f 2- -d'#')\n"; done
	@echo
	@echo "Variables: VERSION, CONFIGURATION ($(CONFIGURATION)), ARTIFACTS ($(ARTIFACTS)), TIMESTAMPER ($(TIMESTAMPER)),"
	@echo "           CERT_SUBJECT ($(CERT_SUBJECT)), CERT_FINGERPRINT, CERT_PATH, CERT_PASSWORD"

.PHONY: all
all:
	@echo "Usage: make [target]"
	@exit 0

.PHONY: ci-test
ci-test: # Run tests in CI with code coverage
	@dotnet run --configuration Release --coverage --coverage-output-format cobertura --report-github --project tests/UnitTests/BCrypt.Net.UnitTests.csproj

.PHONY: pack
pack: pack-core pack-identity # builds both NuGet packages into ARTIFACTS (set VERSION to override the version)

.PHONY: pack-core
pack-core: # builds the BCrypt-Net-Next NuGet package
ifneq ($(OS),Windows_NT)
	$(warning Not on Windows: the net462/net472/net48 targets are left out of the package. Build release packages on Windows.)
endif
	dotnet pack $(CORE_PROJECT) $(PACK_ARGS)

.PHONY: pack-identity
pack-identity: # builds the BCrypt.Net.IdentityExtensions NuGet package
	dotnet pack $(IDENTITY_PROJECT) $(PACK_ARGS)

.PHONY: sign
sign: pack # packs, then signs both packages with the code signing certificate and verifies them
	$(if $(PACKAGE_VERSION),,$(error Couldn't work out the package version; set VERSION))
	dotnet nuget sign $(ARTIFACTS)/$(CORE_PACKAGE_ID).$(PACKAGE_VERSION).nupkg $(CERT_ARGS) --timestamper $(TIMESTAMPER) --overwrite
	dotnet nuget sign $(ARTIFACTS)/$(IDENTITY_PACKAGE_ID).$(PACKAGE_VERSION).nupkg $(CERT_ARGS) --timestamper $(TIMESTAMPER) --overwrite
	@$(MAKE) --no-print-directory verify VERSION=$(PACKAGE_VERSION)

.PHONY: verify
verify: # verifies the signatures of both packages in ARTIFACTS (set VERSION for the version to check)
	$(if $(PACKAGE_VERSION),,$(error Couldn't work out the package version; set VERSION))
	dotnet nuget verify $(PACKAGES) --all

.PHONY: benchmarks
benchmarks: # lists the benchmark recipes; run one with make -C benchmarks <recipe>
	@$(MAKE) -C benchmarks
