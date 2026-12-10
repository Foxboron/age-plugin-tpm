
all: build

build: age-plugin-tpm

age-plugin-tpm:
	go build -o age-plugin-tpm ./cmd/age-plugin-tpm

.PHONY: age-plugin-tpm

test:
	go test ./...

check:
	staticcheck ./...
	go vet ./...

.PHONY: test

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
MANDIR ?= $(PREFIX)/share/man

install: age-plugin-tpm
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 age-plugin-tpm $(DESTDIR)$(BINDIR)/age-plugin-tpm
	install -d $(DESTDIR)$(MANDIR)/man8
	install -m 644 man/age-plugin-tpm.8 $(DESTDIR)$(MANDIR)/man8/age-plugin-tpm.8

.PHONY: install
