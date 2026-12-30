CC ?= gcc

CFLAGS = -Wall -Wextra -O2 -I./include
CFLAGS += $(shell pkg-config --cflags libcurl)

LDLIBS := -L./lib -lsodium -lcrypto -lssl -lcurl -lvldmail

SERVER_SRCS := $(wildcard src/*.c)
SERVER_SRCS := $(filter-out src/client.c, $(SERVER_SRCS))
SERVER_OBJS := $(SERVER_SRCS:src/%.c=build/%.o)

TARGET ?= passwdmngrd

SERVER_THREADS_QUEUE ?= 4:128

NUM_THREADS := $(word 1,$(subst :, ,$(SERVER_THREADS_QUEUE)))
QUEUE_SIZE  := $(word 2,$(subst :, ,$(SERVER_THREADS_QUEUE)))

CFLAGS += -DNUM_THREADS=$(NUM_THREADS) -DQUEUE_SIZE=$(QUEUE_SIZE)

# set to 'true' to remove os/hardware details from server info line
NO_DETAILED_SERVER_INFO ?= false

ifeq ($(NO_DETAILED_SERVER_INFO),true)
	CFLAGS += -DNO_DETAILED_SERVER_INFO
endif

ifneq ($(PORT),)
    CFLAGS += -DPORT=$(PORT)
endif

ifneq ($(SAVE_INTERVAL_MINUTES),)
    CFLAGS += -DSAVE_INTERVAL_MINUTES=$(SAVE_INTERVAL_MINUTES)
endif

all: $(TARGET)

# Compile server
build/%.o: src/%.c
	@mkdir -p $(dir $@)
	@echo "CC $<"
	@$(CC) $(CFLAGS) -c $< -o $@

# Link
$(TARGET): $(SERVER_OBJS)
	@echo "Linking object files into executable '$(TARGET)'"
	@$(CC) $(SERVER_OBJS) -o $(TARGET) $(LDLIBS)

client: build/client.o build/cJSON.o
	@echo "Linking object files into executable 'client'"
	@$(CC) build/client.o build/cJSON.o -o client $(LDLIBS)
	@echo "Done"

clean:
	@echo "Deleting compiled files"
	@rm -rf build $(TARGET)

PREFIX ?= /usr/local
BINDIR := $(PREFIX)/bin
LIBDIR := /var/lib/passwdmngrd
VAULTDIR := $(LIBDIR)/vaults
SYSDDIR := /etc/systemd/system
SERVICE := passwdmngrd.service
SMTP_FILE := smtp.conf


install: $(TARGET)
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: make install must be run as root"; \
		exit 1; \
	fi

	@install -d -m 700 /etc/passwdmngrd

	@echo "Installing $(TARGET) to $(BINDIR)"
	@install -d $(BINDIR)
	@install -m 755 $(TARGET) $(BINDIR)/$(TARGET)

	@echo "Creating persistent directories"
	@install -d -m 755 $(LIBDIR)
	@install -d -m 700 $(VAULTDIR)
	@install -m 644 packaging/$(SMTP_FILE) $(LIBDIR)/$(SMTP_FILE)

	@echo "Installing systemd service"
	@install -d $(SYSDDIR)
	@install -m 644 packaging/$(SERVICE) $(SYSDDIR)/$(SERVICE)

	@echo "Reloading systemd"
	@systemctl daemon-reload

	@echo "To auto-start service at boot, run 'sudo systemctl enable $(TARGET)'"
	@echo "Make sure to run make gen-certs for certificate provisioning before trying to run the server"


uninstall:
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: make uninstall must be run as root"; \
		exit 1; \
	fi

	@echo "Stopping service if running"
	@-systemctl stop $(TARGET) 2>/dev/null || true
	@-systemctl disable $(TARGET) 2>/dev/null || true

	@echo "Removing binary"
	@rm -f $(BINDIR)/$(TARGET)

	@echo "Removing systemd service"
	@rm -f $(SYSDDIR)/$(SERVICE)
	@systemctl daemon-reload

	@echo "Removing persistent directories"
	@rm -rf $(LIBDIR)

	@echo "Leaving TLS certificates in /etc/passwdmngrd."


	@echo "Uninstall complete"


CERT_DIR := /etc/passwdmngrd

CERT_HOSTNAME ?= passwdmngr-server
CERT_DNS ?=
CERT_IP ?=

CERT_DAYS ?= 365
CA_DAYS ?= 3650

.PHONY: gen-certs

gen-certs:
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Error: make gen-certs must be run as root"; \
		exit 1; \
	fi

	@install -d -m 700 $(CERT_DIR)

	@set -eu; \
	DIR="$(CERT_DIR)"; \
	CN='$(CERT_HOSTNAME)'; \
	DNS='$(CERT_DNS)'; \
	IPS='$(CERT_IP)'; \
	umask 077; \
	\
	if [ -z "$$DNS" ] && [ -z "$$IPS" ]; then \
		echo "Error: Specify CERT_DNS and/or CERT_IP."; \
		echo "No certificate identities are added automatically."; \
		exit 1; \
	fi; \
	\
	if [ ! -f "$$DIR/ca.crt" ]; then \
		if [ -e "$$DIR/ca.key" ] || [ -e "$$DIR/ca.srl" ]; then \
			echo "Error: Existing CA materials found without ca.crt."; \
			echo "Restore the original CA certificate."; \
			exit 1; \
		fi; \
		echo "Creating ML-DSA-87 CA..."; \
		openssl genpkey \
			-algorithm ML-DSA-87 \
			-out "$$DIR/ca.key"; \
		openssl req -x509 -new \
			-key "$$DIR/ca.key" \
			-days $(CA_DAYS) \
			-out "$$DIR/ca.crt" \
			-subj "/C=US/O=passwdmngrd/CN=passwdmngr-server CA" \
			-addext "basicConstraints=critical,CA:TRUE,pathlen:0" \
			-addext "keyUsage=critical,keyCertSign,cRLSign" \
			-addext "subjectKeyIdentifier=hash"; \
	else \
		echo "Existing CA certificate found; preserving it."; \
		if [ ! -f "$$DIR/ca.key" ]; then \
			echo "Error: ca.key is missing."; \
			echo "Restore the original CA private key."; \
			echo "The CA will NOT be regenerated."; \
			exit 1; \
		fi; \
	fi; \
	\
	if [ ! -f "$$DIR/server.key" ]; then \
		echo "Creating ML-DSA-87 server key..."; \
		openssl genpkey \
			-algorithm ML-DSA-87 \
			-out "$$DIR/server.key"; \
	else \
		echo "Reusing existing server private key."; \
	fi; \
	\
	SAN=""; \
	OLD_IFS="$$IFS"; \
	IFS=,; \
	for name in $$DNS; do \
		[ -n "$$name" ] || { echo "Error: Empty DNS entry"; exit 1; }; \
		if [ -n "$$SAN" ]; then SAN="$$SAN,"; fi; \
		SAN="$${SAN}DNS:$$name"; \
	done; \
	for ip in $$IPS; do \
		[ -n "$$ip" ] || { echo "Error: Empty IP entry"; exit 1; }; \
		if [ -n "$$SAN" ]; then SAN="$$SAN,"; fi; \
		SAN="$${SAN}IP:$$ip"; \
	done; \
	IFS="$$OLD_IFS"; \
	\
	echo "Certificate Common Name: $$CN"; \
	echo "Certificate SAN: $$SAN"; \
	\
	echo "Creating server CSR..."; \
	openssl req -new \
		-key "$$DIR/server.key" \
		-out "$$DIR/server.csr" \
		-subj "/C=US/O=passwdmngrd/CN=$$CN" \
		-addext "subjectAltName=$$SAN"; \
	\
	printf '%s\n' \
		'[server_cert]' \
		'basicConstraints=critical,CA:FALSE' \
		'keyUsage=critical,digitalSignature' \
		'extendedKeyUsage=serverAuth' \
		"subjectAltName=$$SAN" \
		'authorityKeyIdentifier=keyid,issuer' \
		> "$$DIR/server.ext"; \
	\
	echo "Signing server certificate..."; \
	openssl x509 -req \
		-in "$$DIR/server.csr" \
		-CA "$$DIR/ca.crt" \
		-CAkey "$$DIR/ca.key" \
		-CAcreateserial \
		-out "$$DIR/server.crt" \
		-days $(CERT_DAYS) \
		-extfile "$$DIR/server.ext" \
		-extensions server_cert; \
	\
	echo "Verifying server certificate..."; \
	openssl verify \
		-CAfile "$$DIR/ca.crt" \
		-purpose sslserver \
		"$$DIR/server.crt"; \
	\
	echo "Removing temporary files..."; \
	rm -f "$$DIR/server.csr" "$$DIR/server.ext"; \
	\
	chmod 600 "$$DIR/ca.key" "$$DIR/server.key"; \
	chmod 644 "$$DIR/ca.crt" "$$DIR/server.crt"; \
	if [ -f "$$DIR/ca.srl" ]; then \
		chmod 600 "$$DIR/ca.srl"; \
	fi; \
	\
	echo ""; \
	echo "==============================================="; \
	echo " Certificate generation completed successfully"; \
	echo "==============================================="; \
	echo ""; \
	echo "IMPORTANT: Sensitive CA files:"; \
	echo "  $$DIR/ca.key"; \
	echo "  $$DIR/ca.srl"; \
	echo ""; \
	echo "Back up these files securely, preferably offline."; \
	echo "After verifying the backup, delete them from"; \
	echo "$$DIR. Keep in mind that you may need"; \
	echo "them later, if you want to regenerate the certificates."; \
	echo ""; \
	echo "Keep these files on the server at all times:"; \
	echo "  $$DIR/ca.crt"; \
	echo "  $$DIR/server.crt"; \
	echo "  $$DIR/server.key"; \
	echo ""; \
	echo "$$DIR/ca.crt must be distributed to clients through"; \
	echo "trusted means so they can connect to the server securely."; \
	echo ""