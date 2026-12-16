CC ?= cc
STRIP ?= strip
OUT ?= out
ARGON2_DIR ?= ../../build/crypto-bench/argon2-src
CFLAGS ?= -Os
CFLAGS += -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -Wall -Wextra -Werror -fstack-protector-strong -fPIE -ffunction-sections -fdata-sections
LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections
ifneq ($(OPENSSL_PREFIX),)
CPPFLAGS += -I$(OPENSSL_PREFIX)/include
TLS_LIBS = $(OPENSSL_PREFIX)/lib/libssl.a $(OPENSSL_PREFIX)/lib/libcrypto.a -ldl -pthread -latomic
else
TLS_LIBS = -lssl -lcrypto -ldl -pthread
endif
ARGON_SOURCES = argon2 core encoding ref blake2/blake2b
ARGON_OBJECTS = $(addprefix $(OUT)/argon-,$(addsuffix .o,$(subst /,-,$(ARGON_SOURCES))))
all: $(OUT)/management-runtime $(OUT)/kdf-worker $(OUT)/ssh-lease-guard
$(OUT):
	mkdir -p $(OUT)
$(OUT)/management-runtime: ipsec.h ipsec-config.h performance.h ssh-composite.h maintenance.h access.h access-policy.h admission.h web-budget.h ssh-policy.h adguard.h main.c common.c config-store.c common.h mgmt-limits.h platform.h settings.h network.h wireless.h policy.h vpn.h administration.h terminal.h auth.c server.c web.c control.c inventory.c wifi.c platform.c tailscale.c settings.c network.c wireless.c policy.c vpn.c administration.c terminal.c $(BUILD_META) | $(OUT)
	$(CC) $(CPPFLAGS) $(EXTRA_CPPFLAGS) $(CFLAGS) main.c common.c config-store.c auth.c server.c web.c control.c inventory.c wifi.c platform.c tailscale.c settings.c network.c wireless.c policy.c vpn.c administration.c terminal.c $(LDFLAGS) $(TLS_LIBS) -o $@
$(OUT)/argon-%.o: $(ARGON2_DIR)/src/%.c Makefile | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARGON2_CFLAGS) -Wno-error=type-limits -DARGON2_NO_THREADS -I$(ARGON2_DIR)/include -I$(ARGON2_DIR)/src -c $< -o $@
$(OUT)/argon-blake2-blake2b.o: $(ARGON2_DIR)/src/blake2/blake2b.c Makefile | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(ARGON2_CFLAGS) -Wno-error=type-limits -DARGON2_NO_THREADS -I$(ARGON2_DIR)/include -I$(ARGON2_DIR)/src -c $< -o $@
$(OUT)/kdf-worker: worker.c common.c common.h mgmt-limits.h $(ARGON_OBJECTS) | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) -DARGON2_NO_THREADS -I$(ARGON2_DIR)/include worker.c common.c $(ARGON_OBJECTS) $(LDFLAGS) -o $@
$(OUT)/ssh-lease-guard: lease-guard.c | $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) lease-guard.c $(LDFLAGS) -o $@
install: all
	install -d $(DESTDIR)/usr/libexec $(DESTDIR)/usr/sbin
	install -m 0755 $(OUT)/management-runtime $(DESTDIR)/usr/libexec/management-runtime
	install -m 0755 $(OUT)/kdf-worker $(DESTDIR)/usr/libexec/kdf-worker
	install -m 0755 $(OUT)/ssh-lease-guard $(DESTDIR)/usr/libexec/ssh-lease-guard
	$(STRIP) $(DESTDIR)/usr/libexec/ssh-lease-guard
	$(STRIP) $(DESTDIR)/usr/libexec/management-runtime $(DESTDIR)/usr/libexec/kdf-worker
	for name in mgmtd webd authd statsd configd mgmtctl mgmt-bench config-store; do ln -sf ../libexec/management-runtime $(DESTDIR)/usr/sbin/$$name; done
.PHONY: all install
