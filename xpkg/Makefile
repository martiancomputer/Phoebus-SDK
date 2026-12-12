CC ?= cc
OUT ?= out/host
CPPFLAGS += -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64
CFLAGS ?= -Os
CFLAGS += -std=c11 -Wall -Wextra -Werror -fstack-protector-strong -fPIE -ffunction-sections -fdata-sections
LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack,--gc-sections
LIBS ?= -larchive -lzstd -lcrypto
SOURCES = catalog.c firmware.c firmware-metadata.c progress.c main.c security.c archive.c ram.c transaction.c trust.c metadata.c planner.c repository.c services.c sync.c elf.c config.c
all: $(OUT)/xpkg $(OUT)/rpk
$(OUT)/xpkg: $(SOURCES) $(wildcard *.h) $(filter %.a,$(LIBS))
	mkdir -p $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) $(LDFLAGS) $(LIBS) -o $@
$(OUT)/rpk: $(OUT)/xpkg
	ln -sfn xpkg $@
$(OUT)/rpk-firmware-check: firmware-check.c firmware-metadata.c trust.c metadata.c $(wildcard *.h)
	mkdir -p $(OUT)
	$(CC) $(CPPFLAGS) $(CFLAGS) firmware-check.c firmware-metadata.c trust.c metadata.c $(LDFLAGS) $(LIBS) -o $@
test: $(OUT)/rpk
	$(CC) -std=c11 -Wall -Wextra -Werror tests/memory.c -o $(OUT)/memory-test
	$(OUT)/memory-test
	python3 tests/archive.py $(abspath $(OUT)/rpk)
	sh tests/ram.sh $(abspath $(OUT)/rpk)
	python3 tests/firmware-install.py
	python3 tests/firmware-transport.py
	python3 tests/trust_metadata.py
	python3 tests/elf.py
	python3 tests/config.py
	python3 tests/services.py
	$(CC) -std=c11 -Wall -Wextra -Werror -I. tests/planner.c planner.c -o $(OUT)/planner-test
	$(OUT)/planner-test
	python3 tests/progress.py
	python3 tests/firmware-transport.py
	python3 tests/firmware-install.py
	python3 tests/repository.py
	python3 tests/static-server.py
	python3 tests/sync.py
	python3 tests/transactions.py $(abspath $(OUT)/rpk)
.PHONY: all test
