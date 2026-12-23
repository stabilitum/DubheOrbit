# SNMP-Watcher C subsystem

CC ?= cc
PKG_CONFIG ?= pkg-config
CFLAGS ?= -O2 -Wall -Wextra -std=c11 -pthread
CPPFLAGS ?= -I. -D_DEFAULT_SOURCE -D_BSD_SOURCE -D_FILE_OFFSET_BITS=64
NETSNMP_CFLAGS := $(shell $(PKG_CONFIG) --cflags netsnmp 2>/dev/null)
NETSNMP_LIBS := $(shell $(PKG_CONFIG) --libs netsnmp 2>/dev/null || net-snmp-config --libs 2>/dev/null)
LDFLAGS ?=
BIN_DIR ?= ../bin
TARGET ?= $(BIN_DIR)/snmp-watcher-worker
SRC = \
  main.c \
  core/app.c \
  config/config.c \
  oid/oid_store.c \
  poll/poll_pool.c \
  preproc/preproc.c \
  snmp/snmp_poll.c \
  snmp/snmp_trap.c \
  http/http_server.c \
  lease/lease_client.c \
  snapshot/snapshot_client.c \
  storage/storage.c \
  util/log.c \
  util/string_util.c

.PHONY: all clean install validate

all: $(TARGET)

$(TARGET): $(SRC)
	mkdir -p $(BIN_DIR)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(NETSNMP_CFLAGS) -o $(TARGET) $(SRC) $(LDFLAGS) $(NETSNMP_LIBS)

install: all
	chmod +x $(TARGET)

validate:
	test -f main.c
	test -f core/app.c
	test -f config/config.c
	test -f oid/oid_store.c
	test -f poll/poll_pool.c
	test -f preproc/preproc.c
	test -f snmp/snmp_poll.c
	test -f snmp/snmp_trap.c
	test -f http/http_server.c
	test -f lease/lease_client.c
	test -f snapshot/snapshot_client.c
	test -f storage/storage.c
	test -f util/log.c
	test -f util/string_util.c

clean:
	rm -f $(TARGET)
