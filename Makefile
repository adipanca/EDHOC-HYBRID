# ============================================================================
#  EDHOC Hybrid P2P Benchmark - standardized build
#
#  All four libraries are git submodules under third_party/ and every
#  translation unit (our code + PQClean) is compiled with the SAME standard
#  flags (STD_CFLAGS) so the benchmark is fair and consistent.
#
#    X25519 / Ed25519 / SHA-256 / HKDF  -> libsodium
#    ML-KEM-768 / ML-DSA-44             -> PQClean (clean reference impl)
#    AES-128-GCM (AEAD)                 -> mbedTLS 3.6
#
#  Targets:
#    make            build both p2p_initiator and p2p_responder
#    make libs       build the third-party static libraries only
#    make clean      remove our build artifacts
#    make distclean  also clean the third-party library builds
#
#  Run:
#    ./build/p2p_responder 19501
#    ./build/p2p_initiator 127.0.0.1 19501
# ============================================================================

CC      ?= cc
BUILD   := build
TP      := third_party

# ---- standardized, identical flags for every object ----------------------
STD_CFLAGS := -O2 -std=c11 -Wall -Wextra -fPIC -fomit-frame-pointer

# ---- libsodium ------------------------------------------------------------
SODIUM_DIR     := $(TP)/libsodium
SODIUM_INSTALL := $(abspath $(BUILD)/sodium)
SODIUM_LIB     := $(SODIUM_INSTALL)/lib/libsodium.a
SODIUM_INC     := $(SODIUM_INSTALL)/include

# ---- mbedTLS (crypto only) ------------------------------------------------
MBED_DIR := $(TP)/mbedtls
MBED_LIB := $(MBED_DIR)/library/libmbedcrypto.a
MBED_INC := $(MBED_DIR)/include

# ---- PQClean --------------------------------------------------------------
PQC      := $(TP)/PQClean
MLKEM    := $(PQC)/crypto_kem/ml-kem-768/clean
MLDSA    := $(PQC)/crypto_sign/ml-dsa-44/clean
PQCOMMON := $(PQC)/common

PQ_KEM_SRC    := $(wildcard $(MLKEM)/*.c)
PQ_DSA_SRC    := $(wildcard $(MLDSA)/*.c)
PQ_COMMON_SRC := $(PQCOMMON)/fips202.c $(PQCOMMON)/randombytes.c

# ---- our sources ----------------------------------------------------------
LIB_SRC  := src/crypto.c src/bench.c src/net.c src/proto.c
INIT_SRC := src/p2p_initiator.c
RESP_SRC := src/p2p_responder.c

# ---- includes / link ------------------------------------------------------
CPPFLAGS := -Iinclude -I$(SODIUM_INC) -I$(MBED_INC) \
            -I$(MLKEM) -I$(MLDSA) -I$(PQCOMMON)
LDLIBS   := $(SODIUM_LIB) $(MBED_LIB) -lpthread -lm

# ---- object lists ---------------------------------------------------------
ALL_C      := $(LIB_SRC) $(PQ_KEM_SRC) $(PQ_DSA_SRC) $(PQ_COMMON_SRC)
COMMON_OBJ := $(patsubst %.c,$(BUILD)/obj/%.o,$(ALL_C))
INIT_OBJ   := $(patsubst %.c,$(BUILD)/obj/%.o,$(INIT_SRC))
RESP_OBJ   := $(patsubst %.c,$(BUILD)/obj/%.o,$(RESP_SRC))

BINS := $(BUILD)/p2p_initiator $(BUILD)/p2p_responder

.PHONY: all libs clean distclean
all: $(BINS)

libs: $(SODIUM_LIB) $(MBED_LIB)

# ---- third-party libraries ------------------------------------------------
$(SODIUM_LIB):
	@echo "==> building libsodium (static)"
	cd $(SODIUM_DIR) && test -x configure || ./autogen.sh -b -s
	cd $(SODIUM_DIR) && ./configure --enable-static --disable-shared \
		--prefix=$(SODIUM_INSTALL) CFLAGS="-O2 -fPIC"
	$(MAKE) -C $(SODIUM_DIR) -j$(shell nproc)
	$(MAKE) -C $(SODIUM_DIR) install

$(MBED_LIB):
	@echo "==> building mbedTLS libmbedcrypto.a"
	cd $(MBED_DIR) && git submodule update --init --depth 1 framework
	$(MAKE) -C $(MBED_DIR)/library libmbedcrypto.a CFLAGS="-O2 -fPIC"

# ---- compile every object with the SAME flags -----------------------------
$(BUILD)/obj/%.o: %.c | $(SODIUM_LIB) $(MBED_LIB)
	@mkdir -p $(dir $@)
	$(CC) $(STD_CFLAGS) $(CPPFLAGS) -c $< -o $@

# ---- link -----------------------------------------------------------------
$(BUILD)/p2p_initiator: $(COMMON_OBJ) $(INIT_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(STD_CFLAGS) $^ -o $@ $(LDLIBS)

$(BUILD)/p2p_responder: $(COMMON_OBJ) $(RESP_OBJ)
	@mkdir -p $(BUILD)
	$(CC) $(STD_CFLAGS) $^ -o $@ $(LDLIBS)

clean:
	rm -rf $(BUILD)/obj $(BINS)

distclean: clean
	rm -rf $(BUILD)
	-$(MAKE) -C $(MBED_DIR) clean
	-cd $(SODIUM_DIR) && test -f Makefile && $(MAKE) distclean || true
