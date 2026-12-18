# C core of L-HBTS. Needs a C11 compiler with unsigned __int128
# (GCC or Clang) and, for the tests, python3 to generate the vectors.
#
#   make test           generate vectors from ../lhbts and check the C core
#   make test-sanitize  the same checks under UBSan, plus AddressSanitizer on
#                       Linux or guard malloc on macOS (whose bundled ASan
#                       runtime can hang at startup on recent releases)
#   make bench          time the core operations at the paper's N = 1024 rows, then
#                       complete full-threshold sessions (T = N) for the
#                       prior-work rows without reduction losses (Table 6)
#                       at N = 4 ... 1024
#   make bench-losses   the same for the Table 7 rows, with reduction losses
#                       (both query-count settings, N = 4 ... 1024)
#   make test-all       test and test-sanitize with both Keccak backends
#
# KECCAK selects the Keccak-p[1600] permutation: portable (default, plain C)
# or armv8-sha3 (vendored XKCP/mlkem-native cores using the ARMv8 SHA3
# instructions; needs an ARMv8.2-A or later CPU with FEAT_SHA3, such as Apple
# M-series). Each backend builds into build/<backend>.

CC      ?= cc
CFLAGS  ?= -O2 -std=c11 -Wall -Wextra -Wshadow -Wconversion -Wno-sign-conversion
PYTHON  ?= python3
KECCAK  ?= portable
OUT     := build/$(KECCAK)
VECTORS := build/vectors
PARAMS  := build/params
SESSIONS := $(foreach n,4 16 64 256 1024,$(PARAMS)/paper-prior-work-opt-N$(n).params)
LOSSES  := $(foreach s,prior-work running-time,$(foreach n,4 16 64 256 1024,$(PARAMS)/paper-losses-$(s)-opt-N$(n).params))
CORE    := fips202.c ring.c rng.c gauss.c lhbts.c
HEADERS := fips202.h ring.h rng.h gauss.h lhbts.h kat.h
STAMP   := $(VECTORS)/.stamp

ifeq ($(KECCAK),armv8-sha3)
ARCH    := -march=armv8.2-a+sha3 -DLHBTS_KECCAK_ARMV8_SHA3
ASM     := KeccakP-1600-x1-v84a-asm KeccakP-1600-times2-x2-v84a-asm
else ifeq ($(KECCAK),portable)
ARCH    :=
ASM     :=
else
$(error KECCAK must be portable or armv8-sha3)
endif
ASMOBJ  := $(ASM:%=$(OUT)/%.o)

ifeq ($(shell uname -s),Darwin)
SANITIZE := -fsanitize=undefined
GMALLOC  := DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib
SANITIZE_RUN := $(OUT)/check-sanitize $(VECTORS)/*.kat && \
	MALLOC_STRICT_SIZE=1 $(GMALLOC) $(OUT)/check-sanitize $(VECTORS)/*.kat && \
	MALLOC_PROTECT_BEFORE=1 $(GMALLOC) $(OUT)/check-sanitize $(VECTORS)/*.kat
else
SANITIZE := -fsanitize=address,undefined
SANITIZE_RUN := $(OUT)/check-sanitize $(VECTORS)/*.kat
endif

.PHONY: all test test-sanitize test-all bench bench-losses vectors clean

all: $(OUT)/check $(OUT)/bench

$(OUT) $(VECTORS):
	mkdir -p $@

$(OUT)/%.o: third_party/xkcp/%.s | $(OUT)
	$(CC) $(ARCH) -x assembler-with-cpp -c $< -o $@

$(OUT)/check: check.c kat.c $(CORE) $(HEADERS) $(ASMOBJ) | $(OUT)
	$(CC) $(CFLAGS) $(ARCH) -o $@ check.c kat.c $(CORE) $(ASMOBJ)

$(OUT)/check-sanitize: check.c kat.c $(CORE) $(HEADERS) $(ASMOBJ) | $(OUT)
	$(CC) -O1 -g -std=c11 $(ARCH) $(SANITIZE) -fno-sanitize-recover=undefined \
		-fno-omit-frame-pointer -o $@ check.c kat.c $(CORE) $(ASMOBJ)

$(OUT)/bench: bench.c kat.c $(CORE) $(HEADERS) $(ASMOBJ) | $(OUT)
	$(CC) $(CFLAGS) $(ARCH) -o $@ bench.c kat.c $(CORE) $(ASMOBJ)

# Regenerate whenever the Python reference or the generator changes. Remove
# the old files first: the tests check every .kat file, so a case the
# generator no longer writes would otherwise be left behind and fail.
$(STAMP): gen_vectors.py $(wildcard ../lhbts/*.py) | $(VECTORS)
	rm -f $(VECTORS)/*.kat $(PARAMS)/*.params
	$(PYTHON) gen_vectors.py --output-dir $(VECTORS)
	touch $@

vectors: $(STAMP)

test: $(OUT)/check $(STAMP)
	$(OUT)/check $(VECTORS)/*.kat

test-sanitize: $(OUT)/check-sanitize $(STAMP)
	$(SANITIZE_RUN)

test-all:
	$(MAKE) test test-sanitize KECCAK=portable
	$(MAKE) test test-sanitize KECCAK=armv8-sha3

bench: $(OUT)/bench $(STAMP)
	$(OUT)/bench $(VECTORS)/paper-prior-work-opt-N1024.kat $(VECTORS)/paper-running-time-opt-N1024.kat \
		$(SESSIONS)

bench-losses: $(OUT)/bench $(STAMP)
	$(OUT)/bench $(VECTORS)/paper-losses-prior-work-opt-N1024.kat $(LOSSES)

clean:
	rm -rf build
