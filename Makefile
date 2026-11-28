CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -std=c99 -Wall -Wextra -Wpedantic

KUZ_SRC  = kuznyechik.c gost3413.c
KUZ_HDR  = kuznyechik.h gost3413.h kuznyechik_tables.h
SB_SRC   = streebog.c kuznyechik.c
SB_HDR   = streebog.h streebog_tables.h test_vectors_streebog.h kuznyechik.h
EC_SRC   = gost3410.c gost3410_curves.c streebog.c kuznyechik.c
EC_HDR   = gost3410.h test_vectors_gost3410.h streebog.h streebog_tables.h kuznyechik.h

TESTS = test_gost test_streebog test_streebog_small test_gost3410

# Shared library: only the gost_* API of gost_api.h is exported.
LIB_ALL  = gost_api.c gost3410.c gost3410_curves.c gost3413.c streebog.c kuznyechik.c
UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
  SHLIB       = libgost.dylib
  ARCHS      ?= -arch arm64 -arch x86_64
  SHLIB_FLAGS = -dynamiclib $(ARCHS) -install_name @rpath/libgost.dylib \
                -compatibility_version 1.0 -current_version 1.0
  RPATH       = -Wl,-rpath,@loader_path
else
  SHLIB       = libgost.so
  ARCHS      ?=
  SHLIB_FLAGS = -shared -fPIC -Wl,-soname,libgost.so.1
  RPATH       = -Wl,-rpath,'$$ORIGIN'
endif

.PHONY: all test bench tables vectors lib clean

all: $(TESTS) $(SHLIB) test_api

lib: $(SHLIB)

$(SHLIB): $(LIB_ALL) gost_api.h gost3410.h gost3413.h streebog.h kuznyechik.h \
          kuznyechik_tables.h streebog_tables.h
	$(CC) $(CFLAGS) -fvisibility=hidden $(SHLIB_FLAGS) -o $@ $(LIB_ALL)

test_api: test_api.c gost_api.h $(SHLIB)
	$(CC) $(CFLAGS) $(ARCHS) -o $@ test_api.c -L. -lgost $(RPATH)

test_gost: test_gost.c $(KUZ_SRC) $(KUZ_HDR)
	$(CC) $(CFLAGS) -o $@ test_gost.c $(KUZ_SRC)

test_streebog: test_streebog.c $(SB_SRC) $(SB_HDR)
	$(CC) $(CFLAGS) -o $@ test_streebog.c $(SB_SRC)

test_streebog_small: test_streebog.c $(SB_SRC) $(SB_HDR)
	$(CC) $(CFLAGS) -DSTREEBOG_SMALL -o $@ test_streebog.c $(SB_SRC)

test_gost3410: test_gost3410.c $(EC_SRC) $(EC_HDR)
	$(CC) $(CFLAGS) -o $@ test_gost3410.c $(EC_SRC)

test: $(TESTS) test_api
	./test_gost
	./test_streebog
	./test_streebog_small
	./test_gost3410
	./test_api

bench: $(TESTS)
	./test_gost -b | grep bench
	./test_streebog -b | grep bench
	./test_streebog_small -b | grep bench
	./test_gost3410 -b | grep bench

# Regenerate the constant tables (outputs are committed).
tables: tools/gen_tables.c tools/gen_streebog.c
	$(CC) -O2 -o gen_tables tools/gen_tables.c
	./gen_tables > kuznyechik_tables.h
	$(CC) -O2 -I. -o gen_streebog tools/gen_streebog.c
	./gen_streebog > streebog_tables.h
	rm -f gen_tables gen_streebog

# Regenerate curve constants and paramSetB vectors with the Python reference,
# which first checks itself against the official vectors (outputs are committed).
vectors: tools/gost3410_ref.py streebog.c kuznyechik.c
	$(CC) -shared -fPIC -O2 -o libstreebog_ref.so streebog.c kuznyechik.c
	python3 tools/gost3410_ref.py --lib ./libstreebog_ref.so --out .
	rm -f libstreebog_ref.so

clean:
	rm -f $(TESTS) test_api libgost.dylib libgost.so gen_tables gen_streebog libstreebog_ref.so *.o
