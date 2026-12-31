KE := ../libke/ke
MODULES := $(patsubst test_%.c,%,$(wildcard test_*.c))
BINS := $(addprefix build/test_,$(MODULES))

.PHONY: test clean $(MODULES)
test: $(BINS)
	@status=0; for bin in $^; do \
		if "$$bin"; then echo "[PASS] $$bin"; \
		else echo "[FAIL] $$bin"; status=1; fi; \
	done; exit $$status

$(MODULES): %: build/test_%
	./$<
	@echo "[PASS] $@"

build/test_map build/test_set: $(KE)/rbtree.c

.SECONDEXPANSION:
build/test_%: test_%.c $$(wildcard $(KE)/$$*.c) test.h $(wildcard $(KE)/*.h) Makefile | build
	$(CC) -std=c99 -I../libke -DKE_STRICT_CHECK $(CPPFLAGS) $(CFLAGS) $(filter %.c,$^) $(LDFLAGS) $(LDLIBS) -o $@

build:
	mkdir -p $@

clean:
	$(RM) $(BINS)

.PHONY: audit
audit: export KE_AUDIT = 1
audit: test

.PHONY: freestanding
freestanding:
	CC="$(CC)" sh freestanding/check.sh
