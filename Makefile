CC      := gcc
CFLAGS  := -O2 -Wall -Wextra -std=c11 -pthread
LDFLAGS := -pthread -lrt -lm

COMMON_SRCS := src/common/ipc_channel.c src/host/untrusted_proxy.c
MODEL_SRCS  := src/models/copy_once.c src/models/contract_fsm.c src/models/boundary_client.c

BIN_ATTACKS := build/exp_attacks
BIN_BENCH   := build/exp_benchmarks

.PHONY: all run tcb clean dirs

all: dirs $(BIN_ATTACKS) $(BIN_BENCH)

dirs:
	@mkdir -p build outputs/figures

$(BIN_ATTACKS): experiments/exp_attacks.c $(COMMON_SRCS) $(MODEL_SRCS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

$(BIN_BENCH): experiments/exp_benchmarks.c $(COMMON_SRCS) $(MODEL_SRCS)
	$(CC) $(CFLAGS) $^ -o $@ $(LDFLAGS)

run: all tcb
	./$(BIN_ATTACKS)
	./$(BIN_BENCH)

tcb: dirs
	@echo "=== Trusted Computing Base (TCB) Verifier LoC ===" > outputs/tcb_loc.txt
	@wc -l src/models/*.h src/models/*.c >> outputs/tcb_loc.txt
	@cat outputs/tcb_loc.txt

clean:
	rm -rf build
