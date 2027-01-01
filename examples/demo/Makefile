# Small program with deliberate defects, used to exercise every abyss facet.
CC ?= cc
CFLAGS ?= -O2
BUILD ?= build
OBJS = $(BUILD)/main.o $(BUILD)/vec.o $(BUILD)/shape.o $(BUILD)/util.o

$(BUILD)/demo: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(OBJS) -o $@ -lm

$(BUILD)/%.o: %.c demo.h | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD):
	mkdir -p $(BUILD)

clean:
	rm -rf $(BUILD)

.PHONY: clean
