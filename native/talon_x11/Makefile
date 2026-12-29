CC      := gcc
AR      := ar
CFLAGS  := -O3 -std=c11 -Wall -Wextra -Werror -fPIC
LDFLAGS := -lX11 -lXext -ldl

LIB     := libtalon_x11.a
OBJ     := talon_x11.o
TEST    := test_x11_live

.PHONY: all clean test

all: $(LIB)

$(OBJ): talon_x11.c talon_x11.h
	$(CC) $(CFLAGS) -c talon_x11.c -o $(OBJ)

$(LIB): $(OBJ)
	$(AR) rcs $(LIB) $(OBJ)

$(TEST): test_x11_live.c $(LIB) talon_x11.h
	$(CC) $(CFLAGS) test_x11_live.c $(LIB) -o $(TEST) $(LDFLAGS)

test: $(TEST)
	./$(TEST)

clean:
	rm -f $(OBJ) $(LIB) $(TEST)
