#	Makefile
#	Markku-Juhani O. Saarinen <mjos@iki.fi>.  See LICENSE.	

# Build the portable C implementation and local regression harness.

XBIN	?=	kat_test
CSRC	=	$(wildcard *.c)
OBJS	=	$(CSRC:.c=.o)
KATNUM	?=	1

CC 		=	gcc
CFLAGS	+=	-Wall -O2 -DNDEBUG
#CFLAGS	+=	-Wall -Wextra -Wshadow -fsanitize=address,undefined -g
CFLAGS	+=	-I. -DKATNUM=$(KATNUM)
LDLIBS	+=

$(XBIN):	$(OBJS)
	$(CC) $(LDFLAGS) $(CFLAGS) -o $(XBIN) $(OBJS) $(LDLIBS)

%.o:	%.c
	$(CC) $(CFLAGS) -c $^ -o $@

clean:
	$(RM) -rf $(XBIN) $(OBJS) *.rsp *.req *.log
