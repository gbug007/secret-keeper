# Makefile for the hello driver.
PROG=	secretkeeper
SRCS=	secretkeeper.c

DPADD+=	${LIBDRIVER} ${LIBSYS}
LDADD+=	-ldriver -lsys

MAN=

BINDIR?= /sbin

.include <bsd.prog.mk>
