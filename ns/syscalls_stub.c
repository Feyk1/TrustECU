/*
 * System call stubs for the non-secure app.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Arm GNU 13.2 pulls in a few libc system call symbols that a bare-metal
 * image does not provide; these no-op stubs satisfy the linker.
 */

#include <stddef.h>
#include <stdint.h>

__attribute__((weak))
void _close(void)
{
}

__attribute__((weak))
void _fstat(void)
{
}

__attribute__((weak))
void _getpid(void)
{
}

__attribute__((weak))
void _isatty(void)
{
}

__attribute__((weak))
void _kill(void)
{
}

__attribute__((weak))
void _lseek(void)
{
}

__attribute__((weak))
void _read(void)
{
}

__attribute__((weak))
void _write(void)
{
}
