/* Compatibility shim — onion/elfldr.h replaced with local declarations */
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

intptr_t elfldr_load(pid_t pid, const uint8_t *elf);
intptr_t elfldr_payload_args(pid_t pid);
int      elfldr_exec(pid_t pid, int stdio, const uint8_t *elf);
int      elfldr_spawn(int stdio, char* const argv[], const uint8_t *elf, size_t payload_size);
pid_t    elfldr_find_pid(const char *name);
int      elfldr_read(int fd, uint8_t **elf, size_t *elf_size);
int      elfldr_raise_privileges(pid_t pid);
int      elfldr_set_procname(pid_t pid, const char *name);
