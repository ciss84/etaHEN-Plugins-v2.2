/* Compatibility shim — onion/ucred.h replaced with local declarations */
#pragma once

#include <stdint.h>
#include <sys/types.h>
#include "proc.h"

/* Opaque ucred — only used as a fixed-size buffer (0x200 bytes) in ucred.c */
struct ucred {
    uint8_t _data[0x200];
};

uintptr_t set_ucred_to_ptrace(void);
void      set_ucred_to_debugger(void);
uint8_t*  jailbreak_process(pid_t pid);
void      jail_process(pid_t pid, uint8_t *old_ucred);
