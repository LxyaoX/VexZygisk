#ifndef HOOK_H
#define HOOK_H

#include <stdbool.h>
#include <stddef.h>

extern void *start_addr;
extern size_t block_size;
extern bool zygote_injected_reported;

void hook_functions(void);

#endif /* HOOK_H */
