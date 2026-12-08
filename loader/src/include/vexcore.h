#ifndef VEXCORE_H
#define VEXCORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ELF64 symbol layout matching .dynsym on arm64-v8a. */
struct vexcore_symbol {
  uint32_t st_name;
  uint8_t st_info;
  uint8_t st_other;
  uint16_t st_shndx;
  uint64_t st_value;
  uint64_t st_size;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct vexcore_symbol) == 24, "vexcore_symbol must match Elf64_Sym");
#else
typedef char vexcore_symbol_must_match_elf64_sym[(sizeof(struct vexcore_symbol) == 24) ? 1 : -1];
#endif

uint32_t vexcore_elf_hash(const char *name);

uint32_t vexcore_gnu_hash(const char *name);

/* Bounds-checked GNU/SysV hash lookups; return st_value (or 0 on miss) and write sym_type. */
uintptr_t vexcore_gnu_lookup(const struct vexcore_symbol *dynsym, size_t dynsym_count,
                             const char *dynstr, size_t dynstr_size,
                             uint32_t gnu_nbucket, uint32_t gnu_symndx,
                             uint32_t gnu_bloom_size, uint32_t gnu_shift2,
                             const uintptr_t *bloom, const uint32_t *bucket,
                             const uint32_t *chain,
                             const char *name, uint32_t hash, unsigned char *sym_type);

uintptr_t vexcore_elf_lookup(const struct vexcore_symbol *dynsym, size_t dynsym_count,
                             const char *dynstr, size_t dynstr_size,
                             uint32_t nbucket, const uint32_t *bucket,
                             const uint32_t *chain,
                             const char *name, uint32_t hash, unsigned char *sym_type);

/* Resolve a symbol's PLT/GOT slot as (load_bias, r_offset) from an ELF64 file on disk. */
bool vexcore_got_offset(const char *path, const char *symbol,
                        uint64_t *out_bias, uint64_t *out_got_off);

#endif /* VEXCORE_H */
