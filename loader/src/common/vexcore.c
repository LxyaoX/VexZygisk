#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "vexcore.h"

#ifndef R_AARCH64_JUMP_SLOT
  #define R_AARCH64_JUMP_SLOT 1026u
#endif

#ifndef PN_XNUM
  #define PN_XNUM 0xffffu
#endif

#define VEXCORE_NAME_MAX 256u

uint32_t vexcore_elf_hash(const char *name) {
  if (name == NULL) return 0;

  uint32_t h = 0;
  for (const unsigned char *p = (const unsigned char *)name; *p != '\0'; p++) {
    h = (h << 4) + (uint32_t)*p;
    uint32_t g = h & 0xf0000000u;
    if (g != 0) h ^= g >> 24;
    h &= ~g;
  }

  return h;
}

uint32_t vexcore_gnu_hash(const char *name) {
  if (name == NULL) return 5381u;

  uint32_t h = 5381u;
  for (const unsigned char *p = (const unsigned char *)name; *p != '\0'; p++) {
    h = ((h << 5) + h) + (uint32_t)*p;
  }

  return h;
}

static inline bool sym_defines(const struct vexcore_symbol *sym,
                               const char *dynstr, size_t dynstr_size,
                               const char *name, size_t name_len) {
  if (sym->st_shndx == SHN_UNDEF) return false;
  if ((size_t)sym->st_name >= dynstr_size) return false;

  size_t remaining = dynstr_size - (size_t)sym->st_name;
  if (name_len >= remaining) return false;

  const char *candidate = dynstr + sym->st_name;
  return memcmp(candidate, name, name_len) == 0 && candidate[name_len] == '\0';
}

static inline uintptr_t report_found(const struct vexcore_symbol *sym, unsigned char *sym_type) {
  if (sym_type != NULL) *sym_type = (unsigned char)(sym->st_info & 0x0fu);

  return (uintptr_t)sym->st_value;
}

uintptr_t vexcore_gnu_lookup(const struct vexcore_symbol *dynsym, size_t dynsym_count,
                             const char *dynstr, size_t dynstr_size,
                             uint32_t gnu_nbucket, uint32_t gnu_symndx,
                             uint32_t gnu_bloom_size, uint32_t gnu_shift2,
                             const uintptr_t *bloom, const uint32_t *bucket,
                             const uint32_t *chain,
                             const char *name, uint32_t hash, unsigned char *sym_type) {
  if (gnu_nbucket == 0 || gnu_bloom_size == 0 || dynsym == NULL || dynsym_count == 0 ||
      dynstr == NULL || dynstr_size == 0 || bloom == NULL || bucket == NULL ||
      chain == NULL || name == NULL) {
    return 0;
  }

  const size_t bloom_bits = sizeof(uintptr_t) * 8u;
  size_t bloom_index = ((size_t)hash / bloom_bits) % (size_t)gnu_bloom_size;
  uintptr_t mask = ((uintptr_t)1u << (hash % bloom_bits)) |
                   ((uintptr_t)1u << ((hash >> (gnu_shift2 & 31u)) % bloom_bits));

  if ((bloom[bloom_index] & mask) != mask) return 0;

  uint32_t sym_index = bucket[hash % gnu_nbucket];
  if (sym_index < gnu_symndx || (size_t)sym_index >= dynsym_count) return 0;

  size_t name_len = strlen(name);

  for (;;) {
    uint32_t chain_value = chain[sym_index - gnu_symndx];
    const struct vexcore_symbol *sym = &dynsym[sym_index];

    if (((chain_value ^ hash) >> 1) == 0 &&
        sym_defines(sym, dynstr, dynstr_size, name, name_len)) {
      return report_found(sym, sym_type);
    }

    if ((chain_value & 1u) != 0) break;
    if (sym_index == UINT32_MAX) break;

    sym_index++;
    if ((size_t)sym_index >= dynsym_count) break;
  }

  return 0;
}

uintptr_t vexcore_elf_lookup(const struct vexcore_symbol *dynsym, size_t dynsym_count,
                             const char *dynstr, size_t dynstr_size,
                             uint32_t nbucket, const uint32_t *bucket,
                             const uint32_t *chain,
                             const char *name, uint32_t hash, unsigned char *sym_type) {
  if (nbucket == 0 || dynsym == NULL || dynsym_count == 0 ||
      dynstr == NULL || dynstr_size == 0 || bucket == NULL ||
      chain == NULL || name == NULL) {
    return 0;
  }

  size_t name_len = strlen(name);
  uint32_t index = bucket[hash % nbucket];
  size_t steps = dynsym_count;

  while (index != STN_UNDEF && (size_t)index < dynsym_count && steps > 0) {
    steps--;

    const struct vexcore_symbol *sym = &dynsym[index];
    if (sym_defines(sym, dynstr, dynstr_size, name, name_len)) {
      return report_found(sym, sym_type);
    }

    index = chain[index];
  }

  return 0;
}

static size_t pread_max(int fd, int64_t offset, void *buf, size_t len) {
  if (offset < 0 || len == 0) return 0;

  uint8_t *dst = (uint8_t *)buf;
  size_t total = 0;

  while (total < len) {
    ssize_t got;
    do {
      got = pread(fd, dst + total, len - total, (off_t)(offset + (int64_t)total));
    } while (got == -1 && errno == EINTR);

    if (got <= 0) break;
    total += (size_t)got;
  }

  return total;
}

static bool pread_exact(int fd, int64_t offset, void *buf, size_t len) {
  return pread_max(fd, offset, buf, len) == len;
}

static bool offset_within(int64_t file_size, int64_t base, uint64_t delta, int64_t *out) {
  if (base < 0 || delta > (uint64_t)INT64_MAX) return false;
  if ((int64_t)delta > INT64_MAX - base) return false;

  int64_t pos = base + (int64_t)delta;
  if (pos < 0 || pos >= file_size) return false;

  *out = pos;
  return true;
}

static bool vaddr_to_offset(int fd, int64_t file_size, const Elf64_Ehdr *ehdr,
                            uint64_t vaddr, int64_t *out_off) {
  if (ehdr->e_phoff > (uint64_t)INT64_MAX) return false;
  int64_t ph_base = (int64_t)ehdr->e_phoff;

  for (uint64_t i = 0; i < ehdr->e_phnum; i++) {
    int64_t ph_off = 0;
    if (!offset_within(file_size, ph_base, i * (uint64_t)ehdr->e_phentsize, &ph_off)) {
      return false;
    }

    Elf64_Phdr phdr;
    if (!pread_exact(fd, ph_off, &phdr, sizeof(phdr))) return false;

    if (phdr.p_type != PT_LOAD) continue;
    if (phdr.p_filesz > UINT64_MAX - phdr.p_vaddr) continue;

    uint64_t seg_end = phdr.p_vaddr + phdr.p_filesz;
    if (vaddr < phdr.p_vaddr || vaddr >= seg_end) continue;

    uint64_t rel = vaddr - phdr.p_vaddr;
    if (rel > UINT64_MAX - phdr.p_offset) continue;

    uint64_t off = phdr.p_offset + rel;
    if (off > (uint64_t)INT64_MAX) continue;

    *out_off = (int64_t)off;
    return true;
  }

  return false;
}

bool vexcore_got_offset(const char *path, const char *symbol,
                        uint64_t *out_bias, uint64_t *out_got_off) {
  if (path == NULL || symbol == NULL || out_bias == NULL || out_got_off == NULL) {
    return false;
  }

  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;

  bool found = false;
  struct stat st;
  int64_t file_size = -1;
  if (fstat(fd, &st) == 0 && st.st_size > 0) {
    file_size = (int64_t)st.st_size;
  } else {
    off_t end = lseek(fd, 0, SEEK_END);
    if (end > 0) file_size = (int64_t)end;
  }

  if (file_size < (int64_t)sizeof(Elf64_Ehdr)) goto out;

  Elf64_Ehdr ehdr;
  if (!pread_exact(fd, 0, &ehdr, sizeof(ehdr))) goto out;

  if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
      ehdr.e_ident[EI_CLASS] != ELFCLASS64 ||
      ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
      ehdr.e_phnum == 0 ||
      ehdr.e_phnum == PN_XNUM ||
      ehdr.e_phentsize < sizeof(Elf64_Phdr) ||
      ehdr.e_phoff > (uint64_t)INT64_MAX) {
    goto out;
  }

  uint64_t min_vaddr = UINT64_MAX;
  uint64_t dyn_vaddr = 0;
  uint64_t dyn_size = 0;

  for (uint64_t i = 0; i < ehdr.e_phnum; i++) {
    int64_t ph_off = 0;
    if (!offset_within(file_size, (int64_t)ehdr.e_phoff, i * (uint64_t)ehdr.e_phentsize, &ph_off)) {
      goto out;
    }

    Elf64_Phdr phdr;
    if (!pread_exact(fd, ph_off, &phdr, sizeof(phdr))) goto out;

    if (phdr.p_type == PT_LOAD && phdr.p_vaddr < min_vaddr) {
      min_vaddr = phdr.p_vaddr;
    } else if (phdr.p_type == PT_DYNAMIC) {
      dyn_vaddr = phdr.p_vaddr;
      dyn_size = phdr.p_filesz;
    }
  }

  if (dyn_vaddr == 0 || dyn_size == 0 || min_vaddr == UINT64_MAX) goto out;

  int64_t dyn_off = 0;
  if (!vaddr_to_offset(fd, file_size, &ehdr, dyn_vaddr, &dyn_off)) goto out;

  uint64_t jmprel = 0;
  uint64_t pltrelsz = 0;
  uint64_t pltrel = 0;
  uint64_t symtab = 0;
  uint64_t strtab = 0;

  uint64_t dyn_entries = dyn_size / sizeof(Elf64_Dyn);
  for (uint64_t i = 0; i < dyn_entries; i++) {
    int64_t d_off = 0;
    if (!offset_within(file_size, dyn_off, i * sizeof(Elf64_Dyn), &d_off)) goto out;

    Elf64_Dyn dyn;
    if (!pread_exact(fd, d_off, &dyn, sizeof(dyn))) goto out;

    if (dyn.d_tag == DT_NULL) break;

    switch (dyn.d_tag) {
      case DT_JMPREL: jmprel = dyn.d_un.d_ptr; break;
      case DT_PLTRELSZ: pltrelsz = dyn.d_un.d_val; break;
      case DT_PLTREL: pltrel = dyn.d_un.d_val; break;
      case DT_SYMTAB: symtab = dyn.d_un.d_ptr; break;
      case DT_STRTAB: strtab = dyn.d_un.d_ptr; break;
      default: break;
    }
  }

  if (jmprel == 0 || pltrelsz == 0 || symtab == 0 || strtab == 0 ||
      (pltrel != DT_REL && pltrel != DT_RELA)) {
    goto out;
  }

  int64_t rel_off = 0;
  int64_t sym_off = 0;
  int64_t str_off = 0;
  if (!vaddr_to_offset(fd, file_size, &ehdr, jmprel, &rel_off) ||
      !vaddr_to_offset(fd, file_size, &ehdr, symtab, &sym_off) ||
      !vaddr_to_offset(fd, file_size, &ehdr, strtab, &str_off)) {
    goto out;
  }

  if (sym_off < 0 || sym_off >= file_size) goto out;

  uint64_t sym_extent = (str_off > sym_off) ? (uint64_t)(str_off - sym_off)
                                            : (uint64_t)(file_size - sym_off);
  uint64_t sym_count_max = sym_extent / sizeof(Elf64_Sym);

  uint64_t entry_size = (pltrel == DT_RELA) ? sizeof(Elf64_Rela) : sizeof(Elf64_Rel);
  uint64_t count = pltrelsz / entry_size;
  size_t wanted_len = strlen(symbol);

  for (uint64_t i = 0; i < count; i++) {
    int64_t r_off = 0;
    if (!offset_within(file_size, rel_off, i * entry_size, &r_off)) break;

    /* Both Elf64_Rel and Elf64_Rela start with (r_offset, r_info). */
    Elf64_Rel rel;
    if (!pread_exact(fd, r_off, &rel, sizeof(rel))) break;

    if (ELF64_R_TYPE(rel.r_info) != R_AARCH64_JUMP_SLOT) continue;

    uint64_t sym_index = ELF64_R_SYM(rel.r_info);
    if (sym_index >= sym_count_max) continue;

    int64_t s_off = 0;
    if (!offset_within(file_size, sym_off, sym_index * sizeof(Elf64_Sym), &s_off)) break;

    Elf64_Sym sym;
    if (!pread_exact(fd, s_off, &sym, sizeof(sym))) break;

    if (sym.st_name == 0) continue;

    int64_t n_off = 0;
    if (!offset_within(file_size, str_off, sym.st_name, &n_off)) break;

    char name_buf[VEXCORE_NAME_MAX];
    memset(name_buf, 0, sizeof(name_buf));
    if (pread_max(fd, n_off, name_buf, sizeof(name_buf) - 1u) == 0) break;

    if (wanted_len < sizeof(name_buf) &&
        memcmp(name_buf, symbol, wanted_len) == 0 &&
        name_buf[wanted_len] == '\0') {
      *out_bias = min_vaddr;
      *out_got_off = rel.r_offset;
      found = true;
      break;
    }
  }

out:
  close(fd);
  return found;
}
