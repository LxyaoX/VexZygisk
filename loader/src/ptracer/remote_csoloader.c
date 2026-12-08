/* INFO: Remote CSOLoader, part of CSOLoader. Follows the same licensing
           as the original one (CSOLoader project).
*/

#include "remote_csoloader.h"
#include "elf_util.h"

#include <errno.h>
#include <stdlib.h>
#include <inttypes.h>
#include <string.h>

#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <elf.h>
#include <link.h>
#include <sys/syscall.h>

#undef SYS_mmap
#define SYS_mmap __NR_mmap

#ifndef ALIGN_DOWN
  #define ALIGN_DOWN(x, a) ((x) & ~((a)-1))
#endif
#ifndef ALIGN_UP
  #define ALIGN_UP(x, a) (((x) + ((a)-1)) & ~((size_t)(a)-1))
#endif

static uintptr_t page_start(uintptr_t addr, size_t page_size) {
  return ALIGN_DOWN(addr, page_size);
}

static uintptr_t page_end(uintptr_t addr, size_t page_size) {
  return ALIGN_DOWN(addr + page_size - 1, page_size);
}

/* Linux raw syscalls return -errno in [-4095, -1] rather than MAP_FAILED. */
static bool is_remote_syscall_err(long ret) {
  return ret < 0 && ret >= -4095;
}

/* INFO: Every structure read here has to arrive whole: a truncated library
         would feed the GNU hash walk stale bytes and spin on them forever. */
static bool read_exact_offset(int fd, void *buf, size_t len, off_t off) {
  uint8_t *out = buf;

  while (len > 0) {
    ssize_t got = pread(fd, out, len, off);

    if (got == 0) return false;

    if (got == -1) {
      if (errno == EINTR) continue;

      return false;
    }

    out += got;
    off += (off_t)got;
    len -= (size_t)got;
  }

  return true;
}

/* INFO: Parse ELF headers and compute the total mapping size for PT_LOAD segments. */
static bool compute_load_layout(int fd, size_t page_size, ElfW(Ehdr) *eh,
                                ElfW(Phdr) **out_phdr, ElfW(Addr) *out_min_vaddr,
                                size_t *out_map_size) {
  if (!read_exact_offset(fd, eh, sizeof(*eh), 0)) {
    LOGE("Failed to read ELF header");

    return false;
  }

  if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0) {
    LOGE("Invalid ELF magic");

    return false;
  }

  size_t phdr_sz = (size_t)eh->e_phnum * sizeof(ElfW(Phdr));
  ElfW(Phdr) *phdr = (ElfW(Phdr) *)malloc(phdr_sz);
  if (!phdr) {
    LOGE("Failed to allocate memory for program headers");

    return false;
  }

  if (!read_exact_offset(fd, phdr, phdr_sz, (off_t)eh->e_phoff)) {
    LOGE("Failed to read program headers");

    free(phdr);

    return false;
  }

  /* INFO: Find min/max vaddr across all PT_LOAD segments */
  ElfW(Addr) lo = (ElfW(Addr))UINTPTR_MAX;
  ElfW(Addr) hi = 0;

  for (int i = 0; i < eh->e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;
    if (phdr[i].p_vaddr < lo) lo = phdr[i].p_vaddr;

    ElfW(Addr) end = phdr[i].p_vaddr + phdr[i].p_memsz;
    if (end > hi) hi = end;
  }

  if (hi <= lo) {
    LOGE("Invalid PT_LOAD segments");

    free(phdr);

    return false;
  }

  /* INFO: Page-align the address range */
  lo = (ElfW(Addr))page_start((uintptr_t)lo, page_size);
  hi = (ElfW(Addr))page_end((uintptr_t)hi, page_size);

  *out_min_vaddr = lo;
  *out_map_size = (size_t)(hi - lo);
  *out_phdr = phdr;

  return true;
}

/* INFO: Find the full path of a loaded module by its soname in remote maps. */
static const char *find_remote_module_path(struct maps_info *remote_map, const char *soname) {
  for (size_t i = 0; i < remote_map->length; i++) {
    const struct map_entry *m = &remote_map->maps[i];

    if (!m->path) continue;
    if (m->offset != 0) continue;

    const char *filename = position_after(m->path, '/');

    if (strcmp(filename, soname) == 0) return m->path;
  }

  return NULL;
}

/* INFO: DT_INIT and friends are part of the ELF gABI and are normally already
         provided by <elf.h>, but the exact set a given toolchain exposes there
         varies. Defining them here keeps the loader building against any
         sysroot instead of failing on a missing macro. The values are fixed by
         the standard and identical on every ABI this loader targets. */
#ifndef DT_INIT
  #define DT_INIT 12
#endif
#ifndef DT_INIT_ARRAY
  #define DT_INIT_ARRAY 25
#endif
#ifndef DT_INIT_ARRAYSZ
  #define DT_INIT_ARRAYSZ 27
#endif

struct elf_dyn_info {
  off_t dyn_off;
  size_t dyn_sz;

  off_t symtab_off;
  off_t strtab_off;
  off_t rel_off;
  size_t rel_sz;
  off_t rela_off;
  size_t rela_sz;
  off_t jmprel_off;
  size_t jmprel_sz;
  int pltrel_type;

  size_t syment;
  size_t strsz;
  size_t nsyms;

  /* INFO: DT_INIT / DT_INIT_ARRAY, replayed after the relocations are in place
           so the C++ global constructors of the bundled engines actually run.
           Without this the injector behaved like a library whose static
           objects were never constructed: Dobby and LSPlt kept zeroed internal
           state, so their hooks were accepted and then did nothing. */
  ElfW(Addr) init_vaddr;
  ElfW(Addr) init_array_vaddr;
  size_t init_array_sz;

  char *strtab;
  uint8_t *symtab;
  size_t needed_count;
  size_t *needed_str_offsets;
};

static void elf_dyn_info_destroy(struct elf_dyn_info *info) {
  if (!info) return;

  free(info->strtab);
  free(info->symtab);
  free(info->needed_str_offsets);
  memset(info, 0, sizeof(*info));
}

/* INFO: Parse PT_DYNAMIC and extract relocation/symbol table info. */
static bool elf_load_dyn_info(int fd, const ElfW(Ehdr) *eh, const ElfW(Phdr) *phdr, struct elf_dyn_info *out) {
  memset(out, 0, sizeof(*out));

  ElfW(Dyn) *dyn = NULL;
  size_t *needed_str_offsets = NULL;
  bool success = false;

  /* INFO: Find PT_DYNAMIC segment */
  const ElfW(Phdr) *dyn_phdr = NULL;
  for (int i = 0; i < eh->e_phnum; i++) {
    if (phdr[i].p_type != PT_DYNAMIC) continue;

    dyn_phdr = &phdr[i];

    break;
  }

  if (!dyn_phdr || dyn_phdr->p_filesz == 0) {
    LOGE("Failed to find PT_DYNAMIC");

    return false;
  }

  out->dyn_off = (off_t)dyn_phdr->p_offset;
  out->dyn_sz = (size_t)dyn_phdr->p_filesz;

  size_t dyn_count = out->dyn_sz / sizeof(ElfW(Dyn));

  dyn = (ElfW(Dyn) *)calloc(dyn_count, sizeof(ElfW(Dyn)));
  if (!dyn) {
    LOGE("Failed to allocate memory for dynamic entries");

    return false;
  }

  if (!read_exact_offset(fd, dyn, dyn_count * sizeof(ElfW(Dyn)), out->dyn_off)) {
    LOGE("Failed to read dynamic entries");

    goto cleanup;
  }

  ElfW(Addr) symtab_vaddr = 0;
  ElfW(Addr) strtab_vaddr = 0;
  ElfW(Addr) gnu_hash_vaddr = 0;
  ElfW(Addr) rel_vaddr = 0;
  ElfW(Addr) rela_vaddr = 0;
  ElfW(Addr) jmprel_vaddr = 0;
  size_t rel_sz = 0;
  size_t rela_sz = 0;
  size_t jmprel_sz = 0;
  size_t strsz = 0;
  size_t syment = 0;

  size_t needed_count = 0;
  for (size_t i = 0; i < dyn_count; i++) {
    if (dyn[i].d_tag == DT_NEEDED) needed_count++;
    if (dyn[i].d_tag == DT_NULL) break;
  }

  if (needed_count) {
    needed_str_offsets = (size_t *)calloc(needed_count, sizeof(size_t));
    if (!needed_str_offsets) {
      LOGE("Failed to allocate memory for DT_NEEDED offsets");

      goto cleanup;
    }
  }

  size_t needed_i = 0;
  for (size_t i = 0; i < dyn_count; i++) {
    uintptr_t tag = (uintptr_t)dyn[i].d_tag;
    switch (tag) {
      case DT_SYMTAB:    symtab_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_STRTAB:    strtab_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_STRSZ:     strsz = (size_t)dyn[i].d_un.d_val; break;
      case DT_SYMENT:    syment = (size_t)dyn[i].d_un.d_val; break;
      case DT_REL:       rel_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_RELSZ:     rel_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_RELA:      rela_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_RELASZ:    rela_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_JMPREL:    jmprel_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_PLTRELSZ:  jmprel_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_PLTREL:    out->pltrel_type = (int)dyn[i].d_un.d_val; break;
      case DT_GNU_HASH:  gnu_hash_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT:      out->init_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT_ARRAY:      out->init_array_vaddr = (ElfW(Addr))dyn[i].d_un.d_ptr; break;
      case DT_INIT_ARRAYSZ:    out->init_array_sz = (size_t)dyn[i].d_un.d_val; break;
      case DT_NEEDED: {
        if (needed_str_offsets && needed_i < needed_count)
          needed_str_offsets[needed_i++] = (size_t)dyn[i].d_un.d_val;

        break;
      }
      case DT_NULL: i = dyn_count; break;
    }
  }

  /* INFO: Validate required entries */
  if (!syment) syment = sizeof(ElfW(Sym));

  if (!symtab_vaddr || !strtab_vaddr || !strsz) {
    LOGE("Missing DT_SYMTAB/DT_STRTAB/DT_STRSZ");

    goto cleanup;
  }

  /* INFO: Convert virtual addresses to file offsets */
  if (!elf_vaddr_to_off(phdr, eh->e_phnum, symtab_vaddr, &out->symtab_off) ||
      !elf_vaddr_to_off(phdr, eh->e_phnum, strtab_vaddr, &out->strtab_off)) {
    LOGE("Failed elf_vaddr_to_off for symtab/strtab");

    goto cleanup;
  }

  /* INFO: Convert relocation table virtual addresses to file offsets */
  if (rel_vaddr && rel_sz) {
    if (!elf_vaddr_to_off(phdr, eh->e_phnum, rel_vaddr, &out->rel_off)) {
      LOGE("Failed elf_vaddr_to_off for DT_REL");

      goto cleanup;
    }
    out->rel_sz = rel_sz;
  }

  if (rela_vaddr && rela_sz) {
    if (!elf_vaddr_to_off(phdr, eh->e_phnum, rela_vaddr, &out->rela_off)) {
      LOGE("Failed elf_vaddr_to_off for DT_RELA");

      goto cleanup;
    }
    out->rela_sz = rela_sz;
  }

  if (jmprel_vaddr && jmprel_sz) {
    if (!elf_vaddr_to_off(phdr, eh->e_phnum, jmprel_vaddr, &out->jmprel_off)) {
      LOGE("Failed elf_vaddr_to_off for DT_JMPREL");

      goto cleanup;
    }
    out->jmprel_sz = jmprel_sz;
  }

  /* INFO: Read string table into memory */
  out->strtab = (char *)malloc(strsz + 1);
  if (!out->strtab) {
    LOGE("Failed to allocate memory for string table");

    goto cleanup;
  }

  if (!read_exact_offset(fd, out->strtab, strsz, out->strtab_off)) {
    LOGE("Failed to read string table");

    free(out->strtab);
    out->strtab = NULL;

    goto cleanup;
  }
  out->strtab[strsz] = '\0';

  out->syment = syment;
  out->strsz = strsz;
  out->needed_count = needed_count;
  out->needed_str_offsets = needed_str_offsets;

  out->nsyms = 0;

  if (gnu_hash_vaddr) {
    off_t gnu_hash_off = 0;

    if (elf_vaddr_to_off(phdr, eh->e_phnum, gnu_hash_vaddr, &gnu_hash_off)) {
      uint32_t header[4];

      if (read_exact_offset(fd, header, sizeof(header), gnu_hash_off)) {
        uint32_t nbuckets = header[0];
        uint32_t symoffset = header[1];
        uint32_t bloom_size = header[2];

        /* INFO: Calculate offset to buckets array (after bloom filter) */
        size_t bloom_words = bloom_size * sizeof(ElfW(Addr));
        off_t buckets_off = gnu_hash_off + 16 + (off_t)bloom_words;

        /* INFO: Find max bucket value to determine highest symbol index */
        uint32_t max_bucket = 0;

        /* INFO: Both walks below are bounded: a crafted or truncated file
                  could otherwise keep them reading (or spinning on stale
                  values) far longer than any real symbol table warrants. */
        #define ELF_DYN_WALK_LIMIT 0x1000000u

        uint32_t clamped_buckets = nbuckets < ELF_DYN_WALK_LIMIT ? nbuckets : ELF_DYN_WALK_LIMIT;
        if (clamped_buckets > 0 && clamped_buckets <= 65536u) {
          uint32_t *buckets = (uint32_t *)malloc((size_t)clamped_buckets * sizeof(uint32_t));
          if (buckets && read_exact_offset(fd, buckets, (size_t)clamped_buckets * sizeof(uint32_t), buckets_off)) {
            for (uint32_t b = 0; b < clamped_buckets; b++) {
              if (buckets[b] > max_bucket) max_bucket = buckets[b];
            }
          }
          free(buckets);
        } else {
          for (uint32_t b = 0; b < clamped_buckets; b++) {
            uint32_t bucket_val;
            if (!read_exact_offset(fd, &bucket_val, sizeof(bucket_val), buckets_off + (off_t)b * 4))
              break;
            if (bucket_val > max_bucket) max_bucket = bucket_val;
          }
        }

        if (max_bucket >= symoffset) {
          /* INFO: Walk chain from max_bucket to find last symbol */
          off_t chains_off = buckets_off + (off_t)nbuckets * 4;
          uint32_t chain_idx = max_bucket - symoffset;
          uint32_t chain_val = 1;  /* INFO: stop value for a failed read */

          while (chain_idx < ELF_DYN_WALK_LIMIT &&
                 read_exact_offset(fd, &chain_val, sizeof(chain_val), chains_off + (off_t)chain_idx * 4)) {
            if (chain_val & 1) {
              out->nsyms = max_bucket + 1;

              break;
            }

            max_bucket++;
            chain_idx++;
          }

          if (!out->nsyms) out->nsyms = max_bucket + 1;
        } else {
          out->nsyms = symoffset;
        }
      }
    }
  }

  if (out->nsyms > 0 && out->nsyms <= 65536u && out->syment >= sizeof(ElfW(Sym)) && out->syment <= SIZE_MAX / out->nsyms) {
    size_t symtab_bytes = out->nsyms * out->syment;
    uint8_t *buf = (uint8_t *)malloc(symtab_bytes);
    if (buf) {
      if (read_exact_offset(fd, buf, symtab_bytes, out->symtab_off)) {
        out->symtab = buf;
      } else {
        free(buf);
      }
    }
  }

  success = true;

cleanup:
  free(dyn);
  if (!success) free(needed_str_offsets);

  return success;
}

static bool read_dynsym_entry(int fd, const struct elf_dyn_info *info, size_t idx, ElfW(Sym) *out) {
  if (info->symtab != NULL && idx < info->nsyms) {
    memcpy(out, info->symtab + idx * info->syment, sizeof(*out));

    return true;
  }

  return read_exact_offset(fd, out, sizeof(*out), info->symtab_off + (off_t)(idx * info->syment));
}

static bool find_dynsym_value(int fd, const struct elf_dyn_info *info, const char *sym_name, ElfW(Addr) *out_value) {
  for (size_t i = 0; i < info->nsyms; i++) {
    ElfW(Sym) sym;
    if (!read_dynsym_entry(fd, info, i, &sym))
      break;

    if (sym.st_name == 0 || sym.st_name >= info->strsz) continue;

    const char *name = &info->strtab[sym.st_name];
    if (strcmp(name, sym_name) != 0 || sym.st_shndx == SHN_UNDEF) continue;

    *out_value = sym.st_value;

    return true;
  }

  LOGE("Symbol not found in dynsym: %s", sym_name);

  return false;
}

#define ELF_R_TYPE ELF64_R_TYPE
#define ELF_R_SYM ELF64_R_SYM

struct needed_lib_cache {
  const char *path;
  ElfImg *img;
  uintptr_t remote_base;
  uintptr_t local_base;
  bool use_local_base;
};

static const struct map_entry *find_map_by_path_or_base(const struct maps_info *map, const char *path) {
  const char *base = position_after(path, '/');
  const struct map_entry *fallback = NULL;

  for (size_t i = 0; i < map->length; i++) {
    const struct map_entry *m = &map->maps[i];
    if (!m->path || m->offset != 0) continue;
    if (strcmp(m->path, path) == 0) return m;
    if (!fallback && strcmp(position_after(m->path, '/'), base) == 0) fallback = m;
  }

  return fallback;
}

static bool resolve_symbol_addr(int fd, const struct elf_dyn_info *info,
                                struct maps_info *local_map, struct maps_info *remote_map,
                                const struct needed_lib_cache *needed, uintptr_t load_bias,
                                size_t sym_idx, uintptr_t *out_addr) {
  ElfW(Sym) sym;

  if (!read_dynsym_entry(fd, info, sym_idx, &sym))
    return false;

  /* INFO: Defined symbol - use load_bias + value */
  if (sym.st_shndx != SHN_UNDEF) {
    *out_addr = (uintptr_t)load_bias + (uintptr_t)sym.st_value;

    return true;
  }

  /* INFO: Undefined symbol - resolve from external libraries */
  if (sym.st_name == 0 || sym.st_name >= info->strsz) return false;

  const char *name = &info->strtab[sym.st_name];
  if (!name || !*name) return false;

  /* TODO: In CSOLoader, they're optional. Since it's broken to solve those *ATM*, just bypass. */
  if (strcmp(name, "__register_frame") == 0 || strcmp(name, "__deregister_frame") == 0) {
    LOGW("Bypassing resolution of EH frame function: %s", name);

    *out_addr = 0;

    return true;
  }

  for (size_t i = 0; i < info->needed_count; i++) {
    if (!needed || !needed[i].path) continue;

    if (needed[i].img != NULL) {
      ElfW(Addr) s = getSymbAddress(needed[i].img, name);
      if (s != 0) {
        *out_addr = needed[i].use_local_base
                        ? needed[i].remote_base + ((uintptr_t)s - needed[i].local_base)
                        : (uintptr_t)s;

        return true;
      }

      continue;
    }

    void *addr = find_func_addr(local_map, remote_map, needed[i].path, name);
    if (addr) {
      *out_addr = (uintptr_t)addr;

      return true;
    }
  }

  if (strcmp(name, "dlopen") == 0 || strcmp(name, "dlsym") == 0 || strcmp(name, "dlerror") == 0 || strcmp(name, "dl_iterate_phdr") == 0 || strcmp(name, "dlclose") == 0) {
    const char *linker_dl_symbol = "__dl_dlopen";
    if (strcmp(name, "dlsym") == 0) linker_dl_symbol = "__dl_dlsym";
    else if (strcmp(name, "dlerror") == 0) linker_dl_symbol = "__dl_dlerror";
    else if (strcmp(name, "dl_iterate_phdr") == 0) linker_dl_symbol = "__dl_dl_iterate_phdr";
    else if (strcmp(name, "dlclose") == 0) linker_dl_symbol = "__dl_dlclose";

    LOGD("Trying to resolve %s from main executable as: %s", name, linker_dl_symbol);

    /* INFO: Special-case dlsym since some old devices don't have libdl.so loaded to resolve it from. */
    void *addr = find_func_addr(local_map, remote_map, "linker64", linker_dl_symbol);
    if (addr) {
      *out_addr = (uintptr_t)addr;

      return true;
    }
  }

  LOGE("Failed to resolve external symbol %s", name);

  return false;
}

static bool write_remote_addr(int pid, uintptr_t addr, ElfW(Addr) value) {
  return write_proc(pid, addr, &value, sizeof(value)) == (ssize_t)sizeof(value);
}

static bool apply_rela_section(int pid, int fd, const struct elf_dyn_info *info,
                               struct maps_info *local_map, struct maps_info *remote_map,
                               const struct needed_lib_cache *needed, uintptr_t load_bias,
                               off_t rela_off, size_t rela_sz) {
  size_t count = rela_sz / sizeof(ElfW(Rela));
  if (count == 0) return true;

  size_t table_bytes = count * sizeof(ElfW(Rela));
  ElfW(Rela) *table = (ElfW(Rela) *)malloc(table_bytes);
  if (!table || !read_exact_offset(fd, table, table_bytes, rela_off)) {
    free(table);

    return false;
  }

  bool ok = true;
  for (size_t i = 0; i < count; i++) {
    const ElfW(Rela) *r = &table[i];
    unsigned type = (unsigned)ELF_R_TYPE(r->r_info);
    unsigned sym = (unsigned)ELF_R_SYM(r->r_info);
    uintptr_t target = (uintptr_t)load_bias + (uintptr_t)r->r_offset;
    ElfW(Addr) value = 0;

    if (type == R_AARCH64_RELATIVE) {
      value = (ElfW(Addr))load_bias + (ElfW(Addr))r->r_addend;
    } else if (type == R_AARCH64_GLOB_DAT || type == R_AARCH64_JUMP_SLOT || type == R_AARCH64_ABS64) {
      uintptr_t sym_addr = 0;
      if (!resolve_symbol_addr(fd, info, local_map, remote_map, needed, load_bias, sym, &sym_addr)) {
        ok = false;

        break;
      }

      value = sym_addr ? (ElfW(Addr))sym_addr + (ElfW(Addr))r->r_addend : 0;
    } else {
      LOGE("Unsupported AArch64 RELA type %u", type);
      ok = false;

      break;
    }

    if (!write_remote_addr(pid, target, value)) {
      ok = false;

      break;
    }
  }

  free(table);

  return ok;
}

/* INFO: Process REL-format relocations from a given offset/size.

         aarch64 ELFs carry RELA, never REL, so a library this tracer can
         inject into never brings one through here. It refuses rather than
         guessing: a value worked out for a format the target does not use
         would be worse than failing the load. */
static bool apply_rel_section(int pid, int fd, const struct elf_dyn_info *info,
                              struct maps_info *local_map, struct maps_info *remote_map,
                              const struct needed_lib_cache *needed, uintptr_t load_bias,
                              off_t rel_off, size_t rel_sz) {
  (void) pid; (void) fd; (void) info; (void) local_map; (void) remote_map;
  (void) needed; (void) load_bias; (void) rel_off; (void) rel_sz;

  LOGE("Unsupported REL relocation on this arch");

  return false;
}

static bool apply_relocations(int pid, int fd, const struct elf_dyn_info *info,
                              struct maps_info *local_map, struct maps_info *remote_map,
                              const struct needed_lib_cache *needed, uintptr_t load_bias) {
  /* INFO: Process RELA section */
  if (info->rela_sz && info->rela_off) {
    if (!apply_rela_section(pid, fd, info, local_map, remote_map, needed, load_bias, info->rela_off, info->rela_sz))
      return false;
  }

  /* INFO: Process REL section */
  if (info->rel_sz && info->rel_off) {
    if (!apply_rel_section(pid, fd, info, local_map, remote_map, needed, load_bias, info->rel_off, info->rel_sz))
      return false;
  }

  /* INFO: Process JMPREL section (PLT relocations) - uses same format as RELA/REL */
  if (info->jmprel_sz && info->jmprel_off) {
    if (info->pltrel_type == DT_RELA) {
      if (!apply_rela_section(pid, fd, info, local_map, remote_map, needed, load_bias, info->jmprel_off, info->jmprel_sz))
        return false;
    } else if (info->pltrel_type == DT_REL) {
      if (!apply_rel_section(pid, fd, info, local_map, remote_map, needed, load_bias, info->jmprel_off, info->jmprel_sz))
        return false;
    } else {
      LOGE("Unknown DT_PLTREL type %d", info->pltrel_type);

      return false;
    }
  }

  return true;
}

/* INFO: Run the library's own initializers, in the order a dynamic linker
         would: DT_INIT first, then every entry of DT_INIT_ARRAY.

         The engines bundled into the injector (Dobby, LSPlt) are C++ and keep
         namespace-scope objects and function-local statics. Mapping the
         segments and applying the relocations is not enough to bring those to
         life: a real linker also walks DT_INIT_ARRAY. Skipping it left every
         global constructor unrun, which is why a hook could be installed and
         then never fire.

         The table is read from the target rather than from the file, because
         the R_AARCH64_RELATIVE relocations that turn its link-time addresses
         into runtime ones have only been applied in the target by now. */
static void run_init_functions(int pid, struct user_regs_struct *regs,
                             struct maps_info *remote_map,
                             const struct elf_dyn_info *info, uintptr_t load_bias) {
  /* INFO: The constructors run before the caller enters the library, so they
           must not leave the tracer's registers rewritten. Every remote_call
           clobbers them wholesale; keep the incoming set intact and restore it
           between calls so a table of any length runs against the same stack
           the tracer set up for us. */
  struct user_regs_struct saved = *regs;
  void *return_addr = find_module_return_addr(remote_map, "libc.so");

  if (!return_addr) {
    LOGE("Failed to find a return address in libc.so, skipping library initializers");

    return;
  }

  /* INFO: Bounded by the declared size and clamped, so a truncated or crafted
             table cannot walk this loop past the end of the mapping. */
  size_t count = 0;

  if (info->init_array_vaddr && info->init_array_sz) {
    count = info->init_array_sz / sizeof(ElfW(Addr));
    if (count > 4096) {
      LOGW("DT_INIT_ARRAY declares %zu entries, clamping to 4096", count);

      count = 4096;
    }
  }

  if (info->init_vaddr) {
    uintptr_t fn = load_bias + (uintptr_t)info->init_vaddr;

    LOGD("calling DT_INIT at %p", (void *)fn);

    remote_call(pid, regs, fn, (uintptr_t)return_addr, NULL, 0);
    bool faulted = (uintptr_t)regs->REG_IP != (uintptr_t)return_addr;
    *regs = saved;
    if (faulted) {
      LOGE("DT_INIT faulted, skipping remaining initializers");

      return;
    }
  }

  for (size_t i = 0; i < count; i++) {
    uintptr_t slot = load_bias + (uintptr_t)info->init_array_vaddr + i * sizeof(ElfW(Addr));
    ElfW(Addr) fn_value = 0;

    if (read_proc(pid, slot, &fn_value, sizeof(fn_value)) != (ssize_t)sizeof(fn_value)) {
      LOGE("Failed to read DT_INIT_ARRAY entry %zu at %p", i, (void *)slot);

      break;
    }

    if (!fn_value) continue;

    /* RELATIVE relocations already biased these entries. */
    uintptr_t fn = (uintptr_t)fn_value;

    LOGD("calling DT_INIT_ARRAY[%zu] at %p", i, (void *)fn);

    remote_call(pid, regs, fn, (uintptr_t)return_addr, NULL, 0);
    bool faulted = (uintptr_t)regs->REG_IP != (uintptr_t)return_addr;
    *regs = saved;
    if (faulted) {
      LOGE("DT_INIT_ARRAY[%zu] faulted, stopping initializers", i);

      break;
    }
  }

  *regs = saved;
}

bool remote_csoloader_load_and_resolve_entry(int pid, struct user_regs_struct *regs,
                                             struct maps_info *remote_map, struct maps_info *local_map,
                                             const char *lib_path, uintptr_t *out_base,
                                             size_t *out_total_size, uintptr_t *out_entry) {
  struct user_regs_struct regs_saved = *regs;

  long page_size_long = sysconf(_SC_PAGESIZE);
  if (page_size_long <= 0) {
    LOGE("sysconf(_SC_PAGESIZE) failed");

    return false;
  }

  size_t page_size = (size_t)page_size_long;

  int fd = open(lib_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    PLOGE("open %s", lib_path);

    return false;
  }

  /* INFO: Every resource acquired below is released by the cleanup at the
            end; a failed injection leaves nothing mapped in the target. */
  ElfW(Ehdr) eh;
  ElfW(Phdr) *phdr = NULL;
  long remote_fd = -1;
  uintptr_t remote_base = 0;
  size_t map_size = 0;
  ElfW(Addr) min_vaddr = 0;
  uintptr_t load_bias = 0;
  uintptr_t syscall_gadget = 0;
  ElfW(Addr) entry_value = 0;
  struct needed_lib_cache *needed = NULL;
  struct elf_dyn_info dinfo;
  bool success = false;
  long args[6];
  memset(&dinfo, 0, sizeof(dinfo));

  if (!compute_load_layout(fd, page_size, &eh, &phdr, &min_vaddr, &map_size)) {
    LOGE("Failed to parse ELF phdrs for %s", lib_path);

    goto cleanup;
  }

  /* INFO: It's better to go raw syscall. It is problematic for new Android versions,
             which seems to be related to IBT (Indirect Branch Tracking) and GCS
             (Guarded Control Stack) enforcement, which interfers when trying
             to use libc's functions.
  */
  syscall_gadget = find_syscall_gadget(pid, remote_map);
  if (!syscall_gadget) {
    LOGE("Failed to find syscall gadget");

    goto cleanup;
  }

  size_t path_len = strlen(lib_path) + 1;
  uintptr_t remote_path = regs_saved.REG_SP - ALIGN_UP(path_len, 16);
  if (write_proc(pid, remote_path, lib_path, path_len) != (ssize_t)path_len) {
    LOGE("Failed to write remote path string to stack");

    goto cleanup;
  }

  /* INFO: Ensure remote_call's own stack usage stays below our string */
  regs->REG_SP = remote_path;

  args[0] = AT_FDCWD;
  args[1] = (long)remote_path;
  args[2] = O_RDONLY | O_CLOEXEC;
  args[3] = 0;

  remote_fd = remote_syscall(pid, regs, syscall_gadget, SYS_openat, args, 4);
  if (remote_fd < 0) {
    LOGE("Failed to open remote file: %s (%ld)", lib_path, remote_fd);

    goto cleanup;
  }

  void *remote_path_zerod = calloc(1, ALIGN_UP(path_len, 16));
  if (!remote_path_zerod) {
    LOGE("Failed to allocate memory for zeroed path");

    goto cleanup;
  }

  if (write_proc(pid, remote_path, remote_path_zerod, ALIGN_UP(path_len, 16)) != (ssize_t)ALIGN_UP(path_len, 16)) {
    LOGE("Failed to zero remote path string on stack");

    free(remote_path_zerod);

    goto cleanup;
  }

  free(remote_path_zerod);

  /* INFO: Request an LP64 base 4GiB+ so the mapping starts high and stays
             farther from the areas where the target process is more likely to
             create VMAs later. */
  uintptr_t min_addr = sizeof(void *) == 8 ? 0x100000000ULL : (uintptr_t)0;
  args[0] = (long)min_addr;
  args[1] = (long)map_size;
  args[2] = PROT_NONE;
  args[3] = MAP_PRIVATE | MAP_ANONYMOUS;
  args[4] = -1;
  args[5] = 0;

  long reserve_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
  if (reserve_ret == 0 || is_remote_syscall_err(reserve_ret)) {
    LOGE("remote mmap reserve failed: %ld", reserve_ret);

    goto cleanup;
  }
  remote_base = (uintptr_t)reserve_ret;

  if (remote_base < min_addr) {
    LOGE("remote mmap reserve returned low base %p (< %p)", (void *)remote_base, (void *)min_addr);

    goto cleanup;
  }

  load_bias = remote_base - (uintptr_t)min_vaddr;

  /* INFO: Track segments for later protection finalization */
  struct {
    uintptr_t addr;
    size_t len;
    int final_prot;
  } segs[64];

  size_t segs_count = 0;

  /* INFO: Map every PT_LOAD segment. The file-backed part is mapped writable
            first so relocations can be applied, and the protections are
            narrowed to the final ones once that is done. */
  for (int i = 0; i < eh.e_phnum; i++) {
    if (phdr[i].p_type != PT_LOAD) continue;

    uintptr_t seg_start = (uintptr_t)phdr[i].p_vaddr + load_bias;
    uintptr_t seg_page = page_start(seg_start, page_size);
    uintptr_t seg_end = (uintptr_t)phdr[i].p_vaddr + (uintptr_t)phdr[i].p_memsz + load_bias;
    uintptr_t seg_page_end = page_end(seg_end, page_size);
    size_t seg_page_len = (size_t)(seg_page_end - seg_page);

    bool is_writable = (phdr[i].p_flags & PF_W) != 0;

    off_t seg_offset = (off_t)phdr[i].p_offset;
    off_t file_page_offset = (off_t)page_start((uintptr_t)seg_offset, page_size);
    uintptr_t file_end = (uintptr_t)phdr[i].p_vaddr + (uintptr_t)phdr[i].p_filesz + load_bias;
    uintptr_t file_page_end = page_end(file_end, page_size);

    if (phdr[i].p_filesz > 0) {
      size_t file_map_len = (size_t)(file_page_end - seg_page);
      args[0] = (long)seg_page;
      args[1] = (long)file_map_len;
      args[2] = PROT_READ | PROT_WRITE;
      args[3] = MAP_FIXED | MAP_PRIVATE;
      args[4] = remote_fd;
      args[5] = (long)file_page_offset;

      long seg_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
      if (seg_ret == 0 || is_remote_syscall_err(seg_ret)) {
        LOGE("remote mmap file-backed segment failed for phdr %d: %ld", i, seg_ret);

        goto cleanup;
      }

      /* INFO: Zero-fill the tail of the last page (p_memsz - p_filesz within
                the page). Only writable segments carry the uninitialized data. */
      if (is_writable && file_page_end > file_end) {
        size_t tail_len = (size_t)(file_page_end - file_end);
        char *zeros = (char *)calloc(1, tail_len);
        if (!zeros || write_proc(pid, file_end, zeros, tail_len) != (ssize_t)tail_len) {
          LOGE("Failed to zero tail for phdr %d", i);

          free(zeros);

          goto cleanup;
        }

        free(zeros);
      }
    }

    if (seg_page_end > file_page_end) {
      args[0] = (long)file_page_end;
      args[1] = (long)(seg_page_end - file_page_end);
      args[2] = PROT_READ | PROT_WRITE;
      args[3] = MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS;
      args[4] = -1;
      args[5] = 0;

      long bss_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mmap, args, 6);
      if (bss_ret == 0 || is_remote_syscall_err(bss_ret)) {
        LOGE("remote mmap bss segment failed for phdr %d: %ld", i, bss_ret);

        goto cleanup;
      }
    }

    /* INFO: Record segment info for later protection finalization */
    int prot = 0;

    if (phdr[i].p_flags & PF_R) prot |= PROT_READ;
    if (phdr[i].p_flags & PF_W) prot |= PROT_WRITE;
    if (phdr[i].p_flags & PF_X) prot |= PROT_EXEC;

    if (segs_count >= (sizeof(segs) / sizeof(segs[0]))) {
      /* INFO: A segment that misses the finalization table would stay mapped
                RW forever; refusing the load is the only safe answer. */
      LOGE("Too many PT_LOAD segments (over %zu)", sizeof(segs) / sizeof(segs[0]));

      goto cleanup;
    }

    segs[segs_count].addr = seg_page;
    segs[segs_count].len = seg_page_len;
    segs[segs_count].final_prot = prot;
    segs_count++;
  }

  args[0] = remote_fd;

  remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);
  remote_fd = -1;

  if (!elf_load_dyn_info(fd, &eh, phdr, &dinfo)) {
    LOGE("Failed to load ELF dynamic info");

    goto cleanup;
  }

  if (dinfo.needed_count) {
    needed = (struct needed_lib_cache *)calloc(dinfo.needed_count, sizeof(*needed));
    if (!needed) {
      LOGE("Failed to allocate memory for needed library cache");

      goto cleanup;
    }

    for (size_t i = 0; i < dinfo.needed_count; i++) {
      size_t off = dinfo.needed_str_offsets[i];
      if (off >= dinfo.strsz) continue;

      const char *soname = &dinfo.strtab[off];
      const char *remote_path_str = find_remote_module_path(remote_map, soname);
      if (!remote_path_str) continue;

      needed[i].path = remote_path_str;

      const struct map_entry *re = find_map_by_path_or_base(remote_map, remote_path_str);
      if (!re) continue;

      const struct map_entry *le = find_map_by_path_or_base(local_map, remote_path_str);
      needed[i].remote_base = (uintptr_t)re->start;

      if (le && le->path && re->path && strcmp(le->path, re->path) == 0) {
        needed[i].local_base = (uintptr_t)le->start;
        needed[i].use_local_base = true;
        needed[i].img = ElfImg_create(le->path, (void *)needed[i].local_base);
      } else if (re->path) {
        needed[i].use_local_base = false;
        needed[i].img = ElfImg_create(re->path, (void *)needed[i].remote_base);
      }
    }
  }

  if (!apply_relocations(pid, fd, &dinfo, local_map, remote_map, needed, load_bias)) {
    LOGE("Failed to apply relocations");

    goto cleanup;
  }

  /* INFO: Finalize segment protections after relocations */
  for (size_t i = 0; i < segs_count; i++) {
    args[0] = (long)segs[i].addr;
    args[1] = (long)segs[i].len;
    args[2] = segs[i].final_prot;

    long mp_ret = remote_syscall(pid, regs, syscall_gadget, SYS_mprotect, args, 3);
    if (mp_ret < 0) {
      LOGE("Failed to set final protections for segment at %p: %ld", (void *)segs[i].addr, mp_ret);

      goto cleanup;
    }
  }

  /* INFO: The constructors must run before the library entry is entered, and
           after the segments carry their final protections — the code they live
           in is executable by now, and the tables they read are the relocated
           ones. A constructor that faults cannot be recovered from here, so the
           failure is logged and the injection continues: the tracer still has to
           restore the zygote's entry point afterwards. */
  run_init_functions(pid, regs, remote_map, &dinfo, load_bias);

  if (!find_dynsym_value(fd, &dinfo, "entry", &entry_value)) {
    LOGE("Failed to resolve entry from ELF dynsym");

    goto cleanup;
  }

  success = true;

  *out_base = remote_base;
  *out_total_size = map_size;
  *out_entry = (uintptr_t)load_bias + (uintptr_t)entry_value;

  LOGI("remote mapped %s at %p (size %zu), entry %p", lib_path, (void *)remote_base, map_size, (void *)*out_entry);

  cleanup:
    if (remote_fd >= 0) {
      args[0] = remote_fd;
      remote_syscall(pid, regs, syscall_gadget, SYS_close, args, 1);
    }

    /* INFO: A failed injection unmaps everything that was reserved in the
              target, so no anonymous mapping is left behind in the zygote. */
    if (remote_base != 0 && !success) {
      args[0] = (long)remote_base;
      args[1] = (long)map_size;

      remote_syscall(pid, regs, syscall_gadget, SYS_munmap, args, 2);
    }

    if (needed) {
      for (size_t i = 0; i < dinfo.needed_count; i++) {
        if (needed[i].img) ElfImg_destroy(needed[i].img);
      }
      free(needed);
    }
    elf_dyn_info_destroy(&dinfo);
    free(phdr);
    close(fd);

    return success;
}
